//! 存储目录管理：自定义缓存/下载目录（支持移动硬盘）、拔盘自动回退、安全清理缓存与容量统计。
//!
//! 设计要点：
//! - `bin/`、`root/`、`root_config.json`、`storage_config.json` 永远留在 `base_dir`；
//! - 只有占空间的大文件目录 `cache/` 与 `downloads/` 跟随可配置的 `storage_dir`；
//! - 每次解析实际生效目录时都重新检测：`/Volumes/<卷名>/...` 所在卷未挂载，或目录无法创建/不可写时，
//!   自动平滑回退到 `base_dir`（配置本身保持不变，硬盘重新接上后会自动切回）；
//! - 清理缓存只删除当前生效 `cache/` 的直接子项，且绝不跟随符号链接，绝不触碰 `cache/` 之外的任何文件。

use crate::device::{check_disk_space, human_size, DiskSpace, GIB};
use crate::error::{AppError, AppResult};
use serde::{Deserialize, Serialize};
use std::fs;
use std::io;
use std::path::{Component, Path, PathBuf};
use std::sync::RwLock;
use std::time::{SystemTime, UNIX_EPOCH};

pub const STORAGE_CONFIG_FILE: &str = "storage_config.json";

fn default_auto_clean_cache() -> bool {
    true
}

/// 持久化到 `base_dir/storage_config.json` 的存储配置。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct StorageConfig {
    /// 自定义存储根目录（其下创建 `cache/` 与 `downloads/`）；`None` 表示使用本机默认目录。
    #[serde(default)]
    pub custom_dir: Option<String>,
    /// 独立的自定义固件下载目录（直接作为固件包保存位置，不再追加 `/downloads`）；
    /// `None` 表示跟随 `active_dir/downloads`。
    #[serde(default)]
    pub custom_downloads_dir: Option<String>,
    /// 真实刷机成功后是否自动清理本次刷机包的解包缓存（默认开启）。
    #[serde(default = "default_auto_clean_cache")]
    pub auto_clean_cache: bool,
}

impl Default for StorageConfig {
    fn default() -> Self {
        Self {
            custom_dir: None,
            custom_downloads_dir: None,
            auto_clean_cache: true,
        }
    }
}

/// 当前实际生效的目录布局（已完成拔盘/不可写回退判定）。
#[derive(Debug, Clone)]
pub struct EffectiveStorage {
    pub active_dir: PathBuf,
    pub cache_dir: PathBuf,
    pub downloads_dir: PathBuf,
    pub configured_dir: Option<String>,
    pub fallback_active: bool,
    pub fallback_reason: Option<String>,
    /// "volume_missing" | "not_writable" | None
    pub fallback_kind: Option<&'static str>,
    /// 用户单独配置的固件下载目录（即使处于回退状态也保留原值）。
    pub downloads_configured_dir: Option<String>,
    pub downloads_fallback_active: bool,
    pub downloads_fallback_reason: Option<String>,
    /// "volume_missing" | "not_writable" | None
    pub downloads_fallback_kind: Option<&'static str>,
}

/// 前端「存储与缓存」卡片使用的实时状态。
#[derive(Debug, Clone, Serialize)]
pub struct StorageStatus {
    /// 当前生效的存储根目录（`cache/` 与 `downloads/` 的父目录）。
    pub active_dir: String,
    /// 当前生效的解包缓存目录。
    pub cache_dir: String,
    /// 当前生效的固件下载目录。
    pub downloads_dir: String,
    /// 用户配置的自定义目录（即使处于回退状态也保留原值）。
    pub configured_dir: Option<String>,
    pub fallback_active: bool,
    pub fallback_reason: Option<String>,
    /// "default" | "custom" | "external" | "fallback_volume" | "fallback_error"
    pub location_kind: String,
    /// 简明状态标签：本机默认 / 自定义目录 / 移动硬盘 / 硬盘未连接 · 已回退本机 / 目录不可用 · 已回退本机
    pub location_label: String,
    /// 用户单独配置的固件下载目录（即使处于回退状态也保留原值）。
    pub downloads_configured_dir: Option<String>,
    pub downloads_fallback_active: bool,
    pub downloads_fallback_reason: Option<String>,
    /// "default" | "custom" | "external" | "fallback_volume" | "fallback_error"
    pub downloads_location_kind: String,
    /// 固件下载位置简明状态标签：本机默认 / 自定义目录 / 移动硬盘 / 硬盘未连接 · 已回退 / 目录不可用 · 已回退
    pub downloads_location_label: String,
    pub auto_clean_cache: bool,
    pub cache_bytes: u64,
    pub cache_display: String,
    pub downloads_bytes: u64,
    pub downloads_display: String,
    pub disk: DiskSpace,
}

/// 清理缓存的结果。
#[derive(Debug, Clone, Serialize)]
pub struct ClearCacheResult {
    pub freed_bytes: u64,
    pub freed_display: String,
    pub removed_entries: usize,
    pub cache_dir: String,
}

fn now_nanos() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0)
}

/// 读取配置；文件不存在或内容损坏时一律回落到默认配置（绝不崩溃）。
pub fn load_config(base_dir: &Path) -> StorageConfig {
    let dest = base_dir.join(STORAGE_CONFIG_FILE);
    let Ok(bytes) = fs::read(&dest) else {
        return StorageConfig::default();
    };
    let Ok(mut cfg) = serde_json::from_slice::<StorageConfig>(&bytes) else {
        return StorageConfig::default();
    };
    cfg.custom_dir = cfg
        .custom_dir
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    cfg.custom_downloads_dir = cfg
        .custom_downloads_dir
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    cfg
}

/// 原子写入配置到 `base_dir/storage_config.json`。
pub fn save_config(base_dir: &Path, cfg: &StorageConfig) -> AppResult<()> {
    fs::create_dir_all(base_dir)?;
    let data = serde_json::to_vec_pretty(cfg)
        .map_err(|e| AppError::Storage(format!("序列化存储配置失败：{e}")))?;
    let dest = base_dir.join(STORAGE_CONFIG_FILE);
    let tmp = base_dir.join(format!(
        ".storage_config.json.tmp-{}-{}",
        std::process::id(),
        now_nanos()
    ));
    fs::write(&tmp, &data)?;
    if let Err(e) = fs::rename(&tmp, &dest) {
        let _ = fs::remove_file(&tmp);
        return Err(e.into());
    }
    Ok(())
}

/// 若路径位于 `/Volumes/<卷名>/...` 下，返回卷挂载点 `/Volumes/<卷名>`。
fn volume_mount_for(path: &Path) -> Option<PathBuf> {
    let mut comps = path.components();
    match (comps.next(), comps.next(), comps.next()) {
        (Some(Component::RootDir), Some(Component::Normal(v)), Some(Component::Normal(vol)))
            if v == "Volumes" =>
        {
            Some(PathBuf::from("/Volumes").join(vol))
        }
        _ => None,
    }
}

/// 校验并规范化用户输入的自定义目录字符串。
fn validate_custom_dir(raw: &str) -> AppResult<String> {
    if raw.contains('\0') {
        return Err(AppError::Storage("存储目录路径包含非法字符".into()));
    }
    let p = Path::new(raw);
    if !p.is_absolute() {
        return Err(AppError::Storage("存储目录必须是绝对路径".into()));
    }
    if p.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err(AppError::Storage("存储目录不能包含 .. 路径片段".into()));
    }
    let trimmed = raw.trim_end_matches('/');
    let cleaned = if trimmed.is_empty() { "/" } else { trimmed };
    if cleaned == "/" || cleaned == "/Volumes" {
        return Err(AppError::Storage(
            "不能将系统根目录或 /Volumes 根目录设为存储目录".into(),
        ));
    }
    Ok(cleaned.to_string())
}

/// 写入探针文件验证目录可写；`create` 为 true 时允许自动创建不存在的目录。
fn probe_writable_dir(dir: &Path, create: bool) -> Result<(), String> {
    if create {
        if let Err(e) = fs::create_dir_all(dir) {
            return Err(format!("无法创建目录：{e}"));
        }
    }
    let meta = fs::metadata(dir).map_err(|e| format!("无法访问目录：{e}"))?;
    if !meta.is_dir() {
        return Err("目标路径不是文件夹".into());
    }
    let probe = dir.join(format!(
        ".flyme-shift-write-probe-{}-{}",
        std::process::id(),
        now_nanos()
    ));
    fs::write(&probe, b"ok").map_err(|e| format!("目录不可写：{e}"))?;
    let _ = fs::remove_file(&probe);
    Ok(())
}

/// 尝试在自定义目录下创建 `cache/`、`downloads/` 并写入探针文件验证可写。
fn prepare_storage_dir(dir: &Path) -> Result<(), String> {
    fs::create_dir_all(dir).map_err(|e| format!("无法创建目录：{e}"))?;
    for sub in ["cache", "downloads"] {
        fs::create_dir_all(dir.join(sub)).map_err(|e| format!("无法创建 {sub} 子目录：{e}"))?;
    }
    probe_writable_dir(dir, false)
}

/// 校验自定义固件下载目录：允许直接使用已有目录（不额外创建 `/downloads`），不存在时自动创建。
fn prepare_downloads_dir(dir: &Path) -> Result<(), String> {
    probe_writable_dir(dir, true)
}

fn normalize_configured_dir(raw: Option<&str>) -> Option<String> {
    raw.map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.trim_end_matches('/').to_string())
        .map(|s| if s.is_empty() { "/".to_string() } else { s })
}

/// 检查 `/Volumes/<卷名>` 是否已挂载；未挂载时返回错误原因与类型。
fn check_volume_mounted(path: &Path, fallback_desc: &str) -> Option<(String, &'static str)> {
    let mount = volume_mount_for(path)?;
    if mount.is_dir() {
        return None;
    }
    let vol_name = mount
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| mount.display().to_string());
    Some((
        format!("移动硬盘「{vol_name}」未连接，已自动回退到{fallback_desc}"),
        "volume_missing",
    ))
}

/// 解析当前实际生效的存储目录：配置目录不可用（拔盘 / 无法创建 / 不可写）时自动回退到 `base_dir`。
pub fn resolve_storage(base_dir: &Path, config: &StorageConfig) -> EffectiveStorage {
    let configured_dir = normalize_configured_dir(config.custom_dir.as_deref());
    let downloads_configured_dir = normalize_configured_dir(config.custom_downloads_dir.as_deref());

    let mut active_dir = base_dir.to_path_buf();
    let mut fallback_active = false;
    let mut fallback_reason: Option<String> = None;
    let mut fallback_kind: Option<&'static str> = None;

    if let Some(custom) = configured_dir.as_deref() {
        let custom_path = Path::new(custom);
        let mut unavailable: Option<(String, &'static str)> = None;

        if validate_custom_dir(custom).is_err() {
            // 配置文件中被手工写入的非法路径（如 /、/Volumes、相对路径）同样回退，绝不崩溃
            unavailable = Some((
                "自定义存储目录无效，已自动回退到本机默认目录".to_string(),
                "not_writable",
            ));
        }

        if unavailable.is_none() {
            unavailable = check_volume_mounted(custom_path, "本机默认目录");
        }

        if unavailable.is_none() {
            if let Err(reason) = prepare_storage_dir(custom_path) {
                unavailable = Some((
                    format!("自定义存储目录不可用（{reason}），已自动回退到本机默认目录"),
                    "not_writable",
                ));
            }
        }

        match unavailable {
            Some((reason, kind)) => {
                fallback_active = true;
                fallback_reason = Some(reason);
                fallback_kind = Some(kind);
                active_dir = base_dir.to_path_buf();
            }
            None => {
                active_dir = custom_path.to_path_buf();
            }
        }
    }

    let cache_dir = active_dir.join("cache");
    let default_downloads_dir = active_dir.join("downloads");
    let mut downloads_dir = default_downloads_dir.clone();
    let mut downloads_fallback_active = false;
    let mut downloads_fallback_reason: Option<String> = None;
    let mut downloads_fallback_kind: Option<&'static str> = None;

    if let Some(custom_dl) = downloads_configured_dir.as_deref() {
        let custom_path = Path::new(custom_dl);
        let mut unavailable: Option<(String, &'static str)> = None;

        if validate_custom_dir(custom_dl).is_err() {
            unavailable = Some((
                "自定义固件下载目录无效，已自动回退到默认 downloads 目录".to_string(),
                "not_writable",
            ));
        }

        if unavailable.is_none() {
            unavailable = check_volume_mounted(custom_path, "默认 downloads 目录");
        }

        if unavailable.is_none() {
            if let Err(reason) = prepare_downloads_dir(custom_path) {
                unavailable = Some((
                    format!("自定义固件下载目录不可用（{reason}），已自动回退到默认 downloads 目录"),
                    "not_writable",
                ));
            }
        }

        match unavailable {
            Some((reason, kind)) => {
                downloads_fallback_active = true;
                downloads_fallback_reason = Some(reason);
                downloads_fallback_kind = Some(kind);
                downloads_dir = default_downloads_dir.clone();
            }
            None => {
                downloads_dir = custom_path.to_path_buf();
            }
        }
    }

    // 回退/默认路径尽力保证存在；即使创建失败也不能让上层崩溃
    let _ = fs::create_dir_all(&cache_dir);
    let _ = fs::create_dir_all(&downloads_dir);

    EffectiveStorage {
        active_dir,
        cache_dir,
        downloads_dir,
        configured_dir,
        fallback_active,
        fallback_reason,
        fallback_kind,
        downloads_configured_dir,
        downloads_fallback_active,
        downloads_fallback_reason,
        downloads_fallback_kind,
    }
}

/// 递归统计目录占用字节数（不跟随符号链接）。
pub fn directory_usage(root: &Path) -> u64 {
    let Ok(entries) = fs::read_dir(root) else {
        return 0;
    };
    let mut total = 0u64;
    for entry in entries.flatten() {
        let path = entry.path();
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        let ft = meta.file_type();
        if ft.is_symlink() {
            continue;
        }
        if ft.is_dir() {
            total = total.saturating_add(directory_usage(&path));
        } else if ft.is_file() {
            total = total.saturating_add(meta.len());
        }
    }
    total
}

/// 安全删除单个文件/目录条目并返回释放的字节数：
/// 符号链接只删除链接本身、绝不跟随；目录递归时逐项使用 `symlink_metadata`。
pub fn remove_path_safely(path: &Path) -> io::Result<u64> {
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(0),
        Err(e) => return Err(e),
    };
    let ft = meta.file_type();
    if ft.is_symlink() {
        fs::remove_file(path)?;
        return Ok(0);
    }
    if ft.is_file() {
        let size = meta.len();
        fs::remove_file(path)?;
        return Ok(size);
    }
    if ft.is_dir() {
        let mut total = 0u64;
        for entry in fs::read_dir(path)? {
            let entry = entry?;
            total = total.saturating_add(remove_path_safely(&entry.path())?);
        }
        fs::remove_dir_all(path)?;
        return Ok(total);
    }
    // fifo / socket 等特殊文件
    fs::remove_file(path)?;
    Ok(0)
}

/// 删除 `parent` 下名为 `name` 的单个直接子项；`name` 必须是单一普通路径片段，拒绝任何路径逃逸。
pub fn remove_entry_within(parent: &Path, name: &str) -> AppResult<u64> {
    let mut comps = Path::new(name).components();
    let single_normal = matches!(
        (comps.next(), comps.next()),
        (Some(Component::Normal(_)), None)
    );
    if !single_normal {
        return Err(AppError::Storage(format!(
            "拒绝删除非法缓存条目：{name}"
        )));
    }
    let path = parent.join(name);
    if path.parent() != Some(parent) {
        return Err(AppError::Storage(format!(
            "拒绝删除缓存目录之外的路径：{name}"
        )));
    }
    Ok(remove_path_safely(&path)?)
}

/// 安全清空 `cache_dir` 下的全部直接子项：保留 `cache_dir` 本身，绝不删除或跟随其外部内容。
pub fn clear_cache_dir(cache_dir: &Path) -> AppResult<ClearCacheResult> {
    let name_ok = cache_dir.file_name().and_then(|n| n.to_str()) == Some("cache");
    if !name_ok || cache_dir == Path::new("/") {
        return Err(AppError::Storage(format!(
            "拒绝清理非 cache 目录：{}",
            cache_dir.display()
        )));
    }

    let meta = match fs::symlink_metadata(cache_dir) {
        Ok(m) => m,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            return Ok(ClearCacheResult {
                freed_bytes: 0,
                freed_display: human_size(0),
                removed_entries: 0,
                cache_dir: cache_dir.display().to_string(),
            });
        }
        Err(e) => return Err(e.into()),
    };
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(AppError::Storage(format!(
            "缓存路径不是真实目录，拒绝清理：{}",
            cache_dir.display()
        )));
    }

    let mut freed_bytes = 0u64;
    let mut removed_entries = 0usize;
    for entry in fs::read_dir(cache_dir)? {
        let entry = entry?;
        let path = entry.path();
        // 双重保险：只处理 cache_dir 的直接子项
        if path.parent() != Some(cache_dir) {
            continue;
        }
        freed_bytes = freed_bytes.saturating_add(remove_path_safely(&path)?);
        removed_entries += 1;
    }

    Ok(ClearCacheResult {
        freed_bytes,
        freed_display: human_size(freed_bytes),
        removed_entries,
        cache_dir: cache_dir.display().to_string(),
    })
}

/// 存储管理器：持有配置与 `base_dir`，所有目录读取都实时解析生效目录（支持运行中拔盘回退）。
pub struct StorageManager {
    base_dir: PathBuf,
    config: RwLock<StorageConfig>,
}

impl StorageManager {
    pub fn new(base_dir: PathBuf) -> Self {
        let config = load_config(&base_dir);
        Self {
            base_dir,
            config: RwLock::new(config),
        }
    }

    pub fn base_dir(&self) -> &Path {
        &self.base_dir
    }

    pub fn config(&self) -> StorageConfig {
        self.config
            .read()
            .map(|g| g.clone())
            .unwrap_or_default()
    }

    /// 解析当前实际生效的目录布局。
    pub fn effective(&self) -> EffectiveStorage {
        resolve_storage(&self.base_dir, &self.config())
    }

    /// 当前生效的解包缓存目录。
    pub fn cache_dir(&self) -> PathBuf {
        self.effective().cache_dir
    }

    /// 当前生效的固件下载目录。
    pub fn downloads_dir(&self) -> PathBuf {
        self.effective().downloads_dir
    }

    fn persist(&self, next: StorageConfig) -> AppResult<StorageConfig> {
        save_config(&self.base_dir, &next)?;
        let mut guard = self
            .config
            .write()
            .map_err(|_| AppError::Storage("存储配置锁已损坏".into()))?;
        *guard = next.clone();
        Ok(next)
    }

    /// 设置自定义存储目录；空字符串表示恢复本机默认目录。
    pub fn set_custom_dir(&self, raw: &str) -> AppResult<StorageConfig> {
        let mut next = self.config();
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            next.custom_dir = None;
        } else {
            next.custom_dir = Some(validate_custom_dir(trimmed)?);
        }
        self.persist(next)
    }

    /// 设置独立的自定义固件下载目录；空字符串表示恢复默认（跟随 `active_dir/downloads`）。
    pub fn set_custom_downloads_dir(&self, raw: &str) -> AppResult<StorageConfig> {
        let mut next = self.config();
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            next.custom_downloads_dir = None;
        } else {
            next.custom_downloads_dir = Some(validate_custom_dir(trimmed)?);
        }
        self.persist(next)
    }

    /// 设置「刷机完成后自动清理本次解包缓存」。
    pub fn set_auto_clean_cache(&self, enabled: bool) -> AppResult<StorageConfig> {
        let mut next = self.config();
        next.auto_clean_cache = enabled;
        self.persist(next)
    }

    /// 实时容量与状态统计。
    pub fn status(&self) -> StorageStatus {
        let cfg = self.config();
        let eff = resolve_storage(&self.base_dir, &cfg);
        let cache_bytes = directory_usage(&eff.cache_dir);
        let downloads_bytes = directory_usage(&eff.downloads_dir);
        let disk = check_disk_space(&eff.active_dir, 12 * GIB);

        let (location_kind, location_label) = if eff.fallback_active {
            match eff.fallback_kind {
                Some("volume_missing") => ("fallback_volume", "硬盘未连接 · 已回退本机"),
                _ => ("fallback_error", "目录不可用 · 已回退本机"),
            }
        } else if eff.configured_dir.is_some() {
            if eff.active_dir.starts_with("/Volumes") {
                ("external", "移动硬盘")
            } else {
                ("custom", "自定义目录")
            }
        } else {
            ("default", "本机默认")
        };

        let (downloads_location_kind, downloads_location_label) =
            if eff.downloads_fallback_active {
                match eff.downloads_fallback_kind {
                    Some("volume_missing") => ("fallback_volume", "硬盘未连接 · 已回退"),
                    _ => ("fallback_error", "目录不可用 · 已回退"),
                }
            } else if eff.downloads_configured_dir.is_some() {
                if eff.downloads_dir.starts_with("/Volumes") {
                    ("external", "移动硬盘")
                } else {
                    ("custom", "自定义目录")
                }
            } else {
                ("default", "本机默认")
            };

        StorageStatus {
            active_dir: eff.active_dir.display().to_string(),
            cache_dir: eff.cache_dir.display().to_string(),
            downloads_dir: eff.downloads_dir.display().to_string(),
            configured_dir: eff.configured_dir.clone(),
            fallback_active: eff.fallback_active,
            fallback_reason: eff.fallback_reason.clone(),
            location_kind: location_kind.into(),
            location_label: location_label.into(),
            downloads_configured_dir: eff.downloads_configured_dir.clone(),
            downloads_fallback_active: eff.downloads_fallback_active,
            downloads_fallback_reason: eff.downloads_fallback_reason.clone(),
            downloads_location_kind: downloads_location_kind.into(),
            downloads_location_label: downloads_location_label.into(),
            auto_clean_cache: cfg.auto_clean_cache,
            cache_bytes,
            cache_display: human_size(cache_bytes),
            downloads_bytes,
            downloads_display: human_size(downloads_bytes),
            disk,
        }
    }

    /// 安全清空当前生效 `cache_dir` 下的解包缓存。
    pub fn clear_cache(&self) -> AppResult<ClearCacheResult> {
        let eff = self.effective();
        clear_cache_dir(&eff.cache_dir)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn setup_base(tmp: &tempfile::TempDir) -> PathBuf {
        let base = tmp.path().join("base");
        fs::create_dir_all(&base).unwrap();
        base
    }

    #[test]
    fn config_defaults_persist_and_reload() {
        let tmp = tempfile::tempdir().unwrap();
        let base = setup_base(&tmp);
        let mgr = StorageManager::new(base.clone());
        let cfg = mgr.config();
        assert_eq!(cfg.custom_dir, None);
        assert_eq!(cfg.custom_downloads_dir, None);
        assert!(cfg.auto_clean_cache, "auto_clean_cache 默认应为 true");

        let custom = tmp.path().join("custom-store");
        let custom_s = custom.display().to_string();
        let saved = mgr.set_custom_dir(&custom_s).unwrap();
        assert_eq!(saved.custom_dir.as_deref(), Some(custom_s.as_str()));
        let saved = mgr.set_auto_clean_cache(false).unwrap();
        assert!(!saved.auto_clean_cache);

        // 文件必须位于 base_dir/storage_config.json 且字段名正确
        let cfg_path = base.join("storage_config.json");
        assert!(cfg_path.is_file());
        let raw = fs::read_to_string(&cfg_path).unwrap();
        let v: serde_json::Value = serde_json::from_str(&raw).unwrap();
        assert_eq!(v["custom_dir"].as_str(), Some(custom_s.as_str()));
        assert_eq!(v["auto_clean_cache"].as_bool(), Some(false));

        // 重新加载后配置保持一致
        let mgr2 = StorageManager::new(base.clone());
        assert_eq!(mgr2.config().custom_dir.as_deref(), Some(custom_s.as_str()));
        assert!(!mgr2.config().auto_clean_cache);

        // 空字符串恢复默认
        mgr2.set_custom_dir("").unwrap();
        assert_eq!(mgr2.config().custom_dir, None);
        let mgr3 = StorageManager::new(base.clone());
        assert_eq!(mgr3.config().custom_dir, None);
        assert!(!mgr3.config().auto_clean_cache);
        mgr3.set_auto_clean_cache(true).unwrap();
        assert!(StorageManager::new(base).config().auto_clean_cache);
    }

    #[test]
    fn corrupt_config_file_falls_back_to_defaults() {
        let tmp = tempfile::tempdir().unwrap();
        let base = setup_base(&tmp);
        fs::write(base.join(STORAGE_CONFIG_FILE), b"{ not valid json").unwrap();
        let mgr = StorageManager::new(base);
        assert_eq!(mgr.config(), StorageConfig::default());
        assert!(mgr.config().auto_clean_cache);
    }

    #[test]
    fn unmounted_volume_falls_back_to_base_dir_smoothly() {
        let tmp = tempfile::tempdir().unwrap();
        let base = setup_base(&tmp);
        let mgr = StorageManager::new(base.clone());
        let missing = "/Volumes/__nonexistent_vol__/flyme-shift-test";
        assert!(!Path::new("/Volumes/__nonexistent_vol__").exists());
        mgr.set_custom_dir(missing).unwrap();

        let eff = mgr.effective();
        assert!(eff.fallback_active);
        assert_eq!(eff.configured_dir.as_deref(), Some(missing));
        assert_eq!(eff.active_dir, base);
        assert_eq!(eff.cache_dir, base.join("cache"));
        assert_eq!(eff.downloads_dir, base.join("downloads"));
        assert!(eff.cache_dir.is_dir());
        assert!(eff.downloads_dir.is_dir());
        let reason = eff.fallback_reason.clone().unwrap();
        assert!(reason.contains("__nonexistent_vol__"), "reason={reason}");
        assert!(reason.contains("未连接"), "reason={reason}");

        let st = mgr.status();
        assert!(st.fallback_active);
        assert_eq!(st.location_label, "硬盘未连接 · 已回退本机");
        assert_eq!(st.location_kind, "fallback_volume");
        assert_eq!(st.active_dir, base.display().to_string());
        assert_eq!(st.configured_dir.as_deref(), Some(missing));
        assert!(st.fallback_reason.unwrap().contains("__nonexistent_vol__"));

        // 回退不修改持久化配置：重新加载后仍保留用户设置的自定义目录
        let reloaded = StorageManager::new(base);
        assert_eq!(reloaded.config().custom_dir.as_deref(), Some(missing));
        assert!(reloaded.effective().fallback_active);
    }

    #[test]
    fn unwritable_custom_dir_falls_back_to_base_dir() {
        let tmp = tempfile::tempdir().unwrap();
        let base = setup_base(&tmp);
        let locked = tmp.path().join("locked");
        fs::create_dir_all(&locked).unwrap();

        // root 用户不受目录权限限制，跳过不可写断言
        if unsafe { libc::geteuid() } == 0 {
            return;
        }
        fs::set_permissions(&locked, fs::Permissions::from_mode(0o555)).unwrap();

        let mgr = StorageManager::new(base.clone());
        let target = locked.join("store");
        mgr.set_custom_dir(&target.display().to_string()).unwrap();
        let eff = mgr.effective();
        assert!(eff.fallback_active);
        assert_eq!(eff.active_dir, base);
        let st = mgr.status();
        assert!(st.fallback_active);
        assert_eq!(st.location_kind, "fallback_error");
        assert_eq!(st.location_label, "目录不可用 · 已回退本机");
        assert!(st.fallback_reason.unwrap().contains("不可用"));

        // 恢复权限，避免临时目录清理失败
        let _ = fs::set_permissions(&locked, fs::Permissions::from_mode(0o755));
    }

    #[test]
    fn writable_custom_dir_is_used_and_reports_capacity() {
        let tmp = tempfile::tempdir().unwrap();
        let base = setup_base(&tmp);
        let custom = tmp.path().join("custom-store");
        let mgr = StorageManager::new(base.clone());
        mgr.set_custom_dir(&custom.display().to_string()).unwrap();

        let eff = mgr.effective();
        assert!(!eff.fallback_active);
        assert_eq!(eff.active_dir, custom);
        assert_eq!(eff.cache_dir, custom.join("cache"));
        assert_eq!(eff.downloads_dir, custom.join("downloads"));
        assert!(custom.join("cache").is_dir());
        assert!(custom.join("downloads").is_dir());
        // 大文件目录不会再被建到本机默认目录下
        assert!(!base.join("cache").exists());
        assert!(!base.join("downloads").exists());

        // 缓存：4096 + 1024；固件包：8192
        let pkg_dir = custom.join("cache").join("Flyme_test_123");
        fs::create_dir_all(pkg_dir.join("firmware")).unwrap();
        fs::write(pkg_dir.join("system.img"), vec![0u8; 4096]).unwrap();
        fs::write(pkg_dir.join("firmware").join("boot.img"), vec![0u8; 1024]).unwrap();
        fs::write(custom.join("downloads").join("fw.zip"), vec![0u8; 8192]).unwrap();
        // 目录外的诱饵文件绝不能被统计或删除
        fs::write(base.join("decoy.bin"), vec![0u8; 999]).unwrap();

        let st = mgr.status();
        assert_eq!(st.cache_bytes, 5120);
        assert_eq!(st.cache_display, human_size(5120));
        assert_eq!(st.downloads_bytes, 8192);
        assert_eq!(st.downloads_display, human_size(8192));
        assert!(!st.fallback_active);
        assert_eq!(st.location_kind, "custom");
        assert_eq!(st.location_label, "自定义目录");
        assert!(st.disk.free_bytes > 0);
        assert!(!st.disk.message.is_empty());
        assert!(st.auto_clean_cache);

        // 恢复默认后回到 base_dir，统计也随之切换
        mgr.set_custom_dir("").unwrap();
        let st2 = mgr.status();
        assert_eq!(st2.location_kind, "default");
        assert_eq!(st2.location_label, "本机默认");
        assert_eq!(st2.active_dir, base.display().to_string());
        assert_eq!(st2.cache_bytes, 0);
        assert_eq!(st2.downloads_bytes, 0);
        assert_eq!(st2.configured_dir, None);
        // 原自定义目录中的文件保持原样
        assert!(pkg_dir.join("system.img").is_file());
        assert!(custom.join("downloads").join("fw.zip").is_file());
    }

    #[test]
    fn clear_cache_only_removes_entries_inside_active_cache_dir() {
        let tmp = tempfile::tempdir().unwrap();
        let base = setup_base(&tmp);
        let mgr = StorageManager::new(base.clone());
        let eff = mgr.effective();

        // cache 目录之外的文件：绝不能被删除
        let outside_download = base.join("downloads").join("keep.zip");
        fs::write(&outside_download, b"outside-download").unwrap();
        let outside_root = base.join("keep-root.txt");
        fs::write(&outside_root, b"outside-root").unwrap();
        let outside_dir = base.join("outside-dir");
        fs::create_dir_all(&outside_dir).unwrap();
        let outside_inner = outside_dir.join("important.txt");
        fs::write(&outside_inner, b"important").unwrap();

        // cache 目录内的解包产物与散落文件
        let cache = eff.cache_dir.clone();
        let pkg_dir = cache.join("Flyme_test_123");
        fs::create_dir_all(pkg_dir.join("firmware")).unwrap();
        fs::write(pkg_dir.join("system.img"), vec![7u8; 6000]).unwrap();
        fs::write(pkg_dir.join("firmware").join("boot.img"), vec![1u8; 1000]).unwrap();
        fs::write(cache.join("loose.bin"), vec![0u8; 500]).unwrap();
        // cache 内指向外部的符号链接：只删链接本身，绝不跟随
        let link_file = cache.join("escape-link");
        std::os::unix::fs::symlink(&outside_root, &link_file).unwrap();
        let link_dir = cache.join("escape-dir");
        std::os::unix::fs::symlink(&outside_dir, &link_dir).unwrap();

        let res = mgr.clear_cache().unwrap();
        assert_eq!(res.freed_bytes, 7500);
        assert_eq!(res.freed_display, human_size(7500));
        assert_eq!(res.removed_entries, 4);
        assert_eq!(res.cache_dir, cache.display().to_string());

        // cache 目录本身保留且已清空
        assert!(cache.is_dir());
        assert_eq!(fs::read_dir(&cache).unwrap().count(), 0);
        // 目录外文件全部完好无损
        assert_eq!(fs::read(&outside_download).unwrap(), b"outside-download");
        assert_eq!(fs::read(&outside_root).unwrap(), b"outside-root");
        assert_eq!(fs::read(&outside_inner).unwrap(), b"important");
        assert!(fs::symlink_metadata(&link_file).is_err());
        assert!(fs::symlink_metadata(&link_dir).is_err());

        let st = mgr.status();
        assert_eq!(st.cache_bytes, 0);
        assert_eq!(st.downloads_bytes, "outside-download".len() as u64);

        // 再次清理是幂等的
        let res2 = mgr.clear_cache().unwrap();
        assert_eq!(res2.freed_bytes, 0);
        assert_eq!(res2.removed_entries, 0);
    }

    #[test]
    fn clear_cache_refuses_non_cache_directory_name() {
        let tmp = tempfile::tempdir().unwrap();
        fs::create_dir_all(tmp.path().join("not-cache")).unwrap();
        fs::write(tmp.path().join("not-cache").join("keep.txt"), b"keep").unwrap();
        let err = clear_cache_dir(&tmp.path().join("not-cache")).unwrap_err();
        assert!(err.to_string().contains("拒绝清理"));
        assert!(tmp.path().join("not-cache").join("keep.txt").is_file());
    }

    #[test]
    fn remove_entry_within_rejects_path_escape_and_only_deletes_named_child() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("cache");
        let pkg_a = root.join("pkgA");
        fs::create_dir_all(pkg_a.join("firmware")).unwrap();
        fs::write(pkg_a.join("a.img"), vec![0u8; 1234]).unwrap();
        fs::write(pkg_a.join("firmware").join("b.img"), vec![0u8; 100]).unwrap();
        let outside = tmp.path().join("outside.txt");
        fs::write(&outside, b"keep").unwrap();

        assert!(remove_entry_within(&root, "../outside.txt").is_err());
        assert!(remove_entry_within(&root, "pkgA/../pkgA").is_err());
        assert!(remove_entry_within(&root, "/etc/passwd").is_err());
        assert!(remove_entry_within(&root, "..").is_err());
        assert!(remove_entry_within(&root, "").is_err());
        assert!(outside.is_file());

        let freed = remove_entry_within(&root, "pkgA").unwrap();
        assert_eq!(freed, 1334);
        assert!(!pkg_a.exists());
        assert!(root.is_dir());
        assert!(outside.is_file());
        // 不存在的条目返回 0，不报错
        assert_eq!(remove_entry_within(&root, "pkgA").unwrap(), 0);
    }

    #[test]
    fn invalid_custom_dirs_are_rejected_without_touching_config() {
        let tmp = tempfile::tempdir().unwrap();
        let base = setup_base(&tmp);
        let mgr = StorageManager::new(base);
        for bad in [
            "relative/path",
            "/",
            "/Volumes",
            "/Volumes/disk/../etc",
            "/tmp/a\0b",
        ] {
            assert!(mgr.set_custom_dir(bad).is_err(), "应拒绝非法目录：{bad:?}");
            assert_eq!(mgr.config().custom_dir, None);
        }
        // 尾部斜杠会被规范化，重复设置直接覆盖
        mgr.set_custom_dir("/tmp/flyme-shift-custom/").unwrap();
        assert_eq!(
            mgr.config().custom_dir.as_deref(),
            Some("/tmp/flyme-shift-custom")
        );
        mgr.set_custom_dir("   ").unwrap();
        assert_eq!(mgr.config().custom_dir, None);
    }

    #[test]
    fn custom_downloads_dir_is_independent_and_used_directly() {
        let tmp = tempfile::tempdir().unwrap();
        let base = setup_base(&tmp);
        let mgr = StorageManager::new(base.clone());
        let dl_dir = tmp.path().join("Tem");
        fs::create_dir_all(&dl_dir).unwrap();
        let dl_s = dl_dir.display().to_string();

        mgr.set_custom_downloads_dir(&dl_s).unwrap();
        let cfg = mgr.config();
        assert_eq!(cfg.custom_dir, None);
        assert_eq!(cfg.custom_downloads_dir.as_deref(), Some(dl_s.as_str()));

        let eff = mgr.effective();
        assert!(!eff.fallback_active);
        assert!(!eff.downloads_fallback_active);
        assert_eq!(eff.active_dir, base);
        assert_eq!(eff.cache_dir, base.join("cache"));
        assert_eq!(eff.downloads_dir, dl_dir);
        // 直接使用所选目录本身，不再多套一层 /downloads
        assert!(!dl_dir.join("downloads").exists());
        assert!(base.join("cache").is_dir());
        assert!(!base.join("downloads").exists());

        let st = mgr.status();
        assert_eq!(st.downloads_location_kind, "custom");
        assert_eq!(st.downloads_location_label, "自定义目录");
        assert_eq!(st.downloads_configured_dir.as_deref(), Some(dl_s.as_str()));
        assert!(!st.downloads_fallback_active);
        assert_eq!(st.downloads_dir, dl_s);

        // 配置持久化并在重启后保持
        let mgr2 = StorageManager::new(base.clone());
        assert_eq!(mgr2.config().custom_downloads_dir.as_deref(), Some(dl_s.as_str()));
        assert_eq!(mgr2.downloads_dir(), dl_dir);
        assert_eq!(mgr2.status().downloads_location_label, "自定义目录");

        // 空字符串恢复默认，回到 active_dir/downloads
        mgr2.set_custom_downloads_dir("").unwrap();
        assert_eq!(mgr2.config().custom_downloads_dir, None);
        let st2 = mgr2.status();
        assert_eq!(st2.downloads_location_kind, "default");
        assert_eq!(st2.downloads_location_label, "本机默认");
        assert_eq!(st2.downloads_configured_dir, None);
        assert!(!st2.downloads_fallback_active);
        assert_eq!(st2.downloads_dir, base.join("downloads").display().to_string());
    }

    #[test]
    fn unmounted_custom_downloads_volume_falls_back_to_default_downloads() {
        let tmp = tempfile::tempdir().unwrap();
        let base = setup_base(&tmp);
        let mgr = StorageManager::new(base.clone());
        let missing = "/Volumes/__missing__/roms";
        assert!(!Path::new("/Volumes/__missing__").exists());

        mgr.set_custom_downloads_dir(missing).unwrap();
        let eff = mgr.effective();
        assert!(!eff.fallback_active, "缓存目录未受影响，不应触发缓存回退");
        assert!(eff.downloads_fallback_active);
        assert_eq!(eff.downloads_configured_dir.as_deref(), Some(missing));
        assert_eq!(eff.downloads_dir, base.join("downloads"));
        assert!(eff.downloads_dir.is_dir());
        let reason = eff.downloads_fallback_reason.clone().unwrap();
        assert!(reason.contains("__missing__"), "reason={reason}");
        assert!(reason.contains("未连接"), "reason={reason}");

        let st = mgr.status();
        assert!(st.downloads_fallback_active);
        assert_eq!(st.downloads_location_kind, "fallback_volume");
        assert_eq!(st.downloads_location_label, "硬盘未连接 · 已回退");
        assert_eq!(st.downloads_configured_dir.as_deref(), Some(missing));
        assert_eq!(st.downloads_dir, base.join("downloads").display().to_string());
        assert!(st.downloads_fallback_reason.unwrap().contains("__missing__"));

        // 回退不修改持久化配置：硬盘重新挂载后会自动切回用户设置的目录
        let reloaded = StorageManager::new(base);
        assert_eq!(reloaded.config().custom_downloads_dir.as_deref(), Some(missing));
        assert!(reloaded.effective().downloads_fallback_active);
    }

    #[test]
    fn legacy_storage_config_without_custom_downloads_dir_deserializes() {
        let tmp = tempfile::tempdir().unwrap();
        let base = setup_base(&tmp);
        let legacy_dir = tmp.path().join("legacy-store");
        let legacy_s = legacy_dir.display().to_string();
        let raw = serde_json::json!({
            "custom_dir": legacy_s,
            "auto_clean_cache": false
        });
        fs::write(
            base.join(STORAGE_CONFIG_FILE),
            serde_json::to_vec(&raw).unwrap(),
        )
        .unwrap();

        let cfg = load_config(&base);
        assert_eq!(cfg.custom_dir.as_deref(), Some(legacy_s.as_str()));
        assert_eq!(cfg.custom_downloads_dir, None);
        assert!(!cfg.auto_clean_cache);

        let eff = resolve_storage(&base, &cfg);
        assert!(!eff.fallback_active);
        assert!(!eff.downloads_fallback_active);
        assert_eq!(eff.active_dir, legacy_dir);
        assert_eq!(eff.downloads_dir, legacy_dir.join("downloads"));
        assert_eq!(eff.downloads_configured_dir, None);
    }

    #[test]
    fn selected_downloads_dir_firmware_packages_are_recognized_immediately() {
        use crate::catalog::{firmware_filename, list_firmwares, load_catalog};

        let tmp = tempfile::tempdir().unwrap();
        let base = setup_base(&tmp);
        let custom_dl = tmp.path().join("Tem");
        fs::create_dir_all(&custom_dl).unwrap();
        let mgr = StorageManager::new(base);
        mgr.set_custom_downloads_dir(&custom_dl.display().to_string())
            .unwrap();

        let fw = load_catalog().unwrap().firmwares.into_iter().next().unwrap();
        let file_path = custom_dl.join(firmware_filename(&fw.version));
        let file = fs::File::create(&file_path).unwrap();
        // 稀疏文件匹配官方大小，不实际占用磁盘
        file.set_len(fw.size_bytes).unwrap();
        drop(file);

        let list = list_firmwares(&mgr.downloads_dir()).unwrap();
        let item = list
            .into_iter()
            .find(|f| f.version == fw.version)
            .expect("目录中应能识别对应官方固件");
        let expected_path = file_path.display().to_string();
        assert!(item.downloaded);
        assert_eq!(item.local_path.as_deref(), Some(expected_path.as_str()));
        assert_eq!(mgr.status().downloads_bytes, fw.size_bytes);
    }
}
