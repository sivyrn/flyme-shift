//! 自动 Root 管理器下载库（Magisk / Magisk 德尔塔 / Magisk 阿尔法 / APatch）
//! 与 macOS 本机无损 `boot.img` 自动修补引擎（`magiskboot` + `kptools`）。

use crate::device::{detect_device, human_size, resolve_tool, run_cmd, wait_for_state, DeviceStatus};
use crate::error::{AppError, AppResult};
use crate::inspector::{inspect_package, PackageInfo};
use crate::safety::{
    analyze_version_relation, check_device_match, validate_bootloader_unlocked,
    validate_partition_write,
};
use futures_util::StreamExt;
use regex::Regex;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::fmt;
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use zip::ZipArchive;

const MAGISKBOOT_ARM64_URL: &str = "https://github.com/LeaflightStudio/magiskboot_build/releases/download/last-ci/magiskboot-e159716-release-macos-14-arm64-standalone.zip";
const MAGISKBOOT_X86_URL: &str = "https://github.com/LeaflightStudio/magiskboot_build/releases/download/last-ci/magiskboot-e159716-release-macos-14-x86_64-standalone.zip";
const KPTOOLS_ARM64_URL: &str = "https://github.com/bmax121/KernelPatch/releases/download/0.14.0/kptools-mac";
const KPTOOLS_X86_URL: &str = "https://github.com/bmax121/KernelPatch/releases/download/0.14.0/kptools-mac-x86_64";

/// 4 款管理器 APK 的真实体积均超过 7 MB；低于该阈值视为下载不完整或伪造文件。
const MIN_ROOT_APK_BYTES: u64 = 1024 * 1024;
const MIN_BOOT_IMG_BYTES: u64 = 8 * 1024 * 1024;
const MAX_BOOT_IMG_BYTES: u64 = 256 * 1024 * 1024;
const ANDROID_BOOT_MAGIC: &[u8; 8] = b"ANDROID!";

/// 判断文件是否为 macOS Mach-O 可执行文件（含 universal/fat 二进制），
/// 防止网络代理返回 HTML 错误页却被当作修补工具执行。
fn is_macho_executable(path: &Path) -> bool {
    let Ok(mut f) = File::open(path) else {
        return false;
    };
    let mut magic = [0u8; 4];
    if f.read_exact(&mut magic).is_err() {
        return false;
    }
    matches!(
        u32::from_be_bytes(magic),
        0xfeed_face
            | 0xfeed_facf
            | 0xcffa_edfe
            | 0xcefa_edfe
            | 0xcafe_babe
            | 0xbeba_feca
            | 0xcafe_babf
            | 0xbfba_feca
    )
}

#[derive(Clone, Deserialize, Serialize)]
pub struct RootOption {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_manager_id")]
    pub manager_id: String,
    /// APatch 专用 SuperKey（仅存内存，严禁打印日志或写入配置文件）
    #[serde(default, skip_serializing)]
    pub superkey: String,
}

fn default_manager_id() -> String {
    "magisk".into()
}

impl Default for RootOption {
    fn default() -> Self {
        Self {
            enabled: false,
            manager_id: default_manager_id(),
            superkey: String::new(),
        }
    }
}

impl fmt::Debug for RootOption {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RootOption")
            .field("enabled", &self.enabled)
            .field("manager_id", &self.manager_id)
            .field("superkey_set", &(!self.superkey.is_empty()))
            .finish()
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
struct PersistedRootConfig {
    pub enabled: bool,
    pub manager_id: String,
}

#[derive(Debug, Clone)]
pub struct RootManagerSpec {
    pub id: &'static str,
    pub name: &'static str,
    pub subtitle: &'static str,
    pub badge: &'static str,
    pub kind: &'static str, // "magisk" | "apatch"
    pub repo: &'static str,
    pub default_version: &'static str,
    pub default_url: &'static str,
    pub filename: &'static str,
    pub live_release_check: bool,
}

pub const ROOT_MANAGERS: &[RootManagerSpec] = &[
    RootManagerSpec {
        id: "magisk",
        name: "Magisk",
        subtitle: "官方原版 · topjohnwu/Magisk · 稳健通用",
        badge: "官方稳定",
        kind: "magisk",
        repo: "topjohnwu/Magisk",
        default_version: "v31.1",
        default_url: "https://github.com/topjohnwu/Magisk/releases/download/v31.1/Magisk-v31.1.apk",
        filename: "Magisk-official.apk",
        live_release_check: true,
    },
    RootManagerSpec {
        id: "magisk_delta",
        name: "Magisk 德尔塔",
        subtitle: "Kitsune Mask (HuskyDG) · 内置 MagiskHide / SuList",
        badge: "隐藏增强",
        kind: "magisk",
        repo: "AndnixSH/KitsuneMagisk",
        default_version: "v27.2-kitsune-4",
        default_url: "https://github.com/AndnixSH/KitsuneMagisk/releases/download/backup/Kitsune.Magisk.release.v27.2-kitsune-4.apk",
        filename: "Magisk-Delta-Kitsune.apk",
        live_release_check: false,
    },
    RootManagerSpec {
        id: "magisk_alpha",
        name: "Magisk 阿尔法",
        subtitle: "vvb2060/Magisk · Zygisk 与环境隐藏前沿分支",
        badge: "前沿分支",
        kind: "magisk",
        repo: "vvb2060/Magisk",
        default_version: "31100",
        default_url: "https://github.com/vvb2060/Magisk/releases/download/31100/app-release.apk",
        filename: "Magisk-Alpha.apk",
        live_release_check: true,
    },
    RootManagerSpec {
        id: "apatch",
        name: "APatch",
        subtitle: "bmax121/APatch · KernelPatch 内核修补，原生支持 4.19",
        badge: "内核级",
        kind: "apatch",
        repo: "bmax121/APatch",
        default_version: "11307",
        default_url: "https://github.com/bmax121/APatch/releases/download/11307/APatch_11307_6ccd02f_HEAD-release-signed.apk",
        filename: "APatch.apk",
        live_release_check: true,
    },
];

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LiveReleaseOverride {
    pub version: String,
    pub url: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct RootManagerView {
    pub id: String,
    pub name: String,
    pub subtitle: String,
    pub badge: String,
    pub kind: String,
    pub repo: String,
    pub version: String,
    pub url: String,
    pub downloaded: bool,
    pub file_size: u64,
    pub size_display: String,
    pub local_path: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct RootDownloadProgress {
    pub id: String,
    pub state: String, // "downloading" | "verifying" | "done" | "cancelled" | "error"
    pub pct: u8,
    pub downloaded_bytes: u64,
    pub total_bytes: u64,
    pub speed_bps: u64,
    pub speed_text: String,
    pub message: String,
    pub local_path: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct RootStateView {
    pub enabled: bool,
    pub manager_id: String,
    pub superkey_configured: bool,
    pub magiskboot_ready: bool,
    pub kptools_ready: bool,
    pub managers: Vec<RootManagerView>,
}

/// 单独刷入 Root（仅修补 boot.img）所使用的原厂底包来源。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RootBootSource {
    /// "package"（官方 Flyme update.zip）| "boot_img"（本地独立原厂 boot.img）
    pub kind: String,
    pub path: String,
    pub label: String,
    pub display_id: Option<String>,
    pub android_version: Option<String>,
    pub device_codes: Vec<String>,
    pub boot_entry: Option<String>,
    pub boot_size: u64,
    pub size_display: String,
    /// 是否自动跟随「概览与线刷」当前已选固件包
    #[serde(default)]
    pub auto_from_package: bool,
}

/// 「仅刷入 Root / 切换管理器」实时状态与安全门禁评估。
#[derive(Debug, Clone, Serialize)]
pub struct RootOnlyPlan {
    pub source: Option<RootBootSource>,
    pub manager_id: String,
    pub manager_name: String,
    pub manager_version: String,
    pub apk_ready: bool,
    pub superkey_ready: bool,
    /// "match" | "minor_mismatch" | "cross_major_mismatch" | "unknown" | "no_source"
    pub version_status: String,
    pub version_note: String,
    pub device_matched: bool,
    pub device_note: String,
    pub command_preview: String,
    pub can_dry_run: bool,
    pub ready_to_flash: bool,
    pub blockers: Vec<String>,
}

/// 「仅刷入 Root」实时执行进度事件。
#[derive(Debug, Clone, Serialize)]
pub struct RootFlashProgress {
    pub state: String, // "running" | "done" | "error"
    pub pct: u8,
    pub step: String,
    pub badge: String,
    pub cmd: String,
    pub dry_run: bool,
}

pub fn find_manager(id: &str) -> Option<&'static RootManagerSpec> {
    ROOT_MANAGERS.iter().find(|m| m.id == id)
}

pub fn manager_apk_path(root_dir: &Path, id: &str) -> Option<PathBuf> {
    let spec = find_manager(id)?;
    Some(root_dir.join(spec.filename))
}

pub fn load_root_config(base_dir: &Path) -> RootOption {
    let p = base_dir.join("root_config.json");
    if let Ok(text) = fs::read_to_string(p) {
        if let Ok(cfg) = serde_json::from_str::<PersistedRootConfig>(&text) {
            let valid_id = if find_manager(&cfg.manager_id).is_some() {
                cfg.manager_id
            } else {
                default_manager_id()
            };
            return RootOption {
                enabled: cfg.enabled,
                manager_id: valid_id,
                superkey: String::new(),
            };
        }
    }
    RootOption::default()
}

pub fn save_root_config(base_dir: &Path, opt: &RootOption) -> AppResult<()> {
    fs::create_dir_all(base_dir)?;
    let persisted = PersistedRootConfig {
        enabled: opt.enabled,
        manager_id: opt.manager_id.clone(),
    };
    let text = serde_json::to_string_pretty(&persisted)
        .map_err(|e| AppError::Root(format!("序列化 Root 配置失败：{e}")))?;
    fs::write(base_dir.join("root_config.json"), text)?;
    Ok(())
}

pub fn validate_superkey(key: &str) -> AppResult<()> {
    let trimmed = key.trim();
    if trimmed.len() < 8 {
        return Err(AppError::Root(
            "APatch SuperKey 至少需要 8 位字符（建议字母与数字组合）".into(),
        ));
    }
    if trimmed.len() > 63 {
        return Err(AppError::Root("APatch SuperKey 长度不能超过 63 位".into()));
    }
    if !trimmed
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
    {
        return Err(AppError::Root(
            "APatch SuperKey 仅支持英文字母、数字以及 _ - .".into(),
        ));
    }
    let has_alpha = trimmed.bytes().any(|b| b.is_ascii_alphabetic());
    let has_digit = trimmed.bytes().any(|b| b.is_ascii_digit());
    if !has_alpha || !has_digit {
        return Err(AppError::Root(
            "APatch SuperKey 必须同时包含英文字母和数字".into(),
        ));
    }
    Ok(())
}

pub fn list_root_managers(
    root_dir: &Path,
    overrides: &HashMap<String, LiveReleaseOverride>,
) -> Vec<RootManagerView> {
    ROOT_MANAGERS
        .iter()
        .map(|spec| {
            let ov = overrides.get(spec.id);
            let version = ov
                .map(|o| o.version.clone())
                .unwrap_or_else(|| spec.default_version.to_string());
            let url = ov
                .map(|o| o.url.clone())
                .unwrap_or_else(|| spec.default_url.to_string());
            let dest = root_dir.join(spec.filename);
            let (downloaded, file_size) = match fs::metadata(&dest) {
                Ok(m)
                    if m.is_file()
                        && m.len() >= MIN_ROOT_APK_BYTES
                        && verify_root_apk(&dest, spec.kind).is_ok() =>
                {
                    (true, m.len())
                }
                _ => (false, 0),
            };
            RootManagerView {
                id: spec.id.into(),
                name: spec.name.into(),
                subtitle: spec.subtitle.into(),
                badge: spec.badge.into(),
                kind: spec.kind.into(),
                repo: spec.repo.into(),
                version,
                url,
                downloaded,
                file_size,
                size_display: if downloaded {
                    human_size(file_size)
                } else {
                    "未下载".into()
                },
                local_path: if downloaded {
                    Some(dest.display().to_string())
                } else {
                    None
                },
            }
        })
        .collect()
}

pub fn build_root_state_view(
    opt: &RootOption,
    root_dir: &Path,
    bin_dir: &Path,
    overrides: &HashMap<String, LiveReleaseOverride>,
) -> RootStateView {
    RootStateView {
        enabled: opt.enabled,
        manager_id: opt.manager_id.clone(),
        superkey_configured: validate_superkey(&opt.superkey).is_ok(),
        magiskboot_ready: resolve_tool("magiskboot", bin_dir).is_some(),
        kptools_ready: resolve_tool("kptools", bin_dir).is_some(),
        managers: list_root_managers(root_dir, overrides),
    }
}

/// 零 API 限流方式探测 GitHub 最新 Release（解析 `/releases/latest` 重定向 + `expanded_assets`）。
pub async fn probe_latest_releases() -> HashMap<String, LiveReleaseOverride> {
    let mut map = HashMap::new();
    let Ok(no_redirect) = reqwest::Client::builder()
        .user_agent("FlymeShift/0.1")
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(10))
        .build()
    else {
        return map;
    };
    let Ok(client) = reqwest::Client::builder()
        .user_agent("FlymeShift/0.1")
        .timeout(Duration::from_secs(10))
        .build()
    else {
        return map;
    };

    for spec in ROOT_MANAGERS.iter().filter(|s| s.live_release_check) {
        let latest_url = format!("https://github.com/{}/releases/latest", spec.repo);
        let Ok(resp) = no_redirect.get(&latest_url).send().await else {
            continue;
        };
        let Some(loc) = resp
            .headers()
            .get(reqwest::header::LOCATION)
            .and_then(|v| v.to_str().ok())
        else {
            continue;
        };
        let Some(tag) = loc.rsplit("/tag/").next().filter(|t| !t.is_empty() && !t.contains('/')) else {
            continue;
        };
        let assets_url = format!(
            "https://github.com/{}/releases/expanded_assets/{tag}",
            spec.repo
        );
        let Ok(assets_resp) = client.get(&assets_url).send().await else {
            continue;
        };
        let Ok(html) = assets_resp.text().await else {
            continue;
        };

        let pat = format!(
            r#"href="(/{}/releases/download/[^"]+\.apk)""#,
            regex::escape(spec.repo)
        );
        let Ok(re) = Regex::new(&pat) else {
            continue;
        };
        let candidates: Vec<String> = re
            .captures_iter(&html)
            .filter_map(|c| c.get(1).map(|m| m.as_str().to_string()))
            .collect();

        // 优先挑选非 debug 的正式 release APK
        let picked = candidates
            .iter()
            .find(|href| {
                let lower = href.to_ascii_lowercase();
                !lower.contains("debug") && !lower.contains("stub")
            })
            .or_else(|| candidates.first());

        if let Some(href) = picked {
            map.insert(
                spec.id.to_string(),
                LiveReleaseOverride {
                    version: tag.to_string(),
                    url: format!("https://github.com{href}"),
                },
            );
        }
    }
    map
}

fn format_speed(bps: u64) -> String {
    if bps == 0 {
        return "0 KB/s".into();
    }
    let val = bps as f64;
    if val >= 1024.0 * 1024.0 {
        format!("{:.1} MB/s", val / (1024.0 * 1024.0))
    } else if val >= 1024.0 {
        format!("{:.0} KB/s", val / 1024.0)
    } else {
        format!("{bps} B/s")
    }
}

fn zip_entry_nonempty(zf: &mut ZipArchive<File>, name: &str) -> bool {
    zf.by_name(name).map(|f| f.size() > 0).unwrap_or(false)
}

/// 校验下载的 APK 体积与内部 Root 修补核心组件（与 `patch_boot_image` 的提取路径严格一致）。
///
/// - Magisk 现代布局（官方 v28+ / Alpha）：`libmagiskinit.so` + `libmagisk.so` + `libinit-ld.so`
/// - Magisk 传统布局（Kitsune / Delta）：`libmagiskinit.so` + `libmagisk64.so` + `assets/stub.apk`
/// - APatch：`assets/kpimg`
pub fn verify_root_apk(apk_path: &Path, kind: &str) -> AppResult<()> {
    let meta = fs::metadata(apk_path)
        .map_err(|e| AppError::Root(format!("打开 Root APK 失败：{e}")))?;
    if !meta.is_file() {
        return Err(AppError::Root("Root APK 路径不是文件".into()));
    }
    if meta.len() < MIN_ROOT_APK_BYTES {
        return Err(AppError::Root(format!(
            "Root APK 体积异常（{} B，低于 {} B），文件可能下载不完整",
            meta.len(),
            MIN_ROOT_APK_BYTES
        )));
    }
    let f = File::open(apk_path)
        .map_err(|e| AppError::Root(format!("打开 Root APK 失败：{e}")))?;
    let mut zf = ZipArchive::new(f)
        .map_err(|e| AppError::Root(format!("APK 不是有效的 ZIP 归档：{e}")))?;

    match kind {
        "apatch" => {
            if !zip_entry_nonempty(&mut zf, "assets/kpimg") {
                return Err(AppError::Root(
                    "下载的 APatch APK 缺少 assets/kpimg，文件可能已损坏".into(),
                ));
            }
            Ok(())
        }
        "magisk" => {
            if !zip_entry_nonempty(&mut zf, "lib/arm64-v8a/libmagiskinit.so") {
                return Err(AppError::Root(
                    "下载的 Magisk APK 缺少 arm64-v8a/libmagiskinit.so，文件可能不完整".into(),
                ));
            }
            // 与 patch_boot_image 的分支判定保持一致：优先现代布局
            if zip_entry_nonempty(&mut zf, "lib/arm64-v8a/libmagisk.so") {
                if !zip_entry_nonempty(&mut zf, "lib/arm64-v8a/libinit-ld.so") {
                    return Err(AppError::Root(
                        "下载的 Magisk APK 缺少 arm64-v8a/libinit-ld.so，文件可能不完整".into(),
                    ));
                }
                return Ok(());
            }
            if zip_entry_nonempty(&mut zf, "lib/arm64-v8a/libmagisk64.so") {
                if !zip_entry_nonempty(&mut zf, "assets/stub.apk") {
                    return Err(AppError::Root(
                        "下载的 Magisk 德尔塔 APK 缺少 assets/stub.apk，文件可能不完整".into(),
                    ));
                }
                return Ok(());
            }
            Err(AppError::Root(
                "下载的 Magisk APK 缺少 arm64-v8a 核心二进制（libmagisk.so 或 libmagisk64.so），文件可能不完整"
                    .into(),
            ))
        }
        other => Err(AppError::Root(format!("未知的 Root 管理器类型：{other}"))),
    }
}

pub fn delete_root_manager(id: &str, root_dir: &Path) -> AppResult<bool> {
    let spec = find_manager(id)
        .ok_or_else(|| AppError::Root(format!("未知的 Root 管理器：{id}")))?;
    let dest = root_dir.join(spec.filename);
    let part = root_dir.join(format!("{}.part", spec.filename));
    let mut removed = false;
    if dest.exists() {
        fs::remove_file(&dest)?;
        removed = true;
    }
    if part.exists() {
        let _ = fs::remove_file(&part);
        removed = true;
    }
    Ok(removed)
}

pub async fn download_root_manager<F>(
    id: &str,
    root_dir: &Path,
    overrides: &HashMap<String, LiveReleaseOverride>,
    cancelled: Arc<AtomicBool>,
    mut on_progress: F,
) -> AppResult<Option<PathBuf>>
where
    F: FnMut(RootDownloadProgress),
{
    let spec = find_manager(id)
        .ok_or_else(|| AppError::Root(format!("未知的 Root 管理器：{id}")))?;
    let url = overrides
        .get(id)
        .map(|o| o.url.clone())
        .unwrap_or_else(|| spec.default_url.to_string());

    fs::create_dir_all(root_dir)?;
    let dest = root_dir.join(spec.filename);
    let part = root_dir.join(format!("{}.part", spec.filename));
    // 清理上次异常退出可能遗留的半成品，避免 HTTP 失败时旧 .part 长期滞留
    let _ = fs::remove_file(&part);

    on_progress(RootDownloadProgress {
        id: id.into(),
        state: "downloading".into(),
        pct: 0,
        downloaded_bytes: 0,
        total_bytes: 0,
        speed_bps: 0,
        speed_text: "连接中…".into(),
        message: format!("连接 {}…", spec.repo),
        local_path: None,
    });

    let client = reqwest::Client::builder()
        .user_agent("FlymeShift/0.1")
        .connect_timeout(Duration::from_secs(15))
        .timeout(Duration::from_secs(180))
        .build()
        .map_err(|e| AppError::Root(format!("初始化 HTTP 客户端失败：{e}")))?;

    let resp = client
        .get(&url)
        .send()
        .await
        .map_err(|e| AppError::Root(format!("下载 {} 失败：{e}", spec.name)))?;
    if !resp.status().is_success() {
        return Err(AppError::Root(format!(
            "下载 {} 返回 HTTP {}",
            spec.name,
            resp.status()
        )));
    }
    let total = resp.content_length().unwrap_or(0);
    let mut out = File::create(&part)?;
    let mut downloaded = 0u64;
    let mut last_tick = Instant::now();
    let mut last_bytes = 0u64;
    let mut smoothed_bps = 0.0f64;
    let mut stream = resp.bytes_stream();

    while let Some(item) = stream.next().await {
        if cancelled.load(Ordering::Relaxed) {
            drop(out);
            let _ = fs::remove_file(&part);
            on_progress(RootDownloadProgress {
                id: id.into(),
                state: "cancelled".into(),
                pct: 0,
                downloaded_bytes: 0,
                total_bytes: total,
                speed_bps: 0,
                speed_text: String::new(),
                message: "已取消下载".into(),
                local_path: None,
            });
            return Ok(None);
        }
        let chunk = match item {
            Ok(b) => b,
            Err(e) => {
                drop(out);
                let _ = fs::remove_file(&part);
                return Err(AppError::Root(format!("下载中断：{e}")));
            }
        };
        if let Err(e) = out.write_all(&chunk) {
            drop(out);
            let _ = fs::remove_file(&part);
            return Err(AppError::Root(format!("写入 {} 下载文件失败：{e}", spec.name)));
        }
        downloaded += chunk.len() as u64;

        let elapsed = last_tick.elapsed();
        if elapsed >= Duration::from_millis(200) || (total > 0 && downloaded >= total) {
            let secs = elapsed.as_secs_f64();
            if secs >= 0.05 {
                let inst_bps = (downloaded.saturating_sub(last_bytes)) as f64 / secs;
                smoothed_bps = if smoothed_bps <= 0.0 {
                    inst_bps
                } else {
                    smoothed_bps * 0.55 + inst_bps * 0.45
                };
                last_tick = Instant::now();
                last_bytes = downloaded;
            }
            let bps = smoothed_bps.round() as u64;
            let speed_text = format_speed(bps);
            let pct = if total > 0 {
                ((downloaded.saturating_mul(99)) / total).min(99) as u8
            } else {
                50
            };
            on_progress(RootDownloadProgress {
                id: id.into(),
                state: "downloading".into(),
                pct,
                downloaded_bytes: downloaded,
                total_bytes: total,
                speed_bps: bps,
                speed_text: speed_text.clone(),
                message: format!("下载 {} ({pct}% · {speed_text})", spec.name),
                local_path: None,
            });
        }
    }
    if let Err(e) = out.flush() {
        drop(out);
        let _ = fs::remove_file(&part);
        return Err(AppError::Root(format!("刷新 {} 下载文件失败：{e}", spec.name)));
    }
    drop(out);

    // 下载刚结束时用户可能已点击取消：在校验/落盘前再确认一次
    let cancelled_after = cancelled.load(Ordering::Relaxed);
    if cancelled_after {
        let _ = fs::remove_file(&part);
        on_progress(RootDownloadProgress {
            id: id.into(),
            state: "cancelled".into(),
            pct: 0,
            downloaded_bytes: 0,
            total_bytes: total.max(downloaded),
            speed_bps: 0,
            speed_text: String::new(),
            message: "已取消下载".into(),
            local_path: None,
        });
        return Ok(None);
    }

    on_progress(RootDownloadProgress {
        id: id.into(),
        state: "verifying".into(),
        pct: 99,
        downloaded_bytes: downloaded,
        total_bytes: total.max(downloaded),
        speed_bps: 0,
        speed_text: "校验 APK…".into(),
        message: "正在校验 APK 组件完整性…".into(),
        local_path: None,
    });

    if let Err(e) = verify_root_apk(&part, spec.kind) {
        let _ = fs::remove_file(&part);
        return Err(e);
    }

    if let Err(e) = fs::rename(&part, &dest) {
        let _ = fs::remove_file(&part);
        return Err(AppError::Root(format!(
            "保存 {} APK 失败：{e}",
            spec.name
        )));
    }
    on_progress(RootDownloadProgress {
        id: id.into(),
        state: "done".into(),
        pct: 100,
        downloaded_bytes: downloaded,
        total_bytes: total.max(downloaded),
        speed_bps: 0,
        speed_text: String::new(),
        message: format!("{} 已就绪 ({})", spec.name, human_size(downloaded)),
        local_path: Some(dest.display().to_string()),
    });
    Ok(Some(dest))
}

/// 通过 ADB 一键将本地已下载的 Root 管理器 APK 推送安装到手机。
pub async fn install_root_apk_via_adb(
    bin_dir: &Path,
    root_dir: &Path,
    id: &str,
) -> AppResult<String> {
    let spec = find_manager(id)
        .ok_or_else(|| AppError::Root(format!("未知的 Root 管理器：{id}")))?;
    let apk = root_dir.join(spec.filename);
    if !apk.is_file() {
        return Err(AppError::Root(format!("尚未下载 {} APK", spec.name)));
    }
    let dev = detect_device(bin_dir, None).await;
    if dev.state != "adb" {
        return Err(AppError::Device(format!(
            "安装 APK 需要手机开机并开启 USB 调试（当前：{}）",
            dev.state_label
        )));
    }
    let adb = resolve_tool("adb", bin_dir)
        .map(|p| p.display().to_string())
        .ok_or_else(|| AppError::Tool("未找到 adb".into()))?;
    let apk_str = apk.display().to_string();
    let res = run_cmd(&adb, &["-s", &dev.serial, "install", "-r", &apk_str], 90).await;
    if res.exit_code != 0 {
        return Err(AppError::Root(format!(
            "推送安装 {} 失败：{}",
            spec.name,
            res.combined()
        )));
    }
    Ok(format!("已通过 ADB 安装 {} 到 {}", spec.name, dev.serial))
}

/// 自动确保本机 macOS `magiskboot` 就绪于 `bin_dir/magiskboot`。
pub async fn ensure_magiskboot(bin_dir: &Path) -> AppResult<PathBuf> {
    if let Some(p) = resolve_tool("magiskboot", bin_dir) {
        return Ok(p);
    }
    fs::create_dir_all(bin_dir)?;
    let url = if cfg!(target_arch = "aarch64") {
        MAGISKBOOT_ARM64_URL
    } else {
        MAGISKBOOT_X86_URL
    };
    let client = reqwest::Client::builder()
        .user_agent("FlymeShift/0.1")
        .timeout(Duration::from_secs(90))
        .build()
        .map_err(|e| AppError::Root(format!("初始化 HTTP 客户端失败：{e}")))?;
    let resp = client
        .get(url)
        .send()
        .await
        .map_err(|e| AppError::Root(format!("下载 macOS magiskboot 失败：{e}")))?;
    if !resp.status().is_success() {
        return Err(AppError::Root(format!(
            "下载 magiskboot 返回 HTTP {}",
            resp.status()
        )));
    }
    let bytes = resp
        .bytes()
        .await
        .map_err(|e| AppError::Root(format!("读取 magiskboot 归档失败：{e}")))?;

    let tmp_zip = bin_dir.join(".magiskboot.zip.tmp");
    fs::write(&tmp_zip, &bytes)?;
    let dest = bin_dir.join("magiskboot");

    let extract_res = (|| -> AppResult<()> {
        let f = File::open(&tmp_zip)?;
        let mut zf = ZipArchive::new(f)
            .map_err(|e| AppError::Root(format!("解压 magiskboot.zip 失败：{e}")))?;
        for i in 0..zf.len() {
            let mut entry = zf
                .by_index(i)
                .map_err(|e| AppError::Root(format!("读取 zip 条目失败：{e}")))?;
            if entry.is_dir() {
                continue;
            }
            let base = entry.name().rsplit('/').next().unwrap_or("");
            if base == "magiskboot" {
                if entry.size() == 0 {
                    return Err(AppError::Root("magiskboot.zip 中的可执行文件为空".into()));
                }
                let mut out = File::create(&dest)?;
                io::copy(&mut entry, &mut out)?;
                out.flush()?;
                drop(out);
                fs::set_permissions(&dest, fs::Permissions::from_mode(0o755))?;
                return Ok(());
            }
        }
        Err(AppError::Root("magiskboot.zip 中未找到可执行文件".into()))
    })();
    let _ = fs::remove_file(&tmp_zip);
    if extract_res.is_err() || !is_macho_executable(&dest) {
        let _ = fs::remove_file(&dest);
        extract_res?;
        return Err(AppError::Root(
            "下载的 magiskboot 不是有效的 macOS 可执行文件（可能被网络代理劫持）".into(),
        ));
    }

    // 清除可能存在的 macOS 隔离属性
    let _ = run_cmd("xattr", &["-d", "com.apple.quarantine", &dest.display().to_string()], 5).await;
    Ok(dest)
}

/// 自动确保本机 macOS `kptools`（APatch 内核修补工具）就绪于 `bin_dir/kptools`。
pub async fn ensure_kptools(bin_dir: &Path) -> AppResult<PathBuf> {
    if let Some(p) = resolve_tool("kptools", bin_dir) {
        return Ok(p);
    }
    fs::create_dir_all(bin_dir)?;
    let url = if cfg!(target_arch = "aarch64") {
        KPTOOLS_ARM64_URL
    } else {
        KPTOOLS_X86_URL
    };
    let client = reqwest::Client::builder()
        .user_agent("FlymeShift/0.1")
        .timeout(Duration::from_secs(90))
        .build()
        .map_err(|e| AppError::Root(format!("初始化 HTTP 客户端失败：{e}")))?;
    let resp = client
        .get(url)
        .send()
        .await
        .map_err(|e| AppError::Root(format!("下载 macOS kptools 失败：{e}")))?;
    if !resp.status().is_success() {
        return Err(AppError::Root(format!(
            "下载 kptools 返回 HTTP {}",
            resp.status()
        )));
    }
    let bytes = resp
        .bytes()
        .await
        .map_err(|e| AppError::Root(format!("读取 kptools 失败：{e}")))?;
    let dest = bin_dir.join("kptools");
    let tmp = bin_dir.join(format!(".kptools.{}.tmp", std::process::id()));
    let write_res = (|| -> AppResult<()> {
        fs::write(&tmp, &bytes)?;
        if !is_macho_executable(&tmp) {
            return Err(AppError::Root(
                "下载的 kptools 不是有效的 macOS 可执行文件（可能被网络代理劫持）".into(),
            ));
        }
        fs::set_permissions(&tmp, fs::Permissions::from_mode(0o755))?;
        fs::rename(&tmp, &dest)?;
        Ok(())
    })();
    if let Err(e) = write_res {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    let _ = run_cmd("xattr", &["-d", "com.apple.quarantine", &dest.display().to_string()], 5).await;
    Ok(dest)
}

fn extract_zip_entry(zf: &mut ZipArchive<File>, entry_name: &str, dest: &Path) -> AppResult<bool> {
    match zf.by_name(entry_name) {
        Ok(mut entry) => {
            let mut out = File::create(dest)?;
            io::copy(&mut entry, &mut out)?;
            Ok(true)
        }
        Err(_) => Ok(false),
    }
}

async fn run_in_dir(
    program: &Path,
    args: &[&str],
    dir: &Path,
    envs: &[(&str, &str)],
    timeout_secs: u64,
) -> AppResult<(i32, String)> {
    let mut cmd = tokio::process::Command::new(program);
    cmd.args(args)
        .current_dir(dir)
        .kill_on_drop(true)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());
    for &(k, v) in envs {
        cmd.env(k, v);
    }
    let out = tokio::time::timeout(Duration::from_secs(timeout_secs), cmd.output())
        .await
        .map_err(|_| AppError::Root(format!("执行修补命令超时（{timeout_secs}s）")))?
        .map_err(|e| AppError::Root(format!("启动修补工具失败：{e}")))?;
    let code = out.status.code().unwrap_or(-1);
    let combined = format!(
        "{}\n{}",
        String::from_utf8_lossy(&out.stdout).trim(),
        String::from_utf8_lossy(&out.stderr).trim()
    )
    .trim()
    .to_string();
    Ok((code, combined))
}

/// 解析 `magiskboot cpio ... test` 的位掩码：bit0 = Magisk 痕迹，bit1 = 第三方 ramdisk 修改。
/// 返回负值说明工具执行异常，此时无法确认输入镜像纯净，必须拒绝继续。
fn validate_ramdisk_precheck(test_rc: i32, hint: &str) -> AppResult<()> {
    if test_rc < 0 {
        return Err(AppError::Root(format!(
            "无法确认输入 boot.img 的 ramdisk 纯净性（magiskboot cpio test 执行异常，退出码 {test_rc}），已拒绝继续"
        )));
    }
    if (test_rc & 1) != 0 {
        return Err(AppError::Root(format!(
            "检测到输入 boot.img 已包含 Magisk 修补痕迹，请改用原厂纯净 boot.img 或官方 update.zip，{hint}"
        )));
    }
    if (test_rc & 2) != 0 {
        return Err(AppError::Root(format!(
            "检测到输入 boot.img 的 ramdisk 存在第三方修改痕迹，请改用原厂纯净 boot.img 或官方 update.zip，{hint}"
        )));
    }
    Ok(())
}

/// 校验 `kptools -i kernel -l` 预检结果：非 0 退出码不能当作“未修补”，输出 `patched=true` 视为已有 APatch 痕迹。
fn validate_kernel_precheck(rc: i32, output: &str, hint: &str) -> AppResult<()> {
    if rc != 0 {
        return Err(AppError::Root(format!(
            "无法确认输入 boot.img 内核纯净性（kptools -i kernel -l 退出码 {rc}），已拒绝继续"
        )));
    }
    if output.contains("patched=true") {
        return Err(AppError::Root(format!(
            "检测到输入 boot.img 内核已包含 APatch (KernelPatch) 修补痕迹，请改用原厂纯净 boot.img 或官方 update.zip，{hint}"
        )));
    }
    Ok(())
}

/// 校验 Magisk 修补后的 `cpio test` 结果：只要 bit0 置位即视为已注入 Magisk（允许与第三方修改位组合）。
fn validate_magisk_patch_result(trc: i32) -> AppResult<()> {
    if trc < 0 || (trc & 1) == 0 {
        return Err(AppError::Root(format!(
            "修补后的 ramdisk 校验失败（status={trc}，期望 Magisk=1）"
        )));
    }
    Ok(())
}

/// 从 `magiskboot unpack` 输出中解析 `OS_VERSION [major.minor.patch]` 的 Android 主版本号。
fn parse_boot_os_major(unpack_output: &str) -> Option<u32> {
    for line in unpack_output.lines() {
        let trimmed = line.trim();
        if !trimmed.starts_with("OS_VERSION") {
            continue;
        }
        let start = trimmed.find('[')?;
        let end = trimmed[start + 1..].find(']')?;
        let ver = trimmed[start + 1..start + 1 + end].trim();
        let major_str = ver.split('.').next()?.trim();
        let major: u32 = major_str.parse().ok()?;
        return (major > 0).then_some(major);
    }
    None
}

fn kp_rc_slot(path: &str) -> [u8; 64] {
    let mut slot = [0u8; 64];
    let bytes = path.as_bytes();
    debug_assert!(bytes.len() < 64);
    slot[..bytes.len()].copy_from_slice(bytes);
    slot
}

/// 修复 KernelPatch 0.13.x~0.14.0（APatch 11219~11307）在 Android 11+ 上的 init.rc hook 缺陷：
///
/// 上游 `kernel/patch/android/userd.c` 的 `ORIGIN_RC_FILES` 同时包含 `/system/etc/init/hw/init.rc`
/// 与 `/init.rc`，且 `before_openat()` 在匹配到任意一项后立即置位 `replaced = 1` 并在随后
/// `kernel_read_file()` 失败（`-ENOENT`）时直接卸载 `openat` hook。
/// 在 Android 11（如 Flyme 9）上根目录已移除 `/init.rc`，但 `init` 启动时会先试探 `/init.rc`
/// 再回退读取 `/system/etc/init/hw/init.rc`，导致 KP 被提前触发并卸载 hook，`/dev/user_init.rc`
/// 永远不会生成，开机阶段的 `apd` 事件与全部模块（Zygisk/LSPosed/Hybrid Mount 等）均无法生效。
///
/// 仅在目标 `boot.img` 为 Android 11+ 且 `kpimg` 恰好唯一命中该 4×64 字节常量表时，
/// 原地移除 `/init.rc` 项（将 `/vendor/etc/init/hw/init.target.rc` 前移并补零），不改变任何长度与偏移。
fn sanitize_kpimg_for_android11_plus(kpimg_bytes: &mut [u8]) -> bool {
    const TABLE_LEN: usize = 64 * 4;
    if kpimg_bytes.len() < TABLE_LEN {
        return false;
    }

    let mut old_table = [0u8; TABLE_LEN];
    old_table[0..64].copy_from_slice(&kp_rc_slot("/system/etc/init/hw/init.rc"));
    old_table[64..128].copy_from_slice(&kp_rc_slot("/init.rc"));
    old_table[128..192].copy_from_slice(&kp_rc_slot("/vendor/etc/init/hw/init.target.rc"));

    let mut matched_offset = None;
    for (idx, win) in kpimg_bytes.windows(TABLE_LEN).enumerate() {
        if win == old_table {
            if matched_offset.is_some() {
                // 出现多处匹配时拒绝盲改，保持原样
                return false;
            }
            matched_offset = Some(idx);
        }
    }

    let Some(offset) = matched_offset else {
        return false;
    };

    let mut new_table = [0u8; TABLE_LEN];
    new_table[0..64].copy_from_slice(&kp_rc_slot("/system/etc/init/hw/init.rc"));
    new_table[64..128].copy_from_slice(&kp_rc_slot("/vendor/etc/init/hw/init.target.rc"));

    kpimg_bytes[offset..offset + TABLE_LEN].copy_from_slice(&new_table);
    true
}

/// 在本机隔离临时目录中无损修补 `stock_boot`，将产物原子写入 `output_boot`（永不改动原厂 `boot.img`）。
pub async fn patch_boot_image<F>(
    stock_boot: &Path,
    output_boot: &Path,
    opt: &RootOption,
    root_dir: &Path,
    bin_dir: &Path,
    mut on_step: F,
) -> AppResult<PathBuf>
where
    F: FnMut(String, String),
{
    let spec = find_manager(&opt.manager_id)
        .ok_or_else(|| AppError::Root(format!("未知的 Root 管理器：{}", opt.manager_id)))?;
    let apk_path = root_dir.join(spec.filename);
    if !apk_path.is_file() {
        return Err(AppError::Root(format!(
            "尚未下载 {}，请先在「自动 Root」页下载后再开始线刷",
            spec.name
        )));
    }
    verify_root_apk(&apk_path, spec.kind)?;
    if spec.kind == "apatch" {
        validate_superkey(&opt.superkey)?;
    }

    on_step(
        format!("准备本机修补引擎（magiskboot{}）…", if spec.kind == "apatch" { " + kptools" } else { "" }),
        "ensure magiskboot / kptools -> ./bin/".into(),
    );
    let magiskboot = ensure_magiskboot(bin_dir).await?;
    let kptools_opt = if spec.kind == "apatch" {
        Some(ensure_kptools(bin_dir).await?)
    } else {
        None
    };

    let tmp_dir = tempfile::tempdir()?;
    let work = tmp_dir.path();
    let local_boot = work.join("boot.img");
    fs::copy(stock_boot, &local_boot)?;

    if spec.kind == "apatch" {
        let kptools = kptools_opt.unwrap();
        let kpimg = work.join("kpimg");
        {
            let f = File::open(&apk_path)?;
            let mut zf = ZipArchive::new(f)
                .map_err(|e| AppError::Root(format!("读取 APatch APK 失败：{e}")))?;
            if !extract_zip_entry(&mut zf, "assets/kpimg", &kpimg)? {
                return Err(AppError::Root("APatch APK 缺少 assets/kpimg".into()));
            }
        }

        on_step(
            "解包 boot.img 并核验内核 CONFIG_KALLSYMS…".into(),
            "magiskboot unpack boot.img && kptools -i kernel -f".into(),
        );
        let (rc, out) = run_in_dir(&magiskboot, &["unpack", "boot.img"], work, &[], 60).await?;
        if rc != 0 {
            return Err(AppError::Root(format!("magiskboot unpack 失败：{out}")));
        }

        // Android 11+ 无根目录 /init.rc，移除 kpimg 常量表中的 /init.rc 避免 KP 在 init 试探阶段提前卸载 openat hook
        if let Some(os_major) = parse_boot_os_major(&out) {
            if os_major >= 11 {
                let mut kp_bytes = fs::read(&kpimg)?;
                if sanitize_kpimg_for_android11_plus(&mut kp_bytes) {
                    fs::write(&kpimg, &kp_bytes)?;
                    on_step(
                        format!(
                            "已自动修正 APatch kpimg 在 Android {os_major} 的 /init.rc hook 兼容问题…"
                        ),
                        "sanitize kpimg ORIGIN_RC_FILES (remove /init.rc for Android 11+)".into(),
                    );
                }
            }
        }

        // 防止在已包含 Magisk 或 APatch 补丁的脏 boot.img 上叠加修补（切换管理器时极易卡开机）
        if work.join("ramdisk.cpio").is_file() {
            let (trc, _) =
                run_in_dir(&magiskboot, &["cpio", "ramdisk.cpio", "test"], work, &[], 20).await?;
            validate_ramdisk_precheck(
                trc,
                "避免切换管理器时叠加修补导致卡开机",
            )?;
        }
        let (pre_krc, pre_lout) =
            run_in_dir(&kptools, &["-i", "kernel", "-l"], work, &[], 20).await?;
        validate_kernel_precheck(
            pre_krc,
            &pre_lout,
            "避免重复修补导致卡开机",
        )?;

        let (krc, kout) = run_in_dir(&kptools, &["-i", "kernel", "-f"], work, &[], 30).await?;
        if krc != 0 || !kout.contains("CONFIG_KALLSYMS=y") {
            return Err(AppError::Root(
                "目标内核未开启 CONFIG_KALLSYMS=y，无法使用 APatch 修补".into(),
            ));
        }

        fs::rename(work.join("kernel"), work.join("kernel.ori"))?;
        on_step(
            "正在注入 APatch KernelPatch 内核镜像…".into(),
            "kptools -p -i kernel.ori -S ****** -k kpimg -o kernel".into(),
        );
        let (prc, pout) = run_in_dir(
            &kptools,
            &[
                "-p",
                "-i",
                "kernel.ori",
                "-S",
                opt.superkey.trim(),
                "-k",
                "kpimg",
                "-o",
                "kernel",
            ],
            work,
            &[],
            60,
        )
        .await?;
        if prc != 0 {
            return Err(AppError::Root(format!(
                "APatch kptools 内核修补失败（退出码 {prc}）"
            )));
        }
        let _ = pout; // 避免任何含密钥上下文泄漏到日志

        let (lrc, lout) = run_in_dir(&kptools, &["-i", "kernel", "-l"], work, &[], 20).await?;
        if lrc != 0 || !lout.contains("patched=true") {
            return Err(AppError::Root(
                "APatch 内核修补后校验未通过（未检测到 patched=true）".into(),
            ));
        }

        on_step(
            "重新打包 APatch boot.img…".into(),
            "magiskboot repack boot.img new-boot.img".into(),
        );
        let (rrc, rout) = run_in_dir(
            &magiskboot,
            &["repack", "boot.img", "new-boot.img"],
            work,
            &[],
            60,
        )
        .await?;
        if rrc != 0 {
            return Err(AppError::Root(format!("magiskboot repack 失败：{rout}")));
        }
    } else {
        // Magisk / Magisk 德尔塔 (Kitsune) / Magisk 阿尔法
        let is_modern: bool;
        let has_32: bool;
        {
            let f = File::open(&apk_path)?;
            let mut zf = ZipArchive::new(f)
                .map_err(|e| AppError::Root(format!("读取 {} APK 失败：{e}", spec.name)))?;
            if !extract_zip_entry(&mut zf, "lib/arm64-v8a/libmagiskinit.so", &work.join("magiskinit"))?
            {
                return Err(AppError::Root(format!("{} APK 缺少 libmagiskinit.so", spec.name)));
            }
            if extract_zip_entry(&mut zf, "lib/arm64-v8a/libmagisk.so", &work.join("magisk"))? {
                // Magisk v28+ / v31.1 / Alpha 31100 现代布局
                is_modern = true;
                has_32 = false;
                if !extract_zip_entry(&mut zf, "lib/arm64-v8a/libinit-ld.so", &work.join("init-ld"))?
                {
                    return Err(AppError::Root(format!("{} APK 缺少 libinit-ld.so", spec.name)));
                }
            } else if extract_zip_entry(&mut zf, "lib/arm64-v8a/libmagisk64.so", &work.join("magisk64"))?
            {
                // Kitsune Mask / Magisk Delta v27.x 布局
                is_modern = false;
                has_32 = extract_zip_entry(
                    &mut zf,
                    "lib/armeabi-v7a/libmagisk32.so",
                    &work.join("magisk32"),
                )?;
                if !extract_zip_entry(&mut zf, "assets/stub.apk", &work.join("stub.apk"))? {
                    return Err(AppError::Root(format!("{} APK 缺少 assets/stub.apk", spec.name)));
                }
            } else {
                return Err(AppError::Root(format!(
                    "{} APK 缺少核心二进制（libmagisk.so 或 libmagisk64.so）",
                    spec.name
                )));
            }
        }

        let magisk_envs = [
            ("KEEPVERITY", "true"),
            ("KEEPFORCEENCRYPT", "true"),
            ("PATCHVBMETAFLAG", "false"),
            ("RECOVERYMODE", "false"),
        ];

        on_step(
            format!("解包 boot.img 并修补 {} ramdisk…", spec.name),
            "magiskboot unpack boot.img && magiskboot cpio ramdisk.cpio patch".into(),
        );
        let (rc, out) = run_in_dir(&magiskboot, &["unpack", "boot.img"], work, &magisk_envs, 60).await?;
        if rc != 0 {
            return Err(AppError::Root(format!("magiskboot unpack 失败：{out}")));
        }

        let (_, sha_out) = run_in_dir(&magiskboot, &["sha1", "boot.img"], work, &[], 30).await?;
        let sha1 = sha_out.lines().next().unwrap_or("").trim().to_string();

        let has_ramdisk = work.join("ramdisk.cpio").is_file();
        if has_ramdisk {
            let (pre_rc, _) =
                run_in_dir(&magiskboot, &["cpio", "ramdisk.cpio", "test"], work, &[], 20).await?;
            validate_ramdisk_precheck(pre_rc, "避免叠加修补导致卡开机")?;
            fs::copy(work.join("ramdisk.cpio"), work.join("ramdisk.cpio.orig"))?;
        }
        if work.join("kernel").is_file() {
            // 不再依赖“本机恰好已存在 kptools”的弱判定：先确保工具就绪再预检，
            // 彻底防止首次 APatch -> Magisk 切换时漏检内核 APatch 痕迹。
            let kp_bin = ensure_kptools(bin_dir).await?;
            let (pre_krc, pre_lout) =
                run_in_dir(&kp_bin, &["-i", "kernel", "-l"], work, &[], 20).await?;
            validate_kernel_precheck(
                pre_krc,
                &pre_lout,
                "避免切换管理器时双 Root 冲突",
            )?;
        }

        let mut cfg = String::from("KEEPVERITY=true\nKEEPFORCEENCRYPT=true\nRECOVERYMODE=false\n");
        if is_modern {
            cfg.push_str("VENDORBOOT=false\n");
        }
        if !sha1.is_empty() {
            cfg.push_str(&format!("SHA1={sha1}\n"));
        }
        fs::write(work.join("config"), cfg)?;

        let mut cpio_args: Vec<&str> = vec![
            "cpio",
            "ramdisk.cpio",
            "add 0750 init magiskinit",
            "mkdir 0750 overlay.d",
            "mkdir 0750 overlay.d/sbin",
        ];

        if is_modern {
            let (c1, o1) =
                run_in_dir(&magiskboot, &["compress=xz", "magisk", "magisk.xz"], work, &[], 60)
                    .await?;
            if c1 != 0 {
                return Err(AppError::Root(format!("压缩 magisk.xz 失败：{o1}")));
            }
            let (c2, o2) =
                run_in_dir(&magiskboot, &["compress=xz", "init-ld", "init-ld.xz"], work, &[], 60)
                    .await?;
            if c2 != 0 {
                return Err(AppError::Root(format!("压缩 init-ld.xz 失败：{o2}")));
            }
            cpio_args.push("add 0644 overlay.d/sbin/magisk.xz magisk.xz");
            cpio_args.push("add 0644 overlay.d/sbin/init-ld.xz init-ld.xz");
        } else {
            let (c1, o1) = run_in_dir(
                &magiskboot,
                &["compress=xz", "magisk64", "magisk64.xz"],
                work,
                &[],
                60,
            )
            .await?;
            if c1 != 0 {
                return Err(AppError::Root(format!("压缩 magisk64.xz 失败：{o1}")));
            }
            if has_32 {
                let (c2, o2) = run_in_dir(
                    &magiskboot,
                    &["compress=xz", "magisk32", "magisk32.xz"],
                    work,
                    &[],
                    60,
                )
                .await?;
                if c2 != 0 {
                    return Err(AppError::Root(format!("压缩 magisk32.xz 失败：{o2}")));
                }
                cpio_args.push("add 0644 overlay.d/sbin/magisk32.xz magisk32.xz");
            }
            cpio_args.push("add 0644 overlay.d/sbin/magisk64.xz magisk64.xz");
            let (c3, o3) =
                run_in_dir(&magiskboot, &["compress=xz", "stub.apk", "stub.xz"], work, &[], 60)
                    .await?;
            if c3 != 0 {
                return Err(AppError::Root(format!("压缩 stub.xz 失败：{o3}")));
            }
            cpio_args.push("add 0644 overlay.d/sbin/stub.xz stub.xz");
        }

        cpio_args.push("patch");
        if has_ramdisk {
            cpio_args.push("backup ramdisk.cpio.orig");
        }
        cpio_args.push("mkdir 000 .backup");
        cpio_args.push("add 000 .backup/.magisk config");

        let (prc, pout) = run_in_dir(&magiskboot, &cpio_args, work, &magisk_envs, 60).await?;
        if prc != 0 {
            return Err(AppError::Root(format!(
                "修补 {} ramdisk 失败：{pout}",
                spec.name
            )));
        }

        // 复核修补标记（magiskboot cpio test 的 bit0 表示已成功注入 Magisk，允许与其它状态位组合）
        let (trc, _) = run_in_dir(&magiskboot, &["cpio", "ramdisk.cpio", "test"], work, &[], 20).await?;
        validate_magisk_patch_result(trc)?;

        // 与官方 boot_patch.sh 一致：按需修补 dtb，未改动 kernel 则删除以保持原始内核字节
        for dt in ["dtb", "kernel_dtb", "extra"] {
            if work.join(dt).is_file() {
                let _ = run_in_dir(&magiskboot, &["dtb", dt, "patch"], work, &magisk_envs, 30).await;
            }
        }
        let _ = fs::remove_file(work.join("kernel"));

        on_step(
            format!("重新打包 {} boot.img…", spec.name),
            "magiskboot repack boot.img new-boot.img".into(),
        );
        let (rrc, rout) = run_in_dir(
            &magiskboot,
            &["repack", "boot.img", "new-boot.img"],
            work,
            &magisk_envs,
            60,
        )
        .await?;
        if rrc != 0 {
            return Err(AppError::Root(format!("magiskboot repack 失败：{rout}")));
        }
    }

    let new_boot = work.join("new-boot.img");
    let meta = fs::metadata(&new_boot)
        .map_err(|_| AppError::Root("修补完成但未生成 new-boot.img".into()))?;
    if meta.len() < 8 * 1024 * 1024 {
        return Err(AppError::Root(format!(
            "修补后的 boot.img 大小异常（{} B），拒绝写入设备",
            meta.len()
        )));
    }

    if let Some(parent) = output_boot.parent() {
        fs::create_dir_all(parent)?;
    }
    let tmp_out = output_boot.with_extension(format!("img.{}.tmp", std::process::id()));
    let write_res = (|| -> AppResult<()> {
        fs::copy(&new_boot, &tmp_out)?;
        fs::rename(&tmp_out, output_boot)?;
        Ok(())
    })();
    if let Err(e) = write_res {
        // 任何失败路径都不在 cache/firmware 下遗留临时镜像
        let _ = fs::remove_file(&tmp_out);
        return Err(e);
    }
    Ok(output_boot.to_path_buf())
}

/// 校验本地独立 `boot.img` 的大小区间与 `ANDROID!` 头部魔数。
pub fn is_valid_android_boot_image(path: &Path) -> AppResult<u64> {
    let meta = fs::metadata(path)
        .map_err(|e| AppError::Root(format!("无法读取 boot.img 文件：{e}")))?;
    if !meta.is_file() {
        return Err(AppError::Root("boot.img 路径不是常规文件".into()));
    }
    let size = meta.len();
    if size < MIN_BOOT_IMG_BYTES || size > MAX_BOOT_IMG_BYTES {
        return Err(AppError::Root(format!(
            "boot.img 大小异常（{}，需介于 8 MB ~ 256 MB 之间）",
            human_size(size)
        )));
    }
    let mut f = File::open(path)?;
    let mut magic = [0u8; 8];
    f.read_exact(&mut magic)
        .map_err(|e| AppError::Root(format!("读取 boot.img 文件头失败：{e}")))?;
    if &magic != ANDROID_BOOT_MAGIC {
        return Err(AppError::Root(
            "所选文件缺少 ANDROID! 引导镜像魔数，不是有效的原厂 boot.img".into(),
        ));
    }
    Ok(size)
}

/// 从已解析的 Flyme `PackageInfo` 构造仅 Root 底包来源（只用其中的 `boot.img`，不解包动态分区）。
pub fn boot_source_from_package(
    pkg: &PackageInfo,
    auto_from_package: bool,
) -> AppResult<RootBootSource> {
    let boot_entry = pkg
        .firmware
        .iter()
        .find(|f| f.selected && f.partition == "boot")
        .ok_or_else(|| AppError::Root("该刷机包未包含 boot.img 分区映像".into()))?;
    let label = if pkg.display_id.trim().is_empty() {
        Path::new(&pkg.path)
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_else(|| "update.zip".into())
    } else {
        pkg.display_id.clone()
    };
    Ok(RootBootSource {
        kind: "package".into(),
        path: pkg.path.clone(),
        label,
        display_id: if pkg.display_id.trim().is_empty() {
            None
        } else {
            Some(pkg.display_id.clone())
        },
        android_version: if pkg.android_version.trim().is_empty() {
            None
        } else {
            Some(pkg.android_version.clone())
        },
        device_codes: pkg.device_codes.clone(),
        boot_entry: Some(boot_entry.source.clone()),
        boot_size: boot_entry.size,
        size_display: human_size(boot_entry.size),
        auto_from_package,
    })
}

/// 识别用户选择的底包来源：支持官方 Flyme `update.zip` 或本地纯净 `boot.img`。
pub fn inspect_boot_source(path: &Path) -> AppResult<RootBootSource> {
    let meta = fs::metadata(path)
        .map_err(|e| AppError::Root(format!("无法访问所选文件：{e}")))?;
    if !meta.is_file() {
        return Err(AppError::Root("请选择有效的文件（update.zip 或 boot.img）".into()));
    }

    let mut head = [0u8; 8];
    let n = File::open(path)?.read(&mut head)?;
    let is_zip = (n >= 4 && &head[..4] == b"PK\x03\x04")
        || path
            .extension()
            .and_then(|e| e.to_str())
            .map(|e| e.eq_ignore_ascii_case("zip"))
            .unwrap_or(false);

    if is_zip {
        let pkg = inspect_package(path)?;
        return boot_source_from_package(&pkg, false);
    }

    let size = is_valid_android_boot_image(path)?;
    let label = path
        .file_name()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_else(|| "boot.img".into());
    Ok(RootBootSource {
        kind: "boot_img".into(),
        path: path.display().to_string(),
        label,
        display_id: None,
        android_version: None,
        device_codes: Vec::new(),
        boot_entry: None,
        boot_size: size,
        size_display: human_size(size),
        auto_from_package: false,
    })
}

/// 仅提取原厂 `boot.img` 到缓存目录（不解包 system/vendor/system_ext），本地独立 `boot.img` 直接只读复用。
pub fn extract_stock_boot(source: &RootBootSource, cache_root: &Path) -> AppResult<PathBuf> {
    let src_path = Path::new(&source.path);
    if !src_path.is_file() {
        return Err(AppError::Root(format!(
            "底包来源文件不存在或已被移除：{}",
            source.path
        )));
    }

    if source.kind == "boot_img" {
        is_valid_android_boot_image(src_path)?;
        return Ok(src_path.to_path_buf());
    }

    let entry_name = source.boot_entry.as_deref().unwrap_or("boot.img");
    let tag: String = source
        .label
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_') {
                c
            } else {
                '_'
            }
        })
        .collect();

    // 缓存键必须绑定源包真实身份：仅用 label + boot_size 会让不同底包中同尺寸 boot.img 误命中旧缓存。
    // 这里结合 ZIP 内 boot 条目的 crc32/size + 源文件规范路径/大小/mtime 计算指纹。
    let src_meta = fs::metadata(src_path)?;
    let canonical = fs::canonicalize(src_path).unwrap_or_else(|_| src_path.to_path_buf());
    let mtime_nanos = src_meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let f = File::open(src_path)?;
    let mut zf = ZipArchive::new(f)
        .map_err(|e| AppError::Root(format!("打开刷机包 ZIP 失败：{e}")))?;
    let (entry_crc32, entry_size) = {
        let entry = zf
            .by_name(entry_name)
            .map_err(|e| AppError::Root(format!("刷机包中未找到 {entry_name}：{e}")))?;
        (entry.crc32(), entry.size())
    };
    let mut hasher = Sha256::new();
    hasher.update(canonical.to_string_lossy().as_bytes());
    hasher.update(src_meta.len().to_le_bytes());
    hasher.update(mtime_nanos.to_le_bytes());
    hasher.update(entry_name.as_bytes());
    hasher.update(entry_crc32.to_le_bytes());
    hasher.update(entry_size.to_le_bytes());
    let fp16 = hex::encode(hasher.finalize());
    let fp16 = &fp16[..16];

    let out_dir = cache_root
        .join("root_only")
        .join(format!("{}_{}", tag, fp16));
    fs::create_dir_all(&out_dir)?;
    let dest = out_dir.join("stock_boot.img");

    if dest
        .metadata()
        .map(|m| m.is_file() && m.len() == source.boot_size)
        .unwrap_or(false)
        && is_valid_android_boot_image(&dest).is_ok()
    {
        return Ok(dest);
    }

    let mut entry = zf
        .by_name(entry_name)
        .map_err(|e| AppError::Root(format!("刷机包中未找到 {entry_name}：{e}")))?;

    let tmp = out_dir.join(format!(".stock_boot.{}.tmp", std::process::id()));
    let copy_res = (|| -> AppResult<()> {
        let mut out = File::create(&tmp)?;
        io::copy(&mut entry, &mut out)?;
        out.flush()?;
        drop(out);
        is_valid_android_boot_image(&tmp)?;
        fs::rename(&tmp, &dest)?;
        Ok(())
    })();
    if let Err(e) = copy_res {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    Ok(dest)
}

/// 评估「仅刷入 Root / 切换管理器」当前是否满足所有安全与依赖门禁。
pub fn build_root_only_plan(
    opt: &RootOption,
    root_dir: &Path,
    overrides: &HashMap<String, LiveReleaseOverride>,
    source: Option<&RootBootSource>,
    device: &DeviceStatus,
) -> RootOnlyPlan {
    let spec = find_manager(&opt.manager_id);
    let manager_name = spec
        .map(|s| s.name.to_string())
        .unwrap_or_else(|| opt.manager_id.clone());
    let manager_version = spec
        .map(|s| {
            overrides
                .get(s.id)
                .map(|o| o.version.clone())
                .unwrap_or_else(|| s.default_version.to_string())
        })
        .unwrap_or_default();

    let mut blockers = Vec::new();

    let apk_ready = match spec {
        Some(s) => match manager_apk_path(root_dir, s.id) {
            Some(p) if p.is_file() => match verify_root_apk(&p, s.kind) {
                Ok(()) => true,
                Err(e) => {
                    blockers.push(format!("本地 {} APK 校验失败，请重新下载（{}）", s.name, e));
                    false
                }
            },
            _ => {
                blockers.push(format!("请先在上方下载 {} APK", s.name));
                false
            }
        },
        None => {
            blockers.push(format!("未识别的 Root 管理器：{}", opt.manager_id));
            false
        }
    };

    let superkey_ready = match spec {
        Some(s) if s.kind == "apatch" => {
            if validate_superkey(&opt.superkey).is_ok() {
                true
            } else {
                blockers.push("请先设置 8 位以上字母+数字 APatch SuperKey".into());
                false
            }
        }
        _ => true,
    };

    let mut version_status = String::from("no_source");
    let mut version_note = String::from("请先选择与当前手机系统一致的原厂刷机包 (update.zip) 或纯净 boot.img");
    let mut device_matched = true;
    let mut device_note = String::new();

    if let Some(src) = source {
        if src.kind == "package" {
            if device.state != "disconnected" {
                let dm = check_device_match(&src.device_codes, &device.device_code, &device.props);
                device_matched = dm.matched;
                device_note = dm.message.clone();
                if !dm.matched {
                    blockers.push(dm.message);
                }
            }
            let src_disp = src.display_id.as_deref().unwrap_or(&src.label);
            let src_and = src.android_version.as_deref().unwrap_or("");
            if device.state == "adb" && !device.display_id.trim().is_empty() {
                let rel = analyze_version_relation(
                    src_disp,
                    src_and,
                    &device.display_id,
                    &device.android_version,
                );
                if rel.cross_major {
                    version_status = "cross_major_mismatch".into();
                    version_note = format!(
                        "跨大版本不兼容：手机为 {}，底包为 {}；严禁仅刷入不同大版本 boot.img",
                        device.display_id, src_disp
                    );
                    blockers.push(version_note.clone());
                } else if src_disp
                    .trim()
                    .eq_ignore_ascii_case(device.display_id.trim())
                {
                    version_status = "match".into();
                    version_note = format!("与当前手机系统版本完全一致（{}）", device.display_id);
                } else {
                    version_status = "minor_mismatch".into();
                    version_note = format!(
                        "小版本有差异：手机 {} vs 底包 {}（建议选用同版本底包）",
                        device.display_id, src_disp
                    );
                }
            } else if device.state == "bootloader" || device.state == "fastbootd" {
                version_status = "unknown".into();
                version_note = format!(
                    "Fastboot 模式无法读取当前系统版本，请确认手机当前系统为 {src_disp}"
                );
            } else {
                version_status = "unknown".into();
                version_note = format!("将提取 {src_disp} 的原厂 boot.img · 连接手机后自动核对版本");
            }
        } else {
            version_status = "unknown".into();
            version_note = format!(
                "本地独立镜像（{} · {}）· 请确认与当前手机系统版本一致且未被修补过",
                src.label, src.size_display
            );
        }
    } else {
        blockers.push("尚未选择原厂 boot.img 来源（可复用已选刷机包或自选 boot.img）".into());
    }

    if device.state == "disconnected" {
        blockers.push("未检测到已连接的手机".into());
    } else if device.state == "unauthorized" {
        blockers.push("手机尚未授权 USB 调试，请在屏幕点击允许".into());
    } else if device.state == "multiple" {
        blockers.push("检测到多台设备，请只连接目标手机".into());
    } else if device.state == "offline" {
        blockers.push("手机处于 offline 状态，请重新插拔数据线".into());
    } else if device.state == "edl" {
        blockers.push("手机处于 9008 (EDL) 模式，独立 Root 需处于 ADB 或 Fastboot 模式".into());
    } else if device.bootloader_unlocked != Some(true) {
        blockers.push("无法确认 Bootloader 已解锁".into());
    }

    let can_dry_run = source.is_some()
        && apk_ready
        && superkey_ready
        && version_status != "cross_major_mismatch";
    let ready_to_flash = blockers.is_empty();
    let command_preview = format!(
        "fastboot erase boot && fastboot flash boot boot_rooted_{}.img && fastboot reboot",
        opt.manager_id
    );

    RootOnlyPlan {
        source: source.cloned(),
        manager_id: opt.manager_id.clone(),
        manager_name,
        manager_version,
        apk_ready,
        superkey_ready,
        version_status,
        version_note,
        device_matched,
        device_note,
        command_preview,
        can_dry_run,
        ready_to_flash,
        blockers,
    }
}

/// 仅 Root 刷写前的纯门禁校验：与设备探测解耦，便于单测覆盖各版本状态组合。
fn check_root_only_gates(
    plan: &RootOnlyPlan,
    device: &DeviceStatus,
    dry_run: bool,
    confirm_version_mismatch: bool,
    confirm_unverified: bool,
) -> AppResult<()> {
    if !plan.apk_ready {
        return Err(AppError::Root(format!(
            "尚未就绪：请先在上方下载并校验 {} APK",
            plan.manager_name
        )));
    }
    if !plan.superkey_ready {
        return Err(AppError::Root(
            "尚未就绪：请先设置 8 位以上字母+数字 APatch SuperKey".into(),
        ));
    }
    if plan.version_status == "cross_major_mismatch" {
        return Err(AppError::Safety(plan.version_note.clone()));
    }

    if !dry_run {
        if matches!(
            device.state.as_str(),
            "disconnected" | "unauthorized" | "multiple" | "offline"
        ) {
            return Err(AppError::Device(format!(
                "当前设备状态不可刷入 boot：{}",
                device.state_label
            )));
        }
        validate_bootloader_unlocked(device.bootloader_unlocked)?;
        if !plan.device_matched {
            return Err(AppError::Safety(plan.device_note.clone()));
        }
        if plan.version_status == "minor_mismatch" && !confirm_version_mismatch {
            return Err(AppError::Safety(format!(
                "{}；如确认兼容请在弹窗中勾选确认后再继续",
                plan.version_note
            )));
        }
        if plan.version_status == "unknown" && !confirm_unverified {
            return Err(AppError::Safety(
                "当前模式或独立 boot.img 无法自动核验系统版本/机型，请在确认弹窗中勾选人工核验确认后再继续"
                    .into(),
            ));
        }
    }
    Ok(())
}

/// 执行「仅刷入 Root / 切换管理器」：只修补并刷入 `boot` 分区，绝不触碰系统分区、基带分区、底层引导链及个人数据。
#[allow(clippy::too_many_arguments)]
pub async fn execute_root_only<F>(
    bin_dir: &Path,
    cache_root: &Path,
    root_dir: &Path,
    opt: &RootOption,
    overrides: &HashMap<String, LiveReleaseOverride>,
    source: &RootBootSource,
    dry_run: bool,
    confirm_version_mismatch: bool,
    confirm_unverified: bool,
    mut on_progress: F,
) -> AppResult<()>
where
    F: FnMut(RootFlashProgress),
{
    // 硬编码分区安全门禁：仅允许写入 boot 分区，永不放开黑名单与底层链
    validate_partition_write("boot", &HashSet::new(), false)?;

    let device = detect_device(bin_dir, None).await;
    let plan = build_root_only_plan(opt, root_dir, overrides, Some(source), &device);
    check_root_only_gates(
        &plan,
        &device,
        dry_run,
        confirm_version_mismatch,
        confirm_unverified,
    )?;

    let mgr_name = plan.manager_name.clone();
    let mgr_id = plan.manager_id.clone();

    if dry_run {
        on_progress(RootFlashProgress {
            state: "running".into(),
            pct: 15,
            step: format!("演练校验 · 核验原厂 boot 来源（{}）", source.label),
            badge: "校验底包".into(),
            cmd: format!("inspect_boot_source {}", source.label),
            dry_run: true,
        });
        // 演练阶段也真实校验文件是否存在及基本格式
        let src_clone = source.clone();
        let cache_clone = cache_root.to_path_buf();
        tokio::task::spawn_blocking(move || extract_stock_boot(&src_clone, &cache_clone))
            .await
            .map_err(|e| AppError::Root(format!("校验底包线程异常：{e}")))??;

        tokio::time::sleep(Duration::from_millis(450)).await;
        on_progress(RootFlashProgress {
            state: "running".into(),
            pct: 48,
            step: format!("模拟本机无损修补 boot.img（{mgr_name}）…"),
            badge: format!("修补: {mgr_name}"),
            cmd: if mgr_id == "apatch" {
                "magiskboot unpack boot.img && kptools -p -i kernel.ori -S ****** -k kpimg -o kernel && magiskboot repack".into()
            } else {
                "magiskboot unpack boot.img && magiskboot cpio ramdisk.cpio patch && magiskboot repack".into()
            },
            dry_run: true,
        });
        tokio::time::sleep(Duration::from_millis(450)).await;

        on_progress(RootFlashProgress {
            state: "running".into(),
            pct: 80,
            step: "模拟进入 bootloader 并仅刷入 boot 分区（不触碰系统与数据）…".into(),
            badge: "模拟写入 boot".into(),
            cmd: plan.command_preview.clone(),
            dry_run: true,
        });
        tokio::time::sleep(Duration::from_millis(400)).await;

        on_progress(RootFlashProgress {
            state: "done".into(),
            pct: 100,
            step: format!("演练通过 · {mgr_name} 单刷 boot.img 计划与安全门禁全部校验通过"),
            badge: "演练通过".into(),
            cmd: plan.command_preview,
            dry_run: true,
        });
        return Ok(());
    }

    // ===== 真实执行：仅修补并写入 boot 分区 =====
    let adb = resolve_tool("adb", bin_dir)
        .map(|p| p.display().to_string())
        .ok_or_else(|| AppError::Tool("未找到 adb".into()))?;
    let fastboot = resolve_tool("fastboot", bin_dir)
        .map(|p| p.display().to_string())
        .ok_or_else(|| AppError::Tool("未找到 fastboot".into()))?;
    let serial = device.serial.clone();

    // 1. 仅提取原厂 boot.img（不解包 system/vendor）
    on_progress(RootFlashProgress {
        state: "running".into(),
        pct: 12,
        step: format!("正在读取原厂 boot.img（{}）…", source.label),
        badge: "提取 boot".into(),
        cmd: format!(
            "extract {} -> stock_boot.img",
            source.boot_entry.as_deref().unwrap_or(&source.label)
        ),
        dry_run: false,
    });
    let src_clone = source.clone();
    let cache_clone = cache_root.to_path_buf();
    let stock_boot = tokio::task::spawn_blocking(move || extract_stock_boot(&src_clone, &cache_clone))
        .await
        .map_err(|e| AppError::Root(format!("提取 boot.img 线程异常：{e}")))??;

    // 2. 本机无损修补 boot.img（含脏 boot 拦截校验）
    let patched_boot_path = cache_root
        .join("root_only")
        .join(format!("boot_rooted_{mgr_id}.img"));
    on_progress(RootFlashProgress {
        state: "running".into(),
        pct: 28,
        step: format!("正在本机无损修补 boot.img（{mgr_name}）…"),
        badge: format!("修补: {mgr_name}"),
        cmd: format!("patch stock_boot.img ({mgr_name}) -> boot_rooted_{mgr_id}.img"),
        dry_run: false,
    });
    let patched_boot = patch_boot_image(
        &stock_boot,
        &patched_boot_path,
        opt,
        root_dir,
        bin_dir,
        |step, cmd| {
            on_progress(RootFlashProgress {
                state: "running".into(),
                pct: 42,
                step,
                badge: format!("修补: {mgr_name}"),
                cmd,
                dry_run: false,
            });
        },
    )
    .await?;

    // 3. 进入 bootloader（无需进入 fastbootd）
    if device.state != "bootloader" {
        let rb_res = if device.state == "adb" {
            on_progress(RootFlashProgress {
                state: "running".into(),
                pct: 58,
                step: "正在重启手机进入 bootloader 模式…".into(),
                badge: "进入 bootloader".into(),
                cmd: "adb reboot bootloader".into(),
                dry_run: false,
            });
            run_cmd(&adb, &["-s", &serial, "reboot", "bootloader"], 30).await
        } else {
            on_progress(RootFlashProgress {
                state: "running".into(),
                pct: 58,
                step: "正在从 fastbootd 切换至 bootloader 模式…".into(),
                badge: "进入 bootloader".into(),
                cmd: "fastboot reboot bootloader".into(),
                dry_run: false,
            });
            run_cmd(&fastboot, &["-s", &serial, "reboot", "bootloader"], 30).await
        };
        if rb_res.exit_code != 0 {
            return Err(AppError::Flash(format!(
                "重启进入 bootloader 失败：{}",
                rb_res.combined()
            )));
        }
        wait_for_state(bin_dir, Some(&serial), "bootloader", 120).await?;
    }

    // 4. 清尾标并仅刷入 boot 分区
    on_progress(RootFlashProgress {
        state: "running".into(),
        pct: 74,
        step: "正在清理 boot 旧尾标残留…".into(),
        badge: "擦除旧 boot".into(),
        cmd: "fastboot erase boot".into(),
        dry_run: false,
    });
    let er = run_cmd(&fastboot, &["-s", &serial, "erase", "boot"], 60).await;
    if er.exit_code != 0 {
        return Err(AppError::Flash(format!(
            "擦除 boot 分区失败：{}",
            er.combined()
        )));
    }

    let patched_str = patched_boot.display().to_string();
    on_progress(RootFlashProgress {
        state: "running".into(),
        pct: 86,
        step: format!("正在写入 {mgr_name} 修补后的 boot.img（不触碰系统与个人数据）…"),
        badge: "写入 boot".into(),
        cmd: format!("fastboot flash boot boot_rooted_{mgr_id}.img"),
        dry_run: false,
    });
    let fl = run_cmd(&fastboot, &["-s", &serial, "flash", "boot", &patched_str], 180).await;
    if fl.exit_code != 0 {
        return Err(AppError::Flash(format!(
            "写入 boot 分区失败：{}",
            fl.combined()
        )));
    }

    // 5. 重启进入系统
    on_progress(RootFlashProgress {
        state: "running".into(),
        pct: 95,
        step: "boot 写入完成，正在重启手机…".into(),
        badge: "正在重启".into(),
        cmd: "fastboot reboot".into(),
        dry_run: false,
    });
    let rb = run_cmd(&fastboot, &["-s", &serial, "reboot"], 30).await;
    if rb.exit_code != 0 {
        return Err(AppError::Flash(format!(
            "fastboot reboot 失败：{}",
            rb.combined()
        )));
    }

    on_progress(RootFlashProgress {
        state: "done".into(),
        pct: 100,
        step: format!("{mgr_name} 单刷 boot.img 完成，设备已重启 · 开机后点击上方「推送 APK」安装管理器"),
        badge: "Root 完成".into(),
        cmd: plan.command_preview,
        dry_run: false,
    });
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_apk(path: &Path, entries: &[&str]) {
        let f = File::create(path).unwrap();
        let mut zw = zip::ZipWriter::new(f);
        let stored = zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Stored);
        for name in entries {
            zw.start_file(*name, stored).unwrap();
            zw.write_all(b"root-component-bytes").unwrap();
        }
        // 真实管理器 APK 均超过 7 MB，这里用 1 MiB 占位条目满足最小体积门禁
        let pad = vec![0xA5u8; (MIN_ROOT_APK_BYTES as usize) + 4096];
        zw.start_file("assets/__padding.bin", stored).unwrap();
        zw.write_all(&pad).unwrap();
        zw.finish().unwrap();
    }

    #[test]
    fn root_catalog_has_all_4_selected_managers() {
        assert_eq!(ROOT_MANAGERS.len(), 4);
        let ids: Vec<&str> = ROOT_MANAGERS.iter().map(|m| m.id).collect();
        assert_eq!(ids, vec!["magisk", "magisk_delta", "magisk_alpha", "apatch"]);
        for m in ROOT_MANAGERS {
            assert!(m.default_url.starts_with("https://github.com/"));
            assert!(m.default_url.ends_with(".apk"));
            assert!(find_manager(m.id).is_some());
            assert!(manager_apk_path(Path::new("/tmp/root-test"), m.id).is_some());
        }
    }

    #[test]
    fn superkey_validation_and_redaction() {
        assert!(validate_superkey("short1").is_err());
        assert!(validate_superkey("onlyletters").is_err());
        assert!(validate_superkey("12345678").is_err());
        assert!(validate_superkey("bad key 123").is_err());
        assert!(validate_superkey("Abc12345").is_ok());

        let opt = RootOption {
            enabled: true,
            manager_id: "apatch".into(),
            superkey: "SecretPass123".into(),
        };
        let dbg = format!("{opt:?}");
        assert!(!dbg.contains("SecretPass123"));
        let json = serde_json::to_string(&opt).unwrap();
        assert!(!json.contains("SecretPass123"));
    }

    #[test]
    fn verify_root_apk_accepts_modern_magisk_layout() {
        let dir = tempfile::tempdir().unwrap();
        let apk = dir.path().join("modern.apk");
        make_apk(
            &apk,
            &[
                "lib/arm64-v8a/libmagiskinit.so",
                "lib/arm64-v8a/libmagisk.so",
                "lib/arm64-v8a/libinit-ld.so",
            ],
        );
        assert!(verify_root_apk(&apk, "magisk").is_ok());

        let no_ld = dir.path().join("modern-no-init-ld.apk");
        make_apk(
            &no_ld,
            &[
                "lib/arm64-v8a/libmagiskinit.so",
                "lib/arm64-v8a/libmagisk.so",
            ],
        );
        let err = verify_root_apk(&no_ld, "magisk").unwrap_err().to_string();
        assert!(err.contains("libinit-ld.so"), "unexpected error: {err}");

        let no_init = dir.path().join("modern-no-init.apk");
        make_apk(
            &no_init,
            &[
                "lib/arm64-v8a/libmagisk.so",
                "lib/arm64-v8a/libinit-ld.so",
            ],
        );
        let err = verify_root_apk(&no_init, "magisk").unwrap_err().to_string();
        assert!(err.contains("libmagiskinit.so"), "unexpected error: {err}");
    }

    #[test]
    fn verify_root_apk_accepts_traditional_magisk_layout() {
        let dir = tempfile::tempdir().unwrap();
        let apk = dir.path().join("kitsune.apk");
        make_apk(
            &apk,
            &[
                "lib/arm64-v8a/libmagiskinit.so",
                "lib/arm64-v8a/libmagisk64.so",
                "lib/armeabi-v7a/libmagisk32.so",
                "assets/stub.apk",
            ],
        );
        assert!(verify_root_apk(&apk, "magisk").is_ok());

        let no_stub = dir.path().join("kitsune-no-stub.apk");
        make_apk(
            &no_stub,
            &[
                "lib/arm64-v8a/libmagiskinit.so",
                "lib/arm64-v8a/libmagisk64.so",
            ],
        );
        let err = verify_root_apk(&no_stub, "magisk").unwrap_err().to_string();
        assert!(err.contains("stub.apk"), "unexpected error: {err}");

        let no_core = dir.path().join("magisk-no-core.apk");
        make_apk(&no_core, &["lib/arm64-v8a/libmagiskinit.so"]);
        let err = verify_root_apk(&no_core, "magisk").unwrap_err().to_string();
        assert!(err.contains("核心二进制"), "unexpected error: {err}");
    }

    #[test]
    fn verify_root_apk_apatch_requires_kpimg() {
        let dir = tempfile::tempdir().unwrap();
        let apk = dir.path().join("apatch.apk");
        make_apk(&apk, &["assets/kpimg"]);
        assert!(verify_root_apk(&apk, "apatch").is_ok());

        let broken = dir.path().join("apatch-broken.apk");
        make_apk(&broken, &["assets/other.bin"]);
        let err = verify_root_apk(&broken, "apatch").unwrap_err().to_string();
        assert!(err.contains("assets/kpimg"), "unexpected error: {err}");
    }

    #[test]
    fn verify_root_apk_rejects_tiny_non_zip_and_unknown_kind() {
        let dir = tempfile::tempdir().unwrap();
        let tiny = dir.path().join("tiny.apk");
        fs::write(&tiny, b"not really an apk").unwrap();
        let err = verify_root_apk(&tiny, "magisk").unwrap_err().to_string();
        assert!(err.contains("体积异常"), "unexpected error: {err}");

        let not_zip = dir.path().join("not-zip.apk");
        fs::write(&not_zip, vec![b'x'; (MIN_ROOT_APK_BYTES as usize) + 64]).unwrap();
        let err = verify_root_apk(&not_zip, "magisk").unwrap_err().to_string();
        assert!(err.contains("ZIP"), "unexpected error: {err}");

        let valid = dir.path().join("valid.apk");
        make_apk(&valid, &["assets/kpimg"]);
        let err = verify_root_apk(&valid, "superuser").unwrap_err().to_string();
        assert!(err.contains("未知"), "unexpected error: {err}");

        let missing = dir.path().join("missing.apk");
        assert!(verify_root_apk(&missing, "apatch").is_err());
    }

    #[test]
    fn root_config_persists_without_superkey_and_sanitizes_manager() {
        let dir = tempfile::tempdir().unwrap();
        let opt = RootOption {
            enabled: true,
            manager_id: "apatch".into(),
            superkey: "SecretPass123".into(),
        };
        save_root_config(dir.path(), &opt).unwrap();
        let raw = fs::read_to_string(dir.path().join("root_config.json")).unwrap();
        assert!(!raw.contains("SecretPass123"));
        assert!(!raw.contains("superkey"));

        let loaded = load_root_config(dir.path());
        assert!(loaded.enabled);
        assert_eq!(loaded.manager_id, "apatch");
        assert!(loaded.superkey.is_empty());

        fs::write(
            dir.path().join("root_config.json"),
            r#"{"enabled":true,"manager_id":"unknown-manager"}"#,
        )
        .unwrap();
        let fallback = load_root_config(dir.path());
        assert_eq!(fallback.manager_id, "magisk");
        assert!(fallback.enabled);
        assert!(fallback.superkey.is_empty());

        fs::write(dir.path().join("root_config.json"), "{broken json").unwrap();
        let broken = load_root_config(dir.path());
        assert!(!broken.enabled);
        assert_eq!(broken.manager_id, "magisk");

        // 未配置目录返回默认值
        let empty_dir = tempfile::tempdir().unwrap();
        let default_cfg = load_root_config(empty_dir.path());
        assert!(!default_cfg.enabled);
        assert_eq!(default_cfg.manager_id, "magisk");
    }

    #[test]
    fn list_root_managers_only_marks_verified_apk_as_downloaded() {
        let dir = tempfile::tempdir().unwrap();
        let root_dir = dir.path().join("root");
        fs::create_dir_all(&root_dir).unwrap();
        let ov = HashMap::new();

        let fresh = list_root_managers(&root_dir, &ov);
        assert_eq!(fresh.len(), 4);
        assert!(fresh.iter().all(|m| !m.downloaded && m.local_path.is_none()));
        assert!(fresh.iter().all(|m| m.size_display == "未下载"));

        make_apk(&root_dir.join("Magisk-official.apk"), &["assets/kpimg"]);
        // 用 Magisk 文件名放 APatch 结构，仍应被校验拒绝
        let mixed = list_root_managers(&root_dir, &ov);
        let magisk = mixed.iter().find(|m| m.id == "magisk").unwrap();
        assert!(!magisk.downloaded);

        make_apk(
            &root_dir.join("Magisk-official.apk"),
            &[
                "lib/arm64-v8a/libmagiskinit.so",
                "lib/arm64-v8a/libmagisk.so",
                "lib/arm64-v8a/libinit-ld.so",
            ],
        );
        make_apk(
            &root_dir.join("APatch.apk"),
            &["assets/kpimg"],
        );
        // 伪造的超大损坏文件不应被当作已下载
        fs::write(
            root_dir.join("Magisk-Delta-Kitsune.apk"),
            vec![b'z'; (MIN_ROOT_APK_BYTES as usize) + 128],
        )
        .unwrap();
        let listed = list_root_managers(&root_dir, &ov);
        let magisk = listed.iter().find(|m| m.id == "magisk").unwrap();
        let apatch = listed.iter().find(|m| m.id == "apatch").unwrap();
        let delta = listed.iter().find(|m| m.id == "magisk_delta").unwrap();
        let alpha = listed.iter().find(|m| m.id == "magisk_alpha").unwrap();
        assert!(magisk.downloaded && magisk.file_size >= MIN_ROOT_APK_BYTES);
        assert!(apatch.downloaded && apatch.local_path.is_some());
        assert!(!delta.downloaded && delta.local_path.is_none());
        assert!(!alpha.downloaded);
    }

    #[test]
    fn delete_root_manager_removes_apk_and_partial() {
        let dir = tempfile::tempdir().unwrap();
        let dest = dir.path().join("APatch.apk");
        let part = dir.path().join("APatch.apk.part");
        fs::write(&dest, b"apk").unwrap();
        fs::write(&part, b"partial").unwrap();
        assert!(delete_root_manager("apatch", dir.path()).unwrap());
        assert!(!dest.exists());
        assert!(!part.exists());
        assert!(!delete_root_manager("apatch", dir.path()).unwrap());
        assert!(delete_root_manager("unknown", dir.path()).is_err());
    }

    #[tokio::test]
    async fn download_root_manager_local_http_verifies_and_cleans_partial() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let dir = tempfile::tempdir().unwrap();
        let src = dir.path().join("src.apk");
        make_apk(&src, &["assets/kpimg"]);
        let valid_body = Arc::new(fs::read(&src).unwrap());
        let corrupt_body = Arc::new(vec![b'x'; (MIN_ROOT_APK_BYTES as usize) + 2048]);

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let valid_for_server = Arc::clone(&valid_body);
        let corrupt_for_server = Arc::clone(&corrupt_body);
        let server = tokio::spawn(async move {
            for i in 0..3u8 {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let mut buf = [0u8; 2048];
                let _ = sock.read(&mut buf).await;
                let body = if i == 1 {
                    corrupt_for_server.as_slice()
                } else {
                    valid_for_server.as_slice()
                };
                let header = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/vnd.android.package-archive\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = sock.write_all(header.as_bytes()).await;
                let _ = sock.write_all(body).await;
                let _ = sock.shutdown().await;
            }
        });

        let root_dir = dir.path().join("root");
        let mut overrides = HashMap::new();
        overrides.insert(
            "apatch".to_string(),
            LiveReleaseOverride {
                version: "test".into(),
                url: format!("http://{addr}/APatch.apk"),
            },
        );

        // 1. 正常下载 → 校验通过 → 原子落盘且不残留 .part
        let mut states = Vec::new();
        let res = download_root_manager(
            "apatch",
            &root_dir,
            &overrides,
            Arc::new(AtomicBool::new(false)),
            |p| states.push(p.state),
        )
        .await
        .unwrap();
        let dest = root_dir.join("APatch.apk");
        let part = root_dir.join("APatch.apk.part");
        assert_eq!(res.as_deref(), Some(dest.as_path()));
        assert!(dest.is_file());
        assert!(!part.exists());
        assert!(states.iter().any(|s| s == "downloading"));
        assert!(states.iter().any(|s| s == "verifying"));
        assert_eq!(states.last().map(String::as_str), Some("done"));

        // 2. 损坏 APK → 报错、清理 .part，且不破坏此前已校验通过的旧文件
        let err = download_root_manager(
            "apatch",
            &root_dir,
            &overrides,
            Arc::new(AtomicBool::new(false)),
            |_| {},
        )
        .await;
        assert!(err.is_err());
        assert!(!part.exists());
        assert!(dest.is_file());
        assert!(verify_root_apk(&dest, "apatch").is_ok());

        // 3. 下载前已取消 → 清理 .part 并返回 Ok(None)
        let cancel = Arc::new(AtomicBool::new(true));
        let res = download_root_manager("apatch", &root_dir, &overrides, cancel, |_| {})
            .await
            .unwrap();
        assert!(res.is_none());
        assert!(!part.exists());

        let _ = server.await;
        assert!(download_root_manager(
            "unknown",
            &root_dir,
            &overrides,
            Arc::new(AtomicBool::new(false)),
            |_| {}
        )
        .await
        .is_err());
    }

    #[test]
    fn macho_magic_rejects_html_error_page() {
        let dir = tempfile::tempdir().unwrap();
        let fake = dir.path().join("kptools");
        fs::write(&fake, b"<html>proxy error</html>").unwrap();
        assert!(!is_macho_executable(&fake));

        // 64-bit little-endian Mach-O 魔数（cffaedfe）与 fat 二进制魔数（cafebabe）均应通过
        let ok64 = dir.path().join("macho64");
        fs::write(&ok64, [0xcf, 0xfa, 0xed, 0xfe, 0, 0, 0, 0]).unwrap();
        assert!(is_macho_executable(&ok64));
        let fat = dir.path().join("fat");
        fs::write(&fat, [0xca, 0xfe, 0xba, 0xbe, 0, 0, 0, 0]).unwrap();
        assert!(is_macho_executable(&fat));

        assert!(!is_macho_executable(&dir.path().join("missing")));
    }

    fn make_fake_boot_img(path: &Path) {
        let mut buf = vec![0u8; (MIN_BOOT_IMG_BYTES as usize) + 4096];
        buf[..8].copy_from_slice(ANDROID_BOOT_MAGIC);
        fs::write(path, &buf).unwrap();
    }

    fn sample_connected_device(display_id: &str, android_version: &str) -> DeviceStatus {
        let mut props = HashMap::new();
        props.insert("ro.product.device".into(), "meizu17Pro".into());
        DeviceStatus {
            state: "adb".into(),
            state_label: "ADB 已连接".into(),
            serial: "TEST17PRO".into(),
            device_code: "meizu17Pro".into(),
            display_id: display_id.into(),
            android_version: android_version.into(),
            bootloader_unlocked: Some(true),
            bootloader_label: "已解锁".into(),
            props,
            ..Default::default()
        }
    }

    #[test]
    fn inspect_boot_source_validates_raw_boot_img() {
        let dir = tempfile::tempdir().unwrap();
        let good = dir.path().join("boot.img");
        make_fake_boot_img(&good);
        let src = inspect_boot_source(&good).unwrap();
        assert_eq!(src.kind, "boot_img");
        assert_eq!(src.label, "boot.img");
        assert!(src.boot_size >= MIN_BOOT_IMG_BYTES);

        let bad_magic = dir.path().join("random.img");
        fs::write(&bad_magic, vec![0xAAu8; (MIN_BOOT_IMG_BYTES as usize) + 64]).unwrap();
        let err = inspect_boot_source(&bad_magic).unwrap_err().to_string();
        assert!(err.contains("ANDROID!"), "unexpected error: {err}");

        let tiny = dir.path().join("tiny.img");
        fs::write(&tiny, b"ANDROID!short").unwrap();
        let err = inspect_boot_source(&tiny).unwrap_err().to_string();
        assert!(err.contains("大小异常"), "unexpected error: {err}");
    }

    #[test]
    fn root_only_plan_enforces_version_and_manager_gates() {
        let dir = tempfile::tempdir().unwrap();
        let root_dir = dir.path().join("root");
        fs::create_dir_all(&root_dir).unwrap();
        make_apk(&root_dir.join("APatch.apk"), &["assets/kpimg"]);

        let pkg_src = RootBootSource {
            kind: "package".into(),
            path: "/tmp/update.zip".into(),
            label: "Flyme 10.5.0.0A".into(),
            display_id: Some("Flyme 10.5.0.0A".into()),
            android_version: Some("13".into()),
            device_codes: vec!["meizu17Pro".into()],
            boot_entry: Some("boot.img".into()),
            boot_size: 64 * 1024 * 1024,
            size_display: "64.00 MB".into(),
            auto_from_package: true,
        };
        let ov = HashMap::new();

        // 1. APatch 缺少 SuperKey -> 拦截
        let opt_no_key = RootOption {
            enabled: false,
            manager_id: "apatch".into(),
            superkey: String::new(),
        };
        let dev_same = sample_connected_device("Flyme 10.5.0.0A", "13");
        let plan_no_key = build_root_only_plan(&opt_no_key, &root_dir, &ov, Some(&pkg_src), &dev_same);
        assert!(!plan_no_key.superkey_ready);
        assert!(!plan_no_key.can_dry_run);
        assert!(!plan_no_key.ready_to_flash);
        assert_eq!(plan_no_key.version_status, "match");

        // 2. APatch 密钥合法 + 同版本 + 已解锁 -> 全部就绪（即使主开关 enabled=false 也允许单独 Root）
        let opt_ok = RootOption {
            enabled: false,
            manager_id: "apatch".into(),
            superkey: "Abc12345".into(),
        };
        let plan_ok = build_root_only_plan(&opt_ok, &root_dir, &ov, Some(&pkg_src), &dev_same);
        assert!(plan_ok.apk_ready && plan_ok.superkey_ready);
        assert!(plan_ok.can_dry_run && plan_ok.ready_to_flash);
        assert!(plan_ok.blockers.is_empty());

        // 3. 跨大版本不匹配（手机 Flyme 9 / Android 11 vs 底包 Flyme 10.5 / Android 13）-> 硬拦截
        let dev_cross = sample_connected_device("Flyme 9.0.0.3A", "11");
        let plan_cross = build_root_only_plan(&opt_ok, &root_dir, &ov, Some(&pkg_src), &dev_cross);
        assert_eq!(plan_cross.version_status, "cross_major_mismatch");
        assert!(!plan_cross.ready_to_flash);
        assert!(!plan_cross.can_dry_run);

        // 4. 同大版本小版本差异 -> minor_mismatch 提示但不硬阻止（由弹窗二次确认放行）
        let dev_minor = sample_connected_device("Flyme 10.5.1.0A", "13");
        let plan_minor = build_root_only_plan(&opt_ok, &root_dir, &ov, Some(&pkg_src), &dev_minor);
        assert_eq!(plan_minor.version_status, "minor_mismatch");
        assert!(plan_minor.ready_to_flash);
    }

    #[tokio::test]
    async fn execute_root_only_dry_run_succeeds_for_valid_boot_img() {
        let dir = tempfile::tempdir().unwrap();
        let bin_dir = dir.path().join("bin");
        let cache_dir = dir.path().join("cache");
        let root_dir = dir.path().join("root");
        fs::create_dir_all(&bin_dir).unwrap();
        fs::create_dir_all(&cache_dir).unwrap();
        fs::create_dir_all(&root_dir).unwrap();

        make_apk(
            &root_dir.join("Magisk-official.apk"),
            &[
                "lib/arm64-v8a/libmagiskinit.so",
                "lib/arm64-v8a/libmagisk.so",
                "lib/arm64-v8a/libinit-ld.so",
            ],
        );
        let boot_path = dir.path().join("stock_boot.img");
        make_fake_boot_img(&boot_path);
        let src = inspect_boot_source(&boot_path).unwrap();

        let opt = RootOption {
            enabled: false,
            manager_id: "magisk".into(),
            superkey: String::new(),
        };
        let mut events = Vec::new();
        execute_root_only(
            &bin_dir,
            &cache_dir,
            &root_dir,
            &opt,
            &HashMap::new(),
            &src,
            true,
            false,
            false,
            |p| events.push(p),
        )
        .await
        .unwrap();
        assert!(events.iter().any(|e| e.state == "running"));
        assert_eq!(events.last().map(|e| e.state.as_str()), Some("done"));
        assert_eq!(events.last().map(|e| e.pct), Some(100));
    }

    fn make_boot_zip(path: &Path, marker: u8) -> u64 {
        let f = File::create(path).unwrap();
        let mut zw = zip::ZipWriter::new(f);
        let stored = zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Stored);
        zw.start_file("boot.img", stored).unwrap();
        let mut buf = vec![0u8; (MIN_BOOT_IMG_BYTES as usize) + 4096];
        buf[..8].copy_from_slice(ANDROID_BOOT_MAGIC);
        buf[8] = marker;
        zw.write_all(&buf).unwrap();
        zw.finish().unwrap();
        buf.len() as u64
    }

    fn sample_package_source(path: &Path, label: &str, boot_size: u64) -> RootBootSource {
        RootBootSource {
            kind: "package".into(),
            path: path.display().to_string(),
            label: label.into(),
            display_id: Some(label.into()),
            android_version: Some("13".into()),
            device_codes: vec!["meizu17Pro".into()],
            boot_entry: Some("boot.img".into()),
            boot_size,
            size_display: "64.00 MB".into(),
            auto_from_package: false,
        }
    }

    #[test]
    fn unknown_version_requires_explicit_unverified_ack_and_minor_is_separate() {
        let dir = tempfile::tempdir().unwrap();
        let root_dir = dir.path().join("root");
        fs::create_dir_all(&root_dir).unwrap();
        make_apk(&root_dir.join("APatch.apk"), &["assets/kpimg"]);

        let opt = RootOption {
            enabled: false,
            manager_id: "apatch".into(),
            superkey: "Abc12345".into(),
        };
        let ov = HashMap::new();
        let dev_same = sample_connected_device("Flyme 10.5.0.0A", "13");

        // 本地独立 boot.img -> version_status=unknown
        let boot_src = RootBootSource {
            kind: "boot_img".into(),
            path: "/tmp/local-stock-boot.img".into(),
            label: "local-stock-boot.img".into(),
            display_id: None,
            android_version: None,
            device_codes: Vec::new(),
            boot_entry: None,
            boot_size: 64 * 1024 * 1024,
            size_display: "64.00 MB".into(),
            auto_from_package: false,
        };
        let plan_unknown =
            build_root_only_plan(&opt, &root_dir, &ov, Some(&boot_src), &dev_same);
        assert_eq!(plan_unknown.version_status, "unknown");
        assert!(plan_unknown.ready_to_flash);

        // 未传 confirm_unverified -> 必须拦截
        let err = check_root_only_gates(&plan_unknown, &dev_same, false, false, false)
            .unwrap_err()
            .to_string();
        assert!(err.contains("人工核验"), "unexpected error: {err}");

        // 只传 confirm_version_mismatch 不能放行 unknown（两项互不混淆）
        let err = check_root_only_gates(&plan_unknown, &dev_same, false, true, false)
            .unwrap_err()
            .to_string();
        assert!(err.contains("人工核验"), "unexpected error: {err}");

        // 单独传 confirm_unverified 放行 unknown
        assert!(check_root_only_gates(&plan_unknown, &dev_same, false, false, true).is_ok());

        // 演练（dry_run）不要求人工确认
        assert!(check_root_only_gates(&plan_unknown, &dev_same, true, false, false).is_ok());

        // minor_mismatch 仍要求 confirm_version_mismatch
        let pkg_src = sample_package_source(Path::new("/tmp/update.zip"), "Flyme 10.5.0.0A", 64 * 1024 * 1024);
        let dev_minor = sample_connected_device("Flyme 10.5.1.0A", "13");
        let plan_minor = build_root_only_plan(&opt, &root_dir, &ov, Some(&pkg_src), &dev_minor);
        assert_eq!(plan_minor.version_status, "minor_mismatch");
        assert!(plan_minor.ready_to_flash);

        let err = check_root_only_gates(&plan_minor, &dev_minor, false, false, true)
            .unwrap_err()
            .to_string();
        assert!(err.contains("小版本"), "unexpected error: {err}");
        assert!(check_root_only_gates(&plan_minor, &dev_minor, false, true, false).is_ok());

        // 跨大版本始终硬拦截，即使两项确认都为 true
        let dev_cross = sample_connected_device("Flyme 9.0.0.3A", "11");
        let plan_cross =
            build_root_only_plan(&opt, &root_dir, &ov, Some(&pkg_src), &dev_cross);
        assert_eq!(plan_cross.version_status, "cross_major_mismatch");
        assert!(check_root_only_gates(&plan_cross, &dev_cross, false, true, true).is_err());
    }

    #[test]
    fn extract_stock_boot_cache_key_avoids_collision_for_same_size_packages() {
        let dir = tempfile::tempdir().unwrap();
        let cache = dir.path().join("cache");
        fs::create_dir_all(&cache).unwrap();
        let zip_a = dir.path().join("a.zip");
        let zip_b = dir.path().join("b.zip");
        let boot_size = make_boot_zip(&zip_a, 0x11);
        assert_eq!(make_boot_zip(&zip_b, 0x22), boot_size);
        assert_eq!(
            fs::metadata(&zip_a).unwrap().len(),
            fs::metadata(&zip_b).unwrap().len()
        );

        // 两个底包 label 与 boot_size 完全相同（旧缓存键会互相命中），仅内容不同。
        let src_a = sample_package_source(&zip_a, "Flyme-SameLabel", boot_size);
        let src_b = sample_package_source(&zip_b, "Flyme-SameLabel", boot_size);

        let out_a = extract_stock_boot(&src_a, &cache).unwrap();
        let out_b = extract_stock_boot(&src_b, &cache).unwrap();
        assert_ne!(out_a, out_b, "不同内容底包不应命中同一缓存路径");
        assert_eq!(fs::read(&out_a).unwrap()[8], 0x11);
        assert_eq!(fs::read(&out_b).unwrap()[8], 0x22);

        // 相同来源再次提取仍能命中自己的缓存
        let out_a_again = extract_stock_boot(&src_a, &cache).unwrap();
        assert_eq!(out_a, out_a_again);
        assert_eq!(fs::read(&out_a_again).unwrap()[8], 0x11);
    }

    #[test]
    fn ramdisk_and_kernel_precheck_bitmask_rules() {
        assert!(validate_ramdisk_precheck(0, "hint").is_ok());
        assert!(validate_ramdisk_precheck(-1, "hint").is_err());
        let err = validate_ramdisk_precheck(1, "hint").unwrap_err().to_string();
        assert!(err.contains("Magisk"), "unexpected error: {err}");
        let err = validate_ramdisk_precheck(2, "hint").unwrap_err().to_string();
        assert!(err.contains("第三方"), "unexpected error: {err}");
        // 组合状态 3 仍按 Magisk 痕迹拦截，不会静默放行
        let err = validate_ramdisk_precheck(3, "hint").unwrap_err().to_string();
        assert!(err.contains("Magisk"), "unexpected error: {err}");

        assert!(validate_kernel_precheck(0, "patched=false", "hint").is_ok());
        let err = validate_kernel_precheck(1, "patched=false", "hint")
            .unwrap_err()
            .to_string();
        assert!(err.contains("退出码 1"), "unexpected error: {err}");
        let err = validate_kernel_precheck(0, "patched=true", "hint")
            .unwrap_err()
            .to_string();
        assert!(err.contains("APatch"), "unexpected error: {err}");
        assert!(validate_kernel_precheck(0, "", "hint").is_ok());

        // Magisk 修补后校验：bit0 置位即成功，状态 3 不再误判为失败
        assert!(validate_magisk_patch_result(1).is_ok());
        assert!(validate_magisk_patch_result(3).is_ok());
        assert!(validate_magisk_patch_result(0).is_err());
        assert!(validate_magisk_patch_result(2).is_err());
        assert!(validate_magisk_patch_result(-1).is_err());
    }

    #[test]
    fn parse_boot_os_major_extracts_android_version() {
        let f9 = "HEADER_VER      [2]\nOS_VERSION      [11.0.0]\nOS_PATCH_LEVEL  [2021-09]\n";
        assert_eq!(parse_boot_os_major(f9), Some(11));

        let f8 = "HEADER_VER      [2]\nOS_VERSION      [10.0.0]\n";
        assert_eq!(parse_boot_os_major(f8), Some(10));

        let f10 = "OS_VERSION      [13.0.0]\n";
        assert_eq!(parse_boot_os_major(f10), Some(13));

        let zero = "OS_VERSION      [0.0.0]\n";
        assert_eq!(parse_boot_os_major(zero), None);

        let missing = "HEADER_VER      [2]\nKERNEL_SZ       [39506432]\n";
        assert_eq!(parse_boot_os_major(missing), None);
    }

    #[test]
    fn sanitize_kpimg_removes_init_rc_only_when_exact_table_matches_once() {
        let mut blob = vec![0x55u8; 32];
        blob.extend_from_slice(&kp_rc_slot("/system/etc/init/hw/init.rc"));
        blob.extend_from_slice(&kp_rc_slot("/init.rc"));
        blob.extend_from_slice(&kp_rc_slot("/vendor/etc/init/hw/init.target.rc"));
        blob.extend_from_slice(&[0u8; 64]);
        blob.extend_from_slice(&[0xAAu8; 16]);
        let orig_len = blob.len();

        assert!(sanitize_kpimg_for_android11_plus(&mut blob));
        assert_eq!(blob.len(), orig_len);
        assert_eq!(&blob[32..96], &kp_rc_slot("/system/etc/init/hw/init.rc"));
        assert_eq!(
            &blob[96..160],
            &kp_rc_slot("/vendor/etc/init/hw/init.target.rc")
        );
        assert_eq!(&blob[160..288], &[0u8; 128]);
        assert_eq!(&blob[0..32], &[0x55u8; 32]);
        assert_eq!(&blob[288..], &[0xAAu8; 16]);

        // 幂等性：再次执行不会重复匹配或改动
        let snapshot = blob.clone();
        assert!(!sanitize_kpimg_for_android11_plus(&mut blob));
        assert_eq!(blob, snapshot);

        // 重复出现两次模板时拒绝盲改
        let mut dup = Vec::new();
        for _ in 0..2 {
            dup.extend_from_slice(&kp_rc_slot("/system/etc/init/hw/init.rc"));
            dup.extend_from_slice(&kp_rc_slot("/init.rc"));
            dup.extend_from_slice(&kp_rc_slot("/vendor/etc/init/hw/init.target.rc"));
            dup.extend_from_slice(&[0u8; 64]);
        }
        let dup_before = dup.clone();
        assert!(!sanitize_kpimg_for_android11_plus(&mut dup));
        assert_eq!(dup, dup_before);
    }
}
