//! GitHub Releases 自动检查与在线更新引擎（macOS `.app` 原子替换重启 + 独立二进制安全下载）。
//!
//! 特性：
//! - 自动拉取 GitHub 最新正式 Release，支持 Semver 版本比较与架构自动匹配（arm64 / x86_64 / universal）；
//! - 公开仓库零配置免认证访问；私有仓库自动尝试 `FLYME_SHIFT_GITHUB_TOKEN` / `GITHUB_TOKEN` 或本机已登录的 `gh auth token`（仅存内存，绝不落盘或打印日志）；
//! - 若 Release 包含 `SHA256SUMS.txt`，强制进行逐字节 SHA256 校验，并校验解压后 Mach-O 可执行头；
//! - `.app` 形态下通过独立子进程等待退出 -> 原子替换（失败自动回滚）-> `open` 自动重启；源码开发模式下安全落盘至更新目录供手动打开。

use crate::device::{human_size, resolve_tool};
use crate::error::{AppError, AppResult};
use chrono::Local;
use futures_util::StreamExt;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::{Duration, Instant};
use tokio::process::Command;

pub const DEFAULT_GITHUB_REPO: &str = "sivyrn/flyme-shift";
pub const CURRENT_VERSION: &str = env!("CARGO_PKG_VERSION");
const GITHUB_API_BASE: &str = "https://api.github.com";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdateStatus {
    /// "idle" | "checking" | "up_to_date" | "available" | "no_release" | "auth_required" | "error"
    pub state: String,
    pub repo: String,
    pub current_version: String,
    pub latest_version: Option<String>,
    pub has_update: bool,
    pub release_name: Option<String>,
    pub release_notes: Option<String>,
    pub published_at: Option<String>,
    pub html_url: Option<String>,
    pub asset_name: Option<String>,
    pub asset_size: Option<u64>,
    pub asset_size_display: Option<String>,
    pub asset_download_url: Option<String>,
    pub asset_api_url: Option<String>,
    pub sha256_url: Option<String>,
    pub sha256_api_url: Option<String>,
    /// "app_bundle" | "standalone"
    pub install_mode: String,
    pub install_target: String,
    pub can_self_replace: bool,
    pub auth_used: bool,
    pub checked_at: Option<String>,
    pub message: String,
}

impl UpdateStatus {
    pub fn initial() -> Self {
        let (mode, target, can_replace) = detect_install_target();
        Self {
            state: "idle".into(),
            repo: configured_repo(),
            current_version: CURRENT_VERSION.into(),
            latest_version: None,
            has_update: false,
            release_name: None,
            release_notes: None,
            published_at: None,
            html_url: Some(format!("https://github.com/{}/releases", configured_repo())),
            asset_name: None,
            asset_size: None,
            asset_size_display: None,
            asset_download_url: None,
            asset_api_url: None,
            sha256_url: None,
            sha256_api_url: None,
            install_mode: mode,
            install_target: target.display().to_string(),
            can_self_replace: can_replace,
            auth_used: false,
            checked_at: None,
            message: "尚未检查更新".into(),
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct AppUpdateProgress {
    /// "checking" | "downloading" | "verifying" | "extracting" | "installing" | "relaunching" | "downloaded" | "error"
    pub state: String,
    pub pct: u8,
    pub downloaded_bytes: u64,
    pub total_bytes: u64,
    pub speed_text: String,
    pub step: String,
    pub installed_path: Option<String>,
    pub relaunching: bool,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ApplyUpdateResult {
    pub version: String,
    pub installed_path: String,
    pub relaunching: bool,
    pub sha256_verified: bool,
    pub message: String,
}

#[derive(Debug, Clone, Deserialize)]
struct GitHubRelease {
    tag_name: String,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    body: Option<String>,
    #[serde(default)]
    html_url: Option<String>,
    #[serde(default)]
    published_at: Option<String>,
    #[serde(default)]
    assets: Vec<GitHubAsset>,
}

#[derive(Debug, Clone, Deserialize)]
struct GitHubAsset {
    name: String,
    #[serde(default)]
    size: u64,
    browser_download_url: String,
    #[serde(default)]
    url: String,
}

pub fn configured_repo() -> String {
    std::env::var("FLYME_SHIFT_UPDATE_REPO")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty() && s.contains('/'))
        .unwrap_or_else(|| DEFAULT_GITHUB_REPO.into())
}

/// 解析语义化版本号（如 `v0.2.1`、`0.2.1-beta.1`）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SemVer {
    pub major: u64,
    pub minor: u64,
    pub patch: u64,
    pub pre: Option<String>,
}

pub fn parse_semver(raw: &str) -> Option<SemVer> {
    let trimmed = raw.trim().trim_start_matches(['v', 'V']);
    if trimmed.is_empty() {
        return None;
    }
    let no_build = trimmed.split('+').next().unwrap_or(trimmed);
    let (core, pre) = match no_build.split_once('-') {
        Some((c, p)) => (c, Some(p.to_string())),
        None => (no_build, None),
    };
    let mut parts = core.split('.');
    let major = parts.next()?.parse::<u64>().ok()?;
    let minor = parts.next().unwrap_or("0").parse::<u64>().ok()?;
    let patch = parts.next().unwrap_or("0").parse::<u64>().ok()?;
    if parts.next().is_some() {
        return None;
    }
    Some(SemVer {
        major,
        minor,
        patch,
        pre,
    })
}

/// 判断 `latest` 是否严格高于 `current`。
pub fn is_newer_version(current: &str, latest: &str) -> bool {
    let (Some(cur), Some(lat)) = (parse_semver(current), parse_semver(latest)) else {
        return latest.trim().trim_start_matches(['v', 'V'])
            != current.trim().trim_start_matches(['v', 'V']);
    };
    match (lat.major, lat.minor, lat.patch).cmp(&(cur.major, cur.minor, cur.patch)) {
        std::cmp::Ordering::Greater => true,
        std::cmp::Ordering::Less => false,
        std::cmp::Ordering::Equal => match (&cur.pre, &lat.pre) {
            (Some(_), None) => true,
            (None, Some(_)) => false,
            (None, None) => false,
            (Some(c), Some(l)) => l > c,
        },
    }
}

/// 检测当前进程是否运行在 macOS `.app` Bundle 内部。
pub fn detect_install_target() -> (String, PathBuf, bool) {
    let exe = std::env::current_exe().unwrap_or_else(|_| PathBuf::from("flyme-shift"));
    detect_install_target_from_exe(&exe)
}

fn detect_install_target_from_exe(exe: &Path) -> (String, PathBuf, bool) {
    if let Some(macos_dir) = exe.parent() {
        if macos_dir.file_name().and_then(|s| s.to_str()) == Some("MacOS") {
            if let Some(contents_dir) = macos_dir.parent() {
                if contents_dir.file_name().and_then(|s| s.to_str()) == Some("Contents") {
                    if let Some(app_dir) = contents_dir.parent() {
                        if app_dir
                            .extension()
                            .and_then(|s| s.to_str())
                            .map(|e| e.eq_ignore_ascii_case("app"))
                            .unwrap_or(false)
                        {
                            let writable = app_dir
                                .parent()
                                .map(is_dir_writable)
                                .unwrap_or(false);
                            return ("app_bundle".into(), app_dir.to_path_buf(), writable);
                        }
                    }
                }
            }
        }
    }
    ("standalone".into(), exe.to_path_buf(), false)
}

fn is_dir_writable(dir: &Path) -> bool {
    if !dir.is_dir() {
        return false;
    }
    let probe = dir.join(format!(".flyme-shift-write-probe-{}", std::process::id()));
    match File::create(&probe) {
        Ok(_) => {
            let _ = fs::remove_file(&probe);
            true
        }
        Err(_) => false,
    }
}

fn is_macho_binary(path: &Path) -> bool {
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

/// 仅在内存中解析可选 GitHub Token（支持私有仓库自动更新；绝不打印、绝不落盘）。
async fn resolve_github_token() -> Option<String> {
    for key in ["FLYME_SHIFT_GITHUB_TOKEN", "GITHUB_TOKEN"] {
        if let Ok(val) = std::env::var(key) {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_string());
            }
        }
    }
    let gh = resolve_tool("gh", Path::new("")).or_else(|| {
        ["/opt/homebrew/bin/gh", "/usr/local/bin/gh"]
            .iter()
            .map(PathBuf::from)
            .find(|p| p.is_file())
    })?;
    let out = tokio::time::timeout(
        Duration::from_secs(5),
        Command::new(gh)
            .args(["auth", "token"])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .output(),
    )
    .await
    .ok()?
    .ok()?;
    if !out.status.success() {
        return None;
    }
    let token = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if token.is_empty() {
        None
    } else {
        Some(token)
    }
}

fn select_macos_asset<'a>(assets: &'a [GitHubAsset], arch: &str) -> Option<&'a GitHubAsset> {
    let zips: Vec<&GitHubAsset> = assets
        .iter()
        .filter(|a| {
            let lower = a.name.to_ascii_lowercase();
            lower.ends_with(".zip") && !lower.contains("dsym") && !lower.contains("source")
        })
        .collect();
    if zips.is_empty() {
        return None;
    }

    let arch_hints: &[&str] = match arch {
        "aarch64" => &["arm64", "aarch64", "apple-silicon"],
        "x86_64" => &["x86_64", "amd64", "x64", "intel"],
        _ => &[],
    };
    if let Some(a) = zips.iter().find(|a| {
        let lower = a.name.to_ascii_lowercase();
        arch_hints.iter().any(|h| lower.contains(h))
    }) {
        return Some(*a);
    }
    if let Some(a) = zips.iter().find(|a| {
        let lower = a.name.to_ascii_lowercase();
        lower.contains("universal") || lower.contains("macos") || lower.contains("darwin")
    }) {
        return Some(*a);
    }
    zips.first().copied()
}

fn find_sha256sums_asset(assets: &[GitHubAsset]) -> Option<&GitHubAsset> {
    assets.iter().find(|a| {
        let lower = a.name.to_ascii_lowercase();
        lower.contains("sha256") && lower.ends_with(".txt")
    })
}

pub fn parse_sha256sums_for(content: &str, filename: &str) -> Option<String> {
    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let mut parts = trimmed.split_whitespace();
        let Some(hash) = parts.next() else {
            continue;
        };
        let Some(name_raw) = parts.next() else {
            continue;
        };
        let name = name_raw.trim_start_matches('*').rsplit('/').next().unwrap_or(name_raw);
        if name == filename && hash.len() == 64 && hash.chars().all(|c| c.is_ascii_hexdigit()) {
            return Some(hash.to_ascii_lowercase());
        }
    }
    None
}

fn format_speed(bps: u64) -> String {
    if bps == 0 {
        return "—".into();
    }
    if bps >= 1024 * 1024 {
        format!("{:.1} MB/s", bps as f64 / (1024.0 * 1024.0))
    } else if bps >= 1024 {
        format!("{:.0} KB/s", bps as f64 / 1024.0)
    } else {
        format!("{bps} B/s")
    }
}

pub async fn check_latest_release() -> UpdateStatus {
    let repo = configured_repo();
    check_latest_release_with_base(GITHUB_API_BASE, &repo, CURRENT_VERSION, std::env::consts::ARCH)
        .await
}

async fn check_latest_release_with_base(
    api_base: &str,
    repo: &str,
    current_version: &str,
    arch: &str,
) -> UpdateStatus {
    let mut status = UpdateStatus::initial();
    status.repo = repo.into();
    status.current_version = current_version.into();
    status.html_url = Some(format!("https://github.com/{repo}/releases"));
    status.checked_at = Some(Local::now().format("%H:%M:%S").to_string());

    let client = match reqwest::Client::builder()
        .user_agent(format!("FlymeShift/{current_version}"))
        .timeout(Duration::from_secs(15))
        .build()
    {
        Ok(c) => c,
        Err(e) => {
            status.state = "error".into();
            status.message = format!("初始化 HTTP 客户端失败：{e}");
            return status;
        }
    };

    let url = format!("{}/repos/{repo}/releases/latest", api_base.trim_end_matches('/'));

    // 优先免认证访问（公开仓库直接成功）；若返回 401/403/404 则尝试私有仓库凭据
    let mut resp = match client
        .get(&url)
        .header(reqwest::header::ACCEPT, "application/vnd.github+json")
        .send()
        .await
    {
        Ok(r) => r,
        Err(e) => {
            status.state = "error".into();
            status.message = format!("无法连接 GitHub Releases：{e}");
            return status;
        }
    };

    let mut auth_used = false;
    if matches!(resp.status().as_u16(), 401 | 403 | 404) {
        if let Some(token) = resolve_github_token().await {
            if let Ok(auth_resp) = client
                .get(&url)
                .header(reqwest::header::ACCEPT, "application/vnd.github+json")
                .bearer_auth(&token)
                .send()
                .await
            {
                resp = auth_resp;
                auth_used = true;
            }
        }
    }
    status.auth_used = auth_used;

    let code = resp.status().as_u16();
    if code == 404 {
        if auth_used {
            status.state = "no_release".into();
            status.message = format!("仓库 {repo} 尚未发布正式 GitHub Release");
        } else {
            status.state = "auth_required".into();
            status.message = "未找到公开 Release（若仓库为私有，请登录 gh auth login 或设置 GITHUB_TOKEN，或先发布首个 Release）".into();
        }
        return status;
    }
    if !resp.status().is_success() {
        status.state = "error".into();
        status.message = format!("GitHub API 返回异常状态 HTTP {code}");
        return status;
    }

    let release: GitHubRelease = match resp.json().await {
        Ok(r) => r,
        Err(e) => {
            status.state = "error".into();
            status.message = format!("解析 GitHub Release 元数据失败：{e}");
            return status;
        }
    };

    let latest_clean = release.tag_name.trim().trim_start_matches(['v', 'V']).to_string();
    let has_update = is_newer_version(current_version, &release.tag_name);
    let asset = select_macos_asset(&release.assets, arch);
    let sums = find_sha256sums_asset(&release.assets);

    status.latest_version = Some(latest_clean.clone());
    status.has_update = has_update;
    status.release_name = release.name.filter(|s| !s.trim().is_empty()).or_else(|| Some(release.tag_name.clone()));
    status.release_notes = release.body.map(|b| b.trim().to_string()).filter(|b| !b.is_empty());
    status.published_at = release.published_at;
    if let Some(u) = release.html_url {
        status.html_url = Some(u);
    }
    if let Some(a) = asset {
        status.asset_name = Some(a.name.clone());
        status.asset_size = Some(a.size);
        status.asset_size_display = Some(human_size(a.size));
        status.asset_download_url = Some(a.browser_download_url.clone());
        if !a.url.is_empty() {
            status.asset_api_url = Some(a.url.clone());
        }
    }
    if let Some(s) = sums {
        status.sha256_url = Some(s.browser_download_url.clone());
        if !s.url.is_empty() {
            status.sha256_api_url = Some(s.url.clone());
        }
    }

    if has_update {
        status.state = "available".into();
        status.message = if status.asset_name.is_some() {
            format!("发现新版本 v{latest_clean}（当前 v{current_version}）")
        } else {
            format!("发现新版本 v{latest_clean}，但未找到适配 {arch} 的 macOS .zip 安装包")
        };
    } else {
        status.state = "up_to_date".into();
        status.message = format!("已是最新版本 v{current_version}（远端最新 v{latest_clean}）");
    }

    status
}

async fn download_text_asset(
    client: &reqwest::Client,
    browser_url: &str,
    api_url: Option<&str>,
    token: Option<&str>,
) -> AppResult<String> {
    let resp = if let (Some(tok), Some(api)) = (token, api_url) {
        client
            .get(api)
            .header(reqwest::header::ACCEPT, "application/octet-stream")
            .bearer_auth(tok)
            .send()
            .await
            .map_err(|e| AppError::Download(format!("下载校验文件失败：{e}")))?
    } else {
        client
            .get(browser_url)
            .send()
            .await
            .map_err(|e| AppError::Download(format!("下载校验文件失败：{e}")))?
    };
    if !resp.status().is_success() {
        return Err(AppError::Download(format!(
            "下载 SHA256SUMS.txt 返回 HTTP {}",
            resp.status().as_u16()
        )));
    }
    resp.text()
        .await
        .map_err(|e| AppError::Download(format!("读取 SHA256SUMS.txt 失败：{e}")))
}

fn find_app_bundle_in_dir(root: &Path) -> Option<PathBuf> {
    let entries = fs::read_dir(root).ok()?;
    for entry in entries.flatten() {
        let p = entry.path();
        if p.is_dir()
            && p.extension()
                .and_then(|s| s.to_str())
                .map(|e| e.eq_ignore_ascii_case("app"))
                .unwrap_or(false)
        {
            return Some(p);
        }
    }
    None
}

fn validate_extracted_app(app_path: &Path) -> AppResult<()> {
    let bin = app_path.join("Contents/MacOS/flyme-shift");
    if !bin.is_file() {
        return Err(AppError::Flash(format!(
            "更新包结构无效：缺少 {}",
            bin.display()
        )));
    }
    if !is_macho_binary(&bin) {
        return Err(AppError::Flash(
            "更新包内的可执行文件不是有效的 macOS Mach-O 二进制".into(),
        ));
    }
    Ok(())
}

/// 下载、校验并安装最新 GitHub Release。
///
/// - `.app` 形态下：自动安排后台原子替换脚本，待当前进程退出后替换 `.app` 并重新打开；
/// - 非 `.app` 形态下（如 `cargo run`）：解压至 `<data_dir>/updates/<version>/Flyme Shift.app` 供用户打开或手动拷贝。
pub async fn download_and_apply_update<F>(
    status: &UpdateStatus,
    data_dir: &Path,
    mut on_progress: F,
) -> AppResult<ApplyUpdateResult>
where
    F: FnMut(AppUpdateProgress),
{
    let latest_ver = status
        .latest_version
        .as_deref()
        .ok_or_else(|| AppError::Flash("请先检查更新以获取最新发行版信息".into()))?;
    let asset_name = status
        .asset_name
        .as_deref()
        .ok_or_else(|| AppError::Flash("最新 Release 未包含可用的 macOS .zip 安装包".into()))?;
    let browser_url = status
        .asset_download_url
        .as_deref()
        .ok_or_else(|| AppError::Flash("最新 Release 缺少下载地址".into()))?;

    let token = if status.auth_used {
        resolve_github_token().await
    } else {
        None
    };

    let updates_dir = data_dir.join("updates");
    fs::create_dir_all(&updates_dir)?;
    let part_path = updates_dir.join(format!("{asset_name}.part"));
    let zip_path = updates_dir.join(asset_name);
    let _ = fs::remove_file(&part_path);

    let client = reqwest::Client::builder()
        .user_agent(format!("FlymeShift/{CURRENT_VERSION}"))
        .connect_timeout(Duration::from_secs(15))
        .build()
        .map_err(|e| AppError::Download(format!("创建下载客户端失败：{e}")))?;

    on_progress(AppUpdateProgress {
        state: "downloading".into(),
        pct: 1,
        downloaded_bytes: 0,
        total_bytes: status.asset_size.unwrap_or(0),
        speed_text: "连接中…".into(),
        step: format!("正在从 GitHub 下载 {asset_name}…"),
        installed_path: None,
        relaunching: false,
        error: None,
    });

    let resp = if let (Some(tok), Some(api)) = (token.as_deref(), status.asset_api_url.as_deref()) {
        client
            .get(api)
            .header(reqwest::header::ACCEPT, "application/octet-stream")
            .bearer_auth(tok)
            .send()
            .await
            .map_err(|e| AppError::Download(format!("请求更新包失败：{e}")))?
    } else {
        client
            .get(browser_url)
            .send()
            .await
            .map_err(|e| AppError::Download(format!("请求更新包失败：{e}")))?
    };

    if !resp.status().is_success() {
        return Err(AppError::Download(format!(
            "下载更新包失败：HTTP {}",
            resp.status().as_u16()
        )));
    }

    let total_bytes = resp
        .content_length()
        .or(status.asset_size)
        .unwrap_or(0);
    let mut file = File::create(&part_path)?;
    let mut hasher = Sha256::new();
    let mut stream = resp.bytes_stream();
    let mut downloaded: u64 = 0;
    let started = Instant::now();
    let mut last_emit = Instant::now() - Duration::from_secs(1);

    while let Some(chunk) = stream.next().await {
        let bytes = chunk.map_err(|e| {
            let _ = fs::remove_file(&part_path);
            AppError::Download(format!("下载中断：{e}"))
        })?;
        file.write_all(&bytes)?;
        hasher.update(&bytes);
        downloaded += bytes.len() as u64;

        if last_emit.elapsed() >= Duration::from_millis(160) {
            last_emit = Instant::now();
            let elapsed = started.elapsed().as_secs_f64().max(0.05);
            let bps = (downloaded as f64 / elapsed) as u64;
            let pct = if total_bytes > 0 {
                ((downloaded as f64 / total_bytes as f64) * 75.0).clamp(2.0, 75.0) as u8
            } else {
                35
            };
            on_progress(AppUpdateProgress {
                state: "downloading".into(),
                pct,
                downloaded_bytes: downloaded,
                total_bytes,
                speed_text: format_speed(bps),
                step: format!(
                    "正在下载 {asset_name}（{} / {}）",
                    human_size(downloaded),
                    if total_bytes > 0 {
                        human_size(total_bytes)
                    } else {
                        "未知".into()
                    }
                ),
                installed_path: None,
                relaunching: false,
                error: None,
            });
        }
    }
    file.flush()?;
    drop(file);
    fs::rename(&part_path, &zip_path)?;
    let computed_sha256 = hex::encode(hasher.finalize());

    // 校验 SHA256SUMS.txt（若 Release 附带）
    let mut sha256_verified = false;
    on_progress(AppUpdateProgress {
        state: "verifying".into(),
        pct: 80,
        downloaded_bytes: downloaded,
        total_bytes: total_bytes.max(downloaded),
        speed_text: "校验中".into(),
        step: "正在校验更新包完整性与 SHA256…".into(),
        installed_path: None,
        relaunching: false,
        error: None,
    });

    if let Some(sums_url) = status.sha256_url.as_deref() {
        let sums_txt = download_text_asset(
            &client,
            sums_url,
            status.sha256_api_url.as_deref(),
            token.as_deref(),
        )
        .await?;
        if let Some(expected) = parse_sha256sums_for(&sums_txt, asset_name) {
            if !expected.eq_ignore_ascii_case(&computed_sha256) {
                let _ = fs::remove_file(&zip_path);
                return Err(AppError::Flash(format!(
                    "更新包 SHA256 校验失败：期望 {expected}，实际 {computed_sha256}"
                )));
            }
            sha256_verified = true;
        }
    }

    // 验证 ZIP 头完整
    {
        let f = File::open(&zip_path)?;
        let archive = zip::ZipArchive::new(f)
            .map_err(|e| AppError::Flash(format!("更新包不是有效的 ZIP 文件：{e}")))?;
        if archive.is_empty() {
            return Err(AppError::Flash("更新包 ZIP 为空".into()));
        }
    }

    // 解压到隔离 staging 目录（使用 macOS 原生 ditto 保留权限与符号链接）
    on_progress(AppUpdateProgress {
        state: "extracting".into(),
        pct: 88,
        downloaded_bytes: downloaded,
        total_bytes: total_bytes.max(downloaded),
        speed_text: "解压中".into(),
        step: "正在解压新版 Flyme Shift.app…".into(),
        installed_path: None,
        relaunching: false,
        error: None,
    });

    let stamp = Local::now().format("%Y%m%d_%H%M%S");
    let staging_dir = updates_dir.join(format!("staging-{latest_ver}-{stamp}"));
    fs::create_dir_all(&staging_dir)?;

    let ditto_out = Command::new("/usr/bin/ditto")
        .args(["-x", "-k"])
        .arg(&zip_path)
        .arg(&staging_dir)
        .stdin(Stdio::null())
        .output()
        .await
        .map_err(|e| AppError::Flash(format!("调用 ditto 解压失败：{e}")))?;
    if !ditto_out.status.success() {
        let _ = fs::remove_dir_all(&staging_dir);
        let stderr = String::from_utf8_lossy(&ditto_out.stderr);
        return Err(AppError::Flash(format!("解压更新包失败：{stderr}")));
    }

    let staged_app = find_app_bundle_in_dir(&staging_dir).ok_or_else(|| {
        let _ = fs::remove_dir_all(&staging_dir);
        AppError::Flash("更新包中未找到 .app 应用包".into())
    })?;
    if let Err(e) = validate_extracted_app(&staged_app) {
        let _ = fs::remove_dir_all(&staging_dir);
        return Err(e);
    }

    // 尝试清除隔离属性（失败不影响后续安装）
    let _ = Command::new("/usr/bin/xattr")
        .args(["-dr", "com.apple.quarantine"])
        .arg(&staged_app)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .await;

    let (install_mode, install_target, can_replace) = detect_install_target();
    if install_mode == "app_bundle" && can_replace {
        on_progress(AppUpdateProgress {
            state: "installing".into(),
            pct: 96,
            downloaded_bytes: downloaded,
            total_bytes: total_bytes.max(downloaded),
            speed_text: "安装中".into(),
            step: "正在安排原子替换并准备重启应用…".into(),
            installed_path: Some(install_target.display().to_string()),
            relaunching: true,
            error: None,
        });

        let backup_app = install_target.with_extension("app.updating.bak");
        let helper_script = r#"PID="$1"; SRC="$2"; DST="$3"; BAK="$4"; STAGING="$5"
i=0
while kill -0 "$PID" 2>/dev/null && [ "$i" -lt 100 ]; do
  sleep 0.1
  i=$((i + 1))
done
rm -rf "$BAK"
if [ -e "$DST" ]; then
  mv "$DST" "$BAK" || exit 1
fi
if mv "$SRC" "$DST"; then
  rm -rf "$BAK" "$STAGING"
  open -n "$DST" >/dev/null 2>&1 || open "$DST" >/dev/null 2>&1 || true
else
  if [ -e "$BAK" ]; then mv "$BAK" "$DST"; fi
  exit 1
fi
"#;
        std::process::Command::new("/bin/sh")
            .arg("-c")
            .arg(helper_script)
            .arg("flyme-shift-updater")
            .arg(std::process::id().to_string())
            .arg(&staged_app)
            .arg(&install_target)
            .arg(&backup_app)
            .arg(&staging_dir)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| AppError::Flash(format!("启动更新替换脚本失败：{e}")))?;

        let _ = fs::remove_file(&zip_path);

        on_progress(AppUpdateProgress {
            state: "relaunching".into(),
            pct: 100,
            downloaded_bytes: downloaded,
            total_bytes: total_bytes.max(downloaded),
            speed_text: "完成".into(),
            step: format!("已就绪，正在重启至 Flyme Shift v{latest_ver}…"),
            installed_path: Some(install_target.display().to_string()),
            relaunching: true,
            error: None,
        });

        return Ok(ApplyUpdateResult {
            version: latest_ver.into(),
            installed_path: install_target.display().to_string(),
            relaunching: true,
            sha256_verified,
            message: format!("正在替换并重启至 v{latest_ver}"),
        });
    }

    // 非 .app 形态或安装目录只读：将新版 .app 整理到 updates/vX.Y.Z/Flyme Shift.app 供打开或拷贝
    let release_dir = updates_dir.join(format!("v{latest_ver}"));
    if release_dir.exists() {
        let _ = fs::remove_dir_all(&release_dir);
    }
    fs::create_dir_all(&release_dir)?;
    let app_name = staged_app
        .file_name()
        .unwrap_or_else(|| std::ffi::OsStr::new("Flyme Shift.app"));
    let final_app = release_dir.join(app_name);
    fs::rename(&staged_app, &final_app)?;
    let _ = fs::remove_dir_all(&staging_dir);
    let _ = fs::remove_file(&zip_path);

    let msg = if install_mode == "app_bundle" {
        format!(
            "新版 v{latest_ver} 已解压至 {}（原应用目录无写入权限，请手动拖入替换）",
            final_app.display()
        )
    } else {
        format!(
            "新版 v{latest_ver} 已下载并解压至 {}（当前为源码/CLI 运行模式，未覆盖开发二进制）",
            final_app.display()
        )
    };

    on_progress(AppUpdateProgress {
        state: "downloaded".into(),
        pct: 100,
        downloaded_bytes: downloaded,
        total_bytes: total_bytes.max(downloaded),
        speed_text: "完成".into(),
        step: msg.clone(),
        installed_path: Some(final_app.display().to_string()),
        relaunching: false,
        error: None,
    });

    Ok(ApplyUpdateResult {
        version: latest_ver.into(),
        installed_path: final_app.display().to_string(),
        relaunching: false,
        sha256_verified,
        message: msg,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::routing::get;
    use axum::Router;

    #[test]
    fn semver_comparison_handles_v_prefix_and_prerelease() {
        assert!(is_newer_version("0.1.0", "v0.2.0"));
        assert!(is_newer_version("0.1.0", "0.1.1"));
        assert!(is_newer_version("0.1.0-beta.1", "v0.1.0"));
        assert!(!is_newer_version("0.2.0", "v0.2.0"));
        assert!(!is_newer_version("0.2.0", "v0.1.9"));
        assert!(!is_newer_version("0.2.0", "v0.2.0-rc.1"));
    }

    #[test]
    fn asset_selector_prefers_matching_arch_then_universal() {
        let assets = vec![
            GitHubAsset {
                name: "SHA256SUMS.txt".into(),
                size: 128,
                browser_download_url: "https://example/SHA256SUMS.txt".into(),
                url: String::new(),
            },
            GitHubAsset {
                name: "Flyme-Shift-v0.2.0-macos-x86_64.zip".into(),
                size: 1000,
                browser_download_url: "https://example/x86.zip".into(),
                url: String::new(),
            },
            GitHubAsset {
                name: "Flyme-Shift-v0.2.0-macos-arm64.zip".into(),
                size: 1000,
                browser_download_url: "https://example/arm64.zip".into(),
                url: String::new(),
            },
        ];
        assert_eq!(
            select_macos_asset(&assets, "aarch64").map(|a| a.name.as_str()),
            Some("Flyme-Shift-v0.2.0-macos-arm64.zip")
        );
        assert_eq!(
            select_macos_asset(&assets, "x86_64").map(|a| a.name.as_str()),
            Some("Flyme-Shift-v0.2.0-macos-x86_64.zip")
        );
        assert_eq!(
            find_sha256sums_asset(&assets).map(|a| a.name.as_str()),
            Some("SHA256SUMS.txt")
        );
    }

    #[test]
    fn sha256sums_parser_extracts_matching_file_hash() {
        let hash = "a".repeat(64);
        let text = format!(
            "{hash}  Flyme-Shift-v0.2.0-macos-arm64.zip\n{} *other.zip\n",
            "b".repeat(64)
        );
        assert_eq!(
            parse_sha256sums_for(&text, "Flyme-Shift-v0.2.0-macos-arm64.zip").as_deref(),
            Some(hash.as_str())
        );
        assert_eq!(parse_sha256sums_for(&text, "missing.zip"), None);
    }

    #[test]
    fn install_target_detects_app_bundle_and_standalone() {
        let tmp = tempfile::tempdir().unwrap();
        let exe = tmp
            .path()
            .join("Flyme Shift.app/Contents/MacOS/flyme-shift");
        fs::create_dir_all(exe.parent().unwrap()).unwrap();
        let (mode, target, writable) = detect_install_target_from_exe(&exe);
        assert_eq!(mode, "app_bundle");
        assert_eq!(target, tmp.path().join("Flyme Shift.app"));
        assert!(writable);

        let standalone = tmp.path().join("target/release/flyme-shift");
        let (mode2, target2, writable2) = detect_install_target_from_exe(&standalone);
        assert_eq!(mode2, "standalone");
        assert_eq!(target2, standalone);
        assert!(!writable2);
    }

    #[tokio::test]
    async fn check_and_download_update_verifies_sha256_and_macho_from_local_mock() {
        // 构造一个包含合法 Mach-O 头二进制的最小 Flyme Shift.app.zip
        let zip_buf = {
            let cur = std::io::Cursor::new(Vec::<u8>::new());
            let mut zw = zip::ZipWriter::new(cur);
            let opts = zip::write::SimpleFileOptions::default()
                .compression_method(zip::CompressionMethod::Stored)
                .unix_permissions(0o755);
            zw.start_file("Flyme Shift.app/Contents/MacOS/flyme-shift", opts)
                .unwrap();
            // 64-bit little-endian Mach-O magic (0xfeedfacf -> cf fa ed fe)
            zw.write_all(&[0xcf, 0xfa, 0xed, 0xfe, 0, 0, 0, 0]).unwrap();
            zw.finish().unwrap().into_inner()
        };
        let zip_sha = hex::encode(Sha256::digest(&zip_buf));
        let asset_name = "Flyme-Shift-v9.9.9-macos-arm64.zip";
        let sums_body = format!("{zip_sha}  {asset_name}\n");

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let base = format!("http://{addr}");

        let release_json = serde_json::json!({
            "tag_name": "v9.9.9",
            "name": "Flyme Shift v9.9.9",
            "body": "测试自动更新日志",
            "html_url": format!("{base}/releases/v9.9.9"),
            "published_at": "2026-12-30T05:00:00Z",
            "assets": [
                {
                    "name": asset_name,
                    "size": zip_buf.len(),
                    "browser_download_url": format!("{base}/dl/{asset_name}"),
                    "url": ""
                },
                {
                    "name": "SHA256SUMS.txt",
                    "size": sums_body.len(),
                    "browser_download_url": format!("{base}/dl/SHA256SUMS.txt"),
                    "url": ""
                }
            ]
        });

        let zip_bytes = zip_buf.clone();
        let app = Router::new()
            .route(
                "/repos/sivyrn/flyme-shift/releases/latest",
                get(move || {
                    let body = release_json.clone();
                    async move { axum::Json(body) }
                }),
            )
            .route(
                "/dl/Flyme-Shift-v9.9.9-macos-arm64.zip",
                get(move || {
                    let b = zip_bytes.clone();
                    async move { b }
                }),
            )
            .route(
                "/dl/SHA256SUMS.txt",
                get(move || {
                    let s = sums_body.clone();
                    async move { s }
                }),
            );

        let srv = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let status = check_latest_release_with_base(&base, "sivyrn/flyme-shift", "0.1.0", "aarch64").await;
        assert_eq!(status.state, "available");
        assert!(status.has_update);
        assert_eq!(status.latest_version.as_deref(), Some("9.9.9"));
        assert_eq!(status.asset_name.as_deref(), Some(asset_name));

        let tmp = tempfile::tempdir().unwrap();
        let res = download_and_apply_update(&status, tmp.path(), |_| {})
            .await
            .unwrap();
        assert!(res.sha256_verified);
        assert!(!res.relaunching);
        assert!(Path::new(&res.installed_path)
            .join("Contents/MacOS/flyme-shift")
            .is_file());

        srv.abort();
    }
}
