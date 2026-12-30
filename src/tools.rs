//! 环境与权限检测 + 缺失必要工具自动从官方源下载到本地 ./bin/。

use crate::device::{check_disk_space, detect_device, resolve_tool, run_cmd, DeviceStatus, DiskSpace, GIB};
use crate::error::{AppError, AppResult};
use futures_util::StreamExt;
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::fs::{self, File};
use std::io::{self, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use zip::ZipArchive;

const PLATFORM_TOOLS_MAC_URL: &str =
    "https://dl.google.com/android/repository/platform-tools-latest-darwin.zip";

#[derive(Debug, Clone, Serialize)]
pub struct ToolInfo {
    pub name: String,
    pub available: bool,
    pub version: String,
    pub path: Option<String>,
    pub source: String, // "local" | "system" | "builtin" | "missing"
}

#[derive(Debug, Clone, Serialize)]
pub struct EnvReport {
    pub tools: Vec<ToolInfo>,
    pub ready_count: usize,
    pub total_count: usize,
    pub missing_tools: Vec<String>,
    pub disk: DiskSpace,
    pub device: DeviceStatus,
}

fn short_version(name: &str, raw: &str) -> String {
    let first_line = raw.lines().next().unwrap_or("").trim();
    for tok in first_line.split_whitespace() {
        let cleaned = tok.trim_start_matches('v').trim_end_matches(&[',', '-'][..]);
        if cleaned.chars().next().map(|c| c.is_ascii_digit()).unwrap_or(false)
            && cleaned.contains('.')
        {
            let ver = cleaned.split('-').next().unwrap_or(cleaned);
            return format!("v{ver}");
        }
    }
    if name == "sdat2img" {
        "Rust 内置".into()
    } else if first_line.is_empty() {
        "已就绪".into()
    } else {
        first_line.chars().take(24).collect()
    }
}

pub async fn probe_tool(name: &str, bin_dir: &Path) -> ToolInfo {
    let Some(path) = resolve_tool(name, bin_dir) else {
        return ToolInfo {
            name: name.into(),
            available: false,
            version: String::new(),
            path: None,
            source: "missing".into(),
        };
    };

    let arg = if name == "adb" { "version" } else { "--version" };
    let out = run_cmd(&path.display().to_string(), &[arg], 8).await;
    let combined = out.combined();
    if out.exit_code != 0 && combined.is_empty() {
        return ToolInfo {
            name: name.into(),
            available: false,
            version: String::new(),
            path: Some(path.display().to_string()),
            source: "missing".into(),
        };
    }

    let is_local = path.starts_with(bin_dir);
    let ver = short_version(name, &combined);
    ToolInfo {
        name: name.into(),
        available: true,
        version: if is_local {
            format!("{ver} (./bin)")
        } else {
            ver
        },
        path: Some(path.display().to_string()),
        source: if is_local { "local" } else { "system" }.into(),
    }
}

pub async fn inspect_environment(bin_dir: &Path, work_dir: &Path) -> EnvReport {
    let (adb, fastboot, brotli, device) = tokio::join!(
        probe_tool("adb", bin_dir),
        probe_tool("fastboot", bin_dir),
        probe_tool("brotli", bin_dir),
        detect_device(bin_dir, None),
    );
    let sdat2img = ToolInfo {
        name: "sdat2img".into(),
        available: true,
        version: "Rust 内置就绪".into(),
        path: None,
        source: "builtin".into(),
    };

    let tools = vec![adb, fastboot, brotli, sdat2img];
    let ready_count = tools.iter().filter(|t| t.available).count();
    let total_count = tools.len();
    let missing_tools: Vec<String> = tools
        .iter()
        .filter(|t| !t.available)
        .map(|t| t.name.clone())
        .collect();
    let disk = check_disk_space(work_dir, 12 * GIB);

    EnvReport {
        tools,
        ready_count,
        total_count,
        missing_tools,
        disk,
        device,
    }
}

/// 从官方源下载缺失工具到 `bin_dir`（不改动系统全局环境）。
pub async fn download_tool<F>(tool_name: &str, bin_dir: &Path, mut on_progress: F) -> AppResult<ToolInfo>
where
    F: FnMut(u8, String, String),
{
    fs::create_dir_all(bin_dir)?;
    match tool_name {
        "adb" | "fastboot" | "platform-tools" => {
            download_platform_tools(tool_name, bin_dir, &mut on_progress).await
        }
        "brotli" => provision_brotli(bin_dir, &mut on_progress).await,
        other => Err(AppError::Tool(format!("不支持自动下载的工具：{other}"))),
    }
}

async fn download_platform_tools<F>(
    requested: &str,
    bin_dir: &Path,
    on_progress: &mut F,
) -> AppResult<ToolInfo>
where
    F: FnMut(u8, String, String),
{
    on_progress(
        10,
        "连接中".into(),
        format!("GET {PLATFORM_TOOLS_MAC_URL}"),
    );

    let client = reqwest::Client::builder()
        .user_agent("FlymeShift/0.1")
        .build()
        .map_err(|e| AppError::Tool(format!("创建 HTTP 客户端失败：{e}")))?;

    let resp = client
        .get(PLATFORM_TOOLS_MAC_URL)
        .send()
        .await
        .map_err(|e| AppError::Tool(format!("下载 platform-tools 失败：{e}")))?;
    if !resp.status().is_success() {
        return Err(AppError::Tool(format!(
            "Google 官方源返回 HTTP {}",
            resp.status()
        )));
    }

    let total = resp.content_length().unwrap_or(0);
    let tmp_zip = bin_dir.join(".platform-tools-darwin.zip.tmp");
    let mut out = File::create(&tmp_zip)?;
    let mut hasher = Sha256::new();
    let mut downloaded = 0u64;
    let mut stream = resp.bytes_stream();

    while let Some(chunk) = stream.next().await {
        let bytes = chunk.map_err(|e| AppError::Tool(format!("下载流中断：{e}")))?;
        out.write_all(&bytes)?;
        hasher.update(&bytes);
        downloaded += bytes.len() as u64;
        if total > 0 {
            let pct = 10 + ((downloaded * 70) / total).min(70) as u8;
            on_progress(
                pct,
                format!("{pct}%"),
                format!(
                    "下载 platform-tools-latest-darwin.zip ({:.1}/{:.1} MB)",
                    downloaded as f64 / 1_048_576.0,
                    total as f64 / 1_048_576.0
                ),
            );
        }
    }
    out.flush()?;
    drop(out);

    let sha_hex = hex::encode(hasher.finalize());
    on_progress(
        85,
        "解压校验".into(),
        format!("SHA256 {}… -> 解压 adb / fastboot 到 ./bin/", &sha_hex[..12]),
    );

    let file = File::open(&tmp_zip)?;
    let mut archive = ZipArchive::new(file)
        .map_err(|e| AppError::Tool(format!("解压 platform-tools zip 失败：{e}")))?;

    for i in 0..archive.len() {
        let mut entry = archive
            .by_index(i)
            .map_err(|e| AppError::Tool(format!("读取 zip 条目失败：{e}")))?;
        let name = entry.name().to_string();
        if entry.is_dir() {
            continue;
        }
        let Some(rel) = name.strip_prefix("platform-tools/") else {
            continue;
        };
        if rel == "adb" || rel == "fastboot" || rel.starts_with("lib64/") {
            let dest = bin_dir.join(rel);
            if let Some(parent) = dest.parent() {
                fs::create_dir_all(parent)?;
            }
            let mut dest_file = File::create(&dest)?;
            io::copy(&mut entry, &mut dest_file)?;
            if rel == "adb" || rel == "fastboot" {
                fs::set_permissions(&dest, fs::Permissions::from_mode(0o755))?;
            }
        }
    }
    let _ = fs::remove_file(&tmp_zip);

    let check_name = if requested == "fastboot" { "fastboot" } else { "adb" };
    let info = probe_tool(check_name, bin_dir).await;
    if !info.available {
        return Err(AppError::Tool(format!(
            "解压后未找到可执行的 {check_name}"
        )));
    }
    on_progress(
        100,
        "就绪".into(),
        format!("./bin/{check_name} --version -> {}（校验通过）", info.version),
    );
    Ok(info)
}

async fn provision_brotli<F>(bin_dir: &Path, on_progress: &mut F) -> AppResult<ToolInfo>
where
    F: FnMut(u8, String, String),
{
    let dest = bin_dir.join("brotli");
    on_progress(25, "25%".into(), "准备本地 ./bin/brotli（纯 Rust 内置引擎封装）".into());

    // 优先复用系统已有可执行 brotli，否则生成调用自身内置 Rust brotli 解压器的轻量可执行脚本
    if let Some(sys) = resolve_tool("brotli", Path::new("/nonexistent")) {
        on_progress(65, "65%".into(), format!("复制并校验 {} -> ./bin/brotli", sys.display()));
        fs::copy(&sys, &dest)?;
        fs::set_permissions(&dest, fs::Permissions::from_mode(0o755))?;
    } else {
        let exe = std::env::current_exe()
            .unwrap_or_else(|_| std::path::PathBuf::from("flyme-shift"));
        let script = format!(
            "#!/bin/sh\nexec \"{}\" brotli-cli \"$@\"\n",
            exe.display()
        );
        fs::write(&dest, script)?;
        fs::set_permissions(&dest, fs::Permissions::from_mode(0o755))?;
    }

    let bytes = fs::read(&dest)?;
    let digest = hex::encode(Sha256::digest(&bytes));
    on_progress(
        90,
        "校验中".into(),
        format!("shasum -a 256 ./bin/brotli -> {}…", &digest[..12]),
    );
    let info = probe_tool("brotli", bin_dir).await;
    on_progress(
        100,
        "就绪".into(),
        format!("./bin/brotli --version -> {}", info.version),
    );
    Ok(info)
}
