//! 官方固件下载库（内置 firmware_catalog.json 9 条实测可用官方直链 + 流式下载与 MD5 校验）。

use crate::device::human_size;
use crate::error::{AppError, AppResult};
use futures_util::StreamExt;
use md5::{Digest, Md5};
use serde::{Deserialize, Serialize};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::FileExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

const EMBEDDED_CATALOG_JSON: &str = include_str!("../assets/firmware_catalog.json");

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct CatalogRoot {
    pub device: String,
    pub model: String,
    pub firmwares: Vec<FirmwareRecord>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct FirmwareRecord {
    pub device: String,
    pub model: String,
    pub version: String,
    pub android: String,
    pub channel: String,
    pub release_date: String,
    pub size_bytes: u64,
    pub size_mb: f64,
    pub md5: String,
    pub url: String,
    #[serde(default)]
    pub resolver_url: String,
    #[serde(default)]
    pub verified_http: String,
    #[serde(default)]
    pub source: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct FirmwareView {
    pub version: String,
    pub series: String, // "10" | "9" | "8"
    pub android: String,
    pub channel: String,
    pub badge: Option<String>,
    pub release_date: String,
    pub size_bytes: u64,
    pub size_display: String,
    pub md5: String,
    pub md5_short: String,
    pub url: String,
    pub source: String,
    pub downloaded: bool,
    pub local_path: Option<String>,
}

pub fn load_catalog() -> AppResult<CatalogRoot> {
    serde_json::from_str(EMBEDDED_CATALOG_JSON)
        .map_err(|e| AppError::Download(format!("解析内置 firmware_catalog.json 失败：{e}")))
}

pub fn extract_series(version: &str) -> String {
    let lower = version.to_ascii_lowercase();
    if let Some(idx) = lower.find("flyme") {
        let rest = version[idx + 5..].trim();
        let major: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
        if !major.is_empty() {
            return major;
        }
    }
    "other".into()
}

pub fn firmware_filename(version: &str) -> String {
    let safe: String = version
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_') {
                c
            } else {
                '_'
            }
        })
        .collect();
    format!("{safe}_update.zip")
}

pub fn list_firmwares(downloads_dir: &Path) -> AppResult<Vec<FirmwareView>> {
    let root = load_catalog()?;
    let mut out = Vec::with_capacity(root.firmwares.len());
    for fw in root.firmwares {
        let series = extract_series(&fw.version);
        let candidate = downloads_dir.join(firmware_filename(&fw.version));
        let downloaded = candidate
            .metadata()
            .map(|m| m.is_file() && m.len() == fw.size_bytes)
            .unwrap_or(false);
        let badge = match fw.version.as_str() {
            "Flyme 10.5.0.0A" => Some("最新稳定版".into()),
            "Flyme 9.3.1.1A" => Some("Flyme 9 末版".into()),
            "Flyme 8.2.0.1A" => Some("出厂经典版".into()),
            _ => None,
        };
        let md5_short = if fw.md5.len() >= 8 {
            format!("MD5 {}...", &fw.md5[..8])
        } else {
            "官方归档直链".into()
        };
        out.push(FirmwareView {
            version: fw.version,
            series,
            android: fw.android,
            channel: fw.channel,
            badge,
            release_date: fw.release_date,
            size_bytes: fw.size_bytes,
            size_display: human_size(fw.size_bytes),
            md5: fw.md5,
            md5_short,
            url: fw.url,
            source: fw.source,
            downloaded,
            local_path: if downloaded {
                Some(candidate.display().to_string())
            } else {
                None
            },
        });
    }
    Ok(out)
}

#[derive(Debug, Clone, Serialize)]
pub struct DownloadProgress {
    pub version: String,
    pub state: String, // "downloading" | "verifying" | "done" | "error"
    pub pct: u8,
    pub downloaded_bytes: u64,
    pub total_bytes: u64,
    pub speed_bps: u64,
    pub speed_text: String,
    pub message: String,
    pub local_path: Option<String>,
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

pub fn delete_firmware(version: &str, downloads_dir: &Path) -> AppResult<bool> {
    let root = load_catalog()?;
    let fw = root
        .firmwares
        .into_iter()
        .find(|f| f.version.eq_ignore_ascii_case(version))
        .ok_or_else(|| AppError::Download(format!("固件库中未找到版本：{version}")))?;
    let dest = downloads_dir.join(firmware_filename(&fw.version));
    let part = downloads_dir.join(format!("{}.part", firmware_filename(&fw.version)));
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

pub async fn download_firmware<F>(
    version: &str,
    downloads_dir: &Path,
    cancelled: Arc<AtomicBool>,
    mut on_progress: F,
) -> AppResult<Option<PathBuf>>
where
    F: FnMut(DownloadProgress),
{
    let root = load_catalog()?;
    let fw = root
        .firmwares
        .into_iter()
        .find(|f| f.version.eq_ignore_ascii_case(version))
        .ok_or_else(|| AppError::Download(format!("固件库中未找到版本：{version}")))?;

    fs::create_dir_all(downloads_dir)?;
    let dest = downloads_dir.join(firmware_filename(&fw.version));
    let part = downloads_dir.join(format!("{}.part", firmware_filename(&fw.version)));

    if let Ok(meta) = fs::metadata(&dest) {
        if meta.is_file() && meta.len() == fw.size_bytes {
            on_progress(DownloadProgress {
                version: fw.version.clone(),
                state: "done".into(),
                pct: 100,
                downloaded_bytes: fw.size_bytes,
                total_bytes: fw.size_bytes,
                speed_bps: 0,
                speed_text: String::new(),
                message: "本地已存在完整固件包".into(),
                local_path: Some(dest.display().to_string()),
            });
            return Ok(Some(dest));
        }
    }

    on_progress(DownloadProgress {
        version: fw.version.clone(),
        state: "downloading".into(),
        pct: 0,
        downloaded_bytes: 0,
        total_bytes: fw.size_bytes,
        speed_bps: 0,
        speed_text: "连接中…".into(),
        message: format!("连接官方源 {}…", fw.url),
        local_path: None,
    });

    let probe_client = reqwest::Client::builder()
        .user_agent("FlymeShift/0.1")
        .http1_only()
        .build()
        .map_err(|e| AppError::Download(format!("初始化 HTTP 客户端失败：{e}")))?;

    // 探测是否支持 HTTP Range 206（用于 16 独立 TCP 连接并发分片提速）
    let probe = probe_client
        .get(&fw.url)
        .header(reqwest::header::RANGE, "bytes=0-0")
        .send()
        .await
        .map_err(|e| AppError::Download(format!("请求官方固件失败：{e}")))?;

    let supports_range = probe.status() == reqwest::StatusCode::PARTIAL_CONTENT;
    let total = if supports_range {
        probe
            .headers()
            .get(reqwest::header::CONTENT_RANGE)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.rsplit('/').next())
            .and_then(|n| n.parse::<u64>().ok())
            .unwrap_or(fw.size_bytes)
            .max(1)
    } else if probe.status().is_success() {
        probe.content_length().unwrap_or(fw.size_bytes).max(1)
    } else {
        return Err(AppError::Download(format!(
            "官方源返回错误状态：HTTP {}",
            probe.status()
        )));
    };
    drop(probe);

    if supports_range && total >= 4 * 1024 * 1024 {
        // 16 路独立 HTTP/1.1 TCP 连接 + 16MB 动态抢占分片 + 无锁 pwrite 直写
        const WORKERS: usize = 16;
        const CHUNK_SIZE: u64 = 16 * 1024 * 1024;
        let total_chunks = (total + CHUNK_SIZE - 1) / CHUNK_SIZE;

        let out_file = OpenOptions::new()
            .create(true)
            .truncate(true)
            .read(true)
            .write(true)
            .open(&part)?;
        out_file.set_len(total)?;
        let shared_file = Arc::new(out_file);
        let next_chunk = Arc::new(AtomicU64::new(0));
        let downloaded = Arc::new(AtomicU64::new(0));
        let abort_flag = Arc::new(AtomicBool::new(false));

        let mut handles = Vec::with_capacity(WORKERS);
        for _ in 0..WORKERS {
            let url = fw.url.clone();
            let file = Arc::clone(&shared_file);
            let chunk_counter = Arc::clone(&next_chunk);
            let dl_counter = Arc::clone(&downloaded);
            let cancel_flag = Arc::clone(&cancelled);
            let err_flag = Arc::clone(&abort_flag);
            handles.push(tokio::spawn(async move {
                // 每个 worker 独立 HTTP/1.1 客户端，强制建立独立 TCP 连接突破单连接 CDN 限速
                let client = reqwest::Client::builder()
                    .user_agent("FlymeShift/0.1")
                    .http1_only()
                    .connect_timeout(Duration::from_secs(15))
                    .timeout(Duration::from_secs(120))
                    .build()
                    .map_err(|e| AppError::Download(format!("创建并发客户端失败：{e}")))?;

                loop {
                    if cancel_flag.load(Ordering::Relaxed) || err_flag.load(Ordering::Relaxed) {
                        return Ok::<(), AppError>(());
                    }
                    let idx = chunk_counter.fetch_add(1, Ordering::Relaxed);
                    if idx >= total_chunks {
                        return Ok(());
                    }
                    let start = idx * CHUNK_SIZE;
                    let end = ((idx + 1) * CHUNK_SIZE).min(total) - 1;
                    let expected_len = end - start + 1;

                    let mut attempt = 0u8;
                    loop {
                        if cancel_flag.load(Ordering::Relaxed) || err_flag.load(Ordering::Relaxed) {
                            return Ok(());
                        }
                        attempt += 1;
                        let range_hdr = format!("bytes={start}-{end}");
                        let req_res = client
                            .get(&url)
                            .header(reqwest::header::RANGE, &range_hdr)
                            .send()
                            .await;
                        let mut offset = start;
                        let mut chunk_written = 0u64;
                        let step_res: AppResult<()> = async {
                            let resp = req_res.map_err(|e| {
                                AppError::Download(format!("分片 {idx} 请求失败：{e}"))
                            })?;
                            if resp.status() != reqwest::StatusCode::PARTIAL_CONTENT {
                                return Err(AppError::Download(format!(
                                    "分片 {idx} 返回异常 HTTP {}",
                                    resp.status()
                                )));
                            }
                            let mut stream = resp.bytes_stream();
                            while let Some(item) = stream.next().await {
                                if cancel_flag.load(Ordering::Relaxed) || err_flag.load(Ordering::Relaxed) {
                                    return Ok(());
                                }
                                let bytes = item.map_err(|e| {
                                    AppError::Download(format!("分片 {idx} 读取中断：{e}"))
                                })?;
                                let len = bytes.len() as u64;
                                file.write_all_at(&bytes, offset)?;
                                offset += len;
                                chunk_written += len;
                                dl_counter.fetch_add(len, Ordering::Relaxed);
                            }
                            if cancel_flag.load(Ordering::Relaxed) || err_flag.load(Ordering::Relaxed) {
                                return Ok(());
                            }
                            if chunk_written != expected_len {
                                return Err(AppError::Download(format!(
                                    "分片 {idx} 长度不完整：{chunk_written}/{expected_len}"
                                )));
                            }
                            Ok(())
                        }
                        .await;

                        match step_res {
                            Ok(()) => break,
                            Err(e) => {
                                if cancel_flag.load(Ordering::Relaxed) {
                                    return Ok(());
                                }
                                if chunk_written > 0 {
                                    dl_counter.fetch_sub(chunk_written, Ordering::Relaxed);
                                }
                                if attempt >= 4 {
                                    err_flag.store(true, Ordering::Relaxed);
                                    return Err(e);
                                }
                                tokio::time::sleep(Duration::from_millis(350 * attempt as u64)).await;
                            }
                        }
                    }
                }
            }));
        }

        // 实时聚合 16 路下载速率并推流到前端
        let mut last_tick = Instant::now();
        let mut last_bytes = 0u64;
        let mut smoothed_bps: f64 = 0.0;
        loop {
            if cancelled.load(Ordering::Relaxed) {
                for h in &handles {
                    h.abort();
                }
                break;
            }
            let all_finished = handles.iter().all(|h| h.is_finished());
            let cur_dl = downloaded.load(Ordering::Relaxed).min(total);
            let elapsed = last_tick.elapsed();
            if elapsed >= Duration::from_millis(200) || all_finished {
                let secs = elapsed.as_secs_f64();
                if secs >= 0.05 {
                    let inst_bps = (cur_dl.saturating_sub(last_bytes)) as f64 / secs;
                    smoothed_bps = if smoothed_bps <= 0.0 {
                        inst_bps
                    } else {
                        smoothed_bps * 0.55 + inst_bps * 0.45
                    };
                    last_tick = Instant::now();
                    last_bytes = cur_dl;
                }
                let bps = smoothed_bps.round() as u64;
                let speed_text = format_speed(bps);
                let pct = ((cur_dl.saturating_mul(99)) / total).min(99) as u8;
                on_progress(DownloadProgress {
                    version: fw.version.clone(),
                    state: "downloading".into(),
                    pct,
                    downloaded_bytes: cur_dl,
                    total_bytes: total,
                    speed_bps: bps,
                    speed_text: speed_text.clone(),
                    message: format!(
                        "16 线程下载 {} / {} ({pct}% · {speed_text})",
                        human_size(cur_dl),
                        human_size(total)
                    ),
                    local_path: None,
                });
            }
            if all_finished {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }

        if cancelled.load(Ordering::Relaxed) {
            for h in handles {
                let _ = h.await;
            }
            drop(shared_file);
            let _ = fs::remove_file(&part);
            on_progress(DownloadProgress {
                version: fw.version.clone(),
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

        for h in handles {
            let res = h
                .await
                .map_err(|e| AppError::Download(format!("下载线程异常：{e}")))?;
            if let Err(e) = res {
                let _ = fs::remove_file(&part);
                return Err(e);
            }
        }
        shared_file.sync_all()?;
        drop(shared_file);

        // 校验完整文件 MD5（独立阻塞线程池 4MB 大缓冲读取）
        on_progress(DownloadProgress {
            version: fw.version.clone(),
            state: "verifying".into(),
            pct: 99,
            downloaded_bytes: total,
            total_bytes: total,
            speed_bps: 0,
            speed_text: "校验 MD5…".into(),
            message: "正在校验 MD5…".into(),
            local_path: None,
        });

        let part_for_md5 = part.clone();
        let actual_md5 = tokio::task::spawn_blocking(move || -> AppResult<String> {
            let mut f = File::open(&part_for_md5)?;
            let mut hasher = Md5::new();
            let mut buf = vec![0u8; 4 * 1024 * 1024];
            loop {
                let n = f.read(&mut buf)?;
                if n == 0 {
                    break;
                }
                hasher.update(&buf[..n]);
            }
            Ok(hex::encode(hasher.finalize()))
        })
        .await
        .map_err(|e| AppError::Download(format!("MD5 校验线程异常：{e}")))??;

        if !fw.md5.is_empty() && !actual_md5.eq_ignore_ascii_case(&fw.md5) {
            let _ = fs::remove_file(&part);
            return Err(AppError::Download(format!(
                "MD5 校验失败：期望 {}，实际 {actual_md5}",
                fw.md5
            )));
        }

        fs::rename(&part, &dest)?;
        on_progress(DownloadProgress {
            version: fw.version.clone(),
            state: "done".into(),
            pct: 100,
            downloaded_bytes: total,
            total_bytes: total,
            speed_bps: 0,
            speed_text: String::new(),
            message: if fw.md5.is_empty() {
                "下载完成".into()
            } else {
                format!("下载完成 · MD5 {} 已校验", &actual_md5[..8])
            },
            local_path: Some(dest.display().to_string()),
        });
        return Ok(Some(dest));
    }

    // 单流回退路径（当源站不支持 Range 时）
    let resp = probe_client
        .get(&fw.url)
        .send()
        .await
        .map_err(|e| AppError::Download(format!("请求官方固件失败：{e}")))?;
    if !resp.status().is_success() {
        return Err(AppError::Download(format!(
            "官方源返回错误状态：HTTP {}",
            resp.status()
        )));
    }
    let mut file = File::create(&part)?;
    let mut md5 = Md5::new();
    let mut downloaded = 0u64;
    let mut last_pct: u8 = 0;
    let mut last_tick = Instant::now();
    let mut last_bytes = 0u64;
    let mut smoothed_bps: f64 = 0.0;
    let mut stream = resp.bytes_stream();

    while let Some(chunk_res) = stream.next().await {
        if cancelled.load(Ordering::Relaxed) {
            drop(file);
            let _ = fs::remove_file(&part);
            on_progress(DownloadProgress {
                version: fw.version.clone(),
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
        let chunk = match chunk_res {
            Ok(b) => b,
            Err(e) => {
                let _ = fs::remove_file(&part);
                return Err(AppError::Download(format!("下载中断：{e}")));
            }
        };
        file.write_all(&chunk)?;
        md5.update(&chunk);
        downloaded += chunk.len() as u64;

        let pct = ((downloaded.saturating_mul(99)) / total).min(99) as u8;
        let elapsed = last_tick.elapsed();
        if elapsed >= Duration::from_millis(240) || pct > last_pct || downloaded == total {
            let secs = elapsed.as_secs_f64();
            if secs >= 0.08 {
                let inst_bps = (downloaded.saturating_sub(last_bytes)) as f64 / secs;
                smoothed_bps = if smoothed_bps <= 0.0 {
                    inst_bps
                } else {
                    smoothed_bps * 0.65 + inst_bps * 0.35
                };
                last_tick = Instant::now();
                last_bytes = downloaded;
            }
            let bps = smoothed_bps.round() as u64;
            let speed_text = format_speed(bps);
            last_pct = pct;
            on_progress(DownloadProgress {
                version: fw.version.clone(),
                state: "downloading".into(),
                pct,
                downloaded_bytes: downloaded,
                total_bytes: total,
                speed_bps: bps,
                speed_text: speed_text.clone(),
                message: format!(
                    "已下载 {} / {} ({pct}% · {speed_text})",
                    human_size(downloaded),
                    human_size(total)
                ),
                local_path: None,
            });
        }
    }
    file.flush()?;
    drop(file);

    on_progress(DownloadProgress {
        version: fw.version.clone(),
        state: "verifying".into(),
        pct: 99,
        downloaded_bytes: downloaded,
        total_bytes: total,
        speed_bps: 0,
        speed_text: "校验 MD5…".into(),
        message: "正在校验 MD5…".into(),
        local_path: None,
    });

    let actual_md5 = hex::encode(md5.finalize());
    if !fw.md5.is_empty() && !actual_md5.eq_ignore_ascii_case(&fw.md5) {
        let _ = fs::remove_file(&part);
        return Err(AppError::Download(format!(
            "MD5 校验失败：期望 {}，实际 {actual_md5}",
            fw.md5
        )));
    }

    fs::rename(&part, &dest)?;
    on_progress(DownloadProgress {
        version: fw.version.clone(),
        state: "done".into(),
        pct: 100,
        downloaded_bytes: downloaded,
        total_bytes: total,
        speed_bps: 0,
        speed_text: String::new(),
        message: if fw.md5.is_empty() {
            "下载完成".into()
        } else {
            format!("下载完成 · MD5 {} 已校验", &actual_md5[..8])
        },
        local_path: Some(dest.display().to_string()),
    });
    Ok(Some(dest))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn embedded_catalog_has_all_9_verified_firmwares() {
        let cat = load_catalog().unwrap();
        assert_eq!(cat.device, "meizu17Pro");
        assert_eq!(cat.firmwares.len(), 9);
        assert!(cat.firmwares.iter().all(|f| f.url.starts_with("https://firmware.meizu.com/")));
    }
}
