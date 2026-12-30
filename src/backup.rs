//! 只读基带与关键分区备份引擎（手机端与本机硬盘双端 SHA256 逐字节校验）。
//!
//! 仅执行只读 `dd` / `tar` / `sha256sum`，绝不向设备写入任何字节。

use crate::device::{detect_device, human_size, resolve_tool, run_cmd};
use crate::error::{AppError, AppResult};
use chrono::Local;
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::fs::{self, File};
use std::io::Write;
use std::path::Path;
use std::process::Stdio;
use tokio::io::AsyncReadExt;
use tokio::process::Command;

/// 核心基带与机身唯一校准分区（21 项）。
pub const CORE_PARTITIONS: &[&str] = &[
    "modemst1",
    "modemst2",
    "fsg",
    "fsc",
    "mdm1m9kefs1",
    "mdm1m9kefs2",
    "mdm1m9kefs3",
    "mdm1m9kefsc",
    "mdmddr",
    "persist",
    "proinfo",
    "devinfo",
    "param",
    "private",
    "secdata",
    "frp",
    "keystore",
    "ssd",
    "spunvm",
    "ddr",
    "cdt",
];

/// 完整关键快照（75 项：核心基带 + 双槽引导 + 射频固件 + TEE/安全启动链）。
pub const FULL_PARTITIONS: &[&str] = &[
    "modemst1", "modemst2", "fsg", "fsc", "mdm1m9kefs1", "mdm1m9kefs2", "mdm1m9kefs3",
    "mdm1m9kefsc", "mdmddr", "persist", "proinfo", "devinfo", "param", "private", "secdata",
    "frp", "keystore", "ssd", "spunvm", "ddr", "cdt", "apdp", "msadp", "dip", "limits",
    "limits-cdsp", "uefivarstore", "boot", "boot_b", "recovery", "dtbo", "dtbo_b", "vbmeta",
    "vbmeta_b", "vbmeta_system", "logo", "modem", "modem_b", "dsp", "dsp_b", "bluetooth",
    "bluetooth_b", "abl", "abl_b", "xbl", "xbl_b", "xbl_config", "xbl_config_b", "tz", "tz_b",
    "hyp", "hyp_b", "aop", "aop_b", "devcfg", "devcfg_b", "cmnlib", "cmnlib_b", "cmnlib64",
    "cmnlib64_b", "keymaster", "keymaster_b", "qupfw", "qupfw_b", "uefisecapp", "uefisecapp_b",
    "featenabler", "featenabler_b", "imagefv", "imagefv_b", "multiimgoem", "multiimgoem_b",
    "multiimgqti", "multiimgqti_b", "storsec",
];

#[derive(Debug, Clone, Serialize)]
pub struct BackupRecord {
    pub name: String,
    pub path: String,
    pub verified_ok: usize,
    pub total_listed: usize,
    pub total_bytes: u64,
    pub size_display: String,
    pub has_persist_tar: bool,
    pub has_verify_report: bool,
    pub summary: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct BackupProgress {
    pub state: String, // "running" | "done" | "error"
    pub pct: u8,
    pub cmd: String,
    pub step: String,
    pub badge: String,
    pub done_count: usize,
    pub total_count: usize,
    pub output_dir: Option<String>,
}

pub fn scan_existing_backups(base_dir: &Path) -> Vec<BackupRecord> {
    let mut records = Vec::new();
    let Ok(entries) = fs::read_dir(base_dir) else {
        return records;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if !path.is_dir() {
            continue;
        }
        let name = entry.file_name().to_string_lossy().to_string();
        if !name.contains("Backup") && !path.join("verify_report.txt").exists() {
            continue;
        }
        let report_path = path.join("verify_report.txt");
        let persist_path = path.join("persist_files.tar.gz");
        let has_verify_report = report_path.is_file();
        let has_persist_tar = persist_path.is_file();

        let mut verified_ok = 0usize;
        let mut total_listed = 0usize;
        let mut total_bytes = 0u64;

        if let Ok(text) = fs::read_to_string(&report_path) {
            for line in text.lines() {
                let parts: Vec<&str> = line.split_whitespace().collect();
                if parts.len() >= 3 {
                    total_listed += 1;
                    if let Ok(sz) = parts[1].parse::<u64>() {
                        total_bytes += sz;
                    }
                    if parts[2].eq_ignore_ascii_case("OK") {
                        verified_ok += 1;
                    }
                }
            }
        }
        if total_listed == 0 {
            continue;
        }

        let size_display = human_size(total_bytes);
        let summary = format!(
            "{verified_ok}/{total_listed} SHA256 一致 · {size_display}{}{}",
            if has_persist_tar { " · 含 persist_files.tar.gz" } else { "" },
            if has_verify_report { " 与 verify_report.txt" } else { "" }
        );
        records.push(BackupRecord {
            name,
            path: path.display().to_string(),
            verified_ok,
            total_listed,
            total_bytes,
            size_display,
            has_persist_tar,
            has_verify_report,
            summary,
        });
    }
    records.sort_by(|a, b| b.name.cmp(&a.name));
    records
}

async fn stream_exec_out_to_file(
    adb: &str,
    serial: &str,
    shell_cmd: &str,
    dest: &Path,
) -> AppResult<(u64, String)> {
    let mut child = Command::new(adb)
        .args(["-s", serial, "exec-out", shell_cmd])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| AppError::Backup(format!("启动 adb exec-out 失败：{e}")))?;

    let mut stdout = child
        .stdout
        .take()
        .ok_or_else(|| AppError::Backup("无法获取 adb stdout".into()))?;
    let mut out = File::create(dest)?;
    let mut hasher = Sha256::new();
    let mut total = 0u64;
    let mut buf = vec![0u8; 256 * 1024];

    loop {
        let n = stdout.read(&mut buf).await?;
        if n == 0 {
            break;
        }
        out.write_all(&buf[..n])?;
        hasher.update(&buf[..n]);
        total += n as u64;
    }
    out.flush()?;
    let status = child.wait().await?;
    if !status.success() {
        return Err(AppError::Backup(format!(
            "只读提取命令返回非零状态（{:?}）：{shell_cmd}",
            status.code()
        )));
    }
    Ok((total, hex::encode(hasher.finalize())))
}

pub async fn run_baseband_backup<F>(
    bin_dir: &Path,
    base_dir: &Path,
    scope: &str, // "core" | "full"
    mut on_progress: F,
) -> AppResult<BackupRecord>
where
    F: FnMut(BackupProgress),
{
    let adb = resolve_tool("adb", bin_dir)
        .map(|p| p.display().to_string())
        .ok_or_else(|| AppError::Backup("未找到 adb，请先在「环境与权限」中自动下载".into()))?;

    let device = detect_device(bin_dir, None).await;
    if device.state != "adb" {
        return Err(AppError::Backup(format!(
            "设备需处于 ADB 正常开机状态（当前：{}）",
            device.state_label
        )));
    }
    if !device.root_available {
        return Err(AppError::Backup(
            "未检测到 Root (su) 权限，无法只读提取块设备分区".into(),
        ));
    }

    let serial = &device.serial;
    let requested = if scope == "core" {
        CORE_PARTITIONS
    } else {
        FULL_PARTITIONS
    };

    // 查询设备实际存在的 by-name 分区
    let ls_out = run_cmd(
        &adb,
        &["-s", serial, "shell", "su -c 'ls -1 /dev/block/by-name'"],
        15,
    )
    .await;
    if ls_out.exit_code != 0 {
        return Err(AppError::Backup(format!(
            "读取 /dev/block/by-name 失败：{}",
            ls_out.combined()
        )));
    }
    let existing: HashSet<String> = ls_out
        .stdout
        .lines()
        .map(|l| l.trim().to_string())
        .filter(|l| !l.is_empty())
        .collect();

    let targets: Vec<&str> = requested
        .iter()
        .copied()
        .filter(|p| existing.contains(*p))
        .collect();
    if targets.is_empty() {
        return Err(AppError::Backup("未在设备上找到可备份的目标分区".into()));
    }

    let stamp = Local::now().format("%Y%m%d_%H%M%S");
    let folder_name = format!("Meizu17Pro_Backup_{serial}_{stamp}");
    let out_dir = base_dir.join(&folder_name);
    let parts_dir = out_dir.join("partitions");
    let meta_dir = out_dir.join("metadata");
    fs::create_dir_all(&parts_dir)?;
    fs::create_dir_all(&meta_dir)?;

    // 保存只读元数据
    let getprop = run_cmd(&adb, &["-s", serial, "shell", "getprop"], 15).await;
    let _ = fs::write(meta_dir.join("getprop.txt"), &getprop.stdout);
    let by_name_l = run_cmd(&adb, &["-s", serial, "shell", "su -c 'ls -la /dev/block/by-name'"], 15).await;
    let _ = fs::write(meta_dir.join("by-name.txt"), &by_name_l.stdout);

    let total = targets.len();
    let mut sha_lines = Vec::with_capacity(total);
    let mut report_lines = Vec::with_capacity(total);
    let mut total_bytes = 0u64;

    for (idx, part) in targets.iter().enumerate() {
        let done_idx = idx + 1;
        let pct = ((idx * 90) / total).min(90) as u8;
        let cmd_desc = format!(
            "adb shell su -c \"dd if=/dev/block/by-name/{part} bs=1m\" > partitions/{part}.img"
        );
        on_progress(BackupProgress {
            state: "running".into(),
            pct,
            cmd: cmd_desc,
            step: format!("正在只读提取并双端校验 {part} ({done_idx}/{total})"),
            badge: format!("{idx} / {total} 分区"),
            done_count: idx,
            total_count: total,
            output_dir: Some(out_dir.display().to_string()),
        });

        let dest_img = parts_dir.join(format!("{part}.img"));
        let dd_cmd = format!("su -c 'dd if=/dev/block/by-name/{part} bs=1048576 2>/dev/null'");
        let (bytes_written, host_sha) = stream_exec_out_to_file(&adb, serial, &dd_cmd, &dest_img).await?;
        if bytes_written == 0 {
            return Err(AppError::Backup(format!("分区 {part} 读取到 0 字节，中止备份")));
        }

        // 手机端同步计算 sha256sum 进行双端比对
        let dev_sha_cmd = format!("su -c 'sha256sum /dev/block/by-name/{part}'");
        let dev_res = run_cmd(&adb, &["-s", serial, "shell", &dev_sha_cmd], 60).await;
        let dev_sha = dev_res
            .stdout
            .split_whitespace()
            .next()
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
        if dev_sha.len() != 64 || dev_sha != host_sha {
            return Err(AppError::Backup(format!(
                "分区 {part} 双端 SHA256 不一致！手机端 {dev_sha} != 硬盘端 {host_sha}"
            )));
        }

        total_bytes += bytes_written;
        sha_lines.push(format!("{host_sha}  partitions/{part}.img"));
        report_lines.push(format!("{part:<20} {bytes_written:>12}  OK"));
    }

    // 打包 /mnt/vendor/persist
    on_progress(BackupProgress {
        state: "running".into(),
        pct: 94,
        cmd: "adb exec-out su -c \"tar czf - -C /mnt/vendor persist\" > persist_files.tar.gz".into(),
        step: "正在打包传感器与指纹校准目录 persist_files.tar.gz…".into(),
        badge: format!("{total} / {total} 打包中"),
        done_count: total,
        total_count: total,
        output_dir: Some(out_dir.display().to_string()),
    });
    let persist_tar = out_dir.join("persist_files.tar.gz");
    let has_persist_tar = stream_exec_out_to_file(
        &adb,
        serial,
        "su -c 'tar czf - -C /mnt/vendor persist 2>/dev/null'",
        &persist_tar,
    )
    .await
    .map(|(sz, _)| sz > 0)
    .unwrap_or(false);

    fs::write(out_dir.join("SHA256SUMS.txt"), sha_lines.join("\n") + "\n")?;
    fs::write(out_dir.join("verify_report.txt"), report_lines.join("\n") + "\n")?;

    let size_display = human_size(total_bytes);
    let summary = format!(
        "{total}/{total} SHA256 一致 · {size_display}{} 与 verify_report.txt",
        if has_persist_tar { " · 含 persist_files.tar.gz" } else { "" }
    );

    on_progress(BackupProgress {
        state: "done".into(),
        pct: 100,
        cmd: format!("校验通过：{total}/{total} 分区 SHA256 100% 一致 -> verify_report.txt"),
        step: format!("备份完成 · {total}/{total} 全部通过双端 SHA256 校验"),
        badge: format!("{total}/{total} 已校验"),
        done_count: total,
        total_count: total,
        output_dir: Some(out_dir.display().to_string()),
    });

    Ok(BackupRecord {
        name: folder_name,
        path: out_dir.display().to_string(),
        verified_ok: total,
        total_listed: total,
        total_bytes,
        size_display,
        has_persist_tar,
        has_verify_report: true,
        summary,
    })
}
