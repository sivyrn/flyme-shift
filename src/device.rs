//! ADB / Fastboot 只读设备探测、工具定位、磁盘空间检查与状态等待。

use crate::error::{AppError, AppResult};
use regex::Regex;
use serde::Serialize;
use std::collections::HashMap;
use std::ffi::CString;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::{Duration, Instant};
use tokio::process::Command;

pub const GIB: u64 = 1024 * 1024 * 1024;

pub fn human_size(bytes: u64) -> String {
    let mut val = bytes as f64;
    for unit in ["B", "KB", "MB", "GB", "TB"] {
        if val < 1024.0 || unit == "TB" {
            return if unit == "B" {
                format!("{bytes} B")
            } else {
                format!("{val:.2} {unit}")
            };
        }
        val /= 1024.0;
    }
    format!("{bytes} B")
}

pub fn state_label(state: &str) -> &'static str {
    match state {
        "adb" => "系统已连接（ADB）",
        "unauthorized" => "未授权 USB 调试",
        "offline" => "设备离线",
        "recovery" => "Recovery 模式",
        "sideload" => "Sideload 模式",
        "bootloader" => "Bootloader 模式",
        "fastbootd" => "Fastbootd 模式",
        "fastboot" => "Fastboot 模式",
        "edl" => "9008 模式（EDL）",
        "disconnected" => "未连接设备",
        "multiple" => "检测到多台设备",
        _ => "未知状态",
    }
}

#[derive(Debug, Clone)]
pub struct CmdOutput {
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
}

impl CmdOutput {
    pub fn combined(&self) -> String {
        let a = self.stdout.trim();
        let b = self.stderr.trim();
        match (a.is_empty(), b.is_empty()) {
            (true, true) => String::new(),
            (false, true) => a.to_string(),
            (true, false) => b.to_string(),
            (false, false) => format!("{a}\n{b}"),
        }
    }
}

pub async fn run_cmd(program: &str, args: &[&str], timeout_secs: u64) -> CmdOutput {
    let mut cmd = Command::new(program);
    cmd.args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    match tokio::time::timeout(Duration::from_secs(timeout_secs), cmd.output()).await {
        Ok(Ok(out)) => CmdOutput {
            exit_code: out.status.code().unwrap_or(-1),
            stdout: String::from_utf8_lossy(&out.stdout).to_string(),
            stderr: String::from_utf8_lossy(&out.stderr).to_string(),
        },
        Ok(Err(e)) => CmdOutput {
            exit_code: 127,
            stdout: String::new(),
            stderr: format!("无法执行 {program}：{e}"),
        },
        Err(_) => CmdOutput {
            exit_code: 124,
            stdout: String::new(),
            stderr: format!("命令超时（{timeout_secs} 秒）"),
        },
    }
}

pub fn is_executable(path: &Path) -> bool {
    if let Ok(meta) = std::fs::metadata(path) {
        meta.is_file() && (meta.permissions().mode() & 0o111 != 0)
    } else {
        false
    }
}

/// 优先查找工作目录下 `./bin/<name>`，其次查 PATH 与常见 Homebrew 目录。
pub fn resolve_tool(name: &str, bin_dir: &Path) -> Option<PathBuf> {
    let local = bin_dir.join(name);
    if is_executable(&local) {
        return Some(local);
    }
    if let Ok(path_var) = std::env::var("PATH") {
        for dir in std::env::split_paths(&path_var) {
            let cand = dir.join(name);
            if is_executable(&cand) {
                return Some(cand);
            }
        }
    }
    for extra in ["/opt/homebrew/bin", "/usr/local/bin", "/usr/bin"] {
        let cand = Path::new(extra).join(name);
        if is_executable(&cand) {
            return Some(cand);
        }
    }
    None
}

#[derive(Debug, Clone, Serialize)]
pub struct DiskSpace {
    pub path: String,
    pub free_bytes: u64,
    pub free_gb: f64,
    pub required_bytes: u64,
    pub ok: bool,
    pub message: String,
}

pub fn check_disk_space(path: &Path, required_bytes: u64) -> DiskSpace {
    let mut cur = path.to_path_buf();
    while !cur.exists() {
        if let Some(p) = cur.parent() {
            cur = p.to_path_buf();
        } else {
            break;
        }
    }
    let c_path = CString::new(cur.to_string_lossy().as_bytes()).unwrap_or_else(|_| CString::new("/").unwrap());
    let mut stat: libc::statvfs = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::statvfs(c_path.as_ptr(), &mut stat) };
    if rc != 0 {
        return DiskSpace {
            path: cur.display().to_string(),
            free_bytes: 0,
            free_gb: 0.0,
            required_bytes,
            ok: false,
            message: "无法读取磁盘空间".into(),
        };
    }
    let free_bytes = (stat.f_bavail as u64).saturating_mul(stat.f_frsize as u64);
    let free_gb = free_bytes as f64 / GIB as f64;
    let ok = free_bytes >= required_bytes;
    let req_gb = required_bytes as f64 / GIB as f64;
    DiskSpace {
        path: cur.display().to_string(),
        free_bytes,
        free_gb: (free_gb * 10.0).round() / 10.0,
        required_bytes,
        ok,
        message: if ok {
            format!("{free_gb:.1} GB 可用")
        } else {
            format!("仅剩 {free_gb:.1} GB（需 >= {req_gb:.0} GB）")
        },
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct DeviceStatus {
    pub state: String,
    pub state_label: String,
    pub serial: String,
    pub model: String,
    pub device_code: String,
    pub display_id: String,
    pub short_flyme: String,
    pub android_version: String,
    pub security_patch: String,
    pub hardware: String,
    /// `ro.meizu.machine.id`（例如 `0x01` = LPDDR5 魅族 17 Pro，`0x00` = LPDDR4），用于精准选择 `xbl` 分支。
    pub machine_id: String,
    pub bootloader_unlocked: Option<bool>,
    pub bootloader_label: String,
    pub unlock_source: String,
    pub root_available: bool,
    pub root_detail: String,
    pub device_count: usize,
    pub props: HashMap<String, String>,
    pub warnings: Vec<String>,
}

impl Default for DeviceStatus {
    fn default() -> Self {
        Self {
            state: "disconnected".into(),
            state_label: state_label("disconnected").into(),
            serial: String::new(),
            model: String::new(),
            device_code: String::new(),
            display_id: String::new(),
            short_flyme: String::new(),
            android_version: String::new(),
            security_patch: String::new(),
            hardware: String::new(),
            machine_id: String::new(),
            bootloader_unlocked: None,
            bootloader_label: "无法确认".into(),
            unlock_source: String::new(),
            root_available: false,
            root_detail: "未检测".into(),
            device_count: 0,
            props: HashMap::new(),
            warnings: Vec::new(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct AdbDevice {
    pub serial: String,
    pub state: String,
}

#[derive(Debug, Clone)]
pub struct FastbootDevice {
    pub serial: String,
    #[allow(dead_code)]
    pub mode: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EdlDevice {
    pub serial: String,
    pub product_name: String,
}

/// 解析 macOS `ioreg -p IOUSB -l -w 0` 输出，识别高通 9008 (VID=0x05c6/1478, PID=0x9008/36872) 设备。
pub fn parse_ioreg_edl_devices(output: &str) -> Vec<EdlDevice> {
    const QUALCOMM_VID: &str = "1478";
    const EDL_PID: &str = "36872";

    let mut devices = Vec::new();
    let mut blocks: Vec<String> = Vec::new();
    let mut current = String::new();

    for line in output.lines() {
        if line.contains("+-o ") {
            if !current.is_empty() {
                blocks.push(std::mem::take(&mut current));
            }
        }
        current.push_str(line);
        current.push('\n');
    }
    if !current.is_empty() {
        blocks.push(current);
    }

    let kv_re = Regex::new(r#""([^"]+)"\s*=\s*(.+)$"#).unwrap();
    for block in blocks {
        let mut vid = String::new();
        let mut pid = String::new();
        let mut serial = String::new();
        let mut location = String::new();
        let mut product_name = String::new();

        for raw in block.lines() {
            let trimmed = raw.trim();
            if let Some(cap) = kv_re.captures(trimmed) {
                let key = &cap[1];
                let val = cap[2].trim().trim_matches('"');
                match key {
                    "idVendor" => vid = val.to_string(),
                    "idProduct" => pid = val.to_string(),
                    "USB Serial Number" => serial = val.to_string(),
                    "locationID" => location = val.to_string(),
                    "USB Product Name" => product_name = val.to_string(),
                    _ => {}
                }
            }
        }

        if vid == QUALCOMM_VID && pid == EDL_PID {
            let ident = if !serial.is_empty() {
                serial
            } else if let Ok(loc) = location.parse::<u64>() {
                format!("0x{loc:x}")
            } else {
                "05c6:9008".into()
            };
            if !devices.iter().any(|d: &EdlDevice| d.serial == ident) {
                devices.push(EdlDevice {
                    serial: ident,
                    product_name,
                });
            }
        }
    }
    devices
}

pub fn parse_adb_devices(output: &str) -> Vec<AdbDevice> {
    let mut devices = Vec::new();
    for raw in output.lines() {
        let line = raw.trim();
        if line.is_empty()
            || line.starts_with('*')
            || line.starts_with("List of devices")
            || line.starts_with("adb server")
            || line.starts_with("daemon ")
        {
            continue;
        }
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() >= 2 {
            devices.push(AdbDevice {
                serial: parts[0].to_string(),
                state: parts[1].to_string(),
            });
        }
    }
    devices
}

pub fn parse_fastboot_devices(output: &str) -> Vec<FastbootDevice> {
    let mut devices = Vec::new();
    for raw in output.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('<') || line.starts_with('*') || line.starts_with("fastboot:") {
            continue;
        }
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.is_empty() {
            continue;
        }
        let serial = parts[0];
        let lower = serial.to_ascii_lowercase();
        if matches!(lower.as_str(), "no" | "error:" | "failed") {
            continue;
        }
        if !serial
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b':' | b'-'))
        {
            continue;
        }
        let mode = parts.get(1).copied().unwrap_or("fastboot");
        devices.push(FastbootDevice {
            serial: serial.to_string(),
            mode: mode.to_string(),
        });
    }
    devices
}

pub fn parse_getprop(output: &str) -> HashMap<String, String> {
    let re = Regex::new(r"^\[([^\]]+)\]:\s*\[(.*)\]\s*$").unwrap();
    let mut props = HashMap::new();
    for raw in output.lines() {
        let line = raw.trim_end_matches('\r');
        if let Some(cap) = re.captures(line) {
            props.insert(cap[1].to_string(), cap[2].trim().to_string());
        }
    }
    props
}

pub fn parse_fastboot_vars(output: &str) -> HashMap<String, String> {
    let re = Regex::new(r"^(?:\(bootloader\)\s*)?([A-Za-z0-9_.:-]+)\s*:\s*(.*)$").unwrap();
    let mut map = HashMap::new();
    for raw in output.lines() {
        let line = raw.trim();
        if let Some(cap) = re.captures(line) {
            map.insert(cap[1].to_ascii_lowercase(), cap[2].trim().to_string());
        }
    }
    map
}

fn summarize_unlock_signals(signals: Vec<(String, bool)>) -> (Option<bool>, String) {
    let unlocks: Vec<String> = signals.iter().filter(|(_, v)| *v).map(|(k, _)| k.clone()).collect();
    let locks: Vec<String> = signals.iter().filter(|(_, v)| !*v).map(|(k, _)| k.clone()).collect();
    if !unlocks.is_empty() && !locks.is_empty() {
        return (None, "解锁信号冲突".into());
    }
    if !unlocks.is_empty() {
        return (Some(true), unlocks.join("、"));
    }
    if !locks.is_empty() {
        return (Some(false), locks.join("、"));
    }
    (None, String::new())
}

pub fn parse_unlock_from_props(props: &HashMap<String, String>) -> (Option<bool>, String) {
    let mut signals = Vec::new();
    if let Some(v) = props.get("ro.boot.verifiedbootstate") {
        match v.trim().to_ascii_lowercase().as_str() {
            "orange" | "yellow" => signals.push((format!("verifiedbootstate={}", v.trim()), true)),
            "green" => signals.push(("verifiedbootstate=green".into(), false)),
            _ => {}
        }
    }
    if let Some(v) = props.get("ro.boot.flash.locked") {
        match v.trim() {
            "0" => signals.push(("flash.locked=0".into(), true)),
            "1" => signals.push(("flash.locked=1".into(), false)),
            _ => {}
        }
    }
    if let Some(v) = props.get("ro.boot.vbmeta.device_state") {
        match v.trim().to_ascii_lowercase().as_str() {
            "unlocked" => signals.push(("device_state=unlocked".into(), true)),
            "locked" => signals.push(("device_state=locked".into(), false)),
            _ => {}
        }
    }
    summarize_unlock_signals(signals)
}

pub fn parse_unlock_from_cmdline(cmdline: &str) -> (Option<bool>, String) {
    let mut signals = Vec::new();
    for token in cmdline.split_whitespace() {
        let Some((k, raw_v)) = token.split_once('=') else {
            continue;
        };
        let v = raw_v.trim().trim_matches(&['"', '\''][..]).to_ascii_lowercase();
        match k.trim() {
            "androidboot.verifiedbootstate" => match v.as_str() {
                "orange" | "yellow" => signals.push((format!("{k}={v}"), true)),
                "green" => signals.push((format!("{k}=green"), false)),
                _ => {}
            },
            "androidboot.flash.locked" => match v.as_str() {
                "0" => signals.push((format!("{k}=0"), true)),
                "1" => signals.push((format!("{k}=1"), false)),
                _ => {}
            },
            "androidboot.vbmeta.device_state" => match v.as_str() {
                "unlocked" => signals.push((format!("{k}=unlocked"), true)),
                "locked" => signals.push((format!("{k}=locked"), false)),
                _ => {}
            },
            _ => {}
        }
    }
    summarize_unlock_signals(signals)
}

fn extract_short_flyme(display_id: &str) -> String {
    let re = Regex::new(r"(?i)flyme\s*(\d+\.\d+)").unwrap();
    if let Some(cap) = re.captures(display_id) {
        return format!("Flyme {}", &cap[1]);
    }
    if display_id.is_empty() {
        "未连接".into()
    } else {
        display_id.to_string()
    }
}

pub async fn detect_device(bin_dir: &Path, target_serial: Option<&str>) -> DeviceStatus {
    let adb = resolve_tool("adb", bin_dir)
        .map(|p| p.display().to_string())
        .unwrap_or_else(|| "adb".into());
    let fastboot = resolve_tool("fastboot", bin_dir)
        .map(|p| p.display().to_string())
        .unwrap_or_else(|| "fastboot".into());

    let mut warnings = Vec::new();
    let adb_res = run_cmd(&adb, &["devices", "-l"], 10).await;
    let adb_list = if adb_res.exit_code == 0 {
        parse_adb_devices(&adb_res.stdout)
    } else {
        warnings.push(format!("adb devices 失败：{}", adb_res.combined()));
        Vec::new()
    };

    let selected_adb: Vec<AdbDevice> = match target_serial {
        Some(s) => adb_list.into_iter().filter(|d| d.serial == s).collect(),
        None => adb_list,
    };

    if selected_adb.len() > 1 {
        let mut st = DeviceStatus::default();
        st.state = "multiple".into();
        st.state_label = state_label("multiple").into();
        st.device_count = selected_adb.len();
        st.warnings = warnings;
        st.warnings.push("检测到多台 ADB 设备，请只保留目标手机".into());
        return st;
    }

    if let Some(dev) = selected_adb.into_iter().next() {
        return probe_adb(&adb, &dev, warnings).await;
    }

    let fb_res = run_cmd(&fastboot, &["devices"], 10).await;
    let fb_list = if fb_res.exit_code == 0 {
        parse_fastboot_devices(&fb_res.stdout)
    } else {
        Vec::new()
    };
    let selected_fb: Vec<FastbootDevice> = match target_serial {
        Some(s) => fb_list.into_iter().filter(|d| d.serial == s).collect(),
        None => fb_list,
    };

    if selected_fb.len() > 1 {
        let mut st = DeviceStatus::default();
        st.state = "multiple".into();
        st.state_label = state_label("multiple").into();
        st.device_count = selected_fb.len();
        st.warnings = warnings;
        st.warnings.push("检测到多台 Fastboot 设备，请只保留目标手机".into());
        return st;
    }

    if let Some(dev) = selected_fb.into_iter().next() {
        return probe_fastboot(&fastboot, &dev, warnings).await;
    }

    #[cfg(target_os = "macos")]
    {
        let ioreg_res = run_cmd("ioreg", &["-p", "IOUSB", "-l", "-w", "0"], 5).await;
        if ioreg_res.exit_code == 0 {
            let edl_list = parse_ioreg_edl_devices(&ioreg_res.stdout);
            let selected_edl: Vec<EdlDevice> = match target_serial {
                Some(s) => edl_list.into_iter().filter(|d| d.serial == s).collect(),
                None => edl_list,
            };
            if selected_edl.len() > 1 {
                let mut st = DeviceStatus::default();
                st.state = "multiple".into();
                st.state_label = state_label("multiple").into();
                st.device_count = selected_edl.len();
                st.warnings = warnings;
                st.warnings.push("检测到多台 9008 (EDL) 设备，请只保留目标手机".into());
                return st;
            }
            if let Some(dev) = selected_edl.into_iter().next() {
                let mut st = DeviceStatus::default();
                st.state = "edl".into();
                st.state_label = state_label("edl").into();
                st.serial = dev.serial;
                st.model = if dev.product_name.is_empty() {
                    "Qualcomm HS-USB QDLoader 9008".into()
                } else {
                    dev.product_name
                };
                st.bootloader_label = "9008 底层模式".into();
                st.device_count = 1;
                st.warnings = warnings;
                return st;
            }
        }
    }

    let mut st = DeviceStatus::default();
    st.warnings = warnings;
    st
}

async fn probe_adb(adb: &str, dev: &AdbDevice, mut warnings: Vec<String>) -> DeviceStatus {
    let mut st = DeviceStatus {
        serial: dev.serial.clone(),
        device_count: 1,
        ..Default::default()
    };

    if dev.state != "device" {
        let mapped = if dev.state.contains("authoriz") || dev.state.starts_with("no") {
            "unauthorized"
        } else if matches!(
            dev.state.as_str(),
            "unauthorized" | "offline" | "recovery" | "sideload" | "bootloader" | "fastbootd"
        ) {
            dev.state.as_str()
        } else {
            "offline"
        };
        st.state = mapped.into();
        st.state_label = state_label(mapped).into();
        st.warnings = warnings;
        return st;
    }

    st.state = "adb".into();
    st.state_label = state_label("adb").into();

    let props_res = run_cmd(adb, &["-s", &dev.serial, "shell", "getprop"], 15).await;
    if props_res.exit_code == 0 || !props_res.stdout.trim().is_empty() {
        let props = parse_getprop(&props_res.stdout);
        st.model = props
            .get("ro.product.model")
            .or_else(|| props.get("ro.product.system.model"))
            .cloned()
            .unwrap_or_default();
        st.device_code = props
            .get("ro.product.device")
            .or_else(|| props.get("ro.product.system.device"))
            .or_else(|| props.get("ro.build.product"))
            .cloned()
            .unwrap_or_default();
        st.display_id = props
            .get("ro.build.display.id")
            .or_else(|| props.get("ro.flyme.version.id"))
            .cloned()
            .unwrap_or_default();
        st.short_flyme = extract_short_flyme(&st.display_id);
        st.android_version = props
            .get("ro.build.version.release")
            .cloned()
            .unwrap_or_default();
        st.security_patch = props
            .get("ro.build.version.security_patch")
            .cloned()
            .unwrap_or_default();
        st.hardware = match props
            .get("ro.board.platform")
            .or_else(|| props.get("ro.hardware"))
            .map(|s| s.trim().to_ascii_lowercase())
            .as_deref()
        {
            Some("kona") => "SM8250".into(),
            Some(other) if !other.is_empty() => other.to_ascii_uppercase(),
            _ => "SM8250".into(),
        };
        st.machine_id = props
            .get("ro.meizu.machine.id")
            .cloned()
            .unwrap_or_default();

        let (prop_unlocked, prop_detail) = parse_unlock_from_props(&props);
        st.props = props;

        // 检测 Root (su) 权限；若具备 su，优先读取内核不可伪造的 /proc/cmdline（避免被 Magisk/Shamiko resetprop 误导）
        let root_res = run_cmd(adb, &["-s", &dev.serial, "shell", "su -c 'id'"], 6).await;
        if root_res.exit_code == 0 && root_res.stdout.contains("uid=0") {
            st.root_available = true;
            st.root_detail = "uid=0 已授权".into();
        } else {
            st.root_available = false;
            st.root_detail = "未检测到 su Root".into();
        }

        if st.root_available {
            let cmdline_res = run_cmd(
                adb,
                &["-s", &dev.serial, "shell", "su -c 'cat /proc/cmdline'"],
                6,
            )
            .await;
            let (cmd_u, cmd_d) = if cmdline_res.exit_code == 0 {
                parse_unlock_from_cmdline(&cmdline_res.stdout)
            } else {
                (None, String::new())
            };
            if cmd_u.is_some() {
                st.bootloader_unlocked = cmd_u;
                st.unlock_source = format!("/proc/cmdline：{cmd_d}");
            } else if prop_unlocked.is_some() {
                st.bootloader_unlocked = prop_unlocked;
                st.unlock_source = format!("系统属性：{prop_detail}");
            }
        } else if prop_unlocked.is_some() {
            st.bootloader_unlocked = prop_unlocked;
            st.unlock_source = format!("系统属性：{prop_detail}");
        }
    } else {
        warnings.push(format!("读取 getprop 失败：{}", props_res.combined()));
    }

    st.bootloader_label = match st.bootloader_unlocked {
        Some(true) => "已解锁".into(),
        Some(false) => "未解锁".into(),
        None => "无法确认".into(),
    };
    st.warnings = warnings;
    st
}

async fn probe_fastboot(fastboot: &str, dev: &FastbootDevice, mut warnings: Vec<String>) -> DeviceStatus {
    let mut st = DeviceStatus {
        serial: dev.serial.clone(),
        device_count: 1,
        ..Default::default()
    };

    let us_res = run_cmd(fastboot, &["-s", &dev.serial, "getvar", "is-userspace"], 10).await;
    let us_vars = parse_fastboot_vars(&us_res.combined());
    st.state = if us_vars
        .get("is-userspace")
        .map(|v| v.eq_ignore_ascii_case("yes"))
        .unwrap_or(false)
    {
        "fastbootd".into()
    } else {
        "bootloader".into()
    };
    st.state_label = state_label(&st.state).into();

    let prod_res = run_cmd(fastboot, &["-s", &dev.serial, "getvar", "product"], 10).await;
    let prod_vars = parse_fastboot_vars(&prod_res.combined());
    if let Some(p) = prod_vars.get("product") {
        st.device_code = p.clone();
    }

    let un_res = run_cmd(fastboot, &["-s", &dev.serial, "getvar", "unlocked"], 10).await;
    let un_vars = parse_fastboot_vars(&un_res.combined());
    st.bootloader_unlocked = match un_vars.get("unlocked").map(|v| v.to_ascii_lowercase()).as_deref() {
        Some("yes" | "true" | "1" | "unlocked") => Some(true),
        Some("no" | "false" | "0" | "locked") => Some(false),
        _ => None,
    };
    st.bootloader_label = match st.bootloader_unlocked {
        Some(true) => "已解锁".into(),
        Some(false) => "未解锁".into(),
        None => "无法确认".into(),
    };
    st.unlock_source = "fastboot getvar unlocked".into();
    if st.bootloader_unlocked.is_none() {
        warnings.push("fastboot getvar unlocked 未返回有效值".into());
    }
    st.warnings = warnings;
    st
}

pub async fn wait_for_state(
    bin_dir: &Path,
    serial: Option<&str>,
    target: &str,
    timeout_secs: u64,
) -> AppResult<DeviceStatus> {
    let deadline = Instant::now() + Duration::from_secs(timeout_secs);
    loop {
        let st = detect_device(bin_dir, serial).await;
        if st.state == target {
            return Ok(st);
        }
        if st.state == "multiple" {
            return Err(AppError::Device("检测到多台设备，已停止等待".into()));
        }
        if Instant::now() >= deadline {
            return Err(AppError::Device(format!(
                "等待设备进入 {target} 超时（{timeout_secs} 秒），最后状态：{}",
                st.state_label
            )));
        }
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ModeSwitchAction {
    AlreadyInTarget(String),
    RunSequence {
        candidates: Vec<(String, Vec<String>)>,
        wait_states: Vec<&'static str>,
        timeout_secs: u64,
        target_label: &'static str,
    },
}

#[derive(Debug, Clone, Serialize)]
pub struct ModeSwitchResult {
    pub switched: bool,
    pub reached_target: bool,
    pub command: String,
    pub message: String,
    pub device: DeviceStatus,
}

fn with_serial(serial: &str, tail: &[&str]) -> Vec<String> {
    let mut args = Vec::with_capacity(tail.len() + 2);
    if !serial.trim().is_empty() {
        args.push("-s".into());
        args.push(serial.trim().into());
    }
    args.extend(tail.iter().map(|s| (*s).to_string()));
    args
}

pub fn plan_mode_switch(
    current: &DeviceStatus,
    target: &str,
    adb_bin: &str,
    fastboot_bin: &str,
) -> AppResult<ModeSwitchAction> {
    let target_norm = target.trim().to_ascii_lowercase();
    if !matches!(target_norm.as_str(), "adb" | "fastboot" | "edl") {
        return Err(AppError::Device(format!(
            "不支持的目标模式：{target}（仅支持 adb / fastboot / edl）"
        )));
    }

    match current.state.as_str() {
        "disconnected" => {
            return Err(AppError::Device(
                "未检测到已连接的设备，请先用数据线连接手机".into(),
            ));
        }
        "multiple" => {
            return Err(AppError::Device(
                "检测到多台设备，请只保留目标手机后再切换模式".into(),
            ));
        }
        "unauthorized" => {
            return Err(AppError::Device(
                "手机尚未授权 USB 调试，请在屏幕点击允许后再切换".into(),
            ));
        }
        "offline" => {
            return Err(AppError::Device(
                "设备处于 offline 状态，请重新插拔数据线后再试".into(),
            ));
        }
        "edl" => {
            if target_norm == "edl" {
                return Ok(ModeSwitchAction::AlreadyInTarget(
                    "设备当前已处于 9008 (EDL) 模式".into(),
                ));
            }
            return Err(AppError::Device(
                "当前处于 9008 (EDL) 底层模式，无法通过命令软件退出；请长按手机电源键约 10–15 秒强制重启退出 9008".into(),
            ));
        }
        "adb" | "recovery" | "sideload" => match target_norm.as_str() {
            "adb" => {
                if current.state == "adb" {
                    return Ok(ModeSwitchAction::AlreadyInTarget(
                        "设备当前已处于 ADB 系统模式".into(),
                    ));
                }
                Ok(ModeSwitchAction::RunSequence {
                    candidates: vec![(
                        adb_bin.to_string(),
                        with_serial(&current.serial, &["reboot"]),
                    )],
                    wait_states: vec!["adb"],
                    timeout_secs: 75,
                    target_label: "ADB",
                })
            }
            "fastboot" => Ok(ModeSwitchAction::RunSequence {
                candidates: vec![(
                    adb_bin.to_string(),
                    with_serial(&current.serial, &["reboot", "bootloader"]),
                )],
                wait_states: vec!["bootloader", "fastboot"],
                timeout_secs: 35,
                target_label: "Fastboot",
            }),
            "edl" => Ok(ModeSwitchAction::RunSequence {
                candidates: vec![(
                    adb_bin.to_string(),
                    with_serial(&current.serial, &["reboot", "edl"]),
                )],
                wait_states: vec!["edl"],
                timeout_secs: 25,
                target_label: "9008 (EDL)",
            }),
            _ => unreachable!(),
        },
        "bootloader" | "fastboot" | "fastbootd" => match target_norm.as_str() {
            "adb" => Ok(ModeSwitchAction::RunSequence {
                candidates: vec![(
                    fastboot_bin.to_string(),
                    with_serial(&current.serial, &["reboot"]),
                )],
                wait_states: vec!["adb"],
                timeout_secs: 75,
                target_label: "ADB",
            }),
            "fastboot" => {
                if current.state != "fastbootd" {
                    return Ok(ModeSwitchAction::AlreadyInTarget(
                        "设备当前已处于 Fastboot 模式".into(),
                    ));
                }
                Ok(ModeSwitchAction::RunSequence {
                    candidates: vec![(
                        fastboot_bin.to_string(),
                        with_serial(&current.serial, &["reboot", "bootloader"]),
                    )],
                    wait_states: vec!["bootloader", "fastboot"],
                    timeout_secs: 30,
                    target_label: "Fastboot",
                })
            }
            "edl" => Ok(ModeSwitchAction::RunSequence {
                candidates: vec![
                    (
                        fastboot_bin.to_string(),
                        with_serial(&current.serial, &["oem", "edl"]),
                    ),
                    (
                        fastboot_bin.to_string(),
                        with_serial(&current.serial, &["reboot-edl"]),
                    ),
                ],
                wait_states: vec!["edl"],
                timeout_secs: 25,
                target_label: "9008 (EDL)",
            }),
            _ => unreachable!(),
        },
        other => Err(AppError::Device(format!(
            "当前设备状态（{other}）暂不支持直接切换模式"
        ))),
    }
}

pub async fn switch_device_mode(bin_dir: &Path, target: &str) -> AppResult<ModeSwitchResult> {
    let adb = resolve_tool("adb", bin_dir)
        .map(|p| p.display().to_string())
        .unwrap_or_else(|| "adb".into());
    let fastboot = resolve_tool("fastboot", bin_dir)
        .map(|p| p.display().to_string())
        .unwrap_or_else(|| "fastboot".into());

    let current = detect_device(bin_dir, None).await;
    let action = plan_mode_switch(&current, target, &adb, &fastboot)?;

    match action {
        ModeSwitchAction::AlreadyInTarget(msg) => Ok(ModeSwitchResult {
            switched: false,
            reached_target: true,
            command: String::new(),
            message: msg,
            device: current,
        }),
        ModeSwitchAction::RunSequence {
            candidates,
            wait_states,
            timeout_secs,
            target_label,
        } => {
            let mut executed_cmd = String::new();
            let mut last_err = String::new();
            let mut cmd_ok = false;

            for (prog, args) in &candidates {
                let arg_refs: Vec<&str> = args.iter().map(|s| s.as_str()).collect();
                let preview = format!(
                    "{} {}",
                    Path::new(prog)
                        .file_name()
                        .and_then(|n| n.to_str())
                        .unwrap_or(prog),
                    arg_refs.join(" ")
                );
                let out = run_cmd(prog, &arg_refs, 15).await;
                if out.exit_code == 0 {
                    executed_cmd = preview;
                    cmd_ok = true;
                    break;
                }
                let detail = out.combined();
                last_err = if detail.is_empty() {
                    format!("{preview} 退出码 {}", out.exit_code)
                } else {
                    format!("{preview} 失败：{detail}")
                };
            }

            if !cmd_ok {
                let extra = if target.eq_ignore_ascii_case("edl")
                    && matches!(
                        current.state.as_str(),
                        "bootloader" | "fastboot" | "fastbootd"
                    ) {
                    "（当前 Bootloader 可能未开放 fastboot 切 9008，可先切回 ADB 再进 9008，或使用工程线/按键组合）"
                } else {
                    ""
                };
                return Err(AppError::Device(format!("{last_err}{extra}")));
            }

            tokio::time::sleep(Duration::from_millis(1200)).await;
            let deadline = Instant::now() + Duration::from_secs(timeout_secs);
            let mut latest = detect_device(bin_dir, None).await;
            loop {
                if wait_states.contains(&latest.state.as_str()) {
                    return Ok(ModeSwitchResult {
                        switched: true,
                        reached_target: true,
                        command: executed_cmd,
                        message: format!("已切换到 {target_label} 模式"),
                        device: latest,
                    });
                }
                if Instant::now() >= deadline {
                    return Ok(ModeSwitchResult {
                        switched: true,
                        reached_target: false,
                        command: executed_cmd,
                        message: format!(
                            "切换指令已发送，暂未检测到 {target_label}（设备可能仍在重启或等待锁屏解锁），请稍后点击刷新"
                        ),
                        device: latest,
                    });
                }
                tokio::time::sleep(Duration::from_millis(1500)).await;
                latest = detect_device(bin_dir, None).await;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_ioreg_detects_qualcomm_9008_device() {
        let sample = r#"
  | | +-o USB3 Gen2 Hub@02200000  <class IOUSBHostDevice>
  | |   {
  | |     "idVendor" = 1452
  | |     "idProduct" = 32780
  | |   }
  | | +-o QUSB_BULK_CID:0403_SN:A1B2C3D4@02110000  <class IOUSBHostDevice>
  | |   {
  | |     "USB Product Name" = "QUSB_BULK_CID:0403_SN:A1B2C3D4"
  | |     "idVendor" = 1478
  | |     "idProduct" = 36872
  | |     "locationID" = 34668544
  | |     "USB Serial Number" = "A1B2C3D4"
  | |   }
  | | +-o SD865-MTP@02120000  <class IOUSBHostDevice>
  | |   {
  | |     "idVendor" = 1478
  | |     "idProduct" = 36880
  | |   }
"#;
        let devs = parse_ioreg_edl_devices(sample);
        assert_eq!(devs.len(), 1);
        assert_eq!(devs[0].serial, "A1B2C3D4");
        assert_eq!(devs[0].product_name, "QUSB_BULK_CID:0403_SN:A1B2C3D4");
    }

    #[test]
    fn parse_ioreg_falls_back_to_location_id_when_serial_missing() {
        let sample = r#"
  | +-o QDLoader 9008@02110000  <class IOUSBHostDevice>
  |   {
  |     "idVendor" = 1478
  |     "idProduct" = 36872
  |     "locationID" = 34668544
  |   }
"#;
        let devs = parse_ioreg_edl_devices(sample);
        assert_eq!(devs.len(), 1);
        assert_eq!(devs[0].serial, "0x2110000");
    }

    #[test]
    fn plan_mode_switch_covers_adb_fastboot_and_edl() {
        let mut adb_dev = DeviceStatus::default();
        adb_dev.state = "adb".into();
        adb_dev.serial = "Z91".into();

        assert!(matches!(
            plan_mode_switch(&adb_dev, "adb", "adb", "fastboot").unwrap(),
            ModeSwitchAction::AlreadyInTarget(_)
        ));
        match plan_mode_switch(&adb_dev, "fastboot", "adb", "fastboot").unwrap() {
            ModeSwitchAction::RunSequence { candidates, wait_states, .. } => {
                assert_eq!(candidates[0].0, "adb");
                assert_eq!(candidates[0].1, vec!["-s", "Z91", "reboot", "bootloader"]);
                assert!(wait_states.contains(&"bootloader"));
            }
            _ => panic!("expected RunSequence"),
        }
        match plan_mode_switch(&adb_dev, "edl", "adb", "fastboot").unwrap() {
            ModeSwitchAction::RunSequence { candidates, wait_states, .. } => {
                assert_eq!(candidates[0].1, vec!["-s", "Z91", "reboot", "edl"]);
                assert_eq!(wait_states, vec!["edl"]);
            }
            _ => panic!("expected RunSequence"),
        }

        let mut fb_dev = DeviceStatus::default();
        fb_dev.state = "bootloader".into();
        fb_dev.serial = "Z91".into();
        match plan_mode_switch(&fb_dev, "adb", "adb", "fastboot").unwrap() {
            ModeSwitchAction::RunSequence { candidates, wait_states, .. } => {
                assert_eq!(candidates[0].0, "fastboot");
                assert_eq!(candidates[0].1, vec!["-s", "Z91", "reboot"]);
                assert_eq!(wait_states, vec!["adb"]);
            }
            _ => panic!("expected RunSequence"),
        }
        match plan_mode_switch(&fb_dev, "edl", "adb", "fastboot").unwrap() {
            ModeSwitchAction::RunSequence { candidates, .. } => {
                assert_eq!(candidates.len(), 2);
                assert_eq!(candidates[0].1, vec!["-s", "Z91", "oem", "edl"]);
                assert_eq!(candidates[1].1, vec!["-s", "Z91", "reboot-edl"]);
            }
            _ => panic!("expected RunSequence"),
        }

        let mut edl_dev = DeviceStatus::default();
        edl_dev.state = "edl".into();
        assert!(plan_mode_switch(&edl_dev, "adb", "adb", "fastboot").is_err());
        assert!(matches!(
            plan_mode_switch(&edl_dev, "edl", "adb", "fastboot").unwrap(),
            ModeSwitchAction::AlreadyInTarget(_)
        ));
    }
}
