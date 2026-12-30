//! 硬编码分区安全分级与刷机前安全门禁。
//!
//! 任何写入、擦除、重建分区的命令在生成执行计划和真正执行前都必须通过本模块校验。
//! 安全规则全部编译期硬编码，不接受外部配置文件放宽。

use crate::error::{AppError, AppResult};
use serde::Serialize;
use std::collections::{HashMap, HashSet};

/// 永久黑名单（21 项）：任何模式下严禁擦除或写入（基带 / IMEI / 指纹校准 / 持久化数据）。
pub const FORBIDDEN_PARTITIONS: &[&str] = &[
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

/// 默认保护的底层引导链（17 项）：同大版本默认跳过；跨大版本存在高通 PIL/XPU 内存表偏移时，
/// 仅在全套通过 MBN v6 `ARB == 0` 校验且按原子顺序一次性刷齐时允许同步写入，严禁单刷其中某一项。
pub const PROTECTED_BOOTLOADER_PARTITIONS: &[&str] = &[
    "xbl",
    "xbl_config",
    "abl",
    "tz",
    "hyp",
    "aop",
    "devcfg",
    "cmnlib",
    "cmnlib64",
    "qupfw",
    "imagefv",
    "keymaster",
    "uefisecapp",
    "featenabler",
    "multiimgoem",
    "multiimgqti",
    "storsec",
];

/// 跨大版本原子刷写底层引导链时的强制顺序：
/// `xbl` 与 `xbl_config` 放最前（若 ABL 拒绝写入 critical 分区可在改动 `devcfg/tz` 前零损伤中止），
/// `abl` 放最后，且所有 11 项必须在同一轮 Bootloader 会话内一次写齐，严禁中途重启或单刷子集。
pub const ATOMIC_BOOTLOADER_FLASH_ORDER: &[&str] = &[
    "xbl",
    "xbl_config",
    "tz",
    "hyp",
    "aop",
    "devcfg",
    "cmnlib",
    "cmnlib64",
    "qupfw",
    "imagefv",
    "abl",
];

/// 默认安全线刷集合中的引导与 AVB 校验分区。
pub const SAFE_BOOT_PARTITIONS: &[&str] = &["boot", "dtbo", "vbmeta", "vbmeta_system"];

/// 可选配套无线固件（默认开启）。
pub const RADIO_PARTITIONS: &[&str] = &["modem", "dsp", "bluetooth"];

/// 动态分区在 fastbootd 阶段的推荐刷写顺序。
pub const DYNAMIC_FLASH_PRIORITY: &[&str] = &["system", "vendor", "system_ext", "product", "odm"];

pub const PHONE_DEVICE_PROP_KEYS: &[&str] = &[
    "ro.product.device",
    "ro.product.system.device",
    "ro.product.vendor.device",
    "ro.product.product.device",
    "ro.product.odm.device",
    "ro.build.product",
];

#[derive(Debug, Clone, Serialize)]
pub struct PartitionPolicy {
    pub partition: String,
    pub category: String,
    pub category_label: String,
    pub allowed: bool,
    pub mode: String,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct DeviceMatchResult {
    pub matched: bool,
    pub package_codes: Vec<String>,
    pub device_codes: Vec<String>,
    pub message: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct VersionRelation {
    pub direction: String, // downgrade | upgrade | same | unknown
    pub cross_major: bool,
    pub package_android: Option<u32>,
    pub device_android: Option<u32>,
    pub package_flyme: Option<u32>,
    pub device_flyme: Option<u32>,
    pub summary: String,
    pub short_label: String,
}

pub fn category_label(category: &str) -> &'static str {
    match category {
        "forbidden" => "永久黑名单",
        "protected_bootloader" => "底层引导链（默认保护）",
        "dynamic" => "动态分区",
        "boot" => "引导与校验",
        "radio" => "无线固件",
        _ => "未知分区",
    }
}

pub fn normalize_partition_name(name: &str) -> AppResult<String> {
    let trimmed = name.trim();
    if trimmed.is_empty() || trimmed.len() > 64 {
        return Err(AppError::Safety(format!("分区名长度非法：{name:?}")));
    }
    if !trimmed
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
    {
        return Err(AppError::Safety(format!("分区名包含非法字符：{name:?}")));
    }
    Ok(trimmed.to_string())
}

pub fn is_forbidden(partition: &str) -> bool {
    match normalize_partition_name(partition) {
        Ok(norm) => FORBIDDEN_PARTITIONS.contains(&norm.as_str()),
        Err(_) => true,
    }
}

#[allow(dead_code)]
pub fn is_protected_bootloader(partition: &str) -> bool {
    PROTECTED_BOOTLOADER_PARTITIONS.contains(&partition)
}

pub fn classify_partition(
    partition: &str,
    dynamic_partitions: &HashSet<String>,
    include_bootloader: bool,
) -> AppResult<PartitionPolicy> {
    let part = normalize_partition_name(partition)?;
    if FORBIDDEN_PARTITIONS.contains(&part.as_str()) {
        return Ok(PartitionPolicy {
            partition: part,
            category: "forbidden".into(),
            category_label: category_label("forbidden").into(),
            allowed: false,
            mode: "blocked".into(),
            reason: "永久黑名单分区，任何模式下严禁擦除或写入（基带校准/持久化数据）".into(),
        });
    }
    if PROTECTED_BOOTLOADER_PARTITIONS.contains(&part.as_str()) {
        if include_bootloader {
            return Ok(PartitionPolicy {
                partition: part,
                category: "protected_bootloader".into(),
                category_label: category_label("protected_bootloader").into(),
                allowed: true,
                mode: "bootloader".into(),
                reason: "已显式开启底层引导链刷写并完成二次确认".into(),
            });
        }
        return Ok(PartitionPolicy {
            partition: part,
            category: "protected_bootloader".into(),
            category_label: category_label("protected_bootloader").into(),
            allowed: false,
            mode: "skipped".into(),
            reason: "底层引导链默认保护，避免触发 ARB 防回滚或回锁 Bootloader".into(),
        });
    }
    if dynamic_partitions.contains(&part) {
        return Ok(PartitionPolicy {
            partition: part,
            category: "dynamic".into(),
            category_label: category_label("dynamic").into(),
            allowed: true,
            mode: "fastbootd".into(),
            reason: "动态分区：在 fastbootd 阶段按清单字节大小重建并刷入".into(),
        });
    }
    if SAFE_BOOT_PARTITIONS.contains(&part.as_str()) {
        return Ok(PartitionPolicy {
            partition: part,
            category: "boot".into(),
            category_label: category_label("boot").into(),
            allowed: true,
            mode: "bootloader".into(),
            reason: "默认安全引导与校验分区".into(),
        });
    }
    if RADIO_PARTITIONS.contains(&part.as_str()) {
        return Ok(PartitionPolicy {
            partition: part,
            category: "radio".into(),
            category_label: category_label("radio").into(),
            allowed: true,
            mode: "bootloader".into(),
            reason: "配套无线固件（modem / dsp / bluetooth）".into(),
        });
    }
    Ok(PartitionPolicy {
        partition: part,
        category: "unknown".into(),
        category_label: category_label("unknown").into(),
        allowed: false,
        mode: "skipped".into(),
        reason: "未知分区，默认拒绝写入".into(),
    })
}

pub fn validate_partition_write(
    partition: &str,
    dynamic_partitions: &HashSet<String>,
    include_bootloader: bool,
) -> AppResult<PartitionPolicy> {
    let policy = classify_partition(partition, dynamic_partitions, include_bootloader)?;
    if !policy.allowed {
        return Err(AppError::Safety(format!(
            "禁止写入分区 {}（{}）",
            policy.partition, policy.reason
        )));
    }
    Ok(policy)
}

pub fn device_codes_from_props(props: &HashMap<String, String>) -> Vec<String> {
    let mut codes = Vec::new();
    for key in PHONE_DEVICE_PROP_KEYS {
        if let Some(val) = props.get(*key) {
            let trimmed = val.trim();
            if !trimmed.is_empty() && !codes.iter().any(|c| c == trimmed) {
                codes.push(trimmed.to_string());
            }
        }
    }
    codes
}

pub fn check_device_match(
    package_codes: &[String],
    device_code: &str,
    device_props: &HashMap<String, String>,
) -> DeviceMatchResult {
    let mut pkg_codes = Vec::new();
    for c in package_codes {
        let t = c.trim();
        if !t.is_empty() && !pkg_codes.iter().any(|x| x == t) {
            pkg_codes.push(t.to_string());
        }
    }

    let mut phone_codes = Vec::new();
    let dc = device_code.trim();
    if !dc.is_empty() {
        phone_codes.push(dc.to_string());
    }
    for c in device_codes_from_props(device_props) {
        if !phone_codes.iter().any(|x| x == &c) {
            phone_codes.push(c);
        }
    }

    if pkg_codes.is_empty() {
        return DeviceMatchResult {
            matched: false,
            package_codes: pkg_codes,
            device_codes: phone_codes,
            message: "刷机包缺少设备代号，无法校验机型".into(),
        };
    }
    if phone_codes.is_empty() {
        return DeviceMatchResult {
            matched: false,
            package_codes: pkg_codes,
            device_codes: phone_codes,
            message: "当前未读取到手机设备代号，无法校验机型".into(),
        };
    }

    let pkg_set: HashSet<&str> = pkg_codes.iter().map(|s| s.as_str()).collect();
    let mut common: Vec<&str> = phone_codes
        .iter()
        .map(|s| s.as_str())
        .filter(|c| pkg_set.contains(c))
        .collect();
    common.sort_unstable();
    common.dedup();

    if !common.is_empty() {
        let message = format!("{} 匹配", common.join(" / "));
        return DeviceMatchResult {
            matched: true,
            package_codes: pkg_codes,
            device_codes: phone_codes,
            message,
        };
    }

    // 魅族 17 Pro 在 Fastboot (bootloader) 模式下 ABL 上报的 `getvar product` 为内部主板代号 `M1971` / `M2091`，
    // 而官方 OTA 刷机包声明为 `meizu17Pro`；仅在纯 Fastboot 已知硬件代号且不包含冲突代号（如 meizu17）时放行。
    let is_meizu17pro_pkg = pkg_codes.iter().any(|c| c == "meizu17Pro");
    let is_meizu17pro_fb = phone_codes
        .iter()
        .any(|c| c.eq_ignore_ascii_case("M1971") || c.eq_ignore_ascii_case("M2091"))
        && !phone_codes.iter().any(|c| c == "meizu17");
    if is_meizu17pro_pkg && is_meizu17pro_fb {
        return DeviceMatchResult {
            matched: true,
            package_codes: pkg_codes,
            device_codes: phone_codes,
            message: "meizu17Pro (Fastboot M1971) 匹配".into(),
        };
    }

    let message = format!(
        "机型不匹配：刷机包要求 {}，当前手机为 {}",
        pkg_codes.join(" / "),
        phone_codes.join(" / ")
    );
    DeviceMatchResult {
        matched: false,
        package_codes: pkg_codes,
        device_codes: phone_codes,
        message,
    }
}

pub fn validate_bootloader_unlocked(unlocked: Option<bool>) -> AppResult<()> {
    match unlocked {
        Some(true) => Ok(()),
        Some(false) => Err(AppError::Safety(
            "Bootloader 处于锁定状态。请先自行完成官方解锁并退出 Flyme 账号，本工具不会尝试解锁或回锁 Bootloader。".into(),
        )),
        None => Err(AppError::Safety(
            "无法确认 Bootloader 解锁状态，拒绝写入手机".into(),
        )),
    }
}

/// 原子底层引导链硬性安全门禁：
/// 1. 严禁单刷或部分刷写底层链（必须同时包含 `xbl`、`tz`、`devcfg`、`abl` 等完整集合，防止单刷 `devcfg` 导致黑屏掉 9008）；
/// 2. 每一项必须为合法高通 MBN v6 且 `ARB == 0`，否则硬拒绝。
pub fn validate_atomic_bootloader_chain(items: &[(&str, Option<u32>)]) -> AppResult<()> {
    if items.is_empty() {
        return Err(AppError::Safety("底层引导链为空，拒绝启用底层同步".into()));
    }
    let names: HashSet<&str> = items.iter().map(|(n, _)| *n).collect();
    for &must in &["xbl", "xbl_config", "tz", "hyp", "devcfg", "abl"] {
        if !names.contains(must) {
            return Err(AppError::Safety(format!(
                "底层引导链不完整（缺少 {must}），严禁单刷或部分刷写底层分区，避免 XBL/TZ 失配黑屏掉 9008"
            )));
        }
    }
    for &(part, arb) in items {
        if is_forbidden(part) {
            return Err(AppError::Safety(format!("底层链包含黑名单分区：{part}")));
        }
        match arb {
            Some(0) => {}
            Some(v) => {
                return Err(AppError::Safety(format!(
                    "底层分区 {part} 的防回滚版本 ARB={v} (>0)，拒绝刷写以防触发硬砖"
                )));
            }
            None => {
                return Err(AppError::Safety(format!(
                    "底层分区 {part} 缺少可校验的高通 MBN v6 头，拒绝刷写"
                )));
            }
        }
    }
    Ok(())
}

fn parse_android_major(value: &str) -> Option<u32> {
    let digits: String = value
        .trim()
        .chars()
        .take_while(|c| c.is_ascii_digit())
        .collect();
    if digits.is_empty() {
        None
    } else {
        digits.parse().ok()
    }
}

fn parse_flyme_tuple(value: &str) -> Option<Vec<u32>> {
    let lower = value.to_ascii_lowercase();
    let idx = lower.find("flyme")?;
    let tail = &value[idx + 5..];
    let start = tail.find(|c: char| c.is_ascii_digit())?;
    let num_str: String = tail[start..]
        .chars()
        .take_while(|c| c.is_ascii_digit() || *c == '.')
        .collect();
    let parts: Vec<u32> = num_str
        .split('.')
        .filter(|s| !s.is_empty())
        .filter_map(|s| s.parse::<u32>().ok())
        .collect();
    if parts.is_empty() {
        None
    } else {
        Some(parts)
    }
}

fn short_flyme_ver(tuple: &Option<Vec<u32>>) -> String {
    match tuple {
        Some(v) if v.len() >= 2 => format!("{}.{}", v[0], v[1]),
        Some(v) if !v.is_empty() => format!("{}", v[0]),
        _ => "?".into(),
    }
}

pub fn analyze_version_relation(
    pkg_display: &str,
    pkg_android: &str,
    dev_display: &str,
    dev_android: &str,
) -> VersionRelation {
    let pa = parse_android_major(pkg_android);
    let da = parse_android_major(dev_android);
    let pt = parse_flyme_tuple(pkg_display);
    let dt = parse_flyme_tuple(dev_display);
    let pf = pt.as_ref().and_then(|v| v.first().copied());
    let df = dt.as_ref().and_then(|v| v.first().copied());

    let mut direction = "unknown";
    let mut cross_major = false;

    if let (Some(p), Some(d)) = (pa, da) {
        if p < d {
            direction = "downgrade";
            cross_major = true;
        } else if p > d {
            direction = "upgrade";
            cross_major = true;
        } else {
            direction = "same";
        }
    } else if let (Some(p), Some(d)) = (pf, df) {
        if p < d {
            direction = "downgrade";
            cross_major = true;
        } else if p > d {
            direction = "upgrade";
            cross_major = true;
        } else {
            direction = "same";
        }
    }

    if (direction == "same" || direction == "unknown") && pt.is_some() && dt.is_some() {
        let pv = pt.as_ref().unwrap();
        let dv = dt.as_ref().unwrap();
        let len = pv.len().max(dv.len());
        let mut cmp = std::cmp::Ordering::Equal;
        for i in 0..len {
            let a = *pv.get(i).unwrap_or(&0);
            let b = *dv.get(i).unwrap_or(&0);
            if a != b {
                cmp = a.cmp(&b);
                break;
            }
        }
        direction = match cmp {
            std::cmp::Ordering::Less => "downgrade",
            std::cmp::Ordering::Greater => "upgrade",
            std::cmp::Ordering::Equal => "same",
        };
    }

    if let (Some(p), Some(d)) = (pf, df) {
        if p != d {
            cross_major = true;
        }
    }

    let label = match direction {
        "downgrade" if cross_major => "跨大版本降级",
        "downgrade" => "降级",
        "upgrade" if cross_major => "跨大版本升级",
        "upgrade" => "升级",
        "same" => "同版本重刷",
        _ => "版本方向待确认",
    };

    let short_label = if pt.is_some() && dt.is_some() {
        format!(
            "{} ({} → {})",
            match direction {
                "downgrade" => "降级",
                "upgrade" => "升级",
                "same" => "同版本",
                _ => "线刷",
            },
            short_flyme_ver(&dt),
            short_flyme_ver(&pt)
        )
    } else {
        label.to_string()
    };

    let p_desc = if pkg_display.is_empty() {
        "未知版本"
    } else {
        pkg_display
    };
    let d_desc = if dev_display.is_empty() {
        "未知版本"
    } else {
        dev_display
    };
    let summary = format!("{label}：手机 {d_desc} → 刷机包 {p_desc}");

    VersionRelation {
        direction: direction.into(),
        cross_major,
        package_android: pa,
        device_android: da,
        package_flyme: pf,
        device_flyme: df,
        summary,
        short_label,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn forbidden_partitions_are_always_blocked() {
        let dyn_set: HashSet<String> = ["system", "modemst1", "persist"]
            .into_iter()
            .map(String::from)
            .collect();
        for &part in FORBIDDEN_PARTITIONS {
            let res = validate_partition_write(part, &dyn_set, true);
            assert!(res.is_err(), "expected {part} to be blocked even with include_bootloader=true");
        }
    }

    #[test]
    fn protected_bootloader_is_skipped_by_default() {
        let dyn_set = HashSet::new();
        for &part in PROTECTED_BOOTLOADER_PARTITIONS {
            let policy = classify_partition(part, &dyn_set, false).unwrap();
            assert!(!policy.allowed);
            assert_eq!(policy.mode, "skipped");
        }
    }

    #[test]
    fn safe_partitions_are_allowed() {
        let dyn_set: HashSet<String> = ["system", "vendor", "system_ext"]
            .into_iter()
            .map(String::from)
            .collect();
        for p in ["system", "vendor", "system_ext", "boot", "dtbo", "vbmeta", "vbmeta_system", "modem", "dsp", "bluetooth"] {
            assert!(validate_partition_write(p, &dyn_set, false).is_ok());
        }
    }

    #[test]
    fn version_relation_detects_cross_major_downgrade() {
        let rel = analyze_version_relation("Flyme 9.0.0.3A", "11", "Flyme 10.5.0.0A", "13");
        assert_eq!(rel.direction, "downgrade");
        assert!(rel.cross_major);
        assert_eq!(rel.short_label, "降级 (10.5 → 9.0)");
    }

    #[test]
    fn device_match_requires_exact_intersection() {
        let mut props = HashMap::new();
        props.insert("ro.product.device".into(), "meizu17Pro".into());
        let ok = check_device_match(&["meizu17Pro".into()], "meizu17Pro", &props);
        assert!(ok.matched);
        let bad = check_device_match(&["meizu17".into()], "meizu17Pro", &props);
        assert!(!bad.matched);
        let fb_ok = check_device_match(&["meizu17Pro".into()], "M1971", &HashMap::new());
        assert!(fb_ok.matched);
    }

    #[test]
    fn atomic_bootloader_chain_rejects_partial_or_nonzero_arb() {
        assert!(validate_atomic_bootloader_chain(&[("devcfg", Some(0))]).is_err());
        let bad_arb = vec![
            ("xbl", Some(0)),
            ("xbl_config", Some(0)),
            ("tz", Some(1)),
            ("hyp", Some(0)),
            ("devcfg", Some(0)),
            ("abl", Some(0)),
        ];
        assert!(validate_atomic_bootloader_chain(&bad_arb).is_err());
        let good = vec![
            ("xbl", Some(0)),
            ("xbl_config", Some(0)),
            ("tz", Some(0)),
            ("hyp", Some(0)),
            ("aop", Some(0)),
            ("devcfg", Some(0)),
            ("cmnlib", Some(0)),
            ("cmnlib64", Some(0)),
            ("qupfw", Some(0)),
            ("imagefv", Some(0)),
            ("abl", Some(0)),
        ];
        assert!(validate_atomic_bootloader_chain(&good).is_ok());
    }
}
