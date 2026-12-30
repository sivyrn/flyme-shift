//! 只读解析 Flyme Block OTA（update.zip）。
//!
//! 绝不执行 updater-script，不解压大镜像；仅校验结构、读取元数据、
//! dynamic_partitions_op_list、transfer.list 头部与 updater-script 分区映射。

use crate::error::{AppError, AppResult};
use crate::safety::{
    classify_partition, normalize_partition_name, validate_partition_write, FORBIDDEN_PARTITIONS,
};
use crate::sdat2img::{parse_transfer_list, BLOCK_SIZE};
use crate::super_lp::parse_mbn_v6_metadata;
use regex::Regex;
use serde::Serialize;
use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::io::Read;
use std::path::Path;
use zip::ZipArchive;

const METADATA_PATH: &str = "META-INF/com/android/metadata";
const BUILD_PROP_PATH: &str = "META-INF/build.prop";
const SW_VERSION_PATH: &str = "META-INF/sw_version";
const OP_LIST_PATH: &str = "dynamic_partitions_op_list";
const UPDATER_SCRIPT_PATH: &str = "META-INF/com/google/android/updater-script";
const BOOT_IMAGE_PATH: &str = "boot.img";
const MAX_SMALL_TEXT_BYTES: u64 = 8 * 1024 * 1024;

#[derive(Debug, Clone, Serialize)]
pub struct DynamicOp {
    pub op: String,
    pub partition: Option<String>,
    pub group: Option<String>,
    pub size: Option<u64>,
    pub raw: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct DynamicPartition {
    pub name: String,
    pub group: String,
    pub size: u64,
    pub image_size: u64,
    pub image_blocks: u64,
    pub source_new: String,
    pub source_transfer: String,
    pub transfer_version: u32,
    pub new_blocks: u64,
    pub zero_blocks: u64,
    pub erase_blocks: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct FirmwareEntry {
    pub partition: String,
    pub source: String,
    pub size: u64,
    pub selected: bool,
    pub source_exists: bool,
    pub category: String,
    pub category_label: String,
    pub default_allowed: bool,
    pub mode: String,
    pub reason: String,
    pub conditional: bool,
    pub condition: Option<String>,
    pub arb_version: Option<u32>,
    pub sw_id: Option<u32>,
    pub oem_id: Option<u32>,
}

#[derive(Debug, Clone, Serialize)]
pub struct PackageInfo {
    pub path: String,
    pub file_size: u64,
    pub ota_type: String,
    pub device_codes: Vec<String>,
    pub models: Vec<String>,
    pub flyme_model: String,
    pub display_id: String,
    pub android_version: String,
    pub sdk_level: Option<u32>,
    pub security_patch: String,
    pub timestamp: Option<u64>,
    pub build_fingerprint: String,
    pub sw_version: String,
    pub primary_device_code: String,
    pub primary_model: String,
    pub dynamic_groups: HashMap<String, u64>,
    pub dynamic_ops: Vec<DynamicOp>,
    pub dynamic_partitions: Vec<DynamicPartition>,
    pub removed_partitions: Vec<String>,
    pub firmware: Vec<FirmwareEntry>,
    pub boot_image: String,
    pub total_flash_bytes: u64,
    pub safe_partition_count: usize,
    pub skipped_bootloader_count: usize,
    pub warnings: Vec<String>,
}

pub fn safe_relative_path(name: &str) -> AppResult<String> {
    if name.is_empty() {
        return Err(AppError::Package("刷机包内存在空路径".into()));
    }
    if name.contains('\\') || name.contains('\0') {
        return Err(AppError::Package(format!("刷机包内路径包含非法字符：{name:?}")));
    }
    if name.starts_with('/') {
        return Err(AppError::Package(format!("刷机包内不允许绝对路径：{name}")));
    }
    for part in name.split('/') {
        if part.is_empty() || part == "." || part == ".." {
            return Err(AppError::Package(format!(
                "刷机包内路径存在目录穿越风险：{name:?}"
            )));
        }
    }
    Ok(name.to_string())
}

fn read_small_text(zf: &mut ZipArchive<File>, name: &str, required: bool) -> AppResult<Option<String>> {
    let mut entry = match zf.by_name(name) {
        Ok(f) => f,
        Err(_) => {
            if required {
                return Err(AppError::Package(format!("刷机包缺少必要文件：{name}")));
            }
            return Ok(None);
        }
    };
    if entry.encrypted() {
        return Err(AppError::Package(format!("刷机包条目已加密，拒绝解析：{name}")));
    }
    if entry.size() > MAX_SMALL_TEXT_BYTES {
        return Err(AppError::Package(format!(
            "刷机包内文本文件异常过大：{name}（{} 字节）",
            entry.size()
        )));
    }
    let mut buf = Vec::with_capacity(entry.size() as usize);
    entry
        .by_ref()
        .take(MAX_SMALL_TEXT_BYTES + 1)
        .read_to_end(&mut buf)
        .map_err(|e| AppError::Package(format!("读取 {name} 失败：{e}")))?;
    if buf.len() as u64 > MAX_SMALL_TEXT_BYTES {
        return Err(AppError::Package(format!("刷机包内文本文件异常过大：{name}")));
    }
    let text = String::from_utf8(buf)
        .map_err(|e| AppError::Package(format!("刷机包内文件 {name} 不是有效 UTF-8：{e}")))?;
    Ok(Some(text.strip_prefix('\u{feff}').unwrap_or(&text).to_string()))
}

fn parse_kv(text: &str) -> HashMap<String, String> {
    let mut map = HashMap::new();
    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some((k, v)) = line.split_once('=') {
            let key = k.trim();
            if !key.is_empty() {
                map.insert(key.to_string(), v.trim().to_string());
            }
        }
    }
    map
}

fn is_valid_group_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
}

fn known_firmware_partition(basename: &str) -> Option<&'static str> {
    match basename {
        "boot.img" => Some("boot"),
        "dtbo.img" => Some("dtbo"),
        "vbmeta.mbn" | "vbmeta.img" => Some("vbmeta"),
        "vbmeta_system.img" => Some("vbmeta_system"),
        "NON-HLOS.bin" => Some("modem"),
        "dspso.bin" => Some("dsp"),
        "BTFM.bin" => Some("bluetooth"),
        "xbl.elf" => Some("xbl"),
        "xbl_config.elf" => Some("xbl_config"),
        "abl.elf" => Some("abl"),
        "tz.mbn" => Some("tz"),
        "hyp.mbn" => Some("hyp"),
        "aop.mbn" => Some("aop"),
        "devcfg.mbn" => Some("devcfg"),
        "cmnlib.mbn" => Some("cmnlib"),
        "cmnlib64.mbn" => Some("cmnlib64"),
        "qupv3fw.elf" => Some("qupfw"),
        "imagefv.elf" => Some("imagefv"),
        "keymaster.mbn" | "keymaster64.mbn" => Some("keymaster"),
        "uefisecapp.mbn" => Some("uefisecapp"),
        "featenabler.mbn" => Some("featenabler"),
        "multiimgoem.mbn" => Some("multiimgoem"),
        "multiimgqti.mbn" => Some("multiimgqti"),
        "storsec.mbn" => Some("storsec"),
        _ => None,
    }
}

pub fn inspect_package(path: &Path) -> AppResult<PackageInfo> {
    if !path.exists() {
        return Err(AppError::Package(format!("刷机包不存在：{}", path.display())));
    }
    if !path.is_file() {
        return Err(AppError::Package(format!("刷机包路径不是文件：{}", path.display())));
    }
    let file_size = std::fs::metadata(path)?.len();
    let file = File::open(path)?;
    let mut zf = ZipArchive::new(file)
        .map_err(|e| AppError::Package(format!("不是有效的 zip 刷机包：{e}")))?;

    let mut entry_sizes: HashMap<String, u64> = HashMap::new();
    for i in 0..zf.len() {
        let entry = zf
            .by_index_raw(i)
            .map_err(|e| AppError::Package(format!("读取 zip 目录项失败：{e}")))?;
        let name = entry.name().to_string();
        if entry.encrypted() {
            return Err(AppError::Package(format!("刷机包条目已加密，拒绝解析：{name}")));
        }
        if entry_sizes.contains_key(&name) {
            return Err(AppError::Package(format!("刷机包内存在重名条目：{name}")));
        }
        if !name.ends_with('/') {
            safe_relative_path(&name)?;
            entry_sizes.insert(name, entry.size());
        } else {
            entry_sizes.insert(name, 0);
        }
    }

    let mut warnings = Vec::new();
    let metadata_text = read_small_text(&mut zf, METADATA_PATH, true)?.unwrap();
    let build_prop_text = read_small_text(&mut zf, BUILD_PROP_PATH, true)?.unwrap();
    let op_list_text = read_small_text(&mut zf, OP_LIST_PATH, true)?.unwrap();
    let sw_version = read_small_text(&mut zf, SW_VERSION_PATH, false)?
        .unwrap_or_default()
        .trim()
        .to_string();

    let metadata = parse_kv(&metadata_text);
    let props = parse_kv(&build_prop_text);

    let ota_type = metadata
        .get("ota-type")
        .map(|s| s.trim().to_ascii_uppercase())
        .unwrap_or_default();
    if ota_type != "BLOCK" {
        return Err(AppError::Package(format!(
            "仅支持 ota-type=BLOCK 的全量刷机包（当前为 {}）",
            if ota_type.is_empty() { "缺失" } else { &ota_type }
        )));
    }

    // 提取机型与版本身份
    let mut device_codes = Vec::new();
    for key in [
        metadata.get("pre-device"),
        props.get("ro.product.device"),
        props.get("ro.product.system.device"),
        props.get("ro.product.vendor.device"),
        props.get("ro.build.product"),
    ]
    .into_iter()
    .flatten()
    {
        let t = key.trim();
        if !t.is_empty() && !device_codes.iter().any(|c| c == t) {
            device_codes.push(t.to_string());
        }
    }

    let build_fingerprint = props
        .get("ro.build.fingerprint")
        .or_else(|| metadata.get("post-build"))
        .map(|s| s.trim().to_string())
        .unwrap_or_default();
    if let Some(seg) = build_fingerprint.split('/').nth(2) {
        if let Some((fp_dev, _)) = seg.split_once(':') {
            let t = fp_dev.trim();
            if !t.is_empty() && !device_codes.iter().any(|c| c == t) {
                device_codes.push(t.to_string());
            }
        }
    }
    if device_codes.is_empty() {
        return Err(AppError::Package(
            "刷机包缺少 pre-device / ro.product.device 等设备代号，无法校验机型".into(),
        ));
    }

    let mut models = Vec::new();
    for key in ["ro.product.model", "ro.product.system.model", "ro.product.vendor.model"] {
        if let Some(v) = props.get(key) {
            let t = v.trim();
            if !t.is_empty() && !models.iter().any(|m| m == t) {
                models.push(t.to_string());
            }
        }
    }
    let flyme_model = props
        .get("ro.product.flyme.model")
        .or_else(|| props.get("ro.meizu.project.id"))
        .map(|s| s.trim().to_string())
        .unwrap_or_default();
    let display_id = props
        .get("ro.build.display.id")
        .or_else(|| props.get("ro.flyme.version.id"))
        .map(|s| s.trim().to_string())
        .unwrap_or_default();
    let android_version = props
        .get("ro.build.version.release")
        .map(|s| s.trim().to_string())
        .unwrap_or_default();
    let sdk_level = metadata
        .get("post-sdk-level")
        .or_else(|| props.get("ro.build.version.sdk"))
        .and_then(|s| s.trim().parse::<u32>().ok());
    let security_patch = metadata
        .get("post-security-patch-level")
        .or_else(|| props.get("ro.build.version.security_patch"))
        .map(|s| s.trim().to_string())
        .unwrap_or_default();
    let timestamp = metadata
        .get("post-timestamp")
        .or_else(|| props.get("ro.build.date.utc"))
        .and_then(|s| s.trim().parse::<u64>().ok());

    // 解析 dynamic_partitions_op_list
    let mut dynamic_ops = Vec::new();
    let mut groups: HashMap<String, u64> = HashMap::new();
    let mut added: HashMap<String, String> = HashMap::new();
    let mut added_order: Vec<String> = Vec::new();
    let mut resized: HashMap<String, u64> = HashMap::new();
    let mut removed: Vec<String> = Vec::new();

    for (idx, raw) in op_list_text.lines().enumerate() {
        let line_no = idx + 1;
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let tokens: Vec<&str> = line.split_whitespace().collect();
        match tokens[0] {
            "remove_all_groups" if tokens.len() == 1 => {
                dynamic_ops.push(DynamicOp {
                    op: "remove_all_groups".into(),
                    partition: None,
                    group: None,
                    size: None,
                    raw: line.into(),
                });
            }
            "remove_group" if tokens.len() == 2 && is_valid_group_name(tokens[1]) => {
                groups.remove(tokens[1]);
                dynamic_ops.push(DynamicOp {
                    op: "remove_group".into(),
                    partition: None,
                    group: Some(tokens[1].into()),
                    size: None,
                    raw: line.into(),
                });
            }
            "add_group" if tokens.len() == 3 && is_valid_group_name(tokens[1]) => {
                let sz: u64 = tokens[2].parse().map_err(|_| {
                    AppError::Package(format!("dynamic_partitions_op_list 第 {line_no} 行组大小非法"))
                })?;
                if sz == 0 || groups.contains_key(tokens[1]) {
                    return Err(AppError::Package(format!(
                        "dynamic_partitions_op_list 第 {line_no} 行 add_group 非法或重复"
                    )));
                }
                groups.insert(tokens[1].into(), sz);
                dynamic_ops.push(DynamicOp {
                    op: "add_group".into(),
                    partition: None,
                    group: Some(tokens[1].into()),
                    size: Some(sz),
                    raw: line.into(),
                });
            }
            "add" if tokens.len() == 3 && is_valid_group_name(tokens[2]) => {
                let part = normalize_partition_name(tokens[1])?;
                if added.contains_key(&part) {
                    return Err(AppError::Package(format!(
                        "dynamic_partitions_op_list 第 {line_no} 行重复添加分区：{part}"
                    )));
                }
                added.insert(part.clone(), tokens[2].into());
                added_order.push(part.clone());
                dynamic_ops.push(DynamicOp {
                    op: "add".into(),
                    partition: Some(part),
                    group: Some(tokens[2].into()),
                    size: None,
                    raw: line.into(),
                });
            }
            "remove" if tokens.len() == 2 => {
                let part = normalize_partition_name(tokens[1])?;
                removed.push(part.clone());
                dynamic_ops.push(DynamicOp {
                    op: "remove".into(),
                    partition: Some(part),
                    group: None,
                    size: None,
                    raw: line.into(),
                });
            }
            "resize" if tokens.len() == 3 => {
                let part = normalize_partition_name(tokens[1])?;
                let sz: u64 = tokens[2].parse().map_err(|_| {
                    AppError::Package(format!("dynamic_partitions_op_list 第 {line_no} 行 resize 大小非法"))
                })?;
                if sz == 0 || resized.contains_key(&part) {
                    return Err(AppError::Package(format!(
                        "dynamic_partitions_op_list 第 {line_no} 行 resize 非法或重复：{part}"
                    )));
                }
                resized.insert(part.clone(), sz);
                dynamic_ops.push(DynamicOp {
                    op: "resize".into(),
                    partition: Some(part),
                    group: None,
                    size: Some(sz),
                    raw: line.into(),
                });
            }
            _ => {
                return Err(AppError::Package(format!(
                    "dynamic_partitions_op_list 第 {line_no} 行语法非法：{line}"
                )));
            }
        }
    }

    if added_order.is_empty() {
        return Err(AppError::Package(
            "dynamic_partitions_op_list 未声明任何动态分区".into(),
        ));
    }

    let mut group_usage: HashMap<String, u64> = HashMap::new();
    for part in &added_order {
        let g = &added[part];
        if !groups.contains_key(g) {
            return Err(AppError::Package(format!("动态分区 {part} 引用了未定义分组：{g}")));
        }
        let sz = *resized.get(part).ok_or_else(|| {
            AppError::Package(format!("动态分区 {part} 缺少 resize 大小"))
        })?;
        *group_usage.entry(g.clone()).or_insert(0) += sz;
    }
    for (g, used) in &group_usage {
        if *used > groups[g] {
            return Err(AppError::Package(format!(
                "动态分区组 {g} 容量不足：合计 {used} 字节，超出上限 {} 字节",
                groups[g]
            )));
        }
    }

    let target_set: HashSet<String> = added_order.iter().cloned().collect();
    let mut dynamic_partitions = Vec::new();
    for part in &added_order {
        validate_partition_write(part, &target_set, false)?;
        let size = resized[part];
        let source_new = format!("{part}.new.dat.br");
        let source_transfer = format!("{part}.transfer.list");
        if !entry_sizes.contains_key(&source_new) {
            return Err(AppError::Package(format!("动态分区 {part} 缺少 {source_new}")));
        }
        let tl_text = read_small_text(&mut zf, &source_transfer, true)?.unwrap();
        let tl = parse_transfer_list(&tl_text)?;
        let image_size = tl.image_blocks * BLOCK_SIZE;
        if image_size != size {
            return Err(AppError::Package(format!(
                "动态分区 {part} 大小不一致：resize {size} 字节，transfer.list {image_size} 字节"
            )));
        }
        dynamic_partitions.push(DynamicPartition {
            name: part.clone(),
            group: added[part].clone(),
            size,
            image_size,
            image_blocks: tl.image_blocks,
            source_new,
            source_transfer,
            transfer_version: tl.version,
            new_blocks: tl.new_blocks,
            zero_blocks: tl.zero_blocks,
            erase_blocks: tl.erase_blocks,
        });
    }

    // 解析 updater-script 固件映射
    let updater_script = read_small_text(&mut zf, UPDATER_SCRIPT_PATH, false)?.unwrap_or_default();
    let extract_re = Regex::new(
        r#"package_extract_file\s*\(\s*["']([^"']+)["']\s*,\s*["'](/dev/block/[^"']*?/by-name/([A-Za-z0-9_]+))["']\s*\)"#,
    )
    .unwrap();

    struct RawFw {
        source: String,
        partition: String,
        exists: bool,
        size: u64,
        conditional: bool,
        condition: Option<String>,
    }

    let mut raw_entries: Vec<RawFw> = Vec::new();
    for cap in extract_re.captures_iter(&updater_script) {
        let source = safe_relative_path(cap[1].trim())?;
        let partition = normalize_partition_name(cap[3].trim())?;
        let exists = entry_sizes.contains_key(&source);
        let size = entry_sizes.get(&source).copied().unwrap_or(0);
        let conditional = source.split('/').any(|seg| seg == "LP4");
        raw_entries.push(RawFw {
            source,
            partition,
            exists,
            size,
            conditional,
            condition: if conditional { Some("LP4 机型分支".into()) } else { None },
        });
    }

    if raw_entries.is_empty() {
        warnings.push("updater-script 未解析到映射，已使用保守文件名回退映射".into());
        if let Some(&sz) = entry_sizes.get(BOOT_IMAGE_PATH) {
            raw_entries.push(RawFw {
                source: BOOT_IMAGE_PATH.into(),
                partition: "boot".into(),
                exists: true,
                size: sz,
                conditional: false,
                condition: None,
            });
        }
        let mut names: Vec<&String> = entry_sizes.keys().collect();
        names.sort();
        for name in names {
            if !name.starts_with("firmware-update/") || name.ends_with('/') {
                continue;
            }
            let base = name.rsplit('/').next().unwrap_or("");
            if let Some(part) = known_firmware_partition(base) {
                let conditional = name.split('/').any(|s| s == "LP4");
                raw_entries.push(RawFw {
                    source: name.clone(),
                    partition: part.into(),
                    exists: true,
                    size: entry_sizes[name],
                    conditional,
                    condition: if conditional { Some("LP4 机型分支".into()) } else { None },
                });
            }
        }
    } else if !raw_entries.iter().any(|r| r.partition == "boot") {
        if let Some(&sz) = entry_sizes.get(BOOT_IMAGE_PATH) {
            raw_entries.push(RawFw {
                source: BOOT_IMAGE_PATH.into(),
                partition: "boot".into(),
                exists: true,
                size: sz,
                conditional: false,
                condition: None,
            });
        }
    }

    if !entry_sizes.contains_key(BOOT_IMAGE_PATH) {
        return Err(AppError::Package("刷机包缺少必要文件：boot.img".into()));
    }

    let mut by_part: HashMap<String, Vec<usize>> = HashMap::new();
    for (idx, item) in raw_entries.iter().enumerate() {
        by_part.entry(item.partition.clone()).or_default().push(idx);
    }
    if !by_part.contains_key("boot") {
        return Err(AppError::Package("刷机包缺少 boot 分区映射".into()));
    }

    let mut selected_source: HashMap<String, String> = HashMap::new();
    for (part, indices) in &by_part {
        let existing: Vec<usize> = indices
            .iter()
            .copied()
            .filter(|&i| raw_entries[i].exists)
            .collect();
        if existing.is_empty() {
            return Err(AppError::Package(format!("固件分区 {part} 的源文件不存在")));
        }
        let chosen = existing
            .iter()
            .copied()
            .find(|&i| !raw_entries[i].conditional)
            .unwrap_or(existing[0]);
        selected_source.insert(part.clone(), raw_entries[chosen].source.clone());
    }

    let mut firmware = Vec::new();
    for item in raw_entries {
        let policy = classify_partition(&item.partition, &target_set, false)?;
        let chosen = &selected_source[&item.partition];
        let selected = item.source == *chosen && item.exists;
        let reason = if selected {
            policy.reason.clone()
        } else if !item.exists {
            "条件分支备选，但刷机包内缺少该文件".into()
        } else if item.conditional {
            format!("条件分支备选（默认路径已选择 {chosen}）")
        } else {
            format!("重复映射，仅采用首个可用来源 {chosen}")
        };

        if selected && policy.category == "forbidden" {
            warnings.push(format!(
                "刷机包试图写入永久黑名单分区 {}（{}），将被安全门禁拦截",
                item.partition, item.source
            ));
        }

        let (arb_version, sw_id, oem_id) =
            if item.exists && policy.category == "protected_bootloader" && item.size <= 8 * 1024 * 1024 {
                if let Ok(mut entry) = zf.by_name(&item.source) {
                    let mut buf = Vec::with_capacity(item.size as usize);
                    if entry.read_to_end(&mut buf).is_ok() {
                        if let Some(meta) = parse_mbn_v6_metadata(&buf) {
                            (
                                Some(meta.anti_rollback_version),
                                Some(meta.sw_id),
                                Some(meta.oem_id),
                            )
                        } else {
                            (None, None, None)
                        }
                    } else {
                        (None, None, None)
                    }
                } else {
                    (None, None, None)
                }
            } else {
                (None, None, None)
            };

        firmware.push(FirmwareEntry {
            partition: item.partition,
            source: item.source,
            size: item.size,
            selected,
            source_exists: item.exists,
            category: policy.category,
            category_label: policy.category_label,
            default_allowed: policy.allowed,
            mode: policy.mode,
            reason,
            conditional: item.conditional,
            condition: item.condition,
            arb_version,
            sw_id,
            oem_id,
        });
    }

    if dynamic_ops
        .iter()
        .any(|o| o.op == "remove" && o.partition.as_deref().map(|p| FORBIDDEN_PARTITIONS.contains(&p)).unwrap_or(false))
    {
        warnings.push("动态分区清单包含黑名单分区的 remove 指令，已安全忽略".into());
    }

    let boot_image = firmware
        .iter()
        .find(|e| e.partition == "boot" && e.selected)
        .map(|e| e.source.clone())
        .ok_or_else(|| AppError::Package("刷机包缺少可用 boot.img".into()))?;

    let dyn_bytes: u64 = dynamic_partitions.iter().map(|d| d.size).sum();
    let fw_bytes: u64 = firmware
        .iter()
        .filter(|e| e.selected && e.default_allowed)
        .map(|e| e.size)
        .sum();
    let safe_partition_count = dynamic_partitions.len()
        + firmware
            .iter()
            .filter(|e| e.selected && e.default_allowed)
            .count();
    let skipped_bootloader_count = firmware
        .iter()
        .filter(|e| e.selected && e.category == "protected_bootloader")
        .count();

    let primary_device_code = device_codes.first().cloned().unwrap_or_default();
    let primary_model = models
        .first()
        .cloned()
        .unwrap_or_else(|| flyme_model.clone());
    let removed_partitions: Vec<String> = removed
        .into_iter()
        .filter(|p| p != "scratch" && !target_set.contains(p))
        .collect();

    Ok(PackageInfo {
        path: std::fs::canonicalize(path)
            .unwrap_or_else(|_| path.to_path_buf())
            .display()
            .to_string(),
        file_size,
        ota_type,
        device_codes,
        models,
        flyme_model,
        display_id,
        android_version,
        sdk_level,
        security_patch,
        timestamp,
        build_fingerprint,
        sw_version,
        primary_device_code,
        primary_model,
        dynamic_groups: groups,
        dynamic_ops,
        dynamic_partitions,
        removed_partitions,
        firmware,
        boot_image,
        total_flash_bytes: dyn_bytes + fw_bytes,
        safe_partition_count,
        skipped_bootloader_count,
        warnings,
    })
}
