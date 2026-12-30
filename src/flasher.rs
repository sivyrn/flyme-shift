//! 安全线刷计划生成、本地纯 Rust 解包校验与分阶段 fastbootd / bootloader 执行器。
//!
//! 真机实测加固要点（魅族 17 Pro / SM8250 Flyme 10.5 ↔ Flyme 9）：
//! 1. `fastbootd` 阶段优先生成原厂规格 `LpMetadata v10.0` `super_empty.img` 执行 `fastboot wipe-super`
//!    再 `resize-logical-partition`，完整保留 `qti_dynamic_partitions` 分组与 `readonly` 属性；
//! 2. `boot / dtbo / vbmeta / vbmeta_system` 写入前先 `fastboot erase`，清除 Flyme 10.5 260MB 尾标残留；
//! 3. 跨大版本升降级时（存在 57 MB 高通 PIL/XPU 内存表偏移），自动校验全部底层引导 ELF 的高通 MBN v6 `ARB == 0`，
//!    按设备 `ro.meizu.machine.id` 精准区分 LPDDR5 / LP4 分支，并以 `xbl` 为首一次性整套原子刷齐 11 项底层，
//!    严禁单刷或部分刷写（彻底杜绝单刷 `devcfg` 导致的黑屏掉 9008）；
//! 4. 跨大版本清数据时对 `metadata / cache` 执行真实 `ext4` 格式化，对 `userdata` 执行 `erase` 清零交由目标系统
//!    原生 `vold` 按对应安卓版本的 `ice + wrappedkey` 参数初始化。

use crate::device::{
    detect_device, human_size, parse_fastboot_vars, resolve_tool, run_cmd, wait_for_state,
    DeviceStatus,
};
use crate::error::{AppError, AppResult};
use crate::inspector::{FirmwareEntry, PackageInfo};
use crate::root::{
    find_manager, manager_apk_path, patch_boot_image, validate_superkey, verify_root_apk,
    RootOption,
};
use crate::safety::{
    analyze_version_relation, check_device_match, is_forbidden, validate_atomic_bootloader_chain,
    validate_bootloader_unlocked, validate_partition_write, DeviceMatchResult, VersionRelation,
    ATOMIC_BOOTLOADER_FLASH_ORDER, DYNAMIC_FLASH_PRIORITY, FORBIDDEN_PARTITIONS,
    PROTECTED_BOOTLOADER_PARTITIONS,
};
use crate::sdat2img::{has_ext4_magic, parse_transfer_list, reconstruct_image};
use crate::super_lp::build_super_empty_image;
use serde::Serialize;
use std::collections::{HashMap, HashSet};
use std::fs::{self, File};
use std::io;
use std::path::{Path, PathBuf};
use zip::ZipArchive;

const DEFAULT_MEIZU17PRO_SUPER_SIZE: u64 = 5_690_830_848; // 0x153333000

#[derive(Debug, Clone, Serialize)]
pub struct PlanStep {
    pub index: usize,
    pub total: usize,
    pub partition: String,
    pub phase: String, // "fastbootd" | "bootloader"
    pub source: String,
    pub size_bytes: u64,
    pub size_display: String,
    pub disable_verity: bool,
    pub erase_before_flash: bool,
    pub is_bootloader_chain: bool,
    pub command_preview: String,
    pub description: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct FlashPlan {
    pub package_path: String,
    pub target_display: String,
    pub target_android: String,
    pub device_match: DeviceMatchResult,
    pub version_relation: VersionRelation,
    pub wipe_data: bool,
    pub include_radio: bool,
    pub include_bootloader: bool,
    pub bootloader_arb_verified: bool,
    pub bootloader_note: String,
    pub auto_root_enabled: bool,
    pub auto_root_manager_id: String,
    pub auto_root_manager_name: String,
    pub auto_root_ready: bool,
    pub auto_root_note: String,
    pub total_bytes: u64,
    pub total_display: String,
    pub steps: Vec<PlanStep>,
    pub skipped_bootloader: Vec<String>,
    pub forbidden_list: Vec<String>,
    pub ready_to_flash: bool,
    pub blockers: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct FlashProgress {
    pub state: String, // "running" | "done" | "error"
    pub pct: u8,
    pub caption: String,
    pub step: String,
    pub badge: String,
    pub cmd: String,
    pub dry_run: bool,
}

/// 按 `ro.meizu.machine.id`（`0x00` = LPDDR4，`0x01` = LPDDR5 魅族 17 Pro）与强制原子顺序解析底层引导链条目。
pub fn resolve_bootloader_entries<'a>(
    pkg: &'a PackageInfo,
    machine_id: &str,
) -> Vec<&'a FirmwareEntry> {
    let use_lp4 = machine_id.trim().eq_ignore_ascii_case("0x00");
    let mut resolved = Vec::new();

    let pick_for_part = |part: &str| -> Option<&'a FirmwareEntry> {
        let cands: Vec<&'a FirmwareEntry> = pkg
            .firmware
            .iter()
            .filter(|f| {
                f.source_exists
                    && f.category == "protected_bootloader"
                    && f.partition == part
            })
            .collect();
        if cands.is_empty() {
            return None;
        }
        if use_lp4 {
            cands
                .iter()
                .copied()
                .find(|f| f.conditional)
                .or_else(|| cands.first().copied())
        } else {
            cands
                .iter()
                .copied()
                .find(|f| !f.conditional)
                .or_else(|| cands.first().copied())
        }
    };

    for &part in ATOMIC_BOOTLOADER_FLASH_ORDER {
        if let Some(entry) = pick_for_part(part) {
            resolved.push(entry);
        }
    }
    for f in &pkg.firmware {
        if f.selected
            && f.source_exists
            && f.category == "protected_bootloader"
            && !resolved.iter().any(|x| x.partition == f.partition)
        {
            resolved.push(f);
        }
    }
    resolved
}

pub fn build_flash_plan(
    pkg: &PackageInfo,
    device: &DeviceStatus,
    include_radio: bool,
    wipe_data: bool,
    root_opt: &RootOption,
    root_dir: &Path,
) -> AppResult<FlashPlan> {
    let dyn_set: HashSet<String> = pkg
        .dynamic_partitions
        .iter()
        .map(|d| d.name.clone())
        .collect();

    let device_match = check_device_match(&pkg.device_codes, &device.device_code, &device.props);
    let version_relation = analyze_version_relation(
        &pkg.display_id,
        &pkg.android_version,
        &device.display_id,
        &device.android_version,
    );

    // 校验刷机包内底层引导链是否完整且全员 ARB == 0
    let bl_entries = resolve_bootloader_entries(pkg, &device.machine_id);
    let bl_pairs: Vec<(&str, Option<u32>)> = bl_entries
        .iter()
        .map(|e| (e.partition.as_str(), e.arb_version))
        .collect();
    let bl_validation = validate_atomic_bootloader_chain(&bl_pairs);
    let bootloader_arb_verified = bl_validation.is_ok();

    // 跨大版本升降级（如 Flyme 10.5 ↔ Flyme 9）或在 Fastboot 模式下无法读取当前系统版本时，
    // 存在 57 MB 高通 PIL/XPU 内存表偏移风险；当全部底层通过 MBN v6 ARB==0 校验且可整套原子写入时自动启用。
    let fastboot_unknown_ver =
        device.state != "disconnected" && version_relation.direction == "unknown";
    let needs_bl_alignment = version_relation.cross_major || fastboot_unknown_ver;
    let include_bootloader = needs_bl_alignment && bootloader_arb_verified;
    let bootloader_note = if include_bootloader {
        let variant = if device.machine_id.trim().eq_ignore_ascii_case("0x00") {
            "LP4 (0x00)"
        } else {
            "LPDDR5 (0x01)"
        };
        let reason_tag = if fastboot_unknown_ver {
            "Fastboot 模式无法探测原系统版本"
        } else {
            "跨大版本升降级"
        };
        format!(
            "{reason_tag}，已核验全部 {} 项底层 MBN v6 ARB=0（{}），自动整套原子对齐以消除 PIL/XPU 内存表偏移",
            bl_entries.len(),
            variant
        )
    } else if needs_bl_alignment {
        format!(
            "跨大版本/未知版本但底层未通过 ARB=0 全套校验，已保守跳过：{}",
            bl_validation.err().map(|e| e.to_string()).unwrap_or_default()
        )
    } else {
        "同大版本默认跳过底层引导链（保留原机 XBL/TZ/ABL）".into()
    };

    // 按固定优先级排序动态分区
    let mut ordered_dyn = Vec::new();
    for &prio in DYNAMIC_FLASH_PRIORITY {
        if let Some(d) = pkg.dynamic_partitions.iter().find(|p| p.name == prio) {
            ordered_dyn.push(d);
        }
    }
    for d in &pkg.dynamic_partitions {
        if !ordered_dyn.iter().any(|x| x.name == d.name) {
            ordered_dyn.push(d);
        }
    }

    // (part, phase, source, size, disable_verity, erase_before_flash, is_bl_chain, desc)
    let mut raw_steps: Vec<(String, String, String, u64, bool, bool, bool, String)> = Vec::new();
    for d in ordered_dyn {
        validate_partition_write(&d.name, &dyn_set, false)?;
        let desc = match d.name.as_str() {
            "system" => "system 核心系统分区",
            "vendor" => "vendor 硬件适配分区",
            "system_ext" => "system_ext 扩展系统分区",
            _ => "动态逻辑分区",
        };
        raw_steps.push((
            d.name.clone(),
            "fastbootd".into(),
            format!("{}.img", d.name),
            d.image_size,
            false,
            false,
            false,
            desc.into(),
        ));
    }

    let root_spec = find_manager(&root_opt.manager_id);
    let root_mgr_name = root_spec
        .map(|s| s.name.to_string())
        .unwrap_or_else(|| root_opt.manager_id.clone());
    let mut auto_root_ready = true;
    let mut auto_root_note = String::from("未开启（刷入原厂纯净 boot.img）");
    let mut root_blocker: Option<String> = None;

    if root_opt.enabled {
        match root_spec {
            None => {
                auto_root_ready = false;
                let msg = format!("未识别的 Root 管理器：{}", root_opt.manager_id);
                auto_root_note = msg.clone();
                root_blocker = Some(msg);
            }
            Some(spec) => {
                let apk_path = manager_apk_path(root_dir, spec.id);
                let apk_state: Result<(), Option<String>> = match apk_path.as_deref() {
                    Some(p) if p.is_file() => verify_root_apk(p, spec.kind).map_err(|e| Some(e.to_string())),
                    _ => Err(None),
                };
                if let Err(detail) = apk_state {
                    auto_root_ready = false;
                    let msg = match detail {
                        Some(e) => format!(
                            "本地 {} APK 校验失败，请在「自动 Root」页重新下载（{}）",
                            spec.name, e
                        ),
                        None => format!("已开启自动 Root，请先在「自动 Root」页下载 {}", spec.name),
                    };
                    auto_root_note = msg.clone();
                    root_blocker = Some(msg);
                } else if spec.kind == "apatch" && validate_superkey(&root_opt.superkey).is_err() {
                    auto_root_ready = false;
                    let msg = String::from(
                        "已选择 APatch 自动 Root，请先在「自动 Root」页设置 8 位以上字母+数字 SuperKey",
                    );
                    auto_root_note = msg.clone();
                    root_blocker = Some(msg);
                } else {
                    auto_root_ready = true;
                    auto_root_note = format!(
                        "已开启 · {}（本地无损修补 boot.img，不修改原厂包）",
                        spec.name
                    );
                }
            }
        }
    }

    // Boot + AVB + Radio（boot/dtbo/vbmeta 写入前先 erase 清尾标残留）
    let boot_order = ["boot", "dtbo", "vbmeta", "vbmeta_system", "modem", "dsp", "bluetooth"];
    for &part in &boot_order {
        if !include_radio && matches!(part, "modem" | "dsp" | "bluetooth") {
            continue;
        }
        let Some(entry) = pkg.firmware.iter().find(|f| f.selected && f.partition == part) else {
            continue;
        };
        validate_partition_write(&entry.partition, &dyn_set, false)?;
        let disable_verity = matches!(entry.partition.as_str(), "vbmeta" | "vbmeta_system");
        let erase_before = matches!(
            entry.partition.as_str(),
            "boot" | "dtbo" | "vbmeta" | "vbmeta_system"
        );
        let desc = match part {
            "boot" if root_opt.enabled => format!("boot 内核引导分区（自动修补 {root_mgr_name}）"),
            "boot" => "boot 内核引导分区（清尾标后写入）".into(),
            "dtbo" => "dtbo 设备树覆盖分区（清尾标后写入）".into(),
            "vbmeta" => "vbmeta 并关闭 AVB 校验".into(),
            "vbmeta_system" => "vbmeta_system 并关闭 AVB 校验".into(),
            "modem" => "modem 无线基带固件".into(),
            "dsp" => "dsp 信号处理固件".into(),
            "bluetooth" => "bluetooth 蓝牙固件".into(),
            _ => "固件分区".into(),
        };
        let src_preview = if part == "boot" && root_opt.enabled {
            format!("boot_rooted_{}.img", root_opt.manager_id)
        } else {
            entry.source.clone()
        };
        raw_steps.push((
            entry.partition.clone(),
            "bootloader".into(),
            src_preview,
            entry.size,
            disable_verity,
            erase_before,
            false,
            desc,
        ));
    }

    // 跨大版本原子底层引导链（11 项全刷，xbl 放最前、abl 放最后，绝不单刷）
    if include_bootloader {
        for entry in &bl_entries {
            validate_partition_write(&entry.partition, &dyn_set, true)?;
            let desc = format!("{} 配套底层固件 (ARB=0)", entry.partition);
            raw_steps.push((
                entry.partition.clone(),
                "bootloader".into(),
                entry.source.clone(),
                entry.size,
                false,
                false,
                true,
                desc,
            ));
        }
    }

    let total = raw_steps.len();
    let mut total_bytes = 0u64;
    let mut steps = Vec::with_capacity(total);
    for (idx, (part, phase, source, sz, disable_verity, erase_before, is_bl, desc)) in
        raw_steps.into_iter().enumerate()
    {
        total_bytes += sz;
        let base = source.rsplit('/').next().unwrap_or(&source);
        let cmd = if disable_verity {
            format!(
                "fastboot erase {part} && fastboot --disable-verity --disable-verification flash {part} {base}"
            )
        } else if erase_before {
            format!("fastboot erase {part} && fastboot flash {part} {base}")
        } else {
            format!("fastboot flash {part} {base}")
        };
        steps.push(PlanStep {
            index: idx + 1,
            total,
            partition: part,
            phase,
            source,
            size_bytes: sz,
            size_display: human_size(sz),
            disable_verity,
            erase_before_flash: erase_before,
            is_bootloader_chain: is_bl,
            command_preview: cmd,
            description: desc,
        });
    }

    let effective_wipe = wipe_data || version_relation.cross_major;
    let mut blockers = Vec::new();
    if device.state == "disconnected" {
        blockers.push("未检测到已连接的手机".into());
    } else if device.state == "unauthorized" {
        blockers.push("手机尚未授权 USB 调试，请在屏幕点击允许".into());
    } else if device.state == "multiple" {
        blockers.push("检测到多台设备，请只连接目标手机".into());
    } else if device.state == "edl" {
        blockers.push("手机处于 9008 (EDL) 模式，常规线刷需处于 ADB 或 Fastboot 模式".into());
    }
    if !device_match.matched && device.state != "disconnected" && device.state != "edl" {
        blockers.push(device_match.message.clone());
    }
    if device.bootloader_unlocked != Some(true)
        && device.state != "disconnected"
        && device.state != "edl"
    {
        blockers.push("无法确认 Bootloader 已解锁".into());
    }
    if let Some(rb) = root_blocker {
        blockers.push(rb);
    }

    let skipped_bootloader: Vec<String> = if include_bootloader {
        Vec::new()
    } else {
        let mut skipped: Vec<String> = pkg
            .firmware
            .iter()
            .filter(|f| f.selected && f.category == "protected_bootloader")
            .map(|f| f.partition.clone())
            .collect();
        if skipped.is_empty() {
            skipped = PROTECTED_BOOTLOADER_PARTITIONS
                .iter()
                .take(11)
                .map(|s| (*s).to_string())
                .collect();
        }
        skipped
    };

    Ok(FlashPlan {
        package_path: pkg.path.clone(),
        target_display: pkg.display_id.clone(),
        target_android: pkg.android_version.clone(),
        device_match,
        version_relation,
        wipe_data: effective_wipe,
        include_radio,
        include_bootloader,
        bootloader_arb_verified,
        bootloader_note,
        auto_root_enabled: root_opt.enabled,
        auto_root_manager_id: root_opt.manager_id.clone(),
        auto_root_manager_name: root_mgr_name,
        auto_root_ready,
        auto_root_note,
        total_bytes,
        total_display: human_size(total_bytes),
        steps,
        skipped_bootloader,
        forbidden_list: FORBIDDEN_PARTITIONS.iter().map(|s| (*s).to_string()).collect(),
        ready_to_flash: blockers.is_empty(),
        blockers,
    })
}

pub struct UnpackedAssets {
    pub dynamic_images: HashMap<String, PathBuf>,
    pub firmware_files: HashMap<String, PathBuf>,
}

/// 刷机包在 `cache/` 下对应的解包目录名（单一普通路径片段，供解包与刷完自动清理共用）。
pub fn package_cache_tag(pkg: &PackageInfo) -> String {
    format!(
        "{}_{}",
        pkg.display_id.replace([' ', '/'], "_"),
        pkg.file_size
    )
}

/// 纯 Rust 无损解包与 ext4 魔数校验（复用有效缓存避免重复耗时）。
pub fn unpack_package<F>(
    pkg: &PackageInfo,
    cache_root: &Path,
    include_bootloader: bool,
    machine_id: &str,
    mut on_log: F,
) -> AppResult<UnpackedAssets>
where
    F: FnMut(f64, String, String),
{
    let tag = package_cache_tag(pkg);
    let work_dir = cache_root.join(tag);
    let fw_dir = work_dir.join("firmware");
    let bl_sub = if machine_id.trim().eq_ignore_ascii_case("0x00") {
        "firmware_bl_lp4"
    } else {
        "firmware_bl_lp5"
    };
    let bl_dir = work_dir.join(bl_sub);
    fs::create_dir_all(&fw_dir)?;
    if include_bootloader {
        fs::create_dir_all(&bl_dir)?;
    }

    let mut dynamic_images = HashMap::new();
    let mut firmware_files = HashMap::new();

    let total_dyn = pkg.dynamic_partitions.len().max(1);
    for (idx, part) in pkg.dynamic_partitions.iter().enumerate() {
        let out_img = work_dir.join(format!("{}.img", part.name));
        let cached_ok = out_img
            .metadata()
            .map(|m| m.len() == part.image_size && has_ext4_magic(&out_img))
            .unwrap_or(false);
        if cached_ok {
            on_log(
                (idx + 1) as f64 / total_dyn as f64,
                format!(
                    "复用已校验镜像 {}.img ({}, 0xEF53)",
                    part.name,
                    human_size(part.image_size)
                ),
                format!("cache hit: {}.img (ext4 0xEF53 OK)", part.name),
            );
            dynamic_images.insert(part.name.clone(), out_img);
            continue;
        }

        let file = File::open(&pkg.path)?;
        let mut zf = ZipArchive::new(file)
            .map_err(|e| AppError::Package(format!("打开刷机包失败：{e}")))?;

        let tl_text = {
            let mut tl_entry = zf
                .by_name(&part.source_transfer)
                .map_err(|e| AppError::Package(format!("读取 {} 失败：{e}", part.source_transfer)))?;
            let mut s = String::new();
            io::Read::read_to_string(&mut tl_entry, &mut s)?;
            s
        };
        let tl = parse_transfer_list(&tl_text)?;
        let br_entry = zf
            .by_name(&part.source_new)
            .map_err(|e| AppError::Package(format!("读取 {} 失败：{e}", part.source_new)))?;

        let cmd_str = format!(
            "sdat2img {} {} -> {}.img",
            part.source_transfer, part.source_new, part.name
        );
        on_log(
            idx as f64 / total_dyn as f64,
            format!("纯 Rust 解包并校验 {}.img…", part.name),
            cmd_str.clone(),
        );

        let part_name = part.name.clone();
        reconstruct_image(&tl, br_entry, &out_img, true, true, true, |frac, msg| {
            let overall = (idx as f64 + frac) / total_dyn as f64;
            on_log(
                overall,
                msg,
                format!("sdat2img {part_name}.new.dat.br -> {part_name}.img"),
            );
        })?;
        dynamic_images.insert(part.name.clone(), out_img);
    }

    // 解压引导与无线固件文件
    let file = File::open(&pkg.path)?;
    let mut zf = ZipArchive::new(file)
        .map_err(|e| AppError::Package(format!("打开刷机包失败：{e}")))?;
    for fw in pkg.firmware.iter().filter(|f| f.selected && f.default_allowed) {
        let base = fw.source.rsplit('/').next().unwrap_or(&fw.source);
        let dest = fw_dir.join(base);
        let cached_ok = dest.metadata().map(|m| m.len() == fw.size).unwrap_or(false);
        if !cached_ok {
            let mut entry = zf
                .by_name(&fw.source)
                .map_err(|e| AppError::Package(format!("解压 {} 失败：{e}", fw.source)))?;
            let mut out = File::create(&dest)?;
            io::copy(&mut entry, &mut out)?;
        }
        firmware_files.insert(fw.partition.clone(), dest);
    }

    // 跨大版本原子底层引导链文件解包（均已验 ARB == 0）
    if include_bootloader {
        let bl_entries = resolve_bootloader_entries(pkg, machine_id);
        let pairs: Vec<(&str, Option<u32>)> = bl_entries
            .iter()
            .map(|e| (e.partition.as_str(), e.arb_version))
            .collect();
        validate_atomic_bootloader_chain(&pairs)?;

        for fw in bl_entries {
            let base = fw.source.rsplit('/').next().unwrap_or(&fw.source);
            let dest = bl_dir.join(base);
            let cached_ok = dest.metadata().map(|m| m.len() == fw.size).unwrap_or(false);
            if !cached_ok {
                let mut entry = zf
                    .by_name(&fw.source)
                    .map_err(|e| AppError::Package(format!("解压底层固件 {} 失败：{e}", fw.source)))?;
                let mut out = File::create(&dest)?;
                io::copy(&mut entry, &mut out)?;
            }
            firmware_files.insert(fw.partition.clone(), dest);
        }
    }

    Ok(UnpackedAssets {
        dynamic_images,
        firmware_files,
    })
}

fn parse_fastboot_size(val: &str) -> Option<u64> {
    let trimmed = val.trim();
    if let Some(hex) = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
    {
        u64::from_str_radix(hex, 16).ok()
    } else {
        trimmed.parse::<u64>().ok()
    }
}

/// 执行安全线刷（支持 `dry_run` 无害全流程演练与真实线刷，以及可选的自动 Root 修补）。
#[allow(clippy::too_many_arguments)]
pub async fn execute_flash<F>(
    bin_dir: &Path,
    cache_root: &Path,
    root_dir: &Path,
    pkg: &PackageInfo,
    include_radio: bool,
    wipe_data: bool,
    confirm_wipe: bool,
    confirm_find_my_off: bool,
    dry_run: bool,
    root_opt: &RootOption,
    auto_clean_cache: bool,
    mut on_progress: F,
) -> AppResult<()>
where
    F: FnMut(FlashProgress),
{
    if !confirm_wipe || !confirm_find_my_off {
        return Err(AppError::Safety(
            "必须勾选底部两项安全确认后才能开始线刷".into(),
        ));
    }

    let device = detect_device(bin_dir, None).await;
    let plan = build_flash_plan(pkg, &device, include_radio, wipe_data, root_opt, root_dir)?;

    // 自动 Root 的就绪门禁（APK 已下载且通过组件校验 + APatch SuperKey 合法）在演练与真实线刷中都必须满足：
    // 不允许在本地根本无法修补 boot.img 时“演练成功”，误导用户以为可直接线刷。
    if root_opt.enabled && !plan.auto_root_ready {
        return Err(AppError::Root(plan.auto_root_note.clone()));
    }

    if !dry_run {
        if !plan.device_match.matched {
            return Err(AppError::Safety(plan.device_match.message.clone()));
        }
        validate_bootloader_unlocked(device.bootloader_unlocked)?;
        if matches!(
            device.state.as_str(),
            "disconnected" | "unauthorized" | "multiple" | "offline"
        ) {
            return Err(AppError::Device(format!(
                "当前设备状态不可线刷：{}",
                device.state_label
            )));
        }
    }

    // Dry-run 演练模式：不触碰真机，完整走完真实生成的每一步分区计划
    if dry_run {
        let total = plan.steps.len();
        on_progress(FlashProgress {
            state: "running".into(),
            pct: 6,
            caption: "正在校验动态分区镜像与 MBN v6 安全门禁（模拟演练）…".into(),
            step: format!("演练校验 · {}", plan.bootloader_note),
            badge: "本地校验 (ext4)".into(),
            cmd: "sdat2img system.transfer.list system.new.dat.br -> system.img".into(),
            dry_run: true,
        });
        tokio::time::sleep(std::time::Duration::from_millis(550)).await;

        if plan.auto_root_enabled {
            on_progress(FlashProgress {
                state: "running".into(),
                pct: 10,
                caption: format!(
                    "模拟本地自动修补 boot.img（{}）…",
                    plan.auto_root_manager_name
                ),
                step: format!("自动 Root · {} 修补 boot.img", plan.auto_root_manager_name),
                badge: format!("Root: {}", plan.auto_root_manager_name),
                cmd: if plan.auto_root_manager_id == "apatch" {
                    "magiskboot unpack boot.img && kptools -p -i kernel.ori -S ****** -k kpimg -o kernel && magiskboot repack".into()
                } else {
                    "magiskboot unpack boot.img && magiskboot cpio ramdisk.cpio patch && magiskboot repack".into()
                },
                dry_run: true,
            });
            tokio::time::sleep(std::time::Duration::from_millis(500)).await;
        }

        on_progress(FlashProgress {
            state: "running".into(),
            pct: 12,
            caption: "模拟切入 fastbootd 并执行原厂规格 wipe-super (LpMetadata v10.0)…".into(),
            step: "切换模式 · wipe-super (qti_dynamic_partitions + readonly)".into(),
            badge: "进入 fastbootd".into(),
            cmd: "adb reboot fastboot && fastboot wipe-super super_empty.img".into(),
            dry_run: true,
        });
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;

        let mut switched_bl = false;
        for step in &plan.steps {
            if step.phase == "bootloader" && !switched_bl {
                switched_bl = true;
                on_progress(FlashProgress {
                    state: "running".into(),
                    pct: 58,
                    caption: "动态分区写入完成，正在切入 bootloader…".into(),
                    step: "切换模式 · 重启至 bootloader".into(),
                    badge: "进入 bootloader".into(),
                    cmd: "fastboot reboot bootloader".into(),
                    dry_run: true,
                });
                tokio::time::sleep(std::time::Duration::from_millis(450)).await;
            }
            let pct = (18 + (step.index * 78) / total.max(1)).min(96) as u8;
            on_progress(FlashProgress {
                state: "running".into(),
                pct,
                caption: format!(
                    "正在写入 {} ({}/{})，请保持连接…",
                    step.description, step.index, step.total
                ),
                step: format!(
                    "{} · 刷入 {} ({})",
                    step.phase, step.partition, step.size_display
                ),
                badge: format!("写入: {} ({}/{})", step.partition, step.index, step.total),
                cmd: step.command_preview.clone(),
                dry_run: true,
            });
            tokio::time::sleep(std::time::Duration::from_millis(320)).await;
        }

        on_progress(FlashProgress {
            state: "done".into(),
            pct: 100,
            caption: "刷机完成，请等待重启".into(),
            step: format!("演练完成 · 全部 {total}/{total} 分区计划安全校验通过"),
            badge: format!("已完成 {total}/{total}"),
            cmd: if plan.wipe_data {
                "fastboot format:ext4 metadata && fastboot format:ext4 cache && fastboot erase userdata && fastboot reboot".into()
            } else {
                "fastboot reboot".into()
            },
            dry_run: true,
        });
        return Ok(());
    }

    // ===== 真实线刷执行 =====
    let adb = resolve_tool("adb", bin_dir)
        .map(|p| p.display().to_string())
        .ok_or_else(|| AppError::Tool("未找到 adb".into()))?;
    let fastboot = resolve_tool("fastboot", bin_dir)
        .map(|p| p.display().to_string())
        .ok_or_else(|| AppError::Tool("未找到 fastboot".into()))?;
    let serial = device.serial.clone();
    let machine_id = device.machine_id.clone();
    let dyn_set: HashSet<String> = pkg
        .dynamic_partitions
        .iter()
        .map(|d| d.name.clone())
        .collect();

    // 1. 本地无损解包并校验 ext4 魔数 + 底层链 ARB==0 复核（零设备修改）
    on_progress(FlashProgress {
        state: "running".into(),
        pct: 4,
        caption: "正在本地解包并校验动态分区与固件镜像，请勿拔掉数据线…".into(),
        step: "解包校验 · system / vendor / system_ext (ext4 0xEF53)".into(),
        badge: "本地解包 (ext4)".into(),
        cmd: "sdat2img *.transfer.list *.new.dat.br -> *.img".into(),
        dry_run: false,
    });

    let pkg_clone = pkg.clone();
    let cache_clone = cache_root.to_path_buf();
    let inc_bl = plan.include_bootloader;
    let mid_clone = machine_id.clone();
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<(f64, String, String)>();
    let unpack_handle = tokio::task::spawn_blocking(move || {
        unpack_package(&pkg_clone, &cache_clone, inc_bl, &mid_clone, |frac, step, cmd| {
            let _ = tx.send((frac, step, cmd));
        })
    });
    while let Some((frac, step, cmd)) = rx.recv().await {
        let pct = (4.0 + frac * 16.0).round().min(20.0) as u8;
        on_progress(FlashProgress {
            state: "running".into(),
            pct,
            caption: "正在解包并校验动态分区镜像，请勿拔掉数据线…".into(),
            step,
            badge: "本地解包 (ext4)".into(),
            cmd,
            dry_run: false,
        });
    }
    let mut assets = unpack_handle
        .await
        .map_err(|e| AppError::Flash(format!("解包线程异常：{e}")))??;

    // 1.5 若开启自动 Root，在写入设备前先于本机隔离临时目录无损修补 boot.img
    if root_opt.enabled {
        let stock_boot = assets
            .firmware_files
            .get("boot")
            .cloned()
            .ok_or_else(|| AppError::Root("当前刷机包未包含 boot.img，无法执行自动 Root".into()))?;
        let patched_boot_path = cache_root
            .join(package_cache_tag(pkg))
            .join("firmware")
            .join(format!("boot_rooted_{}.img", root_opt.manager_id));

        let mgr_name = plan.auto_root_manager_name.clone();
        on_progress(FlashProgress {
            state: "running".into(),
            pct: 21,
            caption: format!("正在本机自动修补 boot.img（{mgr_name}）…"),
            step: format!("自动 Root · 使用 {mgr_name} 修补原厂 boot.img"),
            badge: format!("修补: {mgr_name}"),
            cmd: format!("patch boot.img ({mgr_name}) -> boot_rooted_{}.img", root_opt.manager_id),
            dry_run: false,
        });

        let patched = patch_boot_image(
            &stock_boot,
            &patched_boot_path,
            root_opt,
            root_dir,
            bin_dir,
            |step, cmd| {
                on_progress(FlashProgress {
                    state: "running".into(),
                    pct: 21,
                    caption: format!("正在本机自动修补 boot.img（{mgr_name}）…"),
                    step,
                    badge: format!("修补: {mgr_name}"),
                    cmd,
                    dry_run: false,
                });
            },
        )
        .await?;

        assets.firmware_files.insert("boot".into(), patched);
    }

    // 2. 进入 fastbootd
    if device.state != "fastbootd" {
        let reboot_cmd = if device.state == "adb" {
            on_progress(FlashProgress {
                state: "running".into(),
                pct: 22,
                caption: "正在重启手机进入 fastbootd 动态分区刷写模式…".into(),
                step: "切换模式 · 等待 fastbootd 连接".into(),
                badge: "进入 fastbootd".into(),
                cmd: "adb reboot fastboot".into(),
                dry_run: false,
            });
            run_cmd(&adb, &["-s", &serial, "reboot", "fastboot"], 30).await
        } else {
            on_progress(FlashProgress {
                state: "running".into(),
                pct: 22,
                caption: "正在从 bootloader 切入 fastbootd…".into(),
                step: "切换模式 · 等待 fastbootd 连接".into(),
                badge: "进入 fastbootd".into(),
                cmd: "fastboot reboot fastboot".into(),
                dry_run: false,
            });
            run_cmd(&fastboot, &["-s", &serial, "reboot", "fastboot"], 30).await
        };
        if reboot_cmd.exit_code != 0 {
            return Err(AppError::Flash(format!(
                "重启进入 fastbootd 失败：{}",
                reboot_cmd.combined()
            )));
        }
        wait_for_state(bin_dir, Some(&serial), "fastbootd", 120).await?;
    }

    // 3. 原厂规格 `wipe-super` 重建 `LpMetadata v10.0`（保留 `qti_dynamic_partitions` 分组 + `readonly`）
    on_progress(FlashProgress {
        state: "running".into(),
        pct: 25,
        caption: "正在按原厂规范重建 super 动态分区表 (LpMetadata v10.0)…".into(),
        step: "fastbootd · wipe-super (qti_dynamic_partitions + readonly)".into(),
        badge: "重建 super".into(),
        cmd: "fastboot wipe-super super_empty.img".into(),
        dry_run: false,
    });

    let all_vars = parse_fastboot_vars(
        &run_cmd(&fastboot, &["-s", &serial, "getvar", "all"], 20)
            .await
            .combined(),
    );
    let super_size = all_vars
        .get("partition-size:super")
        .and_then(|s| parse_fastboot_size(s))
        .unwrap_or(DEFAULT_MEIZU17PRO_SUPER_SIZE);

    let (group_name, group_max_size) = pkg
        .dynamic_partitions
        .first()
        .and_then(|p| pkg.dynamic_groups.get(&p.group).map(|&sz| (p.group.clone(), sz)))
        .unwrap_or_else(|| ("qti_dynamic_partitions".into(), super_size.saturating_sub(4 * 1024 * 1024)));

    let ordered_part_names: Vec<String> = pkg
        .dynamic_partitions
        .iter()
        .map(|d| d.name.clone())
        .collect();

    let mut wiped_super_ok = false;
    if let Ok(super_empty_bytes) =
        build_super_empty_image(super_size, &group_name, group_max_size, &ordered_part_names)
    {
        let super_empty_path = cache_root.join(format!(".super_empty_{}.img", std::process::id()));
        if fs::write(&super_empty_path, &super_empty_bytes).is_ok() {
            let path_str = super_empty_path.display().to_string();
            let ws_res = run_cmd(&fastboot, &["-s", &serial, "wipe-super", &path_str], 60).await;
            let _ = fs::remove_file(&super_empty_path);
            if ws_res.exit_code == 0 {
                wiped_super_ok = true;
            }
        }
    }

    if wiped_super_ok {
        // wipe-super 成功后直接按精确字节 resize，完整保留 qti_dynamic_partitions 分组与 readonly 属性
        for part in &pkg.dynamic_partitions {
            validate_partition_write(&part.name, &dyn_set, false)?;
            let sz_str = part.size.to_string();
            let res = run_cmd(
                &fastboot,
                &["-s", &serial, "resize-logical-partition", &part.name, &sz_str],
                30,
            )
            .await;
            if res.exit_code != 0 {
                return Err(AppError::Flash(format!(
                    "调整逻辑分区 {} ({} B) 失败：{}",
                    part.name,
                    part.size,
                    res.combined()
                )));
            }
        }
    } else {
        // 兜底：若目标设备 fastbootd 不支持 wipe-super，走原地 resize 0 -> resize（保留原分组）
        let existing_logical: HashSet<String> = all_vars
            .iter()
            .filter_map(|(k, v)| {
                if v.eq_ignore_ascii_case("yes") {
                    k.strip_prefix("is-logical:").map(|s| s.to_string())
                } else {
                    None
                }
            })
            .collect();

        let mut extras: Vec<String> = existing_logical
            .iter()
            .filter(|p| !dyn_set.contains(*p))
            .cloned()
            .collect();
        if !extras.iter().any(|x| x == "scratch") && !dyn_set.contains("scratch") {
            extras.push("scratch".into());
        }
        for part in extras {
            if is_forbidden(&part) {
                continue;
            }
            let _ = run_cmd(
                &fastboot,
                &["-s", &serial, "delete-logical-partition", &part],
                30,
            )
            .await;
        }
        for part in &pkg.dynamic_partitions {
            validate_partition_write(&part.name, &dyn_set, false)?;
            if existing_logical.contains(&part.name) {
                let _ = run_cmd(
                    &fastboot,
                    &["-s", &serial, "resize-logical-partition", &part.name, "0"],
                    30,
                )
                .await;
            }
        }
        for part in &pkg.dynamic_partitions {
            validate_partition_write(&part.name, &dyn_set, false)?;
            let sz_str = part.size.to_string();
            let res = if existing_logical.contains(&part.name) {
                run_cmd(
                    &fastboot,
                    &["-s", &serial, "resize-logical-partition", &part.name, &sz_str],
                    30,
                )
                .await
            } else {
                run_cmd(
                    &fastboot,
                    &["-s", &serial, "create-logical-partition", &part.name, &sz_str],
                    30,
                )
                .await
            };
            if res.exit_code != 0 {
                return Err(AppError::Flash(format!(
                    "调整/创建逻辑分区 {} ({} B) 失败：{}",
                    part.name,
                    part.size,
                    res.combined()
                )));
            }
        }
    }

    // 4. 分阶段刷写所有安全计划分区（若含跨大版本原子底层链，必须在同一轮 bootloader 一次性刷齐）
    if plan.include_bootloader {
        let bl_entries = resolve_bootloader_entries(pkg, &machine_id);
        let bl_pairs: Vec<(&str, Option<u32>)> = bl_entries
            .iter()
            .map(|e| (e.partition.as_str(), e.arb_version))
            .collect();
        validate_atomic_bootloader_chain(&bl_pairs)?;
    }

    let total = plan.steps.len().max(1);
    let mut in_bootloader = false;

    for step in &plan.steps {
        validate_partition_write(&step.partition, &dyn_set, step.is_bootloader_chain)?;

        if step.phase == "bootloader" && !in_bootloader {
            in_bootloader = true;
            on_progress(FlashProgress {
                state: "running".into(),
                pct: 58,
                caption: "动态分区写入完成，正在切入 bootloader…".into(),
                step: "切换模式 · 重启至 bootloader".into(),
                badge: "进入 bootloader".into(),
                cmd: "fastboot reboot bootloader".into(),
                dry_run: false,
            });
            let rb = run_cmd(&fastboot, &["-s", &serial, "reboot", "bootloader"], 30).await;
            if rb.exit_code != 0 {
                return Err(AppError::Flash(format!(
                    "切入 bootloader 失败：{}",
                    rb.combined()
                )));
            }
            wait_for_state(bin_dir, Some(&serial), "bootloader", 120).await?;
        }

        let img_path = if step.phase == "fastbootd" {
            assets
                .dynamic_images
                .get(&step.partition)
                .ok_or_else(|| AppError::Flash(format!("缺少解包后的动态镜像：{}", step.partition)))?
        } else {
            assets
                .firmware_files
                .get(&step.partition)
                .ok_or_else(|| AppError::Flash(format!("缺少固件文件：{}", step.partition)))?
        };
        let img_str = img_path.display().to_string();

        let pct = (28 + (step.index * 67) / total).min(95) as u8;
        on_progress(FlashProgress {
            state: "running".into(),
            pct,
            caption: format!(
                "正在写入 {} ({}/{})，请保持连接…",
                step.description, step.index, step.total
            ),
            step: format!(
                "{} · 刷入 {} ({})",
                step.phase, step.partition, step.size_display
            ),
            badge: format!("写入: {} ({}/{})", step.partition, step.index, step.total),
            cmd: step.command_preview.clone(),
            dry_run: false,
        });

        // boot / dtbo / vbmeta / vbmeta_system 先清旧尾标再写入，避免跨版本大小差异残留旧 AVBf
        if step.erase_before_flash {
            let er = run_cmd(&fastboot, &["-s", &serial, "erase", &step.partition], 60).await;
            if er.exit_code != 0 {
                return Err(AppError::Flash(format!(
                    "擦除分区 {} 失败：{}",
                    step.partition,
                    er.combined()
                )));
            }
        }

        let res = if step.disable_verity {
            run_cmd(
                &fastboot,
                &[
                    "-s",
                    &serial,
                    "--disable-verity",
                    "--disable-verification",
                    "flash",
                    &step.partition,
                    &img_str,
                ],
                300,
            )
            .await
        } else {
            run_cmd(
                &fastboot,
                &["-s", &serial, "flash", &step.partition, &img_str],
                600,
            )
            .await
        };

        if res.exit_code != 0 {
            return Err(AppError::Flash(format!(
                "刷入分区 {} 失败：{}",
                step.partition,
                res.combined()
            )));
        }
    }

    // 5. 跨大版本数据区规范处理：
    //    - metadata / cache 真实格式化为 ext4（满足 first_stage_mount 与 cache 无 formattable 标记）
    //    - userdata 执行 erase 清零，交由目标系统原生 vold 按对应安卓版本 ice + wrappedkey 初始化
    if plan.wipe_data {
        on_progress(FlashProgress {
            state: "running".into(),
            pct: 96,
            caption: "正在格式化 metadata 与 cache 为干净 ext4…".into(),
            step: "bootloader · format:ext4 metadata & cache".into(),
            badge: "格式化 metadata".into(),
            cmd: "fastboot format:ext4 metadata && fastboot format:ext4 cache".into(),
            dry_run: false,
        });
        let fm = run_cmd(&fastboot, &["-s", &serial, "format:ext4", "metadata"], 60).await;
        if fm.exit_code != 0 {
            let em = run_cmd(&fastboot, &["-s", &serial, "erase", "metadata"], 60).await;
            if em.exit_code != 0 {
                return Err(AppError::Flash(format!(
                    "清理 metadata 分区失败：{}",
                    em.combined()
                )));
            }
        }
        let _ = run_cmd(&fastboot, &["-s", &serial, "format:ext4", "cache"], 60).await;

        on_progress(FlashProgress {
            state: "running".into(),
            pct: 98,
            caption: "正在清零 userdata（交由目标系统原生加密初始化）…".into(),
            step: "bootloader · fastboot erase userdata".into(),
            badge: "清空 userdata".into(),
            cmd: "fastboot erase userdata".into(),
            dry_run: false,
        });
        let eu = run_cmd(&fastboot, &["-s", &serial, "erase", "userdata"], 120).await;
        if eu.exit_code != 0 {
            return Err(AppError::Flash(format!(
                "fastboot erase userdata 失败：{}",
                eu.combined()
            )));
        }
    }

    let rb = run_cmd(&fastboot, &["-s", &serial, "reboot"], 30).await;
    if rb.exit_code != 0 {
        return Err(AppError::Flash(format!(
            "fastboot reboot 失败：{}",
            rb.combined()
        )));
    }

    on_progress(FlashProgress {
        state: "done".into(),
        pct: 100,
        caption: "刷机完成，请等待重启".into(),
        step: format!(
            "全部 {total}/{total} 分区写入完成 · 已重建 super 并清空数据重启"
        ),
        badge: format!("已完成 {total}/{total}"),
        cmd: if plan.wipe_data {
            "fastboot format:ext4 metadata && fastboot format:ext4 cache && fastboot erase userdata && fastboot reboot".into()
        } else {
            "fastboot reboot".into()
        },
        dry_run: false,
    });

    // 真实线刷成功收尾：按配置自动删除本次刷机包在 cache_root 下生成的解包目录。
    // dry_run 已在上方提前返回，绝不触碰缓存；清理失败不影响已经完成的刷机结果。
    if auto_clean_cache {
        let tag = package_cache_tag(pkg);
        let _ = crate::storage::remove_entry_within(cache_root, &tag);
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::inspector::DynamicPartition;
    use std::io::Write;

    const MIN_TEST_APK_BYTES: usize = 1024 * 1024 + 4096;

    fn sample_device() -> DeviceStatus {
        DeviceStatus {
            state: "adb".into(),
            state_label: "ADB 已连接".into(),
            serial: "TEST-SERIAL".into(),
            model: "MEIZU 17 Pro".into(),
            device_code: "meizu17Pro".into(),
            display_id: "Flyme 10.5.0.0A".into(),
            android_version: "13".into(),
            machine_id: "0x01".into(),
            bootloader_unlocked: Some(true),
            ..DeviceStatus::default()
        }
    }

    fn sample_package() -> PackageInfo {
        let mk_fw = |partition: &str, source: &str, size: u64| FirmwareEntry {
            partition: partition.into(),
            source: source.into(),
            size,
            selected: true,
            source_exists: true,
            category: "safe".into(),
            category_label: "安全分区".into(),
            default_allowed: true,
            mode: "safe".into(),
            reason: String::new(),
            conditional: false,
            condition: None,
            arb_version: Some(0),
            sw_id: None,
            oem_id: None,
        };
        PackageInfo {
            path: "/tmp/flyme-test-update.zip".into(),
            file_size: 2_400_000_000,
            ota_type: "block".into(),
            device_codes: vec!["meizu17Pro".into()],
            models: vec!["MEIZU 17 Pro".into()],
            flyme_model: "M2091".into(),
            display_id: "Flyme 10.5.0.0A".into(),
            android_version: "13".into(),
            sdk_level: Some(33),
            security_patch: "2023-09-01".into(),
            timestamp: None,
            build_fingerprint: "Flyme/meizu17Pro/test".into(),
            sw_version: "10.5.0.0A".into(),
            primary_device_code: "meizu17Pro".into(),
            primary_model: "MEIZU 17 Pro".into(),
            dynamic_groups: HashMap::new(),
            dynamic_ops: Vec::new(),
            dynamic_partitions: vec![DynamicPartition {
                name: "system".into(),
                group: "qti_dynamic_partitions".into(),
                size: 0,
                image_size: 1024,
                image_blocks: 1,
                source_new: "system.new.dat.br".into(),
                source_transfer: "system.transfer.list".into(),
                transfer_version: 4,
                new_blocks: 1,
                zero_blocks: 0,
                erase_blocks: 0,
            }],
            removed_partitions: Vec::new(),
            firmware: vec![
                mk_fw("boot", "boot.img", 268_435_456),
                mk_fw("dtbo", "firmware-update/dtbo.img", 8_388_608),
                mk_fw("vbmeta", "firmware-update/vbmeta.mbn", 4096),
            ],
            boot_image: "boot.img".into(),
            total_flash_bytes: 0,
            safe_partition_count: 5,
            skipped_bootloader_count: 0,
            warnings: Vec::new(),
        }
    }

    fn write_root_apk(root_dir: &Path, filename: &str, entries: &[&str]) {
        fs::create_dir_all(root_dir).unwrap();
        let f = File::create(root_dir.join(filename)).unwrap();
        let mut zw = zip::ZipWriter::new(f);
        let stored = zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Stored);
        for name in entries {
            zw.start_file(*name, stored).unwrap();
            zw.write_all(b"root-component-bytes").unwrap();
        }
        zw.start_file("assets/__padding.bin", stored).unwrap();
        zw.write_all(&vec![0x5Au8; MIN_TEST_APK_BYTES]).unwrap();
        zw.finish().unwrap();
    }

    fn write_modern_magisk(root_dir: &Path) {
        write_root_apk(
            root_dir,
            "Magisk-official.apk",
            &[
                "lib/arm64-v8a/libmagiskinit.so",
                "lib/arm64-v8a/libmagisk.so",
                "lib/arm64-v8a/libinit-ld.so",
            ],
        );
    }

    fn write_apatch(root_dir: &Path) {
        write_root_apk(root_dir, "APatch.apk", &["assets/kpimg"]);
    }

    fn boot_step(plan: &FlashPlan) -> &PlanStep {
        plan.steps
            .iter()
            .find(|s| s.partition == "boot")
            .expect("plan must contain boot step")
    }

    #[test]
    fn plan_without_auto_root_uses_stock_boot_and_is_ready() {
        let dir = tempfile::tempdir().unwrap();
        let pkg = sample_package();
        let dev = sample_device();
        let opt = RootOption::default();

        let plan = build_flash_plan(&pkg, &dev, true, true, &opt, dir.path()).unwrap();
        assert!(!plan.auto_root_enabled);
        assert!(plan.auto_root_ready);
        assert!(plan.auto_root_note.contains("未开启"));
        assert!(plan.blockers.is_empty(), "blockers: {:?}", plan.blockers);
        assert!(plan.ready_to_flash);
        assert!(!plan.include_bootloader);
        let boot = boot_step(&plan);
        assert_eq!(boot.source, "boot.img");
        assert!(boot.description.contains("清尾标"));
        assert!(!boot.source.contains("boot_rooted"));
    }

    #[test]
    fn plan_with_ready_magisk_marks_boot_as_rooted() {
        let dir = tempfile::tempdir().unwrap();
        write_modern_magisk(dir.path());
        let pkg = sample_package();
        let dev = sample_device();
        let opt = RootOption {
            enabled: true,
            manager_id: "magisk".into(),
            superkey: String::new(),
        };

        let plan = build_flash_plan(&pkg, &dev, true, true, &opt, dir.path()).unwrap();
        assert!(plan.auto_root_enabled);
        assert!(plan.auto_root_ready, "note: {}", plan.auto_root_note);
        assert_eq!(plan.auto_root_manager_id, "magisk");
        assert_eq!(plan.auto_root_manager_name, "Magisk");
        assert!(plan.auto_root_note.contains("已开启"));
        assert!(plan.blockers.is_empty(), "blockers: {:?}", plan.blockers);
        assert!(plan.ready_to_flash);
        let boot = boot_step(&plan);
        assert_eq!(boot.source, "boot_rooted_magisk.img");
        assert!(boot.description.contains("自动修补 Magisk"));
    }

    #[test]
    fn plan_blocks_missing_or_corrupt_root_apk() {
        let dir = tempfile::tempdir().unwrap();
        let pkg = sample_package();
        let dev = sample_device();
        let opt = RootOption {
            enabled: true,
            manager_id: "magisk".into(),
            superkey: String::new(),
        };

        // 未下载
        let missing = build_flash_plan(&pkg, &dev, true, true, &opt, dir.path()).unwrap();
        assert!(!missing.auto_root_ready);
        assert!(!missing.ready_to_flash);
        assert!(missing
            .blockers
            .iter()
            .any(|b| b.contains("下载 Magisk")));
        assert!(missing.auto_root_note.contains("下载 Magisk"));

        // 体积达标但不是有效 APK（或组件缺失）
        fs::create_dir_all(dir.path()).unwrap();
        fs::write(
            dir.path().join("Magisk-official.apk"),
            vec![b'x'; MIN_TEST_APK_BYTES],
        )
        .unwrap();
        let corrupt = build_flash_plan(&pkg, &dev, true, true, &opt, dir.path()).unwrap();
        assert!(!corrupt.auto_root_ready);
        assert!(!corrupt.ready_to_flash);
        assert!(corrupt
            .blockers
            .iter()
            .any(|b| b.contains("校验失败") && b.contains("重新下载")));

        // 有 ZIP 结构但缺少现代布局的 libinit-ld.so
        write_root_apk(
            dir.path(),
            "Magisk-official.apk",
            &[
                "lib/arm64-v8a/libmagiskinit.so",
                "lib/arm64-v8a/libmagisk.so",
            ],
        );
        let incomplete = build_flash_plan(&pkg, &dev, true, true, &opt, dir.path()).unwrap();
        assert!(!incomplete.auto_root_ready);
        assert!(incomplete
            .blockers
            .iter()
            .any(|b| b.contains("libinit-ld.so")));
    }

    #[test]
    fn plan_apatch_requires_valid_superkey_gate() {
        let dir = tempfile::tempdir().unwrap();
        let pkg = sample_package();
        let dev = sample_device();

        // APK 缺失且 SuperKey 缺失：优先提示下载 APK
        let missing = build_flash_plan(
            &pkg,
            &dev,
            true,
            true,
            &RootOption {
                enabled: true,
                manager_id: "apatch".into(),
                superkey: String::new(),
            },
            dir.path(),
        )
        .unwrap();
        assert!(!missing.auto_root_ready);
        assert!(missing
            .blockers
            .iter()
            .any(|b| b.contains("下载 APatch")));

        write_apatch(dir.path());

        for bad_key in ["", "short1", "onlyletters", "12345678", "bad key 123"] {
            let plan = build_flash_plan(
                &pkg,
                &dev,
                true,
                true,
                &RootOption {
                    enabled: true,
                    manager_id: "apatch".into(),
                    superkey: bad_key.into(),
                },
                dir.path(),
            )
            .unwrap();
            assert!(!plan.auto_root_ready, "key={bad_key:?} must be blocked");
            assert!(!plan.ready_to_flash);
            assert!(
                plan.blockers.iter().any(|b| b.contains("SuperKey")),
                "key={bad_key:?} blockers={:?}",
                plan.blockers
            );
            assert_eq!(
                boot_step(&plan).source,
                "boot_rooted_apatch.img",
                "计划预览仍应展示自动 Root 源文件"
            );
        }

        let ready = build_flash_plan(
            &pkg,
            &dev,
            true,
            true,
            &RootOption {
                enabled: true,
                manager_id: "apatch".into(),
                superkey: "Abc12345".into(),
            },
            dir.path(),
        )
        .unwrap();
        assert!(ready.auto_root_ready, "note: {}", ready.auto_root_note);
        assert!(ready.ready_to_flash);
        assert!(ready.blockers.is_empty(), "blockers: {:?}", ready.blockers);
        assert_eq!(ready.auto_root_manager_name, "APatch");
        assert!(ready.auto_root_note.contains("APatch"));
        let boot = boot_step(&ready);
        assert_eq!(boot.source, "boot_rooted_apatch.img");
        assert!(boot.description.contains("自动修补 APatch"));

        // 关闭自动 Root 时即使 SuperKey 为空、APK 缺失也不应产生 Root 门禁阻塞
        let disabled = build_flash_plan(
            &pkg,
            &dev,
            true,
            true,
            &RootOption {
                enabled: false,
                manager_id: "apatch".into(),
                superkey: String::new(),
            },
            tempfile::tempdir().unwrap().path(),
        )
        .unwrap();
        assert!(!disabled.auto_root_enabled);
        assert!(disabled.auto_root_ready);
        assert!(disabled.ready_to_flash);
        assert_eq!(boot_step(&disabled).source, "boot.img");
    }

    #[test]
    fn plan_blocks_unknown_root_manager_when_enabled() {
        let dir = tempfile::tempdir().unwrap();
        let pkg = sample_package();
        let dev = sample_device();
        let plan = build_flash_plan(
            &pkg,
            &dev,
            true,
            true,
            &RootOption {
                enabled: true,
                manager_id: "not-a-manager".into(),
                superkey: String::new(),
            },
            dir.path(),
        )
        .unwrap();
        assert!(!plan.auto_root_ready);
        assert!(!plan.ready_to_flash);
        assert!(plan
            .blockers
            .iter()
            .any(|b| b.contains("未识别的 Root 管理器")));
    }
}
