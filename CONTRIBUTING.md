# Flyme Shift 机型适配与贡献指南

非常感谢你对 **Flyme Shift** 的关注与支持，也由衷欢迎你为本项目贡献代码、完善文档或适配更多魅族 / Flyme 机型！开源社区的每一次协作、每一条实机反馈和每一个 PR，都是让这个工具更安全、更好用的重要力量。

无论你是准备直接提交新机型适配 PR，还是暂时只想分享真机分区信息、提出改进建议，都非常欢迎先在 Issue 中交流探讨，我们会认真阅读并及时回复。

为了保护每一位使用者的设备安全，避免未经实测的分区表、底层引导链或动态分区配置导致丢基带（无 IMEI / 无信号）或黑屏变砖（9008），下面整理了新机型适配时的数据采集参考、安全规范与 PR 核对清单，供你在开发与提交前查阅：

> [!IMPORTANT]
> **请务必基于真机实测进行适配**：所有新机型 PR 都需要附带脱敏后的真机采集数据与实测验证记录，暂不接受未经实机验证的「云适配」提交，感谢理解与配合。

---

## 一、适配前必做的真机信息采集

在修改任何代码前，请在目标机型（已解锁 Bootloader，建议已 Root 以便读取完整分区信息）上采集以下 6 项数据（提交前请务必**脱敏序列号、IMEI、MAC 地址等隐私信息**）：

1. **系统属性（ADB 模式）**
   ```bash
   adb shell getprop | grep -E "ro\.product\.|ro\.build\.|ro\.meizu\.|ro\.boot\.|ro\.board\.|ro\.hardware"
   ```
   重点确认：
   - 设备代号：`ro.product.device`、`ro.build.product`
   - 硬件分支标识：`ro.meizu.machine.id`（例如区分 LPDDR4 / LPDDR5、不同内存/主板子版本）
   - 内核与 A/B 槽位：`uname -r`、`ro.boot.slot_suffix`、`ro.build.ab_update`、`ro.virtual_ab.enabled`
2. **完整分区表（ADB Root 模式）**
   ```bash
   adb shell "su -c 'ls -la /dev/block/by-name'"
   ```
3. **原厂动态分区元数据（ADB Root 或 Recovery）**
   ```bash
   adb shell "su -c 'lpdump'"
   ```
   重点记录：`super` 总大小、动态分区组名（如 `qti_dynamic_partitions`）、`max_size`、`slot_count`、逻辑分区列表及 `readonly` 属性。
4. **Fastboot / Fastbootd 变量**
   ```bash
   fastboot getvar all
   ```
   重点确认：
   - Fastboot 下的 `product` 主板代号（常与 ADB 下 `ro.product.device` 不同，例如魅族 17 Pro 在 ADB 下为 `meizu17Pro`，在 Bootloader Fastboot 下为 `M1971` / `M2091`）
   - `unlocked`、`is-userspace`、`partition-size:super`、`current-slot`、`max-download-size`
5. **官方 OTA 刷机包结构**
   解压官方 `update.zip` 的元数据文件进行核对：
   - 传统 Block OTA：`META-INF/com/google/android/updater-script`、`META-INF/com/android/metadata`、`dynamic_partitions_op_list`、`*.transfer.list`
   - Payload OTA（Flyme 10/11 新机型常见）：是否采用 `payload.bin` + `payload_properties.txt`
6. **底层引导镜像防回滚（ARB）检查**
   高通平台需确认固件包内 `xbl`、`xbl_config`、`tz`、`hyp`、`aop`、`devcfg`、`cmnlib`、`cmnlib64`、`qupfw`、`imagefv`、`abl` 等 ELF 镜像的 MBN v6 `anti_rollback_version` 是否全为 `0`。

---

## 二、不可违背的安全红线

以下规则由编译期硬编码强制执行（[src/safety.rs](src/safety.rs)），任何适配 PR 不得放宽：

1. **永久禁写黑名单只增不减**
   - `FORBIDDEN_PARTITIONS` 中的 21 项基带、IMEI、指纹校准与持久化分区（`modemst1/2`、`fsg`、`fsc`、`persist`、`proinfo`、`devinfo`、`param`、`private`、`secdata`、`frp`、`keystore`、`ddr`、`cdt` 等）**严禁删除或绕过**。
   - 若新机型存在独有的机身校准/加密/射频分区（如部分新平台新增的 `nvdata`、`nvram`、`protect1/2`、`oppodycnvbk`、`oplusreserve*`、`efs` 等），**必须追加进 `FORBIDDEN_PARTITIONS`**。
2. **严禁单刷或部分刷写底层引导链**
   - `PROTECTED_BOOTLOADER_PARTITIONS` 默认同大版本跳过。
   - 跨大版本需要对齐底层引导链时，**必须**同时满足：① 全套 ELF 通过 MBN v6 `ARB == 0` 校验；② 遵循 `ATOMIC_BOOTLOADER_FLASH_ORDER` 原子顺序一次写齐（`xbl`/`xbl_config` 放最前、`abl` 放最后，失败则零损伤中止）。
   - **存在 ARB 熔断（`ARB > 0`）或无法确认防回滚策略的新平台，必须强制禁用跨大版本底层刷写，并在计划中明确拦截提示。**
3. **同系机型严格防串刷**
   - 在 `check_device_match` 中添加 Fastboot 主板代号映射时，**必须显式排除同系非目标机型**（参考魅族 17 Pro 映射 `M1971`/`M2091` 时显式排除 `meizu17` 的写法），并补齐正反单元测试。
4. **绝不触碰 Bootloader 锁状态**
   - 工具仅校验解锁状态（`validate_bootloader_unlocked`），严禁集成任何解锁、回锁或绕过查找手机的命令。

---

## 三、按模块逐项适配清单

### 1. 设备识别与安全策略 — `src/safety.rs` & `src/device.rs`
- **`src/safety.rs`**：
  - 在 `check_device_match` 中按机型代号维护精确匹配规则及 Fastboot `getvar product` 映射，并排除易混淆同系机型。
  - 核对 `FORBIDDEN_PARTITIONS`、`PROTECTED_BOOTLOADER_PARTITIONS`、`ATOMIC_BOOTLOADER_FLASH_ORDER`、`SAFE_BOOT_PARTITIONS`、`RADIO_PARTITIONS`。
- **`src/device.rs`**：
  - 若新机型存在区分内存/主板/基带版本的系统属性（类似 `ro.meizu.machine.id`），在 `DeviceStatus` 中补充探测字段。
  - 确认 9008 (EDL) USB PID/VID 或联发科 BROM 探测逻辑（若为非高通平台需单独说明）。

### 2. OTA 解析与镜像还原 — `src/inspector.rs` & `src/sdat2img.rs`
- **Block OTA 机型**（含 `*.new.dat.br` + `*.transfer.list` + `dynamic_partitions_op_list`）：
  - 在 `known_firmware_partition` 中补充新机型固件包内新增的分区映射。
  - 在 `sdat2img::verify_ext4_magic` 中确认新机型动态分区镜像的文件系统魔数（当前已支持 `ext4` `0xEF53` 与 `EROFS` `0xE0F5E1E2`；若使用其他只读文件系统需显式添加校验，禁止跳过魔数校验）。
- **Payload OTA 机型**（含 `payload.bin`）：
  - 需扩展 `inspector` 与解包引擎以解析 CrOS/Android `CrAU` Payload v2 清单与分块解压（含 SHA256 块校验），不可破坏现有 Block OTA 路径。

### 3. 动态分区与线刷引擎 — `src/super_lp.rs` & `src/flasher.rs`
- **A-only 动态分区机型**：
  - 核对 `lpdump` 确认 `super` 默认大小、动态分区组名（如 `qti_dynamic_partitions`）与 `LpMetadata` 版本（v10.0）。
  - 优先从 `fastboot getvar partition-size:super` 动态读取大小，按机型提供兜底常量，严禁把魅族 17 Pro 的 `DEFAULT_MEIZU17PRO_SUPER_SIZE` 直接套用到其他机型。
- **Virtual A/B（双槽 `_a` / `_b`）机型**：
  - 必须在 `super_lp.rs` 与 `flasher.rs` 中明确区分 `A-only` 与 `A/B` 刷写流程（含 `slot_count`、目标槽位选择、`set_active` 切换以及 `vbmeta` / `boot` 槽位一致性），禁止把 A-only 的 `wipe-super` 逻辑直接用于双槽机型。
- **硬件分支引导选择**：
  - 在 `resolve_bootloader_entries` 中按新机型的 `machine_id` / 硬件条件精确挑选条件刷写项（如不同 DRAM 版本的 `xbl`）。

### 4. 官方固件目录 — `assets/firmware_catalog.json` & `src/catalog.rs`
- 当前为单机型结构；多机型扩展建议采用 `devices` 数组或按机型分文件（`assets/catalogs/<device_code>.json`），同时保持对现有 `meizu17Pro` 目录结构的向后兼容。
- 每条固件记录必须满足以下字段规范，且 **URL 必须为官方直链并经 `HTTP 200` 实测有效**：

```json
{
  "device": "meizu18Pro",
  "model": "魅族 18 Pro",
  "version": "Flyme 10.5.0.0A",
  "android": "Android 13",
  "channel": "稳定版",
  "release_date": "2024-03-29",
  "size_bytes": 4123456789,
  "size_mb": 3932.4,
  "md5": "32位小写MD5（官方提供时必填）",
  "url": "https://firmware.meizu.com/...",
  "resolver_url": "https://www.flyme.cn/zh/download?key=...",
  "verified_http": "HTTP/2 200",
  "source": "flyme.cn 官方"
}
```

- **严禁收录**：网盘分享链接、第三方搬运链接、修改/精简版 ROM 或无法校验完整性的非官方包。

### 5. 只读基带备份 — `src/backup.rs`
- 根据新机型的 `/dev/block/by-name` 核对 `CORE_PARTITIONS` 与 `FULL_PARTITIONS`（包含双槽 `_a`/`_b` 命名差异）。
- 备份目录名应使用检测到的设备代号动态生成（如 `<DeviceCode>_Backup_<serial>_<timestamp>`），避免写死单机型前缀。

### 6. 自动 Root 适配 — `src/root.rs`
- 明确标注新机型的 **内核版本** 与 **Root 目标分区**：
  - 非 GKI 2.0 机型（如 Linux 4.19 / 5.4）：Magisk 与 APatch 均修补 `boot.img`。
  - Android 13+ GKI 2.0 机型（含独立 `init_boot` 分区）：Magisk 需修补 `init_boot.img`，而 APatch 仍修补含内核的 `boot.img`——**必须在计划生成与刷写前校验目标分区类型，严禁把 `init_boot` 误刷进 `boot` 或反向误刷**。
- 确认 APatch / KernelPatch 是否支持该机型的内核版本（KernelPatch 要求 Linux 3.18–6.x 且依赖特定符号表），不支持时应在 UI 与计划门禁中给出明确拦截提示。

### 7. 前端展示与设备资源 — `ui/index.html` & `assets/`
- 新增机型图片请放入 `assets/`（透明背景 PNG，建议高度 ≤ 600px、体积 ≤ 300 KB，避免膨胀二进制体积）。
- 界面中机型名称、Root 卡片内核提示、确认弹窗文案需根据当前探测的 `device_code` / `model` 动态渲染，不再硬编码 `魅族 17 Pro`。

---

## 四、测试与 PR 提交规范

### 1. 必须补充的单元测试
执行 `cargo test --locked` 必须 100% 通过，且需为新机型补充：
- `safety::tests`：
  - 正向匹配测试（ADB `ro.product.device` + Fastboot `getvar product` 映射）
  - 负向防串刷测试（同系标准版 / Pro / Ultra 之间严格拦截）
  - 新增禁写分区黑名单测试与 ARB 非零拦截测试
- `super_lp::tests`（如涉及新动态分区布局）：Geometry 与 Metadata SHA256 校验测试
- `catalog::tests`：固件目录 JSON 反序列化、必填字段与 URL 域名校验测试

### 2. 代码与提交规范
- 单一机型一个独立分支（如 `feat/device-meizu18pro`）提交一个 PR。
- 提交前运行并通过：
  ```bash
  cargo test --locked
  cargo check --all-targets --locked
  ```
- 严禁在代码中硬编码本机路径（如 `/Users/...`、`/Volumes/...`）、设备序列号、IMEI 或任何 Token / 密钥。

### 3. PR 必须附带的实机验证证据
发起 PR 时请使用内置的 [机型适配 PR 模板](.github/PULL_REQUEST_TEMPLATE/device_adaptation.md)，并附上：
1. 脱敏后的真机 `getprop`、`ls -la /dev/block/by-name`、`lpdump`、`fastboot getvar all` 关键输出；
2. `flyme-shift inspect <update.zip>` 与 `flyme-shift plan <update.zip>` 的 JSON 输出；
3. `flyme-shift backup --scope full` 双端 SHA256 全绿结果；
4. 真机至少完成一次真实线刷（同大版本或跨大版本）并正常开机的确认记录（注明实测起始版本 → 目标版本）。

---

再次感谢你愿意花时间为 Flyme Shift 添砖加瓦！如果在适配过程中遇到任何拿不准的分区细节或底层问题，欢迎随时提交 Issue 一起讨论。
