## 适配机型信息

- **机型名称**：（例：魅族 18 Pro）
- **设备代号（ADB `ro.product.device`）**：
- **主板代号（Fastboot `getvar product`）**：
- **SoC 平台与内核版本**：（例：SM8350 / Linux 5.4）
- **分区架构**：[ ] A-only 动态分区  /  [ ] Virtual A/B 双槽
- **OTA 格式**：[ ] Block OTA (`*.new.dat.br`)  /  [ ] Payload OTA (`payload.bin`)
- **防回滚（ARB）核验结论**：（注明全部底层 ELF 的 `anti_rollback_version` 检查结果）

## 改动摘要

- [ ] `src/safety.rs` / `src/device.rs`（机型匹配、防串刷、黑名单与引导保护）
- [ ] `src/inspector.rs` / `src/sdat2img.rs`（OTA 解析与魔数校验）
- [ ] `src/super_lp.rs` / `src/flasher.rs`（动态分区与刷写逻辑）
- [ ] `assets/firmware_catalog.json` / `src/catalog.rs`（官方直链固件目录）
- [ ] `src/backup.rs`（基带与关键分区备份列表）
- [ ] `src/root.rs`（`boot` / `init_boot` 与 Root 管理器兼容性）
- [ ] `ui/index.html` / `assets/`（设备名称与展示资源）

## 安全底线自查（全部必勾）

- [ ] 未删减 `FORBIDDEN_PARTITIONS` 中的任何已有禁写项，并已核对新机型独有校准/基带分区
- [ ] 未允许单刷或部分刷写底层引导链；存在 ARB 熔断风险时已禁止跨大版本底层刷写
- [ ] 已添加同系机型防串刷负向单元测试
- [ ] 固件目录仅包含官方直链且已验证 `HTTP 200` 与 MD5
- [ ] 代码与日志中不含个人路径、真实序列号、IMEI 或任何密钥

## 实机验证记录（请先脱敏序列号与 IMEI）

- [ ] `cargo test --locked` 全绿
- [ ] `flyme-shift inspect` / `flyme-shift plan` 验证通过
- [ ] `flyme-shift backup --scope full` 双端 SHA256 全绿
- [ ] 真机实刷通过并正常开机（起止版本：`Flyme X -> Flyme Y`）

<details>
<summary>脱敏后的真机采集信息（getprop / by-name / lpdump / fastboot getvar）</summary>

```text
请粘贴脱敏后的关键输出
```

</details>
