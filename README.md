<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/readme/hero-dark.svg" />
  <source media="(prefers-color-scheme: light)" srcset="assets/readme/hero-light.svg" />
  <img alt="Flyme Shift by Sivyrn" src="assets/readme/hero-light.svg" width="860" />
</picture>

<br />

[![Release](https://img.shields.io/github/v/release/sivyrn/flyme-shift?style=flat-square&color=008CFF&label=Release)](https://github.com/sivyrn/flyme-shift/releases)
[![macOS](https://img.shields.io/badge/macOS-13.0%2B%20(Apple%20Silicon%20%2F%20Intel)-111827?style=flat-square&logo=apple&logoColor=white)](https://github.com/sivyrn/flyme-shift/releases)
[![Rust](https://img.shields.io/badge/Rust-2021-ea580c?style=flat-square&logo=rust&logoColor=white)](Cargo.toml)
[![CI](https://img.shields.io/github/actions/workflow/status/sivyrn/flyme-shift/ci.yml?branch=main&style=flat-square&label=CI)](https://github.com/sivyrn/flyme-shift/actions/workflows/ci.yml)
[![License](https://img.shields.io/github/license/sivyrn/flyme-shift?style=flat-square&color=10b981&label=License)](LICENSE)

<p>
  用 Rust 写的 macOS Flyme 线刷工具，支持系统升降级、基带备份与自动 Root。<br />
  <sub>目前内置固件和刷写逻辑基于 <strong>魅族 17 Pro（meizu17Pro / SM8250）</strong> 实机测试。</sub>
</p>

<p>
  <a href="#界面预览">界面预览</a> ·
  <a href="#功能">功能</a> ·
  <a href="#下载与运行">下载与运行</a> ·
  <a href="#命令行用法">命令行</a> ·
  <a href="CONTRIBUTING.md">机型适配</a>
</p>

</div>

---

## 界面预览

<table>
  <tr>
    <td width="50%" align="center">
      <img src="assets/readme/preview-overview.png" alt="概览与线刷" width="100%" /><br />
      <sub><strong>概览与线刷</strong> · 分区计划、刷写进度与刷前确认</sub>
    </td>
    <td width="50%" align="center">
      <img src="assets/readme/preview-downloads.png" alt="固件下载" width="100%" /><br />
      <sub><strong>固件下载</strong> · 官方直链、断点续传与 MD5 校验</sub>
    </td>
  </tr>
  <tr>
    <td width="50%" align="center">
      <img src="assets/readme/preview-root.png" alt="自动 Root" width="100%" /><br />
      <sub><strong>自动 Root</strong> · Magisk / 德尔塔 / 阿尔法 / APatch，支持只刷 Root</sub>
    </td>
    <td width="50%" align="center">
      <img src="assets/readme/preview-env.png" alt="环境与设置" width="100%" /><br />
      <sub><strong>环境与设置</strong> · 在线更新、外置硬盘缓存与工具链检测</sub>
    </td>
  </tr>
</table>

---

## 功能

| 模块 | 说明 |
| :--- | :--- |
| **桌面端 & CLI** | 用 `tao` + `wry` 封装 macOS 窗口，本地 `axum` 提供接口和实时日志；可以直接当桌面软件用，也支持浏览器模式和纯命令行。 |
| **分区保护** | [src/safety.rs](src/safety.rs) 里写死了 21 个禁止写入的基带 / IMEI / 校准分区；同大版本刷机默认跳过 17 个底层引导分区，跨大版本只有在全部镜像通过 MBN v6 `ARB == 0` 校验后才按固定顺序一起写入。另有机型校验、BL 解锁检查，CLI 默认 `--dry-run`。 |
| **解包与动态分区** | [src/sdat2img.rs](src/sdat2img.rs) 直接用 Rust 解压 `brotli` 并还原稀疏镜像，同时校验 `ext4` (`0xEF53`) / `EROFS` (`0xE0F5E1E2`) 魔数；[src/super_lp.rs](src/super_lp.rs) 生成原厂规格的 `liblp` v10.0 `super_empty.img`，保留 `qti_dynamic_partitions` 分组和 `readonly` 属性。 |
| **基带只读备份** | [src/backup.rs](src/backup.rs) 支持 21 项核心基带备份和 75 项完整快照，只读提取，手机端和电脑端分别算 SHA256 核对。 |
| **官方固件库** | [src/catalog.rs](src/catalog.rs) 内置 9 个魅族 17 Pro 官方包（Flyme 8.2 ~ Flyme 10.5），支持断点续传和 MD5 校验。 |
| **自动 Root** | [src/root.rs](src/root.rs) 支持 **Magisk**、**Magisk 德尔塔 (Kitsune Mask)**、**Magisk 阿尔法**、**APatch**，在 Mac 本机用 `magiskboot` / `kptools` 修补 `boot.img`，可随系统一起刷，也可以只刷 Root。APatch 的 SuperKey 只留在内存，不落盘也不打日志。 |
| **外置存储与更新** | [src/storage.rs](src/storage.rs) 可把 `cache/` 和 `downloads/` 放到移动硬盘，拔盘后自动切回本机默认目录；[src/updater.rs](src/updater.rs) 会从 GitHub Releases 检查新版，校验 `SHA256SUMS.txt` 后自动替换重启。 |

---

## 下载与运行

### 直接下载

去 [Releases](https://github.com/sivyrn/flyme-shift/releases) 下载对应架构的压缩包：
- **Apple Silicon (M 系列)**：`Flyme-Shift-v*-macos-arm64.zip`
- **Intel Mac**：`Flyme-Shift-v*-macos-x86_64.zip`

解压后把 `Flyme Shift.app` 拖进 `/Applications` 即可。因为没有花钱买 Apple 开发者签名，首次打开如果被系统拦截，右键点「打开」或者在终端运行：

```bash
xattr -dr com.apple.quarantine "/Applications/Flyme Shift.app"
```

### 从源码编译

需要 **macOS 13.0+** 和 **Rust 1.78+**（没装 `adb` / `fastboot` 没关系，软件里可以自动下载 Google 官方的 platform-tools）。

```bash
# 跑测试
cargo test --locked

# 启动桌面窗口
cargo run --release

# 或者用浏览器打开
cargo run --release -- serve --open

# 打包 Flyme Shift.app
./scripts/build-app.sh
```

---

## 命令行用法

<details>
<summary>展开查看 CLI 命令</summary>

```bash
# 探测连接的 ADB / Fastboot / 9008 设备
flyme-shift detect

# 检查工具链并自动下载缺失项
flyme-shift env --auto-fix

# 查看 / 下载内置官方固件
flyme-shift catalog
flyme-shift download "Flyme 10.5.0.0A"

# 解析刷机包 / 生成刷写计划 / 本地解包并校验魔数
flyme-shift inspect /path/to/update.zip
flyme-shift plan /path/to/update.zip
flyme-shift unpack /path/to/update.zip

# 只读备份基带（core: 21 项 / full: 75 项）
flyme-shift backup --scope full

# 线刷演练（默认 --dry-run，不会真写手机）
flyme-shift flash /path/to/update.zip

# 真正写入设备（必须显式带 --execute 和两个确认参数）
flyme-shift flash /path/to/update.zip --execute --confirm-wipe --confirm-find-my-off

# 检查 / 安装 GitHub 最新版本
flyme-shift update
flyme-shift update --apply
```

> 默认数据目录在 `~/Library/Application Support/Flyme Shift`，可用 `--data-dir <目录>` 指定其他位置。

</details>

<details>
<summary>展开查看目录结构</summary>

```text
flyme-shift/
├── CONTRIBUTING.md             # 机型适配与贡献指南
├── assets/
│   ├── firmware_catalog.json   # 魅族 17 Pro 官方固件目录
│   ├── meizu_official.png      # 设备图
│   └── readme/                 # README 题图与界面截图
├── packaging/macos/            # Info.plist 与 AppIcon.icns
├── scripts/build-app.sh        # .app 打包脚本
├── src/
│   ├── main.rs                 # CLI 入口
│   ├── desktop.rs              # macOS 窗口 (tao + wry + Cocoa)
│   ├── server.rs               # 本地 Axum 服务与 SSE
│   ├── safety.rs               # 分区黑名单与刷前校验
│   ├── inspector.rs            # update.zip 解析
│   ├── sdat2img.rs             # sdat2img + brotli 解包与魔数校验
│   ├── super_lp.rs             # super_empty.img 生成与 MBN v6 ARB 解析
│   ├── flasher.rs              # 线刷计划与执行
│   ├── backup.rs               # 基带只读备份与 SHA256 核对
│   ├── root.rs                 # Root 管理器下载与 boot.img 修补
│   ├── catalog.rs              # 固件目录与下载器
│   ├── device.rs               # ADB / Fastboot / Fastbootd / 9008 探测
│   ├── storage.rs              # 缓存/下载目录管理与拔盘回退
│   ├── tools.rs                # 依赖工具检测与下载
│   ├── updater.rs              # GitHub Releases 检查与在线更新
│   └── error.rs                # 错误定义
└── ui/
    └── index.html              # 内嵌前端页面
```

</details>

---

## 机型适配

目前只在 **魅族 17 Pro** 上做过完整真机测试。如果你想给其他魅族机型加适配，可以直接点仓库顶部的「贡献指南」Tab 或查看 **[CONTRIBUTING.md](CONTRIBUTING.md)**，里面写了需要采集哪些真机信息、分区注意事项和 PR 模板。

## 发布流程

项目配了 [release.yml](.github/workflows/release.yml)，改完 `Cargo.toml` 版本号后推一个 `v*` tag，GitHub Actions 会自动编 `arm64` 和 `x86_64` 两个包并生成 `SHA256SUMS.txt` 发到 Releases：

```bash
git tag v0.2.0
git push origin v0.2.0
```

## 协议与免责

代码按 [GPL-3.0](LICENSE) 开源。

刷机、解锁 BL 和 Root 都有风险，动手前请先备份好个人资料和基带（可以用自带的只读 `backup` 功能）。使用本工具造成的设备损坏或数据丢失需要自行承担。
