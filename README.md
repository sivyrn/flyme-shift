<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/readme/hero-dark.svg" />
  <source media="(prefers-color-scheme: light)" srcset="assets/readme/hero-light.svg" />
  <img alt="Flyme Shift by Sivyrn" src="assets/readme/hero-light.svg" width="860" />
</picture>

<br />

[![Release](https://img.shields.io/github/v/release/sivyrn/flyme-shift?style=flat-square&color=008CFF&label=Release)](https://github.com/sivyrn/flyme-shift/releases)
[![macOS](https://img.shields.io/badge/macOS-13.0%2B%20(Apple%20Silicon%20%2F%20Intel)-111827?style=flat-square&logo=apple&logoColor=white)](https://github.com/sivyrn/flyme-shift/releases)
[![Rust](https://img.shields.io/badge/Rust-2021%20Edition-ea580c?style=flat-square&logo=rust&logoColor=white)](Cargo.toml)
[![CI](https://img.shields.io/github/actions/workflow/status/sivyrn/flyme-shift/ci.yml?branch=main&style=flat-square&label=CI)](https://github.com/sivyrn/flyme-shift/actions/workflows/ci.yml)
[![License](https://img.shields.io/github/license/sivyrn/flyme-shift?style=flat-square&color=10b981&label=License)](LICENSE)

<p>
  <strong>基于 Rust 构建的 macOS 原生 Flyme 系统安全升降级、基带备份与自动 Root 线刷工具</strong><br />
  <sub>当前内置固件目录与底层校验针对 <strong>魅族 17 Pro（meizu17Pro / SM8250）</strong> 真机实测验证</sub>
</p>

<p>
  <a href="#界面预览">界面预览</a> ·
  <a href="#核心特性">核心特性</a> ·
  <a href="#快速开始">快速开始</a> ·
  <a href="#cli-命令参考">CLI 命令</a> ·
  <a href="CONTRIBUTING.md">机型适配指南</a>
</p>

</div>

---

## 界面预览

<div align="center">
  <img src="assets/readme/preview-overview.png" alt="Flyme Shift 概览与线刷主界面" width="90%" />
  <br />
  <sub><strong>概览与线刷</strong> — 原生 macOS 窗口体验、极光动效舞台、安全分区摘要与双确认门禁</sub>
</div>

<br />

<table>
  <tr>
    <td width="50%" align="center">
      <img src="assets/readme/preview-downloads.png" alt="官方固件下载库" width="100%" /><br />
      <sub><strong>官方固件下载库</strong> · 内置官方直链、断点续传与 MD5 校验</sub>
    </td>
    <td width="50%" align="center">
      <img src="assets/readme/preview-root.png" alt="自动 Root 管理" width="100%" /><br />
      <sub><strong>自动 Root 管理</strong> · 支持 Magisk / 德尔塔 / 阿尔法 / APatch 与独立只 Root</sub>
    </td>
  </tr>
  <tr>
    <td colspan="2" align="center">
      <img src="assets/readme/preview-env.png" alt="环境、存储与在线更新" width="76%" /><br />
      <sub><strong>环境、存储与在线更新</strong> · GitHub Releases 自动更新、外置移动硬盘缓存回退与工具链一键补齐</sub>
    </td>
  </tr>
</table>

---

## 核心特性

| 模块 | 核心能力 |
| :--- | :--- |
| **原生 macOS 桌面端** | 基于 `tao` + `wry` 驱动 Cocoa `NSWindow` + `WKWebView`，后端采用本地 `axum` HTTP API + SSE 实时事件流，同步支持浏览器调试与完整 CLI。 |
| **编译期硬编码安全门禁** | [src/safety.rs](src/safety.rs) 锁死 **21 项基带 / IMEI / 指纹校准永久禁写黑名单**；**17 项底层引导链**同大版本默认跳过，跨大版本仅在全套通过 MBN v6 `ARB == 0` 校验后按原子顺序一次写齐；机型防串刷、Bootloader 解锁校验与默认 `--dry-run`。 |
| **纯 Rust 解包与动态分区** | [src/sdat2img.rs](src/sdat2img.rs) 内置 `brotli` + `sdat2img` 镜像还原，自动校验 `ext4` (`0xEF53`) 与 `EROFS` (`0xE0F5E1E2`) 魔数；[src/super_lp.rs](src/super_lp.rs) 生成原厂规格 `liblp` v10.0 `super_empty.img` 并保留 `qti_dynamic_partitions` 与 `readonly` 属性。 |
| **双端 SHA256 基带备份** | [src/backup.rs](src/backup.rs) 支持 `core`（21 项核心基带）与 `full`（75 项完整快照）只读备份，手机端与 Mac 端逐字节计算 SHA256 比对。 |
| **官方固件目录与续传** | [src/catalog.rs](src/catalog.rs) 内置 9 个魅族 17 Pro 官方验证固件（Flyme 8.2 ~ Flyme 10.5），支持断点续传、实时速率统计与 MD5 校验。 |
| **本机无损自动 Root** | [src/root.rs](src/root.rs) 支持 **Magisk**、**Magisk 德尔塔 (Kitsune Mask)**、**Magisk 阿尔法**、**APatch**，在 macOS 本机调用 `magiskboot` / `kptools` 修补 `boot.img`，支持随刷机自动 Root 与独立「只 Root」；APatch SuperKey 仅存内存，绝不落盘或入日志。 |
| **外置存储与自动更新** | [src/storage.rs](src/storage.rs) 支持将大体积 `cache/` 与 `downloads/` 指定到移动硬盘，拔盘自动平滑回退；[src/updater.rs](src/updater.rs) 启动自动检查 GitHub Releases，校验 `SHA256SUMS.txt` 后一键原子替换重启。 |

---

## 快速开始

### 方式一：直接下载发布版（推荐）

前往 [GitHub Releases](https://github.com/sivyrn/flyme-shift/releases) 下载对应芯片架构的压缩包：
- **Apple Silicon (M1 / M2 / M3 / M4)**：`Flyme-Shift-v*-macos-arm64.zip`
- **Intel Mac**：`Flyme-Shift-v*-macos-x86_64.zip`

解压后将 `Flyme Shift.app` 拖入 `/Applications` 即可使用（首次打开若遇系统提示，右键选择「打开」或在终端执行 `xattr -dr com.apple.quarantine "/Applications/Flyme Shift.app"`）。

### 方式二：从源码运行与打包

环境要求：**macOS 13.0+**、**Rust 1.78+**（`adb` / `fastboot` 缺失时应用内可自动从 Google 官方源补齐）。

```bash
# 运行单元测试
cargo test --locked

# 启动原生 macOS 桌面窗口（默认命令）
cargo run --release

# 启动本地 Web 服务并在浏览器打开
cargo run --release -- serve --open

# 一键构建并签名 Flyme Shift.app
./scripts/build-app.sh
```

---

## CLI 命令参考

<details>
<summary>点击展开完整 CLI 命令列表（支持检测、解包、备份、演练/执行线刷与在线更新）</summary>

```bash
# 探测当前连接的 ADB / Fastboot / 9008 设备
flyme-shift detect

# 检测工具链环境并自动下载缺失工具
flyme-shift env --auto-fix

# 列出内置官方验证固件 / 下载并校验 MD5
flyme-shift catalog
flyme-shift download "Flyme 10.5.0.0A"

# 只读解析 update.zip / 生成安全线刷计划 / 本地解包并校验魔数
flyme-shift inspect /path/to/update.zip
flyme-shift plan /path/to/update.zip
flyme-shift unpack /path/to/update.zip

# 只读备份基带与关键分区（core: 21 项核心基带 / full: 75 项完整快照）
flyme-shift backup --scope full

# 线刷演练（默认 --dry-run，不写入设备）
flyme-shift flash /path/to/update.zip

# 真实执行线刷（需显式传入 --execute 及双确认标志）
flyme-shift flash /path/to/update.zip --execute --confirm-wipe --confirm-find-my-off

# 检查 GitHub 最新正式发行版（加 --apply 自动下载、校验并更新）
flyme-shift update
flyme-shift update --apply
```

> 可通过全局参数 `--data-dir <目录>` 自定义数据目录（默认位于 `~/Library/Application Support/Flyme Shift`）。

</details>

<details>
<summary>点击展开项目目录结构</summary>

```text
flyme-shift/
├── CONTRIBUTING.md             # 多机型适配规范与贡献指南
├── assets/
│   ├── firmware_catalog.json   # 内置官方验证固件目录（魅族 17 Pro）
│   ├── meizu_official.png      # 界面内置设备渲染图
│   └── readme/                 # README 动效 Banner 与界面预览图
├── packaging/
│   └── macos/
│       ├── Info.plist          # macOS .app Bundle 配置
│       └── AppIcon.icns        # 应用图标
├── scripts/
│   └── build-app.sh            # 一键构建 Flyme Shift.app 脚本
├── src/
│   ├── main.rs                 # CLI 入口与模式分发
│   ├── desktop.rs              # 原生 macOS 窗口 (tao + wry + Cocoa)
│   ├── server.rs               # 本地 Axum HTTP API + SSE 事件流
│   ├── safety.rs               # 硬编码分区黑名单与刷机安全门禁
│   ├── inspector.rs            # Flyme Block OTA (update.zip) 解析器
│   ├── sdat2img.rs             # 纯 Rust sdat2img + brotli 解包与魔数校验
│   ├── super_lp.rs             # liblp v10.0 super_empty.img 生成与 MBN v6 ARB 解析
│   ├── flasher.rs              # 线刷计划构建与执行引擎
│   ├── backup.rs               # 双端 SHA256 只读基带与关键分区备份
│   ├── root.rs                 # Root 管理器下载与本机 boot.img 修补
│   ├── catalog.rs              # 官方固件目录与断点续传下载器
│   ├── device.rs               # ADB / Fastboot / Fastbootd / 9008 探测
│   ├── storage.rs              # 存储目录管理与拔盘回退
│   ├── tools.rs                # 依赖工具链检测与自动安装
│   ├── updater.rs              # GitHub Releases 自动检查、SHA256 校验与在线更新
│   └── error.rs                # 统一错误类型
└── ui/
    └── index.html              # 内嵌桌面/Web 单页应用前端
```

</details>

---

## 机型适配与贡献指南

非常欢迎社区开发者参与贡献，帮助 **Flyme Shift** 支持更多魅族 / Flyme 机型！

开始前请阅读顶部「贡献指南」标签页或 **[CONTRIBUTING.md](CONTRIBUTING.md)**，内含真机信息采集命令、不可违背的分区安全红线、各模块适配细则与 PR 实机验证模板。

## 发布新版本

仓库内置 [release.yml](.github/workflows/release.yml) 工作流：更新 `Cargo.toml` 版本号并推送 `v*` 标签后，GitHub Actions 会自动编译 `arm64` 与 `x86_64` 双架构 `.app` 压缩包并生成 `SHA256SUMS.txt` 发布至 GitHub Releases：

```bash
git tag v0.2.0
git push origin v0.2.0
```

## 开源协议与免责声明

本项目基于 [GNU General Public License v3.0](LICENSE) 开源。

刷机、解锁 Bootloader 与 Root 操作存在一定风险，操作前请务必做好个人数据及基带分区备份（建议使用本工具的只读 `backup` 功能）。使用本工具所产生的任何设备损坏或数据丢失风险由使用者自行承担。
