mod backup;
mod catalog;
mod desktop;
mod device;
mod error;
mod flasher;
mod inspector;
mod root;
mod safety;
mod sdat2img;
mod server;
mod storage;
mod super_lp;
mod tools;
mod updater;

use clap::{Parser, Subcommand};
use std::io::{self, Read, Write};
use std::net::SocketAddr;
use std::path::PathBuf;

#[derive(Parser)]
#[command(
    name = "flyme-shift",
    version,
    about = "Flyme Shift by Sivyrn — macOS Flyme 系统安全升降级与基带备份线刷工具 (Rust)"
)]
struct Cli {
    /// 工作目录（默认当前目录下的 .flyme-shift-data 或工具同级目录）
    #[arg(long, global = true)]
    data_dir: Option<PathBuf>,

    #[command(subcommand)]
    command: Option<Commands>,
}

#[derive(Subcommand)]
enum Commands {
    /// 启动原生 macOS 桌面应用窗口（默认命令）
    Desktop {
        /// 预选刷机包路径
        #[arg(long)]
        package: Option<PathBuf>,
    },
    /// 启动本地 Web 服务（调试/浏览器模式）
    Serve {
        #[arg(long, default_value = "127.0.0.1")]
        host: String,
        #[arg(long, default_value_t = 8765)]
        port: u16,
        /// 启动后自动打开浏览器
        #[arg(long)]
        open: bool,
        /// 预选刷机包路径
        #[arg(long)]
        package: Option<PathBuf>,
    },
    /// 只读探测当前连接的 ADB / Fastboot 设备
    Detect,
    /// 检测工具链（adb/fastboot/brotli/sdat2img）与设备权限
    Env {
        /// 自动下载缺失的必要工具到 ./bin/
        #[arg(long)]
        auto_fix: bool,
    },
    /// 只读解析 Flyme Block OTA (update.zip)
    Inspect {
        path: PathBuf,
    },
    /// 生成安全线刷计划（只读，不修改手机）
    Plan {
        path: PathBuf,
        #[arg(long)]
        no_radio: bool,
        #[arg(long)]
        no_wipe: bool,
    },
    /// 纯 Rust sdat2img + brotli 本地解包并校验 ext4 魔数
    Unpack {
        path: PathBuf,
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// 列出内置 9 个官方验证可用的魅族 17 Pro 固件
    Catalog,
    /// 下载官方固件并校验 MD5
    Download {
        version: String,
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// 只读备份手机基带与关键分区（双端 SHA256 逐字节校验）
    Backup {
        /// core (21项核心基带) 或 full (75项完整快照)
        #[arg(long, default_value = "full")]
        scope: String,
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// 执行安全线刷（默认 --dry-run，必须显式传入 --execute 及双确认标志才会写入真机）
    Flash {
        path: PathBuf,
        #[arg(long)]
        execute: bool,
        #[arg(long)]
        confirm_wipe: bool,
        #[arg(long)]
        confirm_find_my_off: bool,
        #[arg(long)]
        no_radio: bool,
        #[arg(long)]
        no_wipe: bool,
    },
    /// 检查或自动安装 GitHub 最新正式发行版
    Update {
        /// 检测到新版本后自动下载、校验并安装更新
        #[arg(long)]
        apply: bool,
    },
    /// 内置纯 Rust brotli 命令行兼容入口（供 ./bin/brotli 兜底调用）
    #[command(hide = true)]
    BrotliCli {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
}

fn resolve_data_dir(custom: Option<PathBuf>) -> PathBuf {
    if let Some(d) = custom {
        return d;
    }
    if let Some(support) = dirs::data_local_dir() {
        return support.join("Flyme Shift");
    }
    if let Ok(cwd) = std::env::current_dir() {
        return cwd.join(".flyme-shift");
    }
    PathBuf::from(".flyme-shift")
}

fn main() {
    let cli = Cli::parse();
    let data_dir = resolve_data_dir(cli.data_dir);
    let bin_dir = data_dir.join("bin");

    let cmd = cli.command.unwrap_or(Commands::Desktop { package: None });

    // 原生 macOS 窗口必须运行在主线程 AppKit EventLoop 上
    if let Commands::Desktop { package } = cmd {
        if let Err(err) = desktop::launch_native_window(data_dir, package) {
            eprintln!("错误：{err}");
            std::process::exit(1);
        }
        return;
    }

    // 大文件目录 cache/ 与 downloads/ 跟随存储配置（支持移动硬盘 + 拔盘自动回退）
    let storage = storage::StorageManager::new(data_dir.clone());

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("创建 tokio 运行时失败");
    if let Err(err) = rt.block_on(run(cmd, data_dir, bin_dir, storage)) {
        eprintln!("错误：{err}");
        std::process::exit(1);
    }
}

async fn run(
    cmd: Commands,
    data_dir: PathBuf,
    bin_dir: PathBuf,
    storage: storage::StorageManager,
) -> Result<(), Box<dyn std::error::Error>> {
    match cmd {
        Commands::Desktop { .. } => unreachable!(),
        Commands::Serve {
            host,
            port,
            open,
            package,
        } => {
            let state = server::AppState::new(data_dir, package);
            state.spawn_startup_update_check();
            let app = server::build_router(state);
            let addr: SocketAddr = format!("{host}:{port}").parse()?;
            let listener = tokio::net::TcpListener::bind(addr).await?;
            let actual = listener.local_addr()?;
            let url = format!("http://{actual}");
            println!("Flyme Shift by Sivyrn (Rust) 已启动：{url}");
            if open {
                let _ = tokio::process::Command::new("open").arg(&url).spawn();
            }
            axum::serve(listener, app).await?;
        }
        Commands::Detect => {
            let dev = device::detect_device(&bin_dir, None).await;
            println!("{}", serde_json::to_string_pretty(&dev)?);
        }
        Commands::Env { auto_fix } => {
            let cache_dir = storage.cache_dir();
            let mut report = tools::inspect_environment(&bin_dir, &cache_dir).await;
            if auto_fix && !report.missing_tools.is_empty() {
                for tool in report.missing_tools.clone() {
                    println!("正在自动下载缺失工具：{tool}…");
                    tools::download_tool(&tool, &bin_dir, |pct, label, c| {
                        println!("  [{pct:>3}%] {label} | {c}");
                    })
                    .await?;
                }
                report = tools::inspect_environment(&bin_dir, &storage.cache_dir()).await;
            }
            println!("{}", serde_json::to_string_pretty(&report)?);
        }
        Commands::Inspect { path } => {
            let info = inspector::inspect_package(&path)?;
            println!("{}", serde_json::to_string_pretty(&info)?);
        }
        Commands::Plan {
            path,
            no_radio,
            no_wipe,
        } => {
            let info = inspector::inspect_package(&path)?;
            let dev = device::detect_device(&bin_dir, None).await;
            let root_opt = root::load_root_config(&data_dir);
            let plan = flasher::build_flash_plan(
                &info,
                &dev,
                !no_radio,
                !no_wipe,
                &root_opt,
                &data_dir.join("root"),
            )?;
            println!("{}", serde_json::to_string_pretty(&plan)?);
        }
        Commands::Unpack { path, out } => {
            let info = inspector::inspect_package(&path)?;
            let target = out.unwrap_or_else(|| storage.cache_dir());
            let assets = flasher::unpack_package(&info, &target, false, "", |frac, step, _cmd| {
                println!("[{:>5.1}%] {step}", frac * 100.0);
            })?;
            println!("解包与 ext4 (0xEF53) 校验完成：");
            for (k, v) in assets.dynamic_images {
                println!("  [dynamic]  {k:<12} -> {}", v.display());
            }
            for (k, v) in assets.firmware_files {
                println!("  [firmware] {k:<12} -> {}", v.display());
            }
        }
        Commands::Catalog => {
            let list = catalog::list_firmwares(&storage.downloads_dir())?;
            println!("{}", serde_json::to_string_pretty(&list)?);
        }
        Commands::Download { version, out } => {
            let dir = out.unwrap_or_else(|| storage.downloads_dir());
            let cancel = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
            if let Some(path) = catalog::download_firmware(&version, &dir, cancel, |p| {
                println!("[{:>3}%] {} - {}", p.pct, p.state, p.message);
            })
            .await?
            {
                println!("已完成：{}", path.display());
            }
        }
        Commands::Backup { scope, out } => {
            let base = out.unwrap_or_else(|| {
                dirs::download_dir().unwrap_or_else(|| data_dir.join("backups"))
            });
            let rec = backup::run_baseband_backup(&bin_dir, &base, &scope, |p| {
                println!("[{:>3}%] {} | {}", p.pct, p.badge, p.step);
            })
            .await?;
            println!("{}", serde_json::to_string_pretty(&rec)?);
        }
        Commands::Flash {
            path,
            execute,
            confirm_wipe,
            confirm_find_my_off,
            no_radio,
            no_wipe,
        } => {
            let info = inspector::inspect_package(&path)?;
            let dry_run = !execute;
            let root_opt = root::RootOption::default();
            let cache_dir = storage.cache_dir();
            let auto_clean_cache = storage.config().auto_clean_cache;
            flasher::execute_flash(
                &bin_dir,
                &cache_dir,
                &data_dir.join("root"),
                &info,
                !no_radio,
                !no_wipe,
                confirm_wipe || dry_run,
                confirm_find_my_off || dry_run,
                dry_run,
                &root_opt,
                auto_clean_cache,
                |p| {
                    println!("[{:>3}%] {} | {} | $ {}", p.pct, p.badge, p.step, p.cmd);
                },
            )
            .await?;
        }
        Commands::Update { apply } => {
            let status = updater::check_latest_release().await;
            println!("{}", serde_json::to_string_pretty(&status)?);
            if apply {
                if !status.has_update {
                    println!("无需更新：{}", status.message);
                    return Ok(());
                }
                let res = updater::download_and_apply_update(&status, &data_dir, |p| {
                    println!("[{:>3}%] {} | {} ({})", p.pct, p.state, p.step, p.speed_text);
                })
                .await?;
                println!("{}", serde_json::to_string_pretty(&res)?);
            }
        }
        Commands::BrotliCli { args } => {
            if args.iter().any(|a| a == "--version" || a == "-V") {
                println!("brotli 1.1.0 (Flyme Shift Rust built-in)");
                return Ok(());
            }
            if args.iter().any(|a| a == "-d" || a == "--decompress") {
                let mut decomp = brotli::Decompressor::new(io::stdin().lock(), 64 * 1024);
                let mut stdout = io::stdout().lock();
                io::copy(&mut decomp, &mut stdout)?;
                stdout.flush()?;
                return Ok(());
            }
            let mut input = Vec::new();
            io::stdin().read_to_end(&mut input)?;
            let mut comp = brotli::CompressorWriter::new(io::stdout().lock(), 64 * 1024, 5, 22);
            comp.write_all(&input)?;
            comp.flush()?;
        }
    }
    Ok(())
}
