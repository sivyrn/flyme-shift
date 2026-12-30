//! Axum HTTP API + SSE 实时事件流 + 内嵌定稿 UI 资源。

use crate::backup::{run_baseband_backup, scan_existing_backups, BackupProgress, BackupRecord};
use crate::catalog::{delete_firmware, download_firmware, list_firmwares, DownloadProgress, FirmwareView};
use crate::device::{detect_device, human_size, run_cmd, switch_device_mode, DeviceStatus};
use crate::flasher::{
    build_flash_plan, execute_flash, package_cache_tag, FlashPlan, FlashProgress,
};
use crate::inspector::{inspect_package, PackageInfo};
use crate::root::{
    boot_source_from_package, build_root_only_plan, build_root_state_view, delete_root_manager,
    download_root_manager, execute_root_only, find_manager, inspect_boot_source,
    install_root_apk_via_adb, load_root_config, probe_latest_releases, save_root_config,
    LiveReleaseOverride, RootBootSource, RootDownloadProgress, RootFlashProgress, RootOnlyPlan,
    RootOption, RootStateView,
};
use crate::safety::{FORBIDDEN_PARTITIONS, PROTECTED_BOOTLOADER_PARTITIONS};
use crate::storage::{directory_usage, StorageManager, StorageStatus};
use crate::tools::{download_tool, inspect_environment, EnvReport};
use crate::updater::{
    check_latest_release, download_and_apply_update, AppUpdateProgress, UpdateStatus,
};
use axum::extract::State;
use axum::http::{header, StatusCode};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{Html, IntoResponse, Json};
use axum::routing::{get, post};
use axum::Router;
use chrono::Local;
use futures_util::stream::Stream;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::{HashMap, VecDeque};
use std::convert::Infallible;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use tokio::sync::{broadcast, Mutex, RwLock};
use tokio_stream::wrappers::BroadcastStream;
use tokio_stream::StreamExt;
use tower_http::cors::CorsLayer;

const INDEX_HTML: &str = include_str!("../ui/index.html");
const MEIZU_OFFICIAL_PNG: &[u8] = include_bytes!("../assets/meizu_official.png");

#[derive(Debug, Clone, Serialize)]
pub struct LogEntry {
    pub ts: String,
    pub level: String, // "dim" | "ok" | "cmd" | "warn" | "err"
    pub text: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(tag = "type", content = "data")]
pub enum ServerEvent {
    #[serde(rename = "log")]
    Log(LogEntry),
    #[serde(rename = "device")]
    Device(DeviceStatus),
    #[serde(rename = "env")]
    Env(EnvReport),
    #[serde(rename = "env_download")]
    EnvDownload {
        tool: String,
        pct: u8,
        label: String,
        cmd: String,
        done: bool,
        error: Option<String>,
    },
    #[serde(rename = "fw_download")]
    FwDownload(DownloadProgress),
    #[serde(rename = "root_download")]
    RootDownload(RootDownloadProgress),
    #[serde(rename = "root_state")]
    RootState(RootStateEvent),
    #[serde(rename = "root_flash")]
    RootFlash(RootFlashProgress),
    #[serde(rename = "backup")]
    Backup(BackupProgress),
    #[serde(rename = "flash")]
    Flash(FlashProgress),
    #[serde(rename = "app_update_status")]
    AppUpdateStatus(UpdateStatus),
    #[serde(rename = "app_update_progress")]
    AppUpdateProgress(AppUpdateProgress),
    /// 事件流断连/滞后后要求前端重新拉取 `/api/state` 做全量状态重同步
    #[serde(rename = "resync")]
    Resync,
}

/// `root_state` SSE 负载：展平 RootStateView 字段，并携带同一时刻重新计算的线刷计划与只 Root 计划，
/// 让前端在保留下载完成动画的同时原子刷新 `auto_root_ready` / 二次确认弹窗状态 / 只 Root 就绪态。
#[derive(Debug, Clone, Serialize)]
pub struct RootStateEvent {
    #[serde(flatten)]
    pub root: RootStateView,
    pub plan: Option<FlashPlan>,
    pub root_only: RootOnlyPlan,
}

pub struct AppState {
    pub base_dir: PathBuf,
    pub bin_dir: PathBuf,
    /// 缓存/下载目录管理：每次读写都解析当前生效目录（支持移动硬盘 + 拔盘自动回退）。
    pub storage: StorageManager,
    pub root_dir: PathBuf,
    pub backup_dir: RwLock<PathBuf>,
    pub selected_package: RwLock<Option<PackageInfo>>,
    pub last_device: RwLock<DeviceStatus>,
    pub last_env: RwLock<Option<EnvReport>>,
    pub root_config: RwLock<RootOption>,
    pub root_releases: RwLock<HashMap<String, LiveReleaseOverride>>,
    pub root_boot_source: RwLock<Option<RootBootSource>>,
    pub logs: RwLock<VecDeque<LogEntry>>,
    pub flash_busy: Arc<Mutex<bool>>,
    pub root_flash_busy: Arc<AtomicBool>,
    pub backup_busy: Mutex<bool>,
    pub mode_switch_busy: Mutex<bool>,
    pub env_busy: Mutex<bool>,
    pub active_downloads: Mutex<HashMap<String, Arc<AtomicBool>>>,
    pub active_root_downloads: Mutex<HashMap<String, Arc<AtomicBool>>>,
    pub update_status: RwLock<UpdateStatus>,
    pub update_busy: Arc<AtomicBool>,
    pub tx: broadcast::Sender<ServerEvent>,
}

impl AppState {
    pub fn new(base_dir: PathBuf, initial_package: Option<PathBuf>) -> Arc<Self> {
        let bin_dir = base_dir.join("bin");
        let root_dir = base_dir.join("root");
        let storage = StorageManager::new(base_dir.clone());
        // 启动时按存储配置初始化当前生效的 cache/ 与 downloads/（自定义目录不可用时自动回退）
        let _ = storage.cache_dir();
        let _ = storage.downloads_dir();
        let _ = std::fs::create_dir_all(&bin_dir);
        let _ = std::fs::create_dir_all(&root_dir);
        let root_cfg = load_root_config(&base_dir);

        let default_backup = dirs::download_dir().unwrap_or_else(|| base_dir.join("backups"));

        let mut logs = VecDeque::with_capacity(400);
        logs.push_back(LogEntry {
            ts: Local::now().format("%H:%M:%S").to_string(),
            level: "dim".into(),
            text: "# Flyme Shift (Rust) 已启动 — 硬编码 21 项基带禁写与 17 项底层引导保护就绪".into(),
        });

        // 自动尝试加载启动参数显式传入的刷机包
        let pkg = initial_package.and_then(|p| match inspect_package(&p) {
            Ok(info) => {
                logs.push_back(LogEntry {
                    ts: Local::now().format("%H:%M:%S").to_string(),
                    level: "ok".into(),
                    text: format!(
                        "[OK] 已加载刷机包：{} (Android {} · {} · {} 个安全分区)",
                        info.display_id,
                        info.android_version,
                        info.primary_device_code,
                        info.safe_partition_count
                    ),
                });
                Some(info)
            }
            Err(e) => {
                logs.push_back(LogEntry {
                    ts: Local::now().format("%H:%M:%S").to_string(),
                    level: "warn".into(),
                    text: format!("[WARN] 自动加载刷机包失败：{e}"),
                });
                None
            }
        });

        let (tx, _) = broadcast::channel(256);
        Arc::new(Self {
            base_dir,
            bin_dir,
            storage,
            root_dir,
            backup_dir: RwLock::new(default_backup),
            selected_package: RwLock::new(pkg),
            last_device: RwLock::new(DeviceStatus::default()),
            last_env: RwLock::new(None),
            root_config: RwLock::new(root_cfg),
            root_releases: RwLock::new(HashMap::new()),
            root_boot_source: RwLock::new(None),
            logs: RwLock::new(logs),
            flash_busy: Arc::new(Mutex::new(false)),
            root_flash_busy: Arc::new(AtomicBool::new(false)),
            backup_busy: Mutex::new(false),
            mode_switch_busy: Mutex::new(false),
            env_busy: Mutex::new(false),
            active_downloads: Mutex::new(HashMap::new()),
            active_root_downloads: Mutex::new(HashMap::new()),
            update_status: RwLock::new(UpdateStatus::initial()),
            update_busy: Arc::new(AtomicBool::new(false)),
            tx,
        })
    }

    /// 应用启动后静默检查一次 GitHub 最新 Release（不阻塞界面渲染）。
    pub fn spawn_startup_update_check(self: &Arc<Self>) {
        let st = self.clone();
        tokio::spawn(async move {
            tokio::time::sleep(std::time::Duration::from_millis(1200)).await;
            let status = check_latest_release().await;
            *st.update_status.write().await = status.clone();
            let _ = st.tx.send(ServerEvent::AppUpdateStatus(status.clone()));
            if status.has_update {
                if let Some(ver) = status.latest_version.as_deref() {
                    st.push_log(
                        "ok",
                        format!("[UPDATE] 发现新版本 v{ver}（当前 v{}），可在「环境与权限」一键更新", status.current_version),
                    )
                    .await;
                }
            }
        });
    }

    /// 解析当前生效的「只 Root」底包来源：优先用户显式选择 -> 其次跟随主已选固件包 -> 其次自动匹配已下载同版本固件。
    async fn resolve_root_boot_source(
        &self,
        pkg: Option<&PackageInfo>,
        dev: &DeviceStatus,
    ) -> Option<RootBootSource> {
        if let Some(custom) = self.root_boot_source.read().await.clone() {
            if Path::new(&custom.path).is_file() {
                return Some(custom);
            }
            // 用户显式指定的自定义底包已失效：直接判定为无来源，绝不静默回退到其他包，
            // 防止实际刷入的镜像与用户确认时的预期不一致。
            return None;
        }
        if let Some(p) = pkg {
            if let Ok(src) = boot_source_from_package(p, true) {
                return Some(src);
            }
        }
        if dev.state == "adb" && !dev.display_id.trim().is_empty() {
            if let Ok(fws) = list_firmwares(&self.storage.downloads_dir()) {
                for fw in fws {
                    if fw.downloaded
                        && fw
                            .version
                            .trim()
                            .eq_ignore_ascii_case(dev.display_id.trim())
                    {
                        if let Some(lp) = fw.local_path {
                            if let Ok(src) = inspect_boot_source(Path::new(&lp)) {
                                return Some(src);
                            }
                        }
                    }
                }
            }
        }
        None
    }

    /// 基于当前 Root 配置、已选刷机包与最近一次设备状态生成 Root 视图 + 最新线刷计划 + 只 Root 计划。
    async fn root_snapshot(
        &self,
        opt: &RootOption,
    ) -> (RootStateView, Option<FlashPlan>, RootOnlyPlan) {
        let ov = self.root_releases.read().await.clone();
        let root = build_root_state_view(opt, &self.root_dir, &self.bin_dir, &ov);
        let dev = self.last_device.read().await.clone();
        let pkg = self.selected_package.read().await.clone();
        let plan = pkg
            .as_ref()
            .and_then(|p| build_flash_plan(p, &dev, true, true, opt, &self.root_dir).ok());
        let boot_src = self.resolve_root_boot_source(pkg.as_ref(), &dev).await;
        let root_only = build_root_only_plan(opt, &self.root_dir, &ov, boot_src.as_ref(), &dev);
        (root, plan, root_only)
    }

    /// 广播 `root_state`（含最新 plan 与 root_only），保证前端不重复拉取 `/api/state`。
    async fn emit_root_state(
        &self,
        opt: &RootOption,
    ) -> (RootStateView, Option<FlashPlan>, RootOnlyPlan) {
        let (root, plan, root_only) = self.root_snapshot(opt).await;
        let _ = self.tx.send(ServerEvent::RootState(RootStateEvent {
            root: root.clone(),
            plan: plan.clone(),
            root_only: root_only.clone(),
        }));
        (root, plan, root_only)
    }

    pub async fn push_log(&self, level: &str, text: impl Into<String>) {
        let entry = LogEntry {
            ts: Local::now().format("%H:%M:%S").to_string(),
            level: level.into(),
            text: text.into(),
        };
        {
            let mut logs = self.logs.write().await;
            if logs.len() >= 400 {
                logs.pop_front();
            }
            logs.push_back(entry.clone());
        }
        let _ = self.tx.send(ServerEvent::Log(entry));
    }
}

pub fn build_router(state: Arc<AppState>) -> Router {
    Router::new()
        .route("/", get(serve_index))
        .route("/assets/meizu_official.png", get(serve_phone_png))
        .route("/api/state", get(api_state))
        .route("/api/events", get(api_events))
        .route("/api/device/refresh", post(api_device_refresh))
        .route("/api/device/mode", post(api_device_mode))
        .route("/api/package/select", post(api_package_select))
        .route("/api/env/recheck", post(api_env_recheck))
        .route("/api/env/download", post(api_env_download))
        .route("/api/storage", get(api_storage_status))
        .route("/api/storage/dir", post(api_storage_set_dir))
        .route(
            "/api/storage/downloads-dir",
            post(api_storage_set_downloads_dir),
        )
        .route("/api/storage/config", post(api_storage_config))
        .route("/api/storage/clear-cache", post(api_storage_clear_cache))
        .route("/api/downloads/start", post(api_download_start))
        .route("/api/downloads/cancel", post(api_download_cancel))
        .route("/api/downloads/delete", post(api_download_delete))
        .route("/api/root/config", post(api_root_config))
        .route("/api/root/refresh", post(api_root_refresh))
        .route("/api/root/download", post(api_root_download))
        .route("/api/root/cancel", post(api_root_cancel))
        .route("/api/root/delete", post(api_root_delete))
        .route("/api/root/install-apk", post(api_root_install_apk))
        .route("/api/root/boot-source", post(api_root_boot_source))
        .route("/api/root/flash", post(api_root_flash))
        .route("/api/backup/dir", post(api_backup_set_dir))
        .route("/api/backup/start", post(api_backup_start))
        .route("/api/flash/start", post(api_flash_start))
        .route("/api/dialog/choose-file", post(api_choose_file))
        .route("/api/dialog/choose-boot-source", post(api_choose_boot_source))
        .route("/api/dialog/choose-folder", post(api_choose_folder))
        .route(
            "/api/dialog/choose-storage-folder",
            post(api_choose_storage_folder),
        )
        .route(
            "/api/dialog/choose-downloads-folder",
            post(api_choose_downloads_folder),
        )
        .route("/api/open-finder", post(api_open_finder))
        .route("/api/open-url", post(api_open_url))
        .route("/api/update/check", post(api_update_check))
        .route("/api/update/apply", post(api_update_apply))
        .layer(CorsLayer::permissive())
        .with_state(state)
}

async fn serve_index() -> Html<&'static str> {
    Html(INDEX_HTML)
}

async fn serve_phone_png() -> impl IntoResponse {
    ([(header::CONTENT_TYPE, "image/png")], MEIZU_OFFICIAL_PNG)
}

#[derive(Serialize)]
struct FullStateResponse {
    device: DeviceStatus,
    env: EnvReport,
    package: Option<PackageInfo>,
    plan: Option<FlashPlan>,
    catalog: Vec<FirmwareView>,
    root: RootStateView,
    root_only: RootOnlyPlan,
    backup_dir: String,
    backups: Vec<BackupRecord>,
    forbidden_partitions: Vec<&'static str>,
    protected_bootloader_partitions: Vec<&'static str>,
    logs: Vec<LogEntry>,
    flash_busy: bool,
    root_flash_busy: bool,
    backup_busy: bool,
    storage: StorageStatus,
    update: UpdateStatus,
    update_busy: bool,
}

async fn api_state(State(st): State<Arc<AppState>>) -> Json<FullStateResponse> {
    let env = inspect_environment(&st.bin_dir, &st.storage.cache_dir()).await;
    let device = env.device.clone();
    *st.last_device.write().await = device.clone();
    *st.last_env.write().await = Some(env.clone());

    let package = st.selected_package.read().await.clone();
    let root_opt = st.root_config.read().await.clone();
    let root_ov = st.root_releases.read().await.clone();
    let root = build_root_state_view(&root_opt, &st.root_dir, &st.bin_dir, &root_ov);
    let plan = package
        .as_ref()
        .and_then(|p| build_flash_plan(p, &device, true, true, &root_opt, &st.root_dir).ok());
    let boot_src = st
        .resolve_root_boot_source(package.as_ref(), &device)
        .await;
    let root_only = build_root_only_plan(&root_opt, &st.root_dir, &root_ov, boot_src.as_ref(), &device);
    let catalog = list_firmwares(&st.storage.downloads_dir()).unwrap_or_default();
    let storage = st.storage.status();
    let bdir = st.backup_dir.read().await.clone();
    let backups = scan_existing_backups(&bdir);
    let logs: Vec<LogEntry> = st.logs.read().await.iter().cloned().collect();
    let flash_busy = *st.flash_busy.lock().await;
    let root_flash_busy = st.root_flash_busy.load(Ordering::SeqCst);
    let backup_busy = *st.backup_busy.lock().await;
    let update = st.update_status.read().await.clone();
    let update_busy = st.update_busy.load(Ordering::SeqCst);

    Json(FullStateResponse {
        device,
        env,
        package,
        plan,
        catalog,
        root,
        root_only,
        backup_dir: bdir.display().to_string(),
        backups,
        forbidden_partitions: FORBIDDEN_PARTITIONS.to_vec(),
        protected_bootloader_partitions: PROTECTED_BOOTLOADER_PARTITIONS.to_vec(),
        logs,
        flash_busy,
        root_flash_busy,
        backup_busy,
        storage,
        update,
        update_busy,
    })
}

async fn api_events(
    State(st): State<Arc<AppState>>,
) -> Sse<impl Stream<Item = Result<Event, Infallible>>> {
    let rx = st.tx.subscribe();
    let stream = BroadcastStream::new(rx).filter_map(|msg| match msg {
        Ok(ev) => {
            let payload = serde_json::to_string(&ev).unwrap_or_else(|_| "{}".into());
            Some(Ok(Event::default().data(payload)))
        }
        Err(_) => {
            // 订阅滞后（Lagged）或接收异常：不能静默丢弃事件，通知前端全量重同步。
            let payload = serde_json::to_string(&ServerEvent::Resync)
                .unwrap_or_else(|_| "{\"type\":\"resync\"}".into());
            Some(Ok(Event::default().data(payload)))
        }
    });
    Sse::new(stream).keep_alive(KeepAlive::default())
}

async fn api_device_refresh(State(st): State<Arc<AppState>>) -> Json<serde_json::Value> {
    let dev = detect_device(&st.bin_dir, None).await;
    *st.last_device.write().await = dev.clone();
    let _ = st.tx.send(ServerEvent::Device(dev.clone()));
    st.push_log(
        if dev.state == "adb" || dev.state == "fastbootd" || dev.state == "bootloader" {
            "ok"
        } else {
            "warn"
        },
        format!(
            "[DEVICE] {} {} ({})",
            dev.state_label,
            dev.serial,
            if dev.display_id.is_empty() {
                dev.bootloader_label.as_str()
            } else {
                dev.display_id.as_str()
            }
        ),
    )
    .await;
    let pkg = st.selected_package.read().await.clone();
    let root_opt = st.root_config.read().await.clone();
    let (_, plan, root_only) = st.emit_root_state(&root_opt).await;
    Json(json!({ "ok": true, "device": dev, "package": pkg, "plan": plan, "root_only": root_only }))
}

#[derive(Deserialize)]
struct DeviceModeReq {
    target: String,
}

async fn api_device_mode(
    State(st): State<Arc<AppState>>,
    Json(req): Json<DeviceModeReq>,
) -> (StatusCode, Json<serde_json::Value>) {
    if *st.flash_busy.lock().await
        || st.root_flash_busy.load(Ordering::SeqCst)
        || *st.backup_busy.lock().await
    {
        return (
            StatusCode::CONFLICT,
            Json(json!({ "ok": false, "error": "正在执行刷机、Root 或备份任务，禁止切换连接模式" })),
        );
    }

    {
        let mut busy = st.mode_switch_busy.lock().await;
        if *busy {
            return (
                StatusCode::CONFLICT,
                Json(json!({ "ok": false, "error": "正在切换设备模式，请稍候" })),
            );
        }
        *busy = true;
    }

    let target = req.target.trim().to_ascii_lowercase();
    st.push_log("info", format!("[MODE] 请求切换设备连接模式 -> {}", target.to_uppercase()))
        .await;

    let res = switch_device_mode(&st.bin_dir, &target).await;
    *st.mode_switch_busy.lock().await = false;

    match res {
        Ok(outcome) => {
            *st.last_device.write().await = outcome.device.clone();
            let _ = st.tx.send(ServerEvent::Device(outcome.device.clone()));
            let level = if outcome.reached_target { "ok" } else { "warn" };
            let cmd_note = if outcome.command.is_empty() {
                String::new()
            } else {
                format!("（{}）", outcome.command)
            };
            st.push_log(level, format!("[MODE] {}{}", outcome.message, cmd_note))
                .await;
            let pkg = st.selected_package.read().await.clone();
            let root_opt = st.root_config.read().await.clone();
            let (_, plan, root_only) = st.emit_root_state(&root_opt).await;
            (
                StatusCode::OK,
                Json(json!({
                    "ok": true,
                    "switched": outcome.switched,
                    "reached_target": outcome.reached_target,
                    "command": outcome.command,
                    "message": outcome.message,
                    "device": outcome.device,
                    "package": pkg,
                    "plan": plan,
                    "root_only": root_only
                })),
            )
        }
        Err(e) => {
            let msg = e.to_string();
            st.push_log("warn", format!("[MODE] 切换失败：{msg}")).await;
            (
                StatusCode::BAD_REQUEST,
                Json(json!({ "ok": false, "error": msg })),
            )
        }
    }
}

#[derive(Deserialize)]
struct PackageSelectReq {
    path: String,
}

async fn api_package_select(
    State(st): State<Arc<AppState>>,
    Json(req): Json<PackageSelectReq>,
) -> (StatusCode, Json<serde_json::Value>) {
    let p = PathBuf::from(req.path.trim());
    match inspect_package(&p) {
        Ok(info) => {
            st.push_log(
                "ok",
                format!(
                    "[OK] 解析刷机包成功：{} (Android {} · {} · {} 个安全分区)",
                    info.display_id,
                    info.android_version,
                    info.primary_device_code,
                    info.safe_partition_count
                ),
            )
            .await;
            let dev = detect_device(&st.bin_dir, None).await;
            *st.last_device.write().await = dev.clone();
            let _ = st.tx.send(ServerEvent::Device(dev.clone()));
            *st.selected_package.write().await = Some(info.clone());
            let root_opt = st.root_config.read().await.clone();
            let (_, plan, root_only) = st.emit_root_state(&root_opt).await;
            (
                StatusCode::OK,
                Json(json!({ "ok": true, "device": dev, "package": info, "plan": plan, "root_only": root_only })),
            )
        }
        Err(e) => {
            st.push_log("err", format!("[ERR] 解析刷机包失败：{e}")).await;
            (
                StatusCode::BAD_REQUEST,
                Json(json!({ "ok": false, "error": e.to_string() })),
            )
        }
    }
}

async fn api_env_recheck(State(st): State<Arc<AppState>>) -> Json<serde_json::Value> {
    st.push_log("cmd", "$ 检测 adb / fastboot / brotli / 设备权限与磁盘空间").await;
    let env = inspect_environment(&st.bin_dir, &st.storage.cache_dir()).await;
    *st.last_device.write().await = env.device.clone();
    *st.last_env.write().await = Some(env.clone());
    let _ = st.tx.send(ServerEvent::Env(env.clone()));
    st.push_log(
        if env.missing_tools.is_empty() { "ok" } else { "warn" },
        format!(
            "[ENV] 工具链 {}/{} 就绪 · 磁盘 {} · 设备 {}",
            env.ready_count, env.total_count, env.disk.message, env.device.state_label
        ),
    )
    .await;
    let root_opt = st.root_config.read().await.clone();
    let (root_view, plan, root_only) = st.emit_root_state(&root_opt).await;
    Json(json!({
        "ok": true,
        "env": env,
        "storage": st.storage.status(),
        "root": root_view,
        "plan": plan,
        "root_only": root_only,
    }))
}

/// `GET /api/storage`：只读返回当前存储状态与实时容量统计。
async fn api_storage_status(State(st): State<Arc<AppState>>) -> Json<serde_json::Value> {
    Json(json!({ "ok": true, "storage": st.storage.status() }))
}

#[derive(Deserialize)]
struct EnvDownloadReq {
    tool: String,
}

async fn api_env_download(
    State(st): State<Arc<AppState>>,
    Json(req): Json<EnvDownloadReq>,
) -> (StatusCode, Json<serde_json::Value>) {
    {
        let mut busy = st.env_busy.lock().await;
        if *busy {
            return (
                StatusCode::CONFLICT,
                Json(json!({ "ok": false, "error": "已有工具下载任务正在执行" })),
            );
        }
        *busy = true;
    }

    let st_clone = Arc::clone(&st);
    let tool = req.tool.clone();
    tokio::spawn(async move {
        let tx = st_clone.tx.clone();
        let tool_name = tool.clone();
        let res = download_tool(&tool, &st_clone.bin_dir, |pct, label, cmd| {
            let _ = tx.send(ServerEvent::EnvDownload {
                tool: tool_name.clone(),
                pct,
                label,
                cmd,
                done: false,
                error: None,
            });
        })
        .await;

        match res {
            Ok(info) => {
                st_clone
                    .push_log(
                        "ok",
                        format!("[OK] 工具 {} 已就绪：{}", info.name, info.version),
                    )
                    .await;
                let env =
                    inspect_environment(&st_clone.bin_dir, &st_clone.storage.cache_dir()).await;
                *st_clone.last_env.write().await = Some(env.clone());
                let _ = st_clone.tx.send(ServerEvent::Env(env));
                let _ = st_clone.tx.send(ServerEvent::EnvDownload {
                    tool,
                    pct: 100,
                    label: "就绪".into(),
                    cmd: format!("./bin/{} 校验通过", info.name),
                    done: true,
                    error: None,
                });
            }
            Err(e) => {
                st_clone
                    .push_log("err", format!("[ERR] 下载工具 {tool} 失败：{e}"))
                    .await;
                let _ = st_clone.tx.send(ServerEvent::EnvDownload {
                    tool,
                    pct: 0,
                    label: "失败".into(),
                    cmd: e.to_string(),
                    done: true,
                    error: Some(e.to_string()),
                });
            }
        }
        *st_clone.env_busy.lock().await = false;
    });

    (StatusCode::ACCEPTED, Json(json!({ "ok": true })))
}

#[derive(Deserialize)]
struct DownloadStartReq {
    version: String,
}

async fn api_download_start(
    State(st): State<Arc<AppState>>,
    Json(req): Json<DownloadStartReq>,
) -> (StatusCode, Json<serde_json::Value>) {
    let ver = req.version.clone();
    let cancel_flag = Arc::new(AtomicBool::new(false));
    {
        let mut map = st.active_downloads.lock().await;
        if map.contains_key(&ver) {
            return (
                StatusCode::CONFLICT,
                Json(json!({ "ok": false, "error": "该固件正在下载中" })),
            );
        }
        map.insert(ver.clone(), Arc::clone(&cancel_flag));
    }

    let st_clone = Arc::clone(&st);
    st.push_log("cmd", format!("$ 启动 16 线程下载官方固件：{ver}")).await;

    tokio::spawn(async move {
        let tx = st_clone.tx.clone();
        let downloads_dir = st_clone.storage.downloads_dir();
        let res = download_firmware(&ver, &downloads_dir, cancel_flag, |prog| {
            let _ = tx.send(ServerEvent::FwDownload(prog));
        })
        .await;
        st_clone.active_downloads.lock().await.remove(&ver);
        match res {
            Ok(Some(path)) => {
                st_clone
                    .push_log(
                        "ok",
                        format!("[OK] 固件 {ver} 下载并校验完成 -> {}", path.display()),
                    )
                    .await;
                let opt = st_clone.root_config.read().await.clone();
                let _ = st_clone.emit_root_state(&opt).await;
            }
            Ok(None) => {
                st_clone
                    .push_log("warn", format!("[WARN] 已取消下载：{ver}"))
                    .await;
            }
            Err(e) => {
                st_clone
                    .push_log("err", format!("[ERR] 固件 {ver} 下载失败：{e}"))
                    .await;
                let _ = st_clone.tx.send(ServerEvent::FwDownload(DownloadProgress {
                    version: ver,
                    state: "error".into(),
                    pct: 0,
                    downloaded_bytes: 0,
                    total_bytes: 0,
                    speed_bps: 0,
                    speed_text: String::new(),
                    message: e.to_string(),
                    local_path: None,
                }));
            }
        }
    });

    (StatusCode::ACCEPTED, Json(json!({ "ok": true })))
}

async fn api_download_cancel(
    State(st): State<Arc<AppState>>,
    Json(req): Json<DownloadStartReq>,
) -> Json<serde_json::Value> {
    let map = st.active_downloads.lock().await;
    if let Some(flag) = map.get(&req.version) {
        flag.store(true, Ordering::SeqCst);
        return Json(json!({ "ok": true, "cancelling": true }));
    }
    Json(json!({ "ok": true, "cancelling": false }))
}

async fn api_download_delete(
    State(st): State<Arc<AppState>>,
    Json(req): Json<DownloadStartReq>,
) -> (StatusCode, Json<serde_json::Value>) {
    match delete_firmware(&req.version, &st.storage.downloads_dir()) {
        Ok(removed) => {
            if removed {
                st.push_log("ok", format!("[OK] 已删除本地固件包：{}", req.version))
                    .await;
            }
            let opt = st.root_config.read().await.clone();
            let _ = st.emit_root_state(&opt).await;
            (StatusCode::OK, Json(json!({ "ok": true, "removed": removed })))
        }
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(json!({ "ok": false, "error": e.to_string() })),
        ),
    }
}

#[derive(Deserialize)]
struct RootConfigReq {
    enabled: Option<bool>,
    manager_id: Option<String>,
    superkey: Option<String>,
}

async fn api_root_config(
    State(st): State<Arc<AppState>>,
    Json(req): Json<RootConfigReq>,
) -> (StatusCode, Json<serde_json::Value>) {
    let opt = {
        let mut cfg = st.root_config.write().await;
        // 先完整校验并在副本上修改：任何失败都不会污染内存中的当前配置
        let mut next = cfg.clone();
        if let Some(mid) = req.manager_id {
            if find_manager(&mid).is_none() {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(json!({ "ok": false, "error": format!("未知的 Root 管理器：{mid}") })),
                );
            }
            next.manager_id = mid;
        }
        if let Some(en) = req.enabled {
            next.enabled = en;
        }
        if let Some(sk) = req.superkey {
            // SuperKey 仅保存在内存中；save_root_config 只持久化 enabled / manager_id
            next.superkey = sk;
        }
        if let Err(e) = save_root_config(&st.base_dir, &next) {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "ok": false, "error": format!("保存 Root 配置失败：{e}") })),
            );
        }
        *cfg = next.clone();
        next
    };

    let (root_view, plan, root_only) = st.emit_root_state(&opt).await;
    (
        StatusCode::OK,
        Json(json!({ "ok": true, "root": root_view, "plan": plan, "root_only": root_only })),
    )
}

async fn api_root_refresh(State(st): State<Arc<AppState>>) -> Json<serde_json::Value> {
    st.push_log("cmd", "$ 正在检测 4 款 Root 管理器最新 GitHub Release…").await;
    let fresh = probe_latest_releases().await;
    let updated = fresh.len();
    {
        let mut ov = st.root_releases.write().await;
        for (k, v) in fresh {
            ov.insert(k, v);
        }
    }
    let opt = st.root_config.read().await.clone();
    let (root_view, plan, root_only) = st.emit_root_state(&opt).await;
    if updated > 0 {
        st.push_log("ok", format!("[OK] 已更新 {} 款 Root 管理器版本信息", updated)).await;
    } else {
        st.push_log("warn", "[WARN] 暂未获取到在线 Release 信息，继续使用内置默认版本").await;
    }
    Json(json!({ "ok": true, "root": root_view, "plan": plan, "root_only": root_only }))
}

#[derive(Deserialize)]
struct RootIdReq {
    id: String,
}

async fn api_root_download(
    State(st): State<Arc<AppState>>,
    Json(req): Json<RootIdReq>,
) -> (StatusCode, Json<serde_json::Value>) {
    let Some(spec) = find_manager(&req.id) else {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "ok": false, "error": format!("未知的 Root 管理器：{}", req.id) })),
        );
    };
    let id = req.id.clone();
    let cancel_flag = Arc::new(AtomicBool::new(false));
    {
        let mut map = st.active_root_downloads.lock().await;
        if map.contains_key(&id) {
            return (
                StatusCode::CONFLICT,
                Json(json!({ "ok": false, "error": "该 Root 管理器正在下载中" })),
            );
        }
        map.insert(id.clone(), Arc::clone(&cancel_flag));
    }

    let st_clone = Arc::clone(&st);
    let overrides = st.root_releases.read().await.clone();
    st.push_log("cmd", format!("$ 下载 Root 管理器：{} ({})", spec.name, spec.repo))
        .await;

    tokio::spawn(async move {
        let tx = st_clone.tx.clone();
        let res = download_root_manager(&id, &st_clone.root_dir, &overrides, cancel_flag, |prog| {
            let _ = tx.send(ServerEvent::RootDownload(prog));
        })
        .await;
        st_clone.active_root_downloads.lock().await.remove(&id);

        match res {
            Ok(Some(path)) => {
                st_clone
                    .push_log(
                        "ok",
                        format!("[OK] Root 管理器 {} 下载校验完成 -> {}", spec.name, path.display()),
                    )
                    .await;
                let opt = st_clone.root_config.read().await.clone();
                let _ = st_clone.emit_root_state(&opt).await;
            }
            Ok(None) => {
                st_clone
                    .push_log("warn", format!("[WARN] 已取消下载 {}", spec.name))
                    .await;
            }
            Err(e) => {
                st_clone
                    .push_log("err", format!("[ERR] 下载 {} 失败：{e}", spec.name))
                    .await;
                let _ = st_clone.tx.send(ServerEvent::RootDownload(RootDownloadProgress {
                    id,
                    state: "error".into(),
                    pct: 0,
                    downloaded_bytes: 0,
                    total_bytes: 0,
                    speed_bps: 0,
                    speed_text: String::new(),
                    message: e.to_string(),
                    local_path: None,
                }));
            }
        }
    });

    (StatusCode::ACCEPTED, Json(json!({ "ok": true })))
}

async fn api_root_cancel(
    State(st): State<Arc<AppState>>,
    Json(req): Json<RootIdReq>,
) -> Json<serde_json::Value> {
    let map = st.active_root_downloads.lock().await;
    if let Some(flag) = map.get(&req.id) {
        flag.store(true, Ordering::SeqCst);
        return Json(json!({ "ok": true, "cancelling": true }));
    }
    Json(json!({ "ok": true, "cancelling": false }))
}

async fn api_root_delete(
    State(st): State<Arc<AppState>>,
    Json(req): Json<RootIdReq>,
) -> (StatusCode, Json<serde_json::Value>) {
    match delete_root_manager(&req.id, &st.root_dir) {
        Ok(removed) => {
            if removed {
                st.push_log("ok", format!("[OK] 已删除本地 Root APK：{}", req.id))
                    .await;
            }
            let opt = st.root_config.read().await.clone();
            let (root_view, plan, root_only) = st.emit_root_state(&opt).await;
            (
                StatusCode::OK,
                Json(json!({ "ok": true, "removed": removed, "root": root_view, "plan": plan, "root_only": root_only })),
            )
        }
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(json!({ "ok": false, "error": e.to_string() })),
        ),
    }
}

async fn api_root_install_apk(
    State(st): State<Arc<AppState>>,
    Json(req): Json<RootIdReq>,
) -> (StatusCode, Json<serde_json::Value>) {
    st.push_log("cmd", format!("$ adb install -r ({})", req.id)).await;
    match install_root_apk_via_adb(&st.bin_dir, &st.root_dir, &req.id).await {
        Ok(msg) => {
            st.push_log("ok", format!("[OK] {msg}")).await;
            (StatusCode::OK, Json(json!({ "ok": true, "message": msg })))
        }
        Err(e) => {
            st.push_log("err", format!("[ERR] {e}")).await;
            (
                StatusCode::BAD_REQUEST,
                Json(json!({ "ok": false, "error": e.to_string() })),
            )
        }
    }
}

#[derive(Deserialize)]
struct RootBootSourceReq {
    /// 传入路径则显式指定 update.zip 或 boot.img；传入 null 或空字符串则恢复自动跟随已选刷机包。
    path: Option<String>,
}

async fn api_root_boot_source(
    State(st): State<Arc<AppState>>,
    Json(req): Json<RootBootSourceReq>,
) -> (StatusCode, Json<serde_json::Value>) {
    let trimmed = req
        .path
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    if let Some(p_str) = trimmed {
        let p_clone = PathBuf::from(&p_str);
        let inspect_res = tokio::task::spawn_blocking(move || inspect_boot_source(&p_clone)).await;
        match inspect_res {
            Ok(Ok(src)) => {
                st.push_log(
                    "ok",
                    format!(
                        "[OK] 已设置只 Root 原厂 boot 来源：{} ({})",
                        src.label, src.size_display
                    ),
                )
                .await;
                *st.root_boot_source.write().await = Some(src);
            }
            Ok(Err(e)) => {
                st.push_log("err", format!("[ERR] 解析只 Root 底包失败：{e}"))
                    .await;
                return (
                    StatusCode::BAD_REQUEST,
                    Json(json!({ "ok": false, "error": e.to_string() })),
                );
            }
            Err(e) => {
                return (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(json!({ "ok": false, "error": format!("解析线程异常：{e}") })),
                );
            }
        }
    } else {
        *st.root_boot_source.write().await = None;
        st.push_log("dim", "# 只 Root 底包来源已恢复自动跟随当前刷机包").await;
    }

    let opt = st.root_config.read().await.clone();
    let (root_view, plan, root_only) = st.emit_root_state(&opt).await;
    (
        StatusCode::OK,
        Json(json!({ "ok": true, "root": root_view, "plan": plan, "root_only": root_only })),
    )
}

/// RAII 刷写忙碌锁：无论正常结束、提前返回还是 panic unwind，都会同时释放
/// `flash_busy`（全局线刷/只 Root 互斥）与 `root_flash_busy`（只 Root 状态暴露）。
struct FlashBusyGuard {
    root_flash_busy: Arc<AtomicBool>,
    guard: tokio::sync::OwnedMutexGuard<bool>,
}

impl Drop for FlashBusyGuard {
    fn drop(&mut self) {
        *self.guard = false;
        self.root_flash_busy.store(false, Ordering::SeqCst);
    }
}

#[derive(Deserialize)]
struct RootFlashReq {
    #[serde(default)]
    dry_run: bool,
    #[serde(default)]
    confirm_version_mismatch: bool,
    #[serde(default)]
    confirm_unverified: bool,
    #[serde(default)]
    expected_source_path: Option<String>,
}

async fn api_root_flash(
    State(st): State<Arc<AppState>>,
    Json(req): Json<RootFlashReq>,
) -> (StatusCode, Json<serde_json::Value>) {
    // 先获取全局刷写锁，再执行设备探测，避免并发启动两个刷写任务。
    let flash_guard = {
        let mut busy = Arc::clone(&st.flash_busy).lock_owned().await;
        if *busy {
            return (
                StatusCode::CONFLICT,
                Json(json!({ "ok": false, "error": "当前已有刷写任务正在执行中" })),
            );
        }
        *busy = true;
        st.root_flash_busy.store(true, Ordering::SeqCst);
        FlashBusyGuard {
            root_flash_busy: Arc::clone(&st.root_flash_busy),
            guard: busy,
        }
    };

    let dev = detect_device(&st.bin_dir, None).await;
    *st.last_device.write().await = dev.clone();
    let pkg = st.selected_package.read().await.clone();
    let Some(source) = st.resolve_root_boot_source(pkg.as_ref(), &dev).await else {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "ok": false, "error": "请先选择原厂刷机包 (update.zip) 或纯净 boot.img 作为只 Root 来源" })),
        );
    };
    if let Some(expected) = req
        .expected_source_path
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        if expected != source.path {
            return (
                StatusCode::CONFLICT,
                Json(json!({
                    "ok": false,
                    "error": format!(
                        "原厂 boot 来源已发生变化（确认时：{expected}；当前：{}），请重新打开确认弹窗后再刷入",
                        source.path
                    )
                })),
            );
        }
    }

    let st_clone = Arc::clone(&st);
    let root_opt = st.root_config.read().await.clone();
    let overrides = st.root_releases.read().await.clone();
    let cache_dir = st.storage.cache_dir();
    let mgr_name = find_manager(&root_opt.manager_id)
        .map(|m| m.name)
        .unwrap_or(&root_opt.manager_id)
        .to_string();

    st.push_log(
        if req.dry_run { "dim" } else { "warn" },
        format!(
            "# {}：{} · 来源 {}（仅刷入 boot 分区，不刷系统、不清空数据）",
            if req.dry_run {
                "启动只 Root 安全演练"
            } else {
                "启动仅刷入 Root"
            },
            mgr_name,
            source.label
        ),
    )
    .await;

    tokio::spawn(async move {
        let flash_guard = flash_guard;
        let tx = st_clone.tx.clone();
        let res = execute_root_only(
            &st_clone.bin_dir,
            &cache_dir,
            &st_clone.root_dir,
            &root_opt,
            &overrides,
            &source,
            req.dry_run,
            req.confirm_version_mismatch,
            req.confirm_unverified,
            |prog| {
                let _ = tx.send(ServerEvent::RootFlash(prog));
            },
        )
        .await;

        match res {
            Ok(()) => {
                st_clone
                    .push_log(
                        "ok",
                        if req.dry_run {
                            format!("[OK] 只 Root 演练通过（{mgr_name} · 未写入设备）")
                        } else {
                            format!("[OK] 仅刷入 {mgr_name} Root 完成，设备已重启；开机后可点击「推送 APK」安装管理器")
                        },
                    )
                    .await;
            }
            Err(e) => {
                st_clone
                    .push_log("err", format!("[ERR] 仅刷入 Root 中止：{e}"))
                    .await;
                let _ = st_clone.tx.send(ServerEvent::RootFlash(RootFlashProgress {
                    state: "error".into(),
                    pct: 0,
                    step: format!("已中止：{e}"),
                    badge: "已拦截".into(),
                    cmd: e.to_string(),
                    dry_run: req.dry_run,
                }));
            }
        }

        // 任务结束后重新探测设备并更新最近设备，再广播最新 root_state。
        let dev_after = detect_device(&st_clone.bin_dir, None).await;
        *st_clone.last_device.write().await = dev_after;
        // 在广播最终状态前释放忙碌锁，避免前端重同步读到过期的 busy=true。
        drop(flash_guard);
        let opt = st_clone.root_config.read().await.clone();
        let _ = st_clone.emit_root_state(&opt).await;
    });

    (StatusCode::ACCEPTED, Json(json!({ "ok": true })))
}

#[derive(Deserialize)]
struct BackupDirReq {
    path: String,
}

async fn api_backup_set_dir(
    State(st): State<Arc<AppState>>,
    Json(req): Json<BackupDirReq>,
) -> Json<serde_json::Value> {
    let p = PathBuf::from(req.path.trim());
    *st.backup_dir.write().await = p.clone();
    let backups = scan_existing_backups(&p);
    Json(json!({ "ok": true, "backup_dir": p.display().to_string(), "backups": backups }))
}

#[derive(Deserialize)]
struct BackupStartReq {
    scope: String, // "core" | "full"
}

async fn api_backup_start(
    State(st): State<Arc<AppState>>,
    Json(req): Json<BackupStartReq>,
) -> (StatusCode, Json<serde_json::Value>) {
    {
        let mut busy = st.backup_busy.lock().await;
        if *busy {
            return (
                StatusCode::CONFLICT,
                Json(json!({ "ok": false, "error": "已有基带备份任务正在进行" })),
            );
        }
        *busy = true;
    }

    let st_clone = Arc::clone(&st);
    let scope = if req.scope == "core" { "core" } else { "full" }.to_string();
    let bdir = st.backup_dir.read().await.clone();
    st.push_log(
        "cmd",
        format!("$ 开始只读基带备份（模式：{scope} -> {}）", bdir.display()),
    )
    .await;

    tokio::spawn(async move {
        let tx = st_clone.tx.clone();
        let res = run_baseband_backup(&st_clone.bin_dir, &bdir, &scope, |prog| {
            let _ = tx.send(ServerEvent::Backup(prog));
        })
        .await;
        match res {
            Ok(rec) => {
                st_clone
                    .push_log("ok", format!("[OK] 基带备份完成：{} ({})", rec.name, rec.summary))
                    .await;
            }
            Err(e) => {
                st_clone
                    .push_log("err", format!("[ERR] 基带备份失败：{e}"))
                    .await;
                let _ = st_clone.tx.send(ServerEvent::Backup(BackupProgress {
                    state: "error".into(),
                    pct: 0,
                    cmd: e.to_string(),
                    step: format!("备份中止：{e}"),
                    badge: "失败".into(),
                    done_count: 0,
                    total_count: 0,
                    output_dir: None,
                }));
            }
        }
        *st_clone.backup_busy.lock().await = false;
    });

    (StatusCode::ACCEPTED, Json(json!({ "ok": true })))
}

#[derive(Deserialize)]
struct FlashStartReq {
    confirm_wipe: bool,
    confirm_find_my_off: bool,
    #[serde(default)]
    dry_run: bool,
    #[serde(default = "default_true")]
    include_radio: bool,
    #[serde(default = "default_true")]
    wipe_data: bool,
    #[serde(default)]
    auto_root: Option<bool>,
}

fn default_true() -> bool {
    true
}

async fn api_flash_start(
    State(st): State<Arc<AppState>>,
    Json(req): Json<FlashStartReq>,
) -> (StatusCode, Json<serde_json::Value>) {
    if !req.confirm_wipe || !req.confirm_find_my_off {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "ok": false, "error": "必须勾选底部两项确认后才能开始" })),
        );
    }
    let Some(pkg) = st.selected_package.read().await.clone() else {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "ok": false, "error": "请先选择有效的 Flyme 全量刷机包 (update.zip)" })),
        );
    };

    {
        let mut busy = st.flash_busy.lock().await;
        if *busy {
            return (
                StatusCode::CONFLICT,
                Json(json!({ "ok": false, "error": "线刷任务正在执行中" })),
            );
        }
        *busy = true;
    }

    let st_clone = Arc::clone(&st);
    let mut root_opt = st.root_config.read().await.clone();
    if let Some(ar) = req.auto_root {
        root_opt.enabled = ar;
    }
    // 在线刷启动瞬间锁定当前生效的缓存目录与自动清理开关，避免运行中被存储切换影响
    let flash_cache_dir = st.storage.cache_dir();
    let auto_clean_cache = st.storage.config().auto_clean_cache;
    let pkg_cache_dir = flash_cache_dir.join(package_cache_tag(&pkg));
    let pkg_cache_bytes_before = if auto_clean_cache && !req.dry_run {
        directory_usage(&pkg_cache_dir)
    } else {
        0
    };
    st.push_log(
        if req.dry_run { "dim" } else { "warn" },
        format!(
            "# {}：{} ({}){}",
            if req.dry_run { "启动安全演练" } else { "启动真实线刷" },
            pkg.display_id,
            pkg.path,
            if root_opt.enabled {
                format!(
                    " · 自动 Root: {}",
                    find_manager(&root_opt.manager_id)
                        .map(|m| m.name)
                        .unwrap_or(&root_opt.manager_id)
                )
            } else {
                String::new()
            }
        ),
    )
    .await;

    tokio::spawn(async move {
        let tx = st_clone.tx.clone();
        let root_enabled = root_opt.enabled;
        let root_mgr_name = find_manager(&root_opt.manager_id)
            .map(|m| m.name)
            .unwrap_or("Root 管理器")
            .to_string();
        let res = execute_flash(
            &st_clone.bin_dir,
            &flash_cache_dir,
            &st_clone.root_dir,
            &pkg,
            req.include_radio,
            req.wipe_data,
            req.confirm_wipe,
            req.confirm_find_my_off,
            req.dry_run,
            &root_opt,
            auto_clean_cache,
            |prog| {
                let _ = tx.send(ServerEvent::Flash(prog));
            },
        )
        .await;

        match res {
            Ok(()) => {
                let mut ok_msg = if req.dry_run {
                    "[OK] 安全演练全部通过（未对手机写入任何字节）".to_string()
                } else if root_enabled {
                    format!("[OK] 线刷与 {root_mgr_name} 自动 Root 完成，开机后可在「自动 Root」页一键推送安装 APK")
                } else {
                    "[OK] 线刷全部完成，设备已触发重启".to_string()
                };
                if !req.dry_run && auto_clean_cache {
                    if !pkg_cache_dir.exists() {
                        if pkg_cache_bytes_before > 0 {
                            ok_msg.push_str(&format!(
                                "；已自动清理本次解包缓存（释放 {}）",
                                human_size(pkg_cache_bytes_before)
                            ));
                        }
                    } else {
                        ok_msg.push_str(
                            "；自动清理本次解包缓存未完成，可在「环境与权限」点击「清理缓存」",
                        );
                    }
                }
                st_clone.push_log("ok", ok_msg).await;
            }
            Err(e) => {
                st_clone
                    .push_log("err", format!("[ERR] 线刷中止：{e}"))
                    .await;
                let _ = st_clone.tx.send(ServerEvent::Flash(FlashProgress {
                    state: "error".into(),
                    pct: 0,
                    caption: format!("已中止：{e}"),
                    step: e.to_string(),
                    badge: "已拦截".into(),
                    cmd: e.to_string(),
                    dry_run: req.dry_run,
                }));
            }
        }
        *st_clone.flash_busy.lock().await = false;
    });

    (StatusCode::ACCEPTED, Json(json!({ "ok": true })))
}

async fn api_choose_file() -> Json<serde_json::Value> {
    let out = run_cmd(
        "osascript",
        &[
            "-e",
            "POSIX path of (choose file with prompt \"选择 Flyme 全量刷机包 (update.zip)\" of type {\"zip\"})",
        ],
        120,
    )
    .await;
    if out.exit_code == 0 {
        let p = out.stdout.trim().to_string();
        Json(json!({ "ok": true, "path": p }))
    } else {
        Json(json!({ "ok": false, "cancelled": true }))
    }
}

async fn api_choose_boot_source() -> Json<serde_json::Value> {
    let out = run_cmd(
        "osascript",
        &[
            "-e",
            "POSIX path of (choose file with prompt \"选择原厂 Flyme 刷机包 (update.zip) 或纯净 boot.img\" of type {\"zip\", \"img\"})",
        ],
        120,
    )
    .await;
    if out.exit_code == 0 {
        let p = out.stdout.trim().to_string();
        Json(json!({ "ok": true, "path": p }))
    } else {
        Json(json!({ "ok": false, "cancelled": true }))
    }
}

async fn api_choose_folder() -> Json<serde_json::Value> {
    let out = run_cmd(
        "osascript",
        &[
            "-e",
            "POSIX path of (choose folder with prompt \"选择基带备份保存目录\")",
        ],
        120,
    )
    .await;
    if out.exit_code == 0 {
        let p = out.stdout.trim().trim_end_matches('/').to_string();
        Json(json!({ "ok": true, "path": p }))
    } else {
        Json(json!({ "ok": false, "cancelled": true }))
    }
}

/// 复用 `osascript` 原生目录选择面板，为「存储与缓存」选择自定义目录（支持移动硬盘）。
async fn api_choose_storage_folder() -> Json<serde_json::Value> {
    let out = run_cmd(
        "osascript",
        &[
            "-e",
            "POSIX path of (choose folder with prompt \"选择缓存与固件下载的存储目录（支持移动硬盘）\")",
        ],
        120,
    )
    .await;
    if out.exit_code == 0 {
        let p = out.stdout.trim().trim_end_matches('/').to_string();
        Json(json!({ "ok": true, "path": p }))
    } else {
        Json(json!({ "ok": false, "cancelled": true }))
    }
}

/// 通过原生目录选择面板选择独立的固件安装包保存目录。
async fn api_choose_downloads_folder() -> Json<serde_json::Value> {
    let out = run_cmd(
        "osascript",
        &[
            "-e",
            "POSIX path of (choose folder with prompt \"选择固件安装包保存目录\")",
        ],
        120,
    )
    .await;
    if out.exit_code == 0 {
        let p = out.stdout.trim().trim_end_matches('/').to_string();
        Json(json!({ "ok": true, "path": p }))
    } else {
        Json(json!({ "ok": false, "cancelled": true }))
    }
}

#[derive(Deserialize)]
struct StorageDirReq {
    path: String,
}

/// `POST /api/storage/dir`：更新自定义存储目录（空字符串恢复本机默认），
/// 并同步重新扫描新 `downloads/` 目录、刷新环境与磁盘空间检测。
async fn api_storage_set_dir(
    State(st): State<Arc<AppState>>,
    Json(req): Json<StorageDirReq>,
) -> (StatusCode, Json<serde_json::Value>) {
    let cfg = match st.storage.set_custom_dir(&req.path) {
        Ok(cfg) => cfg,
        Err(e) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "ok": false, "error": e.to_string() })),
            );
        }
    };

    let storage = st.storage.status();
    let catalog = list_firmwares(&st.storage.downloads_dir()).unwrap_or_default();
    let env = inspect_environment(&st.bin_dir, &st.storage.cache_dir()).await;
    *st.last_device.write().await = env.device.clone();
    *st.last_env.write().await = Some(env.clone());
    let _ = st.tx.send(ServerEvent::Env(env.clone()));

    if storage.fallback_active {
        st.push_log(
            "warn",
            format!(
                "[WARN] 已保存存储目录 {}，但{}",
                storage.configured_dir.clone().unwrap_or_default(),
                storage
                    .fallback_reason
                    .clone()
                    .unwrap_or_else(|| "目录不可用，已自动回退到本机默认目录".into())
            ),
        )
        .await;
    } else if cfg.custom_dir.is_some() {
        st.push_log(
            "ok",
            format!(
                "[OK] 缓存与固件下载目录已切换 -> {}（{}）",
                storage.active_dir, storage.location_label
            ),
        )
        .await;
    } else {
        st.push_log(
            "ok",
            format!(
                "[OK] 缓存与固件下载目录已恢复本机默认 -> {}",
                storage.active_dir
            ),
        )
        .await;
    }

    let root_opt = st.root_config.read().await.clone();
    let _ = st.emit_root_state(&root_opt).await;

    (
        StatusCode::OK,
        Json(json!({
            "ok": true,
            "storage": storage,
            "catalog": catalog,
            "env": env,
            "config": cfg,
        })),
    )
}

/// `POST /api/storage/downloads-dir`：更新独立固件下载目录（空字符串恢复默认），
/// 保存配置后立即重新扫描新目录下的固件包并刷新环境状态。
async fn api_storage_set_downloads_dir(
    State(st): State<Arc<AppState>>,
    Json(req): Json<StorageDirReq>,
) -> (StatusCode, Json<serde_json::Value>) {
    let cfg = match st.storage.set_custom_downloads_dir(&req.path) {
        Ok(cfg) => cfg,
        Err(e) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "ok": false, "error": e.to_string() })),
            );
        }
    };

    let storage = st.storage.status();
    let catalog = list_firmwares(&st.storage.downloads_dir()).unwrap_or_default();
    let env = inspect_environment(&st.bin_dir, &st.storage.cache_dir()).await;
    *st.last_device.write().await = env.device.clone();
    *st.last_env.write().await = Some(env.clone());
    let _ = st.tx.send(ServerEvent::Env(env.clone()));

    if storage.downloads_fallback_active {
        st.push_log(
            "warn",
            format!(
                "[WARN] 已保存固件保存位置 {}，但{}",
                storage
                    .downloads_configured_dir
                    .clone()
                    .unwrap_or_default(),
                storage
                    .downloads_fallback_reason
                    .clone()
                    .unwrap_or_else(|| "目录不可用，已自动回退到默认 downloads 目录".into())
            ),
        )
        .await;
    } else if cfg.custom_downloads_dir.is_some() {
        st.push_log(
            "ok",
            format!(
                "[OK] 固件保存位置已切换 -> {}（{}）",
                storage.downloads_dir, storage.downloads_location_label
            ),
        )
        .await;
    } else {
        st.push_log(
            "ok",
            format!(
                "[OK] 固件保存位置已恢复默认 -> {}",
                storage.downloads_dir
            ),
        )
        .await;
    }

    (
        StatusCode::OK,
        Json(json!({
            "ok": true,
            "storage": storage,
            "catalog": catalog,
            "env": env,
            "config": cfg,
        })),
    )
}

#[derive(Deserialize)]
struct StorageConfigReq {
    auto_clean_cache: bool,
}

/// `POST /api/storage/config`：保存「刷机完成后自动清理本次解包缓存」开关。
async fn api_storage_config(
    State(st): State<Arc<AppState>>,
    Json(req): Json<StorageConfigReq>,
) -> (StatusCode, Json<serde_json::Value>) {
    match st.storage.set_auto_clean_cache(req.auto_clean_cache) {
        Ok(_) => {
            let storage = st.storage.status();
            st.push_log(
                "ok",
                format!(
                    "[OK] 刷机完成后自动清理本次解包缓存：{}",
                    if req.auto_clean_cache { "已开启" } else { "已关闭" }
                ),
            )
            .await;
            (
                StatusCode::OK,
                Json(json!({ "ok": true, "storage": storage })),
            )
        }
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "ok": false, "error": e.to_string() })),
        ),
    }
}

/// `POST /api/storage/clear-cache`：线刷进行中返回 409；否则只清空当前生效 `cache/` 下的直接子项。
async fn api_storage_clear_cache(
    State(st): State<Arc<AppState>>,
) -> (StatusCode, Json<serde_json::Value>) {
    // 持有 flash_busy 锁完成检查与清理，避免与线刷启动产生竞态
    let clear_res = {
        let busy = st.flash_busy.lock().await;
        if *busy {
            return (
                StatusCode::CONFLICT,
                Json(json!({
                    "ok": false,
                    "error": "线刷任务正在执行中，暂不能清理缓存",
                })),
            );
        }
        st.storage.clear_cache()
    };

    match clear_res {
        Ok(res) => {
            let storage = st.storage.status();
            st.push_log(
                "ok",
                format!(
                    "[OK] 已清理解包缓存：{} 项，释放 {}（{}）",
                    res.removed_entries, res.freed_display, res.cache_dir
                ),
            )
            .await;
            (
                StatusCode::OK,
                Json(json!({
                    "ok": true,
                    "freed_bytes": res.freed_bytes,
                    "freed_display": res.freed_display,
                    "removed_entries": res.removed_entries,
                    "cache_dir": res.cache_dir,
                    "storage": storage,
                })),
            )
        }
        Err(e) => {
            st.push_log("err", format!("[ERR] 清理解包缓存失败：{e}"))
                .await;
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "ok": false, "error": e.to_string() })),
            )
        }
    }
}

#[derive(Deserialize)]
struct OpenFinderReq {
    path: String,
}

async fn api_open_finder(Json(req): Json<OpenFinderReq>) -> Json<serde_json::Value> {
    let p = Path::new(req.path.trim());
    if !p.exists() {
        return Json(json!({ "ok": false, "error": "路径不存在" }));
    }
    let out = run_cmd("open", &[req.path.trim()], 10).await;
    Json(json!({ "ok": out.exit_code == 0 }))
}

#[derive(Deserialize)]
struct OpenUrlReq {
    url: String,
}

async fn api_open_url(Json(req): Json<OpenUrlReq>) -> Json<serde_json::Value> {
    let url = req.url.trim();
    if !url.starts_with("https://") && !url.starts_with("http://") {
        return Json(json!({ "ok": false, "error": "仅允许打开 HTTP(S) 链接" }));
    }
    let out = run_cmd("open", &[url], 10).await;
    Json(json!({ "ok": out.exit_code == 0 }))
}

async fn api_update_check(State(st): State<Arc<AppState>>) -> Json<serde_json::Value> {
    st.push_log("dim", "[UPDATE] 正在检查 GitHub 最新正式发行版…").await;
    let status = check_latest_release().await;
    *st.update_status.write().await = status.clone();
    let _ = st.tx.send(ServerEvent::AppUpdateStatus(status.clone()));
    let level = if status.has_update {
        "ok"
    } else if status.state == "error" {
        "warn"
    } else {
        "dim"
    };
    st.push_log(level, format!("[UPDATE] {}", status.message)).await;
    Json(json!({ "ok": status.state != "error", "update": status }))
}

async fn api_update_apply(State(st): State<Arc<AppState>>) -> Json<serde_json::Value> {
    if *st.flash_busy.lock().await
        || st.root_flash_busy.load(Ordering::SeqCst)
        || *st.backup_busy.lock().await
    {
        return Json(json!({
            "ok": false,
            "error": "当前正在执行刷机或备份任务，请等待完成后再更新应用"
        }));
    }
    if st
        .update_busy
        .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
        .is_err()
    {
        return Json(json!({ "ok": false, "error": "已有更新任务正在进行中" }));
    }

    let mut cur = st.update_status.read().await.clone();
    if cur.latest_version.is_none() || cur.asset_download_url.is_none() {
        cur = check_latest_release().await;
        *st.update_status.write().await = cur.clone();
        let _ = st.tx.send(ServerEvent::AppUpdateStatus(cur.clone()));
    }
    if !cur.has_update || cur.asset_download_url.is_none() {
        st.update_busy.store(false, Ordering::SeqCst);
        return Json(json!({
            "ok": false,
            "error": if cur.has_update {
                "最新发行版缺少当前架构可用的 macOS .zip 安装包"
            } else {
                cur.message.as_str()
            }
        }));
    }

    let st_bg = st.clone();
    tokio::spawn(async move {
        let tx = st_bg.tx.clone();
        let res = download_and_apply_update(&cur, &st_bg.base_dir, |p| {
            let _ = tx.send(ServerEvent::AppUpdateProgress(p));
        })
        .await;
        match res {
            Ok(done) => {
                st_bg
                    .push_log("ok", format!("[UPDATE] {}", done.message))
                    .await;
                if done.relaunching {
                    tokio::time::sleep(std::time::Duration::from_millis(600)).await;
                    std::process::exit(0);
                }
            }
            Err(e) => {
                let err_msg = e.to_string();
                st_bg
                    .push_log("err", format!("[UPDATE] 更新失败：{err_msg}"))
                    .await;
                let _ = st_bg.tx.send(ServerEvent::AppUpdateProgress(AppUpdateProgress {
                    state: "error".into(),
                    pct: 0,
                    downloaded_bytes: 0,
                    total_bytes: 0,
                    speed_text: "失败".into(),
                    step: format!("更新失败：{err_msg}"),
                    installed_path: None,
                    relaunching: false,
                    error: Some(err_msg),
                }));
            }
        }
        st_bg.update_busy.store(false, Ordering::SeqCst);
    });

    Json(json!({ "ok": true }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::inspector::FirmwareEntry;

    fn dummy_package_with_boot(path: &str) -> PackageInfo {
        PackageInfo {
            path: path.into(),
            file_size: 0,
            ota_type: "full".into(),
            device_codes: vec!["meizu17Pro".into()],
            models: Vec::new(),
            flyme_model: "meizu17Pro".into(),
            display_id: "Flyme 10.5.0.0A".into(),
            android_version: "13".into(),
            sdk_level: None,
            security_patch: String::new(),
            timestamp: None,
            build_fingerprint: String::new(),
            sw_version: String::new(),
            primary_device_code: "meizu17Pro".into(),
            primary_model: String::new(),
            dynamic_groups: HashMap::new(),
            dynamic_ops: Vec::new(),
            dynamic_partitions: Vec::new(),
            removed_partitions: Vec::new(),
            firmware: vec![FirmwareEntry {
                partition: "boot".into(),
                source: "boot.img".into(),
                size: 64 * 1024 * 1024,
                selected: true,
                source_exists: true,
                category: "boot".into(),
                category_label: "boot".into(),
                default_allowed: true,
                mode: "fastboot".into(),
                reason: String::new(),
                conditional: false,
                condition: None,
                arb_version: None,
                sw_id: None,
                oem_id: None,
            }],
            boot_image: String::new(),
            total_flash_bytes: 0,
            safe_partition_count: 1,
            skipped_bootloader_count: 0,
            warnings: Vec::new(),
        }
    }

    #[tokio::test]
    async fn stale_custom_root_boot_source_returns_none_without_fallback() {
        let dir = tempfile::tempdir().unwrap();
        let st = AppState::new(
            dir.path().to_path_buf(),
            Some(dir.path().join("missing-initial-package.zip")),
        );
        let missing = dir.path().join("removed-boot.img");
        *st.root_boot_source.write().await = Some(RootBootSource {
            kind: "boot_img".into(),
            path: missing.display().to_string(),
            label: "removed-boot.img".into(),
            display_id: None,
            android_version: None,
            device_codes: Vec::new(),
            boot_entry: None,
            boot_size: 64 * 1024 * 1024,
            size_display: "64.00 MB".into(),
            auto_from_package: false,
        });
        // 即便当前存在可用的已选刷机包，自定义底包失效后也不得静默回退
        *st.selected_package.write().await = Some(dummy_package_with_boot(
            &dir.path().join("update.zip").display().to_string(),
        ));
        let resolved = st
            .resolve_root_boot_source(None, &DeviceStatus::default())
            .await;
        assert!(resolved.is_none());
    }
}
