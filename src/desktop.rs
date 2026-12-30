//! 原生 macOS 桌面窗口（Cocoa NSWindow + WKWebView，零浏览器外框）。

use crate::server::{build_router, AppState};
use objc::{class, msg_send, sel, sel_impl};
use std::ffi::c_void;
use std::net::SocketAddr;
use std::path::PathBuf;
use tao::dpi::LogicalSize;
use tao::event::{Event, WindowEvent};
use tao::event_loop::{ControlFlow, EventLoopBuilder};
use tao::platform::macos::{WindowBuilderExtMacOS, WindowExtMacOS};
use tao::window::{Window, WindowBuilder};
use wry::WebViewBuilder;

enum UserEvent {
    DragWindow,
    ToggleMaximize,
}

#[repr(C)]
#[derive(Copy, Clone)]
struct NSPoint {
    x: f64,
    y: f64,
}

unsafe impl objc::Encode for NSPoint {
    fn encode() -> objc::Encoding {
        unsafe { objc::Encoding::from_str("{CGPoint=dd}") }
    }
}

#[repr(C)]
#[derive(Copy, Clone)]
struct NSSize {
    width: f64,
    height: f64,
}

unsafe impl objc::Encode for NSSize {
    fn encode() -> objc::Encoding {
        unsafe { objc::Encoding::from_str("{CGSize=dd}") }
    }
}

#[repr(C)]
#[derive(Copy, Clone)]
struct NSRect {
    origin: NSPoint,
    size: NSSize,
}

unsafe impl objc::Encode for NSRect {
    fn encode() -> objc::Encoding {
        unsafe { objc::Encoding::from_str("{CGRect={CGPoint=dd}{CGSize=dd}}") }
    }
}

/// 修复 tao 0.30 在 UserEvent(0x15) 下将屏幕全局坐标误传为窗口局部坐标导致窗口乱飘到屏幕边缘的 Bug。
/// 正确将全局鼠标坐标减去窗口 frame.origin 转为精确的窗口局部坐标后再调用 performWindowDragWithEvent。
#[allow(unexpected_cfgs)]
fn start_native_window_drag(window: &Window) {
    unsafe {
        let ns_window = window.ns_window() as *mut objc::runtime::Object;
        if ns_window.is_null() {
            return;
        }
        let mouse_screen: NSPoint = msg_send![class!(NSEvent), mouseLocation];
        let win_frame: NSRect = msg_send![ns_window, frame];
        let local_point = NSPoint {
            x: mouse_screen.x - win_frame.origin.x,
            y: mouse_screen.y - win_frame.origin.y,
        };
        let win_num: isize = msg_send![ns_window, windowNumber];
        let ns_app: *mut objc::runtime::Object =
            msg_send![class!(NSApplication), sharedApplication];
        let cur_event: *mut objc::runtime::Object = msg_send![ns_app, currentEvent];
        let timestamp: f64 = if !cur_event.is_null() {
            msg_send![cur_event, timestamp]
        } else {
            0.0
        };
        let modifiers: usize = if !cur_event.is_null() {
            msg_send![cur_event, modifierFlags]
        } else {
            0
        };
        let nil: *mut c_void = std::ptr::null_mut();
        // NSEventTypeLeftMouseDown = 1
        let drag_event: *mut objc::runtime::Object = msg_send![
            class!(NSEvent),
            mouseEventWithType: 1usize
            location: local_point
            modifierFlags: modifiers
            timestamp: timestamp
            windowNumber: win_num
            context: nil
            eventNumber: 0isize
            clickCount: 1isize
            pressure: 1.0f32
        ];
        if !drag_event.is_null() {
            let _: () = msg_send![ns_window, performWindowDragWithEvent: drag_event];
        }
    }
}

pub fn launch_native_window(data_dir: PathBuf, package: Option<PathBuf>) -> Result<(), Box<dyn std::error::Error>> {
    // 在独立后台线程启动本地 Axum + SSE 引擎（随机空闲端口，永不冲突）
    let (port_tx, port_rx) = std::sync::mpsc::channel::<Result<u16, String>>();
    std::thread::spawn(move || {
        let rt = match tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
        {
            Ok(rt) => rt,
            Err(e) => {
                let _ = port_tx.send(Err(format!("创建运行时失败：{e}")));
                return;
            }
        };
        rt.block_on(async move {
            let state = AppState::new(data_dir, package);
            state.spawn_startup_update_check();
            let app = build_router(state);
            let addr: SocketAddr = "127.0.0.1:0".parse().unwrap();
            match tokio::net::TcpListener::bind(addr).await {
                Ok(listener) => {
                    let port = listener.local_addr().map(|a| a.port()).unwrap_or(0);
                    let _ = port_tx.send(Ok(port));
                    let _ = axum::serve(listener, app).await;
                }
                Err(e) => {
                    let _ = port_tx.send(Err(format!("绑定本地接口失败：{e}")));
                }
            }
        });
    });

    let port = port_rx
        .recv()
        .map_err(|e| format!("后端服务启动中断：{e}"))?
        .map_err(|e| -> Box<dyn std::error::Error> { e.into() })?;

    let url = format!("http://127.0.0.1:{port}/?native=1");

    let event_loop = EventLoopBuilder::<UserEvent>::with_user_event().build();
    let proxy = event_loop.create_proxy();

    let window = WindowBuilder::new()
        .with_title("Flyme Shift")
        .with_inner_size(LogicalSize::new(980.0, 720.0))
        .with_min_inner_size(LogicalSize::new(820.0, 560.0))
        .with_resizable(true)
        .with_titlebar_transparent(true)
        .with_fullsize_content_view(true)
        .with_title_hidden(true)
        .build(&event_loop)?;

    let _webview = WebViewBuilder::new()
        .with_url(&url)
        .with_ipc_handler(move |req| {
            match req.body().as_str() {
                "drag" => {
                    let _ = proxy.send_event(UserEvent::DragWindow);
                }
                "toggle_maximize" => {
                    let _ = proxy.send_event(UserEvent::ToggleMaximize);
                }
                _ => {}
            }
        })
        .build(&window)?;

    event_loop.run(move |event, _, control_flow| {
        *control_flow = ControlFlow::Wait;
        match event {
            Event::WindowEvent {
                event: WindowEvent::CloseRequested,
                ..
            } => {
                *control_flow = ControlFlow::Exit;
            }
            Event::UserEvent(UserEvent::DragWindow) => {
                start_native_window_drag(&window);
            }
            Event::UserEvent(UserEvent::ToggleMaximize) => {
                window.set_maximized(!window.is_maximized());
            }
            _ => {}
        }
    });
}
