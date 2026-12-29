//! 枢联 Windows 桌面外壳（Tauri 2）：
//! - 单实例：二次启动聚焦已有窗口（tauri-plugin-single-instance）
//! - 托盘：左键显示窗口，菜单「打开主界面 / 退出」
//! - 内嵌本地服务：在后台线程起 shulian-server（axum，127.0.0.1 随机端口 + 随机 token），
//!   窗口导航到 `http://127.0.0.1:<port>/#token=<token>`
//! - 关窗即隐藏到托盘（不退出进程；服务继续跑，托盘「退出」才真退）
//!
//! 注意：本机若缺 MSVC 链接器，Windows 上 Tauri 官方要求 MSVC；CI（windows-latest）
//! 自带 VS，直接 `cargo build -p shulian-shell` 即可产出 `shulian.exe`。

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::sync::mpsc;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde::Serialize;
use tauri::menu::{Menu, MenuItem};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{AppHandle, Manager, WebviewUrl, WebviewWindowBuilder};

#[derive(Clone, Serialize)]
struct ServerInfo {
    url: String,
    port: u16,
    token: String,
}

/// 在后台线程里起 axum 本地服务（tokio 运行时自建），返回 (url, token)。
fn start_local_server() -> Result<ServerInfo, String> {
    use shulian_server::{bind_loopback, generate_token, platform_admin, platform_launcher, platform_protector, router, AppState};

    // 数据库路径与现版一致：exe 同目录 data.db（可用 SHULIAN_DB 覆盖）
    let db_path = match std::env::var("SHULIAN_DB") {
        Ok(p) => std::path::PathBuf::from(p),
        Err(_) => {
            let mut p = std::env::current_exe().map_err(|e| e.to_string())?;
            p.pop();
            p.push("data.db");
            p
        }
    };
    let db = shulian_core::db::Database::open(&db_path).map_err(|e| format!("打开数据库失败: {e}"))?;
    let token = generate_token();
    let repo = shulian_core::service::Repo::new(db, platform_protector());
    let state = Arc::new(AppState {
        repo: Mutex::new(repo),
        token: token.clone(),
        launcher: platform_launcher(),
        admin: platform_admin(),
    });

    let (tx, rx) = mpsc::channel::<Result<(u16, String), String>>();
    std::thread::Builder::new()
        .name("shulian-server".into())
        .spawn(move || {
            let rt = match tokio::runtime::Builder::new_multi_thread().enable_all().build() {
                Ok(r) => r,
                Err(e) => {
                    let _ = tx.send(Err(format!("tokio 运行时创建失败: {e}")));
                    return;
                }
            };
            rt.block_on(async move {
                match bind_loopback(0).await {
                    Ok((listener, addr)) => {
                        let _ = tx.send(Ok((addr.port(), token.clone())));
                        let app = router(state);
                        let _ = axum::serve(listener, app).await;
                    }
                    Err(e) => {
                        let _ = tx.send(Err(format!("绑定 127.0.0.1 失败: {e}")));
                    }
                }
            });
        })
        .map_err(|e| format!("启动服务线程失败: {e}"))?;

    let (port, token) = rx
        .recv_timeout(Duration::from_secs(10))
        .map_err(|_| "等待本地服务就绪超时".to_string())?
        .map_err(|e| e)?;
    Ok(ServerInfo {
        url: format!("http://127.0.0.1:{port}/#token={token}"),
        port,
        token,
    })
}

/// 打开（或创建）主窗口。已存在则显示并聚焦。
fn show_main_window(app: &AppHandle, info: &ServerInfo) {
    if let Some(w) = app.get_webview_window("main") {
        let _ = w.show();
        let _ = w.unminimize();
        let _ = w.set_focus();
        // 已存在窗口也导航一次：token/port 在重启服务后可能变
        if let Ok(url) = info.url.parse() {
            let _ = w.navigate(url);
        }
        return;
    }
    let url: tauri::Url = match info.url.parse() {
        Ok(u) => u,
        Err(_) => return,
    };
    let built = WebviewWindowBuilder::new(app, "main", WebviewUrl::External(url))
        .title("枢联")
        .inner_size(1200.0, 820.0)
        .min_inner_size(900.0, 600.0)
        .center()
        .build();
    if let Ok(w) = built {
        let _ = w.show();
        let _ = w.set_focus();
    }
}

fn build_tray(app: &AppHandle, info: ServerInfo) -> tauri::Result<()> {
    let open = MenuItem::with_id(app, "open", "打开主界面", true, None::<&str>)?;
    let quit = MenuItem::with_id(app, "quit", "退出", true, None::<&str>)?;
    let menu = Menu::with_items(app, &[&open, &quit])?;

    let info_for_menu = info.clone();
    let info_for_tray = info.clone();

    let mut builder = TrayIconBuilder::with_id("main")
        .tooltip("枢联")
        .menu(&menu)
        .show_menu_on_left_click(false)
        .on_menu_event(move |app, ev| match ev.id().as_ref() {
            "open" => show_main_window(app, &info_for_menu),
            "quit" => app.exit(0),
            _ => {}
        })
        .on_tray_icon_event(move |tray, ev| {
            if let TrayIconEvent::Click {
                button: MouseButton::Left,
                button_state: MouseButtonState::Up,
                ..
            } = ev
            {
                show_main_window(tray.app_handle(), &info_for_tray);
            }
        });

    if let Some(icon) = app.default_window_icon() {
        builder = builder.icon(icon.clone());
    }
    builder.build(app)?;
    Ok(())
}

fn main() {
    // 1) 起本地服务（在任何窗口出现之前）
    let info = match start_local_server() {
        Ok(i) => i,
        Err(e) => {
            eprintln!("本地服务启动失败: {e}");
            std::process::exit(1);
        }
    };
    let info_for_setup = info.clone();

    let result = tauri::Builder::default()
        // 单实例：二次启动 → 聚焦已有主窗口（而不是再起一个服务）
        .plugin(tauri_plugin_single_instance::init(|app, _args, _cwd| {
            if let Some(w) = app.get_webview_window("main") {
                let _ = w.show();
                let _ = w.unminimize();
                let _ = w.set_focus();
            }
        }))
        .setup(move |app| {
            let handle = app.handle().clone();
            build_tray(&handle, info_for_setup.clone())?;
            show_main_window(&handle, &info_for_setup);
            Ok(())
        })
        .on_window_event(|window, event| {
            // 关闭窗口 = 隐藏到托盘；托盘「退出」才真退
            if let tauri::WindowEvent::CloseRequested { api, .. } = event {
                api.prevent_close();
                let _ = window.hide();
            }
        })
        .run(tauri::generate_context!());

    if let Err(e) = result {
        eprintln!("Tauri 运行失败: {e}");
        std::process::exit(1);
    }
}
