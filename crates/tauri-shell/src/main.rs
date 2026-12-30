//! Tolink Windows 桌面外壳（Tauri 2）：
//! - 单实例：二次启动聚焦已有窗口（tauri-plugin-single-instance）
//! - 托盘：左键显示窗口，菜单「打开主界面 / 退出」
//! - 内嵌本地服务：在后台线程起 shulian-server（axum，127.0.0.1 随机端口 + 随机 token），
//!   窗口导航到 `http://127.0.0.1:<port>/#token=<token>`
//! - 窗口行为对齐原版 v2.1.0（options.* 设置）：
//!   * close_to_tray / minimize_to_tray / esc_to_tray（隐藏到托盘，默认 关窗/最小化 进托盘）
//!   * topmost（窗口置顶）
//!   * auto_start（开机自启：HKCU Run 键，`--silent` 拉起即进托盘）
//!   * `--silent` 参数：启动后直接隐藏到托盘（自启静默路径）
//!   * esc_to_tray：页面初始化脚本监听 Esc 并通过 IPC 调 `hide_main_window` 隐藏窗口
//!     （页面源是 http://127.0.0.1:<port>，非 Tauri 本地源 → 需 capability 声明 remote url +
//!      该命令的允许权限，见 crates/tauri-shell/capabilities/default.json）
//! - 启动时读库里的 options.* 并应用；设置页保存后通过 on_settings_changed 回调实时同步到壳
//!   （窗口置顶立即生效、托盘/自启行为立即更新，无需重启）

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::sync::mpsc;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde::Serialize;
use tauri::menu::{Menu, MenuItem};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{AppHandle, Manager, WebviewUrl, WebviewWindowBuilder};

#[cfg(test)]
mod acl_tests;

#[derive(Clone, Serialize)]
struct ServerInfo {
    url: String,
    port: u16,
    token: String,
}

/// 壳需要的那部分窗口行为设置（读自库里的 options.*，缺失用默认值）。
#[derive(Debug, Clone, PartialEq, Eq)]
struct ShellOptions {
    close_to_tray: bool,
    minimize_to_tray: bool,
    /// Esc 隐藏到托盘（由页面初始化脚本转发到 hide_main_window 命令）
    esc_to_tray: bool,
    topmost: bool,
    auto_start: bool,
}

/// 运行期共享的窗口行为选项：设置页保存后实时更新，无需重启应用。
/// 包成独立 struct 供 Tauri manage 与后台 HTTP 回调共享（避免每次按键/关窗去开 SQLite）。
struct LiveOptions {
    opts: std::sync::Mutex<ShellOptions>,
}

impl LiveOptions {
    fn get(&self) -> ShellOptions {
        self.opts.lock().map(|g| g.clone()).unwrap_or_else(|_| ShellOptions::default())
    }
    fn set(&self, o: ShellOptions) {
        if let Ok(mut g) = self.opts.lock() {
            *g = o;
        }
    }
}

impl Default for ShellOptions {
    fn default() -> Self {
        Self {
            close_to_tray: true,
            minimize_to_tray: true,
            esc_to_tray: false,
            topmost: false,
            auto_start: false,
        }
    }
}

impl From<&shulian_core::settings::AppSettings> for ShellOptions {
    fn from(s: &shulian_core::settings::AppSettings) -> Self {
        Self {
            close_to_tray: s.close_to_tray,
            minimize_to_tray: s.minimize_to_tray,
            esc_to_tray: s.esc_to_tray,
            topmost: s.topmost,
            auto_start: s.auto_start,
        }
    }
}

fn db_path() -> std::path::PathBuf {
    match std::env::var("SHULIAN_DB") {
        Ok(p) => std::path::PathBuf::from(p),
        Err(_) => {
            let mut p = std::env::current_exe().unwrap_or_else(|_| std::path::PathBuf::from("."));
            p.pop();
            p.push("data.db");
            p
        }
    }
}

/// 读库里的窗口行为选项（打不开库就用默认值，不阻断启动）。
fn load_shell_options(db_path: &std::path::Path) -> ShellOptions {
    match shulian_core::db::Database::open(db_path) {
        Ok(db) => {
            let s = shulian_core::settings::AppSettings::load(&db);
            ShellOptions::from(&s)
        }
        Err(_) => ShellOptions::default(),
    }
}

/// 在后台线程里起 axum 本地服务（tokio 运行时自建），返回 ServerInfo。
/// `on_settings` 在每次设置保存/导入备份成功后被调用（在 HTTP worker 线程触发）。
fn start_local_server(
    db_path: std::path::PathBuf,
    on_settings: Option<Arc<dyn Fn(&shulian_core::settings::AppSettings) + Send + Sync>>,
) -> Result<ServerInfo, String> {
    use shulian_server::{
        bind_loopback, generate_token, install_platform_hooks, platform_admin, platform_launcher,
        platform_protector, router, AppState,
    };

    install_platform_hooks();
    let db = shulian_core::db::Database::open(&db_path)
        .map_err(|e| format!("打开数据库失败: {e}"))?;
    let token = generate_token();
    let repo = shulian_core::service::Repo::new(db, platform_protector());
    let state = Arc::new(AppState {
        repo: Mutex::new(repo),
        token: token.clone(),
        launcher: platform_launcher(),
        admin: platform_admin(),
        on_settings_changed: on_settings,
        local_admin_lock: tokio::sync::Mutex::new(()),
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

/// 注入到页面的 Esc 监听：仅在壳里（非普通浏览器）且登录页在前台时发隐藏请求。
/// 备注：页面同时监听 Esc 关闭对话框——这里只在「没有打开的 sl-dialog 且焦点不在输入控件」
/// 时才算托盘隐藏，避免和弹窗 Esc 关闭冲突。
const ESC_INIT_SCRIPT: &str = r#"(() => {
  if (window.__SHULIAN_SHELL__) return;
  window.__SHULIAN_SHELL__ = true;
  window.addEventListener('keydown', (e) => {
    if (e.key !== 'Escape' || e.defaultPrevented) return;
    // 弹窗优先由 Shoelace 自己处理（含 CloseWatcher 在浏览器消费 Esc 的情况），不隐藏主窗口
    if (document.querySelector('sl-dialog[open]')) return;
    // 输入控件（含 sl-input 内部原生 input）里按 Esc 通常用于取消编辑/清空，不隐藏窗口
    const path = (e.composedPath && e.composedPath()) || [];
    for (const n of path) {
      if (!n || !n.tagName) continue;
      const tag = String(n.tagName).toUpperCase();
      if (tag === 'INPUT' || tag === 'TEXTAREA' || tag === 'SELECT' || tag === 'SL-INPUT' || tag === 'SL-TEXTAREA' || tag === 'SL-SELECT') return;
      if (n.isContentEditable) return;
    }
    try {
      const p = window.__TAURI_INTERNALS__.invoke('hide_main_window');
      if (p && typeof p.catch === 'function') p.catch(() => {});
    } catch (_) {}
  }, true);
})();"#;

/// 页面（ESC 监听）请求隐藏主窗口 → 隐藏到托盘。
/// 只在 esc_to_tray 开启时生效（否则忽略，不报错）。
#[tauri::command]
fn hide_main_window<R: tauri::Runtime>(app: AppHandle<R>) {
    // 兼容真实运行时（state 已 manage）与 ACL 单测（MockRuntime 未 manage state）：未 manage 视为未开启
    let enabled = app
        .try_state::<Arc<LiveOptions>>()
        .map(|s| s.get().esc_to_tray)
        .unwrap_or(false);
    if !enabled {
        return;
    }
    if let Some(w) = app.get_webview_window("main") {
        let _ = w.hide();
    }
}

/// 在主线程上应用窗口级设置（置顶立即生效）。
fn apply_window_options<R: tauri::Runtime>(app: &AppHandle<R>, opts: &ShellOptions) {
    if let Some(w) = app.get_webview_window("main") {
        let _ = w.set_always_on_top(opts.topmost);
    }
}

/// 打开（或创建）主窗口。已存在则显示并聚焦。
fn show_main_window<R: tauri::Runtime>(app: &AppHandle<R>, info: &ServerInfo, opts: &ShellOptions) {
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
        .title("Tolink")
        .inner_size(1200.0, 820.0)
        .min_inner_size(900.0, 600.0)
        .center()
        .initialization_script(ESC_INIT_SCRIPT)
        .build();
    if let Ok(w) = built {
        if opts.topmost {
            let _ = w.set_always_on_top(true);
        }
        let _ = w.show();
        let _ = w.set_focus();
    }
}

/// 开机自启：写/删 HKCU\...\Run 键（无提权要求；`--silent` 拉起即进托盘）。
/// 原版用计划任务（因为旧版整个 exe requireAdministrator）；新版主程序是普通权限，
/// Run 键即可（登录后由 explorer 拉起，不需 UAC）。幂等：已存在则覆盖。
#[cfg(windows)]
fn apply_auto_start(enabled: bool) -> Result<(), String> {
    use std::os::windows::process::CommandExt;
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let exe_str = exe.to_string_lossy().to_string();
    // 计划任务（schtasks）而非 Run 键：与旧版一致，/rl highest 支持「静默到托盘」且
    // 不受 UAC「Run 键静默跳过」问题影响；/f 覆盖幂等，/delete /f 删除幂等。
    const TASK: &str = "Tolink_AutoStart";
    // 品牌更名前（枢联/Shulian）创建的旧任务一并清掉，避免登录时被旧路径拉起报错
    for legacy in ["Shulian_AutoStart"] {
        let _ = std::process::Command::new("schtasks.exe")
            .creation_flags(0x08000000)
            .args(["/delete", "/tn", legacy, "/f"])
            .status();
    }
    let status = if enabled {
        std::process::Command::new("schtasks.exe")
            .creation_flags(0x08000000) // CREATE_NO_WINDOW
            .args([
                "/create", "/tn", TASK, "/tr", &format!("\"{exe_str}\" --silent"), "/sc", "onlogon",
                "/rl", "limited", "/f",
            ])
            .status()
    } else {
        std::process::Command::new("schtasks.exe")
            .creation_flags(0x08000000)
            .args(["/delete", "/tn", TASK, "/f"])
            .status()
    };
    match status {
        Ok(s) if s.success() => Ok(()),
        Ok(s) => Err(format!("schtasks 退出码 {:?}", s.code())),
        Err(e) => Err(format!("schtasks 执行失败: {e}")),
    }
}

#[cfg(not(windows))]
fn apply_auto_start(_enabled: bool) -> Result<(), String> {
    Err("当前平台不支持开机自启设置".into())
}

fn build_tray<R: tauri::Runtime>(app: &AppHandle<R>, info: ServerInfo, live: Arc<LiveOptions>) -> tauri::Result<()> {
    let open = MenuItem::with_id(app, "open", "打开主界面", true, None::<&str>)?;
    let quit = MenuItem::with_id(app, "quit", "退出", true, None::<&str>)?;
    let menu = Menu::with_items(app, &[&open, &quit])?;

    let info_for_menu = info.clone();
    let info_for_tray = info.clone();
    let opts_for_menu = live.clone();
    let opts_for_tray = live.clone();

    let mut builder = TrayIconBuilder::with_id("main")
        .tooltip("Tolink")
        .menu(&menu)
        .show_menu_on_left_click(false)
        .on_menu_event(move |app, ev| match ev.id().as_ref() {
            "open" => show_main_window(app, &info_for_menu, &opts_for_menu.get()),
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
                show_main_window(tray.app_handle(), &info_for_tray, &opts_for_tray.get());
            }
        });

    if let Some(icon) = app.default_window_icon() {
        builder = builder.icon(icon.clone());
    }
    builder.build(app)?;
    Ok(())
}

fn main() {
    let silent = std::env::args().any(|a| a == "--silent");
    let dbp = db_path();
    let opts = load_shell_options(&dbp);
    // 自启开关与计划任务实际状态对齐（启动时自愈：设置了却无任务 → 补建；未设置却有 → 删除）
    if let Err(e) = apply_auto_start(opts.auto_start) {
        eprintln!("同步开机自启计划任务失败: {e}");
    }

    let live = Arc::new(LiveOptions { opts: std::sync::Mutex::new(opts.clone()) });

    // 设置保存/备份导入后实时同步窗口行为（置顶/托盘/自启），无需重启应用。
    // HTTP 回调在 tokio worker 线程跑：窗口 API 必须派发到主线程执行。
    let app_handle_slot: Arc<Mutex<Option<AppHandle>>> = Arc::new(Mutex::new(None));
    let slot_cb = app_handle_slot.clone();
    let live_cb = live.clone();
    let on_settings: Arc<dyn Fn(&shulian_core::settings::AppSettings) + Send + Sync> =
        Arc::new(move |s: &shulian_core::settings::AppSettings| {
            let next = ShellOptions::from(s);
            let prev = live_cb.get();
            live_cb.set(next.clone());
            if prev.auto_start != next.auto_start {
                let en = next.auto_start;
                std::thread::spawn(move || {
                    if let Err(e) = apply_auto_start(en) {
                        eprintln!("更新开机自启失败: {e}");
                    }
                });
            }
            if let Some(h) = slot_cb.lock().ok().and_then(|g| g.clone()) {
                let h2 = h.clone();
                let top_opts = next.clone();
                let _ = h.run_on_main_thread(move || apply_window_options(&h2, &top_opts));
            }
        });

    // 1) 起本地服务（在任何窗口出现之前）
    let info = match start_local_server(dbp, Some(on_settings)) {
        Ok(i) => i,
        Err(e) => {
            eprintln!("本地服务启动失败: {e}");
            std::process::exit(1);
        }
    };
    let live_for_handler = live.clone();

    let result = tauri::Builder::default()
        // 单实例：二次启动 → 聚焦已有主窗口（而不是再起一个服务）
        .plugin(tauri_plugin_single_instance::init(|app, _args, _cwd| {
            if let Some(w) = app.get_webview_window("main") {
                let _ = w.show();
                let _ = w.unminimize();
                let _ = w.set_focus();
            }
        }))
        .manage(live)
        .setup(move |app| {
            let handle = app.handle().clone();
            if let Ok(mut slot) = app_handle_slot.lock() {
                *slot = Some(handle.clone());
            }
            let cur = app.state::<Arc<LiveOptions>>().get();
            build_tray(&handle, info.clone(), Arc::clone(&app.state::<Arc<LiveOptions>>()))?;
            if !silent {
                show_main_window(&handle, &info, &cur);
            }
            Ok(())
        })
        .on_window_event(move |window, event| match event {
            // 关闭窗口：按 close_to_tray 决定隐藏到托盘或真退出
            tauri::WindowEvent::CloseRequested { api, .. } => {
                if live_for_handler.get().close_to_tray {
                    api.prevent_close();
                    let _ = window.hide();
                } else {
                    // close_to_tray 关闭时关窗即退出（确保内嵌 HTTP 服务不成为无窗口驻留进程）
                    api.prevent_close();
                    window.app_handle().exit(0);
                }
            }
            // 最小化：按 minimize_to_tray 决定是否藏进托盘（Windows 最小化时尺寸为 0x0）
            tauri::WindowEvent::Resized(size) => {
                let minimized = window.is_minimized().unwrap_or(false) || (size.width == 0 && size.height == 0);
                if minimized && live_for_handler.get().minimize_to_tray {
                    let _ = window.hide();
                }
            }
            _ => {}
        })
        .invoke_handler(tauri::generate_handler![hide_main_window])
        .run(tauri::generate_context!());

    if let Err(e) = result {
        eprintln!("Tauri 运行失败: {e}");
        std::process::exit(1);
    }
}
