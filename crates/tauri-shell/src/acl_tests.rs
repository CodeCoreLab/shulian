//! 壳层安全边界：Esc → `hide_main_window` 的 IPC 授权（remote origin ACL）。
//!
//! 页面来自 `http://127.0.0.1:<port>`，不是 Tauri 本地源 → 命令必须显式放行：
//! - `http://127.0.0.1:53999/` 能调 `hide_main_window`
//! - 任意外部来源 `https://evil.example/` 调用被拒（ACL）
//! - 未登记的命令（如 `load_shell_options` 这类内部函数名伪造）被拒
//!
//! 注意：MockRuntime 会忽略真实窗口的 hide 效果，这里只验「授权判定」这一层，
//! 即 capability 文件写错（漏 remote urls / 漏 allow-hide-main-window）会让测试红。
#![cfg(test)]

use tauri::ipc::{CallbackFn, InvokeBody};
use tauri::test::{get_ipc_response, mock_builder, INVOKE_KEY};
use tauri::webview::InvokeRequest;
use tauri::WebviewWindowBuilder;

fn invoke(cmd: &str, origin: &str) -> Result<String, String> {
    // 每个用例独立 app：mock_builder 的 invoke_key 是固定的 INVOKE_KEY
    let app = mock_builder()
        .invoke_handler(tauri::generate_handler![crate::hide_main_window])
        .build(tauri::generate_context!())
        .map_err(|e| format!("build app: {e}"))?;
    let wv = WebviewWindowBuilder::new(&app, "main", Default::default())
        .build()
        .map_err(|e| format!("build webview: {e}"))?;
    let req = InvokeRequest {
        cmd: cmd.into(),
        callback: CallbackFn(0),
        error: CallbackFn(1),
        url: origin.parse().map_err(|e| format!("bad url: {e}"))?,
        body: InvokeBody::default(),
        headers: Default::default(),
        invoke_key: INVOKE_KEY.to_string(),
    };
    match get_ipc_response(&wv, req) {
        Ok(body) => Err(format!("unexpected ok: {body:?}")),
        Err(v) => Ok(v.to_string()),
    }
}

#[test]
fn remote_loopback_origin_may_call_hide_main_window() {
    // 允许的来源：命令被执行（返回 null，不是 ACL reject）
    // 我们的 hide_main_window 在 esc_to_tray 未开时静默返回 null —— 两种结果都是「被放行」。
    // MockRuntime 下窗口 hide 是 no-op，所以结果一定是 Ok(null)；用 Ok 判定「通过 ACL 并执行」。
    let r = invoke("hide_main_window", "http://127.0.0.1:53999/");
    assert!(
        r.is_err() && r.as_ref().unwrap_err().contains("unexpected ok"),
        "loopback remote origin 应被 ACL 放行（实得 {r:?}）"
    );
}

#[test]
fn external_origin_is_rejected_by_acl() {
    let r = invoke("hide_main_window", "https://evil.example/");
    assert!(
        r.is_ok(),
        "外部来源必须被 ACL 拒绝，实得 {r:?}"
    );
    let msg = r.unwrap();
    assert!(
        msg.contains("not allowed") || msg.contains("hide_main_window"),
        "拒绝信息应指向该命令的 ACL，实得: {msg}"
    );
}

#[test]
fn unknown_command_is_rejected() {
    let r = invoke("read_db_file", "http://127.0.0.1:53999/");
    assert!(r.is_ok(), "未登记命令必须被拒，实得 {r:?}");
}


#[test]
fn esc_script_guards_dialogs_inputs_and_promise_rejection() {
    let s = crate::ESC_INIT_SCRIPT;
    assert!(s.contains("sl-dialog[open]"), "必须跳过已打开的对话框");
    assert!(s.contains("composedPath"), "必须穿透 shadow DOM 判断焦点是否在 sl-input 内部");
    assert!(s.contains("catch"), "IPC 失败必须有 Promise 捕获，不产生未处理拒绝");
    assert!(s.contains("hide_main_window"));
}

#[test]
fn live_options_shared_updates_apply_to_all_handles() {
    use std::sync::{Arc, Mutex};
    let s = shulian_core::settings::AppSettings {
        close_to_tray: false,
        topmost: true,
        auto_start: true,
        ..Default::default()
    };
    let live = Arc::new(crate::LiveOptions { opts: Mutex::new(crate::ShellOptions::from(&s)) });
    let c2 = live.clone();
    assert!(live.get().topmost && live.get().auto_start && !live.get().close_to_tray);
    c2.set(crate::ShellOptions::from(&shulian_core::settings::AppSettings::default()));
    assert_eq!(live.get(), crate::ShellOptions::from(&shulian_core::settings::AppSettings::default()));
}
