//! shulian-server 可执行入口：本地 HTTP 服务（形态 A / Tauri 壳内嵌）。
//!
//! 用法：
//!   shulian-server [--port 0] [--db <path>] [--open] [--token <hex>]
//! 启动后把 `http://127.0.0.1:<port>/#token=<token>` 打到 stdout（机器可读的一行），
//! 壳/用户据此打开浏览器。

use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use shulian_core::db::Database;
use shulian_core::service::Repo;
use shulian_server::{
    bind_loopback, generate_token, platform_admin, platform_launcher, platform_protector, router,
    AppState,
};

fn default_db_path() -> PathBuf {
    // 与现版一致：exe 同目录 data.db；调试期可用 SHULIAN_DB 覆盖
    if let Ok(p) = std::env::var("SHULIAN_DB") {
        return PathBuf::from(p);
    }
    let mut p = std::env::current_exe().unwrap_or_else(|_| PathBuf::from("."));
    p.pop();
    p.push("data.db");
    p
}

#[tokio::main]
async fn main() {
    let mut port: u16 = 0;
    let mut db_path = default_db_path();
    let mut token_override: Option<String> = None;
    let mut open_browser = false;
    let mut args = std::env::args().skip(1);
    while let Some(a) = args.next() {
        match a.as_str() {
            "--port" => port = args.next().and_then(|v| v.parse().ok()).unwrap_or(0),
            "--db" => db_path = PathBuf::from(args.next().unwrap_or_default()),
            "--token" => token_override = args.next(),
            "--open" => open_browser = true,
            _ => {}
        }
    }

    let db = match Database::open(&db_path) {
        Ok(d) => d,
        Err(e) => {
            eprintln!("无法打开数据库 {}: {e}", db_path.display());
            std::process::exit(1);
        }
    };
    let token = token_override.unwrap_or_else(generate_token);
    shulian_server::install_platform_hooks();
    let repo = Repo::new(db, platform_protector());
    let state = Arc::new(AppState {
        repo: Mutex::new(repo),
        token: token.clone(),
        launcher: platform_launcher(),
        admin: platform_admin(),
    });

    let (listener, addr) = match bind_loopback(port).await {
        Ok(v) => v,
        Err(e) => {
            eprintln!("绑定 127.0.0.1:{port} 失败: {e}");
            std::process::exit(1);
        }
    };
    let url = format!("http://{addr}/#token={token}");
    // 机器可读启动行：壳/脚本据此取 URL（token 只在 stdout，不进日志文件）
    println!("SHULIAN_URL {url}");
    if open_browser {
        let _ = open_in_browser(&format!("http://{addr}/"));
    }

    let app = router(state);
    if let Err(e) = axum::serve(listener, app).await {
        eprintln!("服务异常退出: {e}");
        std::process::exit(1);
    }
}

fn open_in_browser(url: &str) -> std::io::Result<()> {
    #[cfg(windows)]
    {
        std::process::Command::new("rundll32.exe")
            .args(["url.dll,FileProtocolHandler", url])
            .spawn()?;
    }
    #[cfg(not(windows))]
    {
        std::process::Command::new("xdg-open").arg(url).spawn()?;
    }
    Ok(())
}
