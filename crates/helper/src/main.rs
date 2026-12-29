//! shulian-helper：提权辅助进程（requireAdministrator，UAC 按次）。
//!
//! 只做白名单 op（见 `shulian_core::server_ops::HelperRequest`）：
//! `rdp_status` / `set_rdp_enabled` / `set_rdp_port` / `listen_port` / `elevation`。
//! 任何其他 op 在 JSON 解析阶段就被拒绝（枚举无 Other 分支）。
//!
//! 调用协议（两种，均不接任意命令）：
//! 1. 直接调用（CI / 测试 / 同权限终端）：stdin 传一行 JSON，stdout 回一行 JSON。
//! 2. 主程序 runas 拉起：`shulian-helper --req <请求文件> --out <响应文件>`；
//!    helper 读请求文件、写响应文件，主程序轮询响应文件出现。
//!
//! 安全约束：
//! - 请求/响应文件大小上限 64KB（防内存放大）
//! - 响应文件用 `create_new`（不覆盖已存在文件，防符号链接钓鱼）
//! - 不读写业务数据库、不接触任何凭据
//! - 单测放在 core::server_ops（本 bin 带 requireAdministrator manifest，
//!   非提权会话下 cargo test 无法启动测试 exe，因此这里不放 #[cfg(test)]）

use std::io::{Read, Write};
use std::path::PathBuf;

const MAX_IO_BYTES: u64 = 64 * 1024;

#[cfg(windows)]
fn ops() -> shulian_platform_win::server_admin::WinServerOps {
    shulian_platform_win::server_admin::WinServerOps::new()
}

#[cfg(not(windows))]
fn ops() -> shulian_core::server_ops::UnimplementedOps {
    shulian_core::server_ops::UnimplementedOps
}

fn read_limited(path: &PathBuf) -> Result<String, String> {
    let meta = std::fs::metadata(path).map_err(|e| format!("读请求文件失败: {e}"))?;
    if meta.len() > MAX_IO_BYTES {
        return Err("请求文件过大".into());
    }
    let mut buf = String::new();
    std::fs::File::open(path)
        .map_err(|e| format!("打开请求文件失败: {e}"))?
        .take(MAX_IO_BYTES)
        .read_to_string(&mut buf)
        .map_err(|e| format!("读取请求文件失败: {e}"))?;
    Ok(buf)
}

fn write_new(path: &PathBuf, content: &str) -> Result<(), String> {
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .map_err(|e| format!("创建响应文件失败: {e}"))?;
    f.write_all(content.as_bytes())
        .map_err(|e| format!("写入响应文件失败: {e}"))?;
    f.sync_all().ok();
    Ok(())
}

fn handle_json(raw: &str) -> String {
    let ops = ops();
    let resp = shulian_core::server_ops::handle_request_json(&ops, raw);
    serde_json::to_string(&resp).unwrap_or_else(|_| r#"{"ok":false,"error":"序列化失败"}"#.into())
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    // 文件模式：--req <in> --out <out>
    if args.len() == 4 && args[0] == "--req" && args[2] == "--out" {
        let req_path = PathBuf::from(&args[1]);
        let out_path = PathBuf::from(&args[3]);
        let raw = match read_limited(&req_path) {
            Ok(v) => v,
            Err(e) => {
                let err = serde_json::json!({"ok": false, "error": e}).to_string();
                let _ = write_new(&out_path, &err);
                std::process::exit(2);
            }
        };
        let resp = handle_json(raw.trim());
        if let Err(e) = write_new(&out_path, &resp) {
            eprintln!("{e}");
            std::process::exit(3);
        }
        return;
    }
    // stdio 模式：读一行 JSON → 写一行 JSON
    let mut raw = String::new();
    if std::io::stdin().read_to_string(&mut raw).is_err() || raw.trim().is_empty() {
        eprintln!("用法: shulian-helper --req <请求文件> --out <响应文件> | shulian-helper < request.json");
        std::process::exit(2);
    }
    println!("{}", handle_json(raw.trim()));
}
