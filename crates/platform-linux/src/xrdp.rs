//! Linux 本机远程桌面服务管理（对应原版 RdpServerService 的 xrdp 版）。
//!
//! 信创/麒麟系一般装 xrdp 提供 RDP 接入：
//! - 配置文件 `/etc/xrdp/xrdp.ini` 的 `port=` 行是监听端口（默认 3389）
//! - 服务单元 `xrdp`（systemd），`systemctl is-active xrdp` 判启用状态
//! - 监听用 `ss -ltn` 或 /proc/net/tcp 判定（避免依赖外部工具）
//!
//! 写操作（启停服务/改端口）需要 root：非 root 时返回明确错误，不假成功。
//! 改端口沿用「先放行新端口（ufw）→ 改配置 → 重启服务 → 失败回滚」的事务顺序。

use std::net::TcpStream;
use std::path::Path;
use std::process::Command;
use std::time::Duration;

use shulian_core::platform::{LaunchError, LaunchResult, LocalServerAdmin, ServerStatus};

pub const XRDP_INI: &str = "/etc/xrdp/xrdp.ini";
pub const DEFAULT_PORT: u16 = 3389;

/// 从 xrdp.ini 读 `port=`（无该行按 3389）。
pub fn read_ini_port(path: &str) -> u16 {
    let Ok(text) = std::fs::read_to_string(path) else {
        return DEFAULT_PORT;
    };
    for line in text.lines() {
        let l = line.trim();
        if let Some(rest) = l.strip_prefix("port=") {
            if let Ok(p) = rest.trim().parse::<u16>() {
                if p > 0 {
                    return p;
                }
            }
        }
    }
    DEFAULT_PORT
}

/// 把 xrdp.ini 的 `port=` 改成新值（保留其余行原样）；无该行则在 `[Globals]` 段尾追加。
/// 返回 Err 时不改文件（先构造新内容，再原子替换）。
pub fn write_ini_port(path: &str, port: u16) -> Result<(), String> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("读取 {path} 失败: {e}"))?;
    let mut out = String::with_capacity(text.len() + 16);
    let mut replaced = false;
    for line in text.lines() {
        let t = line.trim_start();
        if !replaced && t.starts_with("port=") {
            out.push_str(&format!("port={port}"));
            out.push('\n');
            replaced = true;
        } else {
            out.push_str(line);
            out.push('\n');
        }
    }
    if !replaced {
        return Err(format!("{path} 中没有 port= 行，无法改端口"));
    }
    // 原子替换：同目录临时文件 + rename
    let tmp = format!("{path}.shulian.tmp");
    std::fs::write(&tmp, &out).map_err(|e| format!("写临时文件失败: {e}"))?;
    std::fs::rename(&tmp, path).map_err(|e| format!("替换 {path} 失败: {e}"))?;
    Ok(())
}

fn cmd_ok(prog: &str, args: &[&str]) -> bool {
    Command::new(prog)
        .args(args)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

/// 服务是否在跑（systemctl is-active xrdp == active）。
fn service_active() -> bool {
    cmd_ok("systemctl", &["is-active", "--quiet", "xrdp"])
}

/// 是否 root（写操作前提）。
fn is_root() -> bool {
    // 用 `id -u` 判，避免依赖 libc 绑定；不可用时保守返回 false
    Command::new("id")
        .arg("-u")
        .output()
        .ok()
        .and_then(|o| String::from_utf8(o.stdout).ok())
        .map(|s| s.trim() == "0")
        .unwrap_or(false)
}

/// 端口是否在监听：直接 TCP connect（与探活同语义，免装 ss）。
fn port_listening(port: u16) -> bool {
    let addr = format!("127.0.0.1:{port}");
    TcpStream::connect_timeout(
        &addr.parse().unwrap_or_else(|_| "127.0.0.1:3389".parse().unwrap()),
        Duration::from_millis(300),
    )
    .is_ok()
}

/// ufw 放行端口（若装了 ufw 且启用）。失败不致命（可能没装 ufw）。
fn ufw_allow(port: u16) -> bool {
    if !Path::new("/usr/sbin/ufw").exists() && !Path::new("/usr/bin/ufw").exists() {
        return true; // 无 ufw：无防火墙规则可加，视为成功
    }
    cmd_ok("ufw", &["allow", &format!("{port}/tcp")])
}

fn ufw_delete(port: u16) -> bool {
    if !Path::new("/usr/sbin/ufw").exists() && !Path::new("/usr/bin/ufw").exists() {
        return true;
    }
    cmd_ok("ufw", &["delete", "allow", &format!("{port}/tcp")])
}

#[derive(Default)]
pub struct XrdpAdmin;

impl XrdpAdmin {
    pub fn new() -> Self {
        Self
    }
}

impl LocalServerAdmin for XrdpAdmin {
    fn status(&self) -> LaunchResult<ServerStatus> {
        let port = read_ini_port(XRDP_INI);
        Ok(ServerStatus {
            enabled: service_active(),
            port,
            listening: port_listening(port),
            elevated: is_root(),
        })
    }

    fn set_enabled(&self, enabled: bool) -> LaunchResult<()> {
        if !is_root() {
            return Err(LaunchError("需要 root 权限才能启停 xrdp 服务".into()));
        }
        let action = if enabled { "start" } else { "stop" };
        let out = Command::new("systemctl").args([action, "xrdp"]).output();
        match out {
            Ok(o) if o.status.success() => Ok(()),
            Ok(o) => Err(LaunchError(format!(
                "systemctl {action} xrdp 失败（退出码 {:?}）: {}",
                o.status.code(),
                String::from_utf8_lossy(&o.stderr).trim()
            ))),
            Err(e) => Err(LaunchError(format!("执行 systemctl 失败: {e}"))),
        }
    }

    fn set_port(&self, port: u16) -> LaunchResult<()> {
        if port == 0 {
            return Err(LaunchError("端口范围必须在 1 到 65535 之间。".into()));
        }
        if !is_root() {
            return Err(LaunchError("需要 root 权限才能修改 xrdp 端口".into()));
        }
        let current = read_ini_port(XRDP_INI);
        if !Path::new(XRDP_INI).exists() {
            return Err(LaunchError(format!("未找到 {XRDP_INI}（未安装 xrdp？）")));
        }
        if current == port {
            // 端口未变：只确保放行
            let _ = ufw_allow(port);
            return Ok(());
        }
        // 1) 先放行新端口
        if !ufw_allow(port) {
            return Err(LaunchError(format!("ufw 放行新端口 {port} 失败，已放弃端口变更（仍为 {current}）")));
        }
        // 2) 改配置
        if let Err(e) = write_ini_port(XRDP_INI, port) {
            let _ = ufw_delete(port);
            return Err(LaunchError(format!("写入 {XRDP_INI} 失败，已回滚防火墙规则: {e}")));
        }
        // 3) 重启服务（失败回滚配置与防火墙）
        let restart = Command::new("systemctl").args(["restart", "xrdp"]).output();
        let ok = matches!(&restart, Ok(o) if o.status.success());
        if !ok {
            let _ = write_ini_port(XRDP_INI, current);
            let _ = ufw_delete(port);
            return Err(LaunchError("systemctl restart xrdp 失败，已回滚配置与防火墙".into()));
        }
        let _ = ufw_delete(current);
        Ok(())
    }

    fn is_listening(&self, port: u16) -> LaunchResult<bool> {
        Ok(port_listening(port))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn read_port_from_ini_and_default() {
        let dir = std::env::temp_dir().join(format!("shulian-xrdp-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let f = dir.join("xrdp.ini");
        std::fs::write(&f, "[Globals]\nport=3389\nsecurity_layer=negotiate\n").unwrap();
        let p = f.to_string_lossy().to_string();
        assert_eq!(read_ini_port(&p), 3389);
        write_ini_port(&p, 3390).unwrap();
        assert_eq!(read_ini_port(&p), 3390);
        let text = std::fs::read_to_string(&f).unwrap();
        assert!(text.contains("security_layer=negotiate"), "其他行应保留");
        assert_eq!(text.matches("port=").count(), 1, "port 行只能有一行");
        // 缺失文件 → 默认 3389
        assert_eq!(read_ini_port("/nonexistent/xrdp.ini"), 3389);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn write_port_without_port_line_is_error() {
        let dir = std::env::temp_dir().join(format!("shulian-xrdp2-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let f = dir.join("xrdp.ini");
        std::fs::write(&f, "[Globals]\nsecurity_layer=negotiate\n").unwrap();
        assert!(write_ini_port(&f.to_string_lossy(), 3390).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn status_shape_never_panics() {
        let a = XrdpAdmin::new();
        let s = a.status().unwrap();
        assert!(s.port > 0);
    }
}
