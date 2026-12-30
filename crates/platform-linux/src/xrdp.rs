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

/// 从 xrdp.ini 读 `[Globals]` 段的 `port=`（无该行按 3389）。
/// 只认段内键（跳过注释行 `#`/`;`），避免把 `[Channels]` 或注释里的 `port=` 误当监听端口。
pub fn read_ini_port(path: &str) -> u16 {
    let Ok(text) = std::fs::read_to_string(path) else {
        return DEFAULT_PORT;
    };
    parse_ini_port(&text).unwrap_or(DEFAULT_PORT)
}

/// 解析 [Globals] 段（或全局顶部未分节区）的 port=，纯函数便于单测。
pub fn parse_ini_port(text: &str) -> Option<u16> {
    let mut in_globals = true; // 未分节之前（文件顶部）按 globals 区处理
    for line in text.lines() {
        let l = line.trim();
        if l.starts_with('#') || l.starts_with(';') || l.is_empty() {
            continue;
        }
        if l.starts_with('[') {
            in_globals = l.eq_ignore_ascii_case("[globals]");
            continue;
        }
        if in_globals {
            if let Some(rest) = l.strip_prefix("port=") {
                if let Ok(p) = rest.trim().parse::<u16>() {
                    if p > 0 {
                        return Some(p);
                    }
                }
            }
        }
    }
    None
}

/// 把 xrdp.ini 的 `[Globals]` `port=` 改成新值（保留其余行与文件权限，原子替换）。
/// 无 port= 行时若存在 `[Globals]` 段，插入到该段首行后（比报错更易用，仍保证原子写）。
pub fn write_ini_port(path: &str, port: u16) -> Result<(), String> {
    if port == 0 {
        return Err("端口范围必须在 1 到 65535 之间。".into());
    }
    let text = std::fs::read_to_string(path).map_err(|e| format!("读取 {path} 失败: {e}"))?;
    let has_port = parse_ini_port(&text).is_some();
    let has_globals = text.lines().any(|l| l.trim().eq_ignore_ascii_case("[globals]"));
    if !has_port && !has_globals {
        return Err(format!("{path} 中未找到 [Globals] 段或 port= 配置，拒绝写入"));
    }
    let mut out = String::with_capacity(text.len() + 16);
    let mut replaced = false;
    let mut in_globals = true;
    for line in text.lines() {
        let trimmed = line.trim();
        let is_section = trimmed.starts_with('[');
        if is_section {
            in_globals = trimmed.eq_ignore_ascii_case("[globals]");
        }
        let is_comment = trimmed.starts_with('#') || trimmed.starts_with(';');
        if in_globals && !is_section && !is_comment && trimmed.starts_with("port=") {
            if !replaced {
                out.push_str(&format!("port={port}"));
                out.push('\n');
                replaced = true;
            }
            // 重复的 port= 行只保留第一行（否则 xrdp 以最后一行为准，会读错）
            continue;
        }
        out.push_str(line);
        out.push('\n');
        if is_section && in_globals && !has_port {
            out.push_str(&format!("port={port}\n"));
        }
    }
    // 原子替换：同目录临时文件 + rename，保留原权限/属主（/etc/xrdp/xrdp.ini 通常 0640 root:xrdp）
    let meta = std::fs::metadata(path).map_err(|e| format!("读取 {path} 属性失败: {e}"))?;
    let tmp = format!("{path}.shulian.{}.tmp", std::process::id());
    std::fs::write(&tmp, &out).map_err(|e| format!("写临时文件失败: {e}"))?;
    if let Err(e) = std::fs::set_permissions(&tmp, meta.permissions()) {
        let _ = std::fs::remove_file(&tmp);
        return Err(format!("设置 {tmp} 权限失败: {e}"));
    }
    if let Err(e) = std::fs::rename(&tmp, path) {
        let _ = std::fs::remove_file(&tmp);
        return Err(format!("替换 {path} 失败: {e}"));
    }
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

/// ufw 是否存在且启用。只在没有启用 ufw 时才跳过规则增删；启用 ufw 时规则操作失败必须中止/回滚。
fn ufw_active() -> bool {
    if !Path::new("/usr/sbin/ufw").exists() && !Path::new("/usr/bin/ufw").exists() {
        return false;
    }
    Command::new("ufw")
        .arg("status")
        .output()
        .map(|o| o.status.success() && String::from_utf8_lossy(&o.stdout).contains("Status: active"))
        .unwrap_or(false)
}

fn ufw_allow(port: u16) -> bool {
    if !ufw_active() {
        return true;
    }
    cmd_ok("ufw", &["allow", &format!("{port}/tcp")])
}

/// 删除本工具添加的 `port/tcp` 规则（仅删简写规则；规则不存在时 ufw 退出码非 0，视为已删除成功）。
fn ufw_delete(port: u16) -> bool {
    if !ufw_active() {
        return true;
    }
    cmd_ok("ufw", &["delete", "allow", &format!("{port}/tcp")]) || !ufw_has_simple_rule(port)
}

fn ufw_has_simple_rule(port: u16) -> bool {
    if !ufw_active() {
        return false;
    }
    let needle = format!("{port}/tcp");
    Command::new("ufw")
        .arg("status")
        .output()
        .ok()
        .map(|o| {
            String::from_utf8_lossy(&o.stdout)
                .lines()
                .skip(3)
                .any(|l| l.trim_start().starts_with(&needle))
        })
        .unwrap_or(false)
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
        if !Path::new(XRDP_INI).exists() {
            return Err(LaunchError(format!("未找到 {XRDP_INI}（未安装 xrdp？）")));
        }
        let action = if enabled { "start" } else { "stop" };
        let out = Command::new("systemctl").args([action, "xrdp"]).output();
        match out {
            Ok(o) if o.status.success() => {
                // systemctl 返回时服务可能仍处 activating（端口未 bind）：轮询确认真实状态收敛，不假成功
                let port = read_ini_port(XRDP_INI);
                let deadline = std::time::Instant::now() + Duration::from_secs(8);
                while std::time::Instant::now() < deadline {
                    let active = service_active();
                    if active && (!enabled || port_listening(port)) {
                        return Ok(());
                    }
                    if !enabled && !active {
                        return Ok(());
                    }
                    std::thread::sleep(Duration::from_millis(200));
                }
                if !enabled && !service_active() {
                    return Ok(());
                }
                if enabled && service_active() {
                    // 进程 active 但 8s 未监听端口：明确报错提示用户检查端口占用
                    return Err(LaunchError(format!("xrdp 已启动（active）但端口 {port} 在 8 秒内未监听，请检查端口占用")));
                }
                Err(LaunchError(format!("systemctl {action} xrdp 后服务仍未进入预期状态（active={}）", service_active())))
            },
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
        if !Path::new(XRDP_INI).exists() {
            return Err(LaunchError(format!("未找到 {XRDP_INI}（未安装 xrdp？）")));
        }
        let current = read_ini_port(XRDP_INI);
        if current == port {
            // 端口未变：只确保放行（启用 ufw 时放行失败不假报成功）
            if !ufw_allow(port) {
                return Err(LaunchError(format!("ufw 放行端口 {port} 失败")));
            }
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
        // 3) 重启服务并确认新端口真的开始监听；任一失败 → 回滚配置 + 防火墙 + 重启旧端口
        let rollback = |reason: String| -> LaunchResult<()> {
            let _ = write_ini_port(XRDP_INI, current);
            let _ = Command::new("systemctl").args(["restart", "xrdp"]).output();
            let _ = ufw_delete(port);
            Err(LaunchError(format!("{reason}，已回滚配置与防火墙（恢复原端口 {current}）")))
        };
        let restart = Command::new("systemctl").args(["restart", "xrdp"]).output();
        let ok = matches!(&restart, Ok(o) if o.status.success());
        if !ok {
            let detail = match &restart {
                Ok(o) => format!("退出码 {:?}", o.status.code()),
                Err(e) => e.to_string(),
            };
            return rollback(format!("systemctl restart xrdp 失败: {detail}"));
        }
        let was_active = service_active();
        if was_active {
            let deadline = std::time::Instant::now() + Duration::from_secs(5);
            while std::time::Instant::now() < deadline {
                if port_listening(port) {
                    break;
                }
                std::thread::sleep(Duration::from_millis(200));
            }
            if !port_listening(port) {
                return rollback(format!("xrdp 重启后端口 {port} 在 5 秒内未开始监听（端口可能被占用）"));
            }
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
    fn write_port_without_globals_or_port_line_is_error() {
        let dir = std::env::temp_dir().join(format!("shulian-xrdp2-{}-{}", std::process::id(), std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()));
        let _ = std::fs::create_dir_all(&dir);
        let f = dir.join("xrdp.ini");
        std::fs::write(&f, "[Channels]\nrdpdr=true\n").unwrap();
        assert!(write_ini_port(&f.to_string_lossy(), 3390).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn ini_parser_ignores_comments_other_sections_and_dupes() {
        let text = "# port=1111\n[Channels]\nport=2222\n[Globals]\n# port=3333\nport=3389\nport=3399\n";
        assert_eq!(parse_ini_port(text), Some(3389), "必须取 [Globals] 下首个非注释 port=");
        let dir = std::env::temp_dir().join(format!("shulian-xrdp-dup-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let f = dir.join("xrdp.ini");
        std::fs::write(&f, text).unwrap();
        write_ini_port(&f.to_string_lossy(), 3400).unwrap();
        let t = std::fs::read_to_string(&f).unwrap();
        assert_eq!(read_ini_port(&f.to_string_lossy()), 3400);
        assert_eq!(t.matches("port=3400").count(), 1, "[Globals] 下重复 port= 行必须合并成一行");
        assert!(!t.contains("port=3399"), "第二条重复 port= 必须被删掉");
        assert!(t.contains("port=2222"), "其他 section 的 port= 不动");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn status_shape_never_panics() {
        let a = XrdpAdmin::new();
        let s = a.status().unwrap();
        assert!(s.port > 0);
    }
}
