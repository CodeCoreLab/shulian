//! TCP 探活（对应 C# S14 OnlineProbe）。
//! 纯标准库实现；并发上限由调用方（服务层）用信号量控制（现版上限 20）。

use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::time::Duration;

pub const DEFAULT_TIMEOUT_MS: u64 = 1500;
/// 与现版一致的批量并发上限。
pub const MAX_CONCURRENCY: usize = 20;

/// 探测 host:port 是否可建立 TCP 连接。不可解析 / 超时 / 拒绝一律返回 false。
pub fn probe(host: &str, port: i32, timeout_ms: u64) -> bool {
    if host.trim().is_empty() || !(1..=65535).contains(&port) {
        return false;
    }
    let timeout = Duration::from_millis(if timeout_ms == 0 {
        DEFAULT_TIMEOUT_MS
    } else {
        timeout_ms
    });
    let target = format!("{host}:{port}");
    let addrs: Vec<SocketAddr> = match target.to_socket_addrs() {
        Ok(it) => it.collect(),
        Err(_) => return false,
    };
    for addr in addrs {
        if TcpStream::connect_timeout(&addr, timeout).is_ok() {
            return true;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    #[test]
    fn probe_loopback_open_and_closed() {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port() as i32;
        assert!(probe("127.0.0.1", port, 500));

        // 关闭后同端口应连不上（端口大概率不会被立刻复用）
        drop(l);
        assert!(!probe("127.0.0.1", port, 300));
    }

    #[test]
    fn probe_invalid_inputs() {
        assert!(!probe("", 3389, 100));
        assert!(!probe("127.0.0.1", 0, 100));
        assert!(!probe("127.0.0.1", 70000, 100));
    }
}
