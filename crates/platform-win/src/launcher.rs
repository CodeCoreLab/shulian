//! Windows RDP 后端：写 .rdp（UTF-16LE）→ CredWriteW 落凭据 → 拉起 mstsc → 延迟清理。
//!
//! 安全红线（与现版一致）：
//! - mstsc 命令行只有 .rdp 文件路径，**不含密码**
//! - 凭据写 `TERMSRV/<host>`，5 秒后（mstsc 已读完）删除；同主机并发连接用引用计数保护

use std::collections::HashMap;
use std::sync::Mutex;

use shulian_core::platform::{LaunchError, LaunchResult, RdpLauncher};
use shulian_core::rdp::{build_rdp_content, RdpOptions};

use crate::cred;

/// 延迟清理等待（mstsc 读 .rdp 与凭据是异步的）。
const CLEANUP_DELAY_MS: u64 = 5000;

/// 进程级活跃连接计数：host → 引用数（延迟清理线程需要访问）。
static ACTIVE: Mutex<Option<HashMap<String, u32>>> = Mutex::new(None);

fn acquire(host: &str) -> u32 {
    let mut guard = ACTIVE.lock().unwrap();
    let map = guard.get_or_insert_with(HashMap::new);
    let e = map.entry(host.to_string()).or_insert(0);
    *e += 1;
    *e
}

/// 释放一次引用；返回 true 表示该主机已无活跃连接（可安全删凭据）。
fn release(host: &str) -> bool {
    let mut guard = ACTIVE.lock().unwrap();
    let Some(map) = guard.as_mut() else { return true };
    match map.get_mut(host) {
        Some(n) if *n > 1 => {
            *n -= 1;
            false
        }
        Some(_) => {
            map.remove(host);
            true
        }
        None => true,
    }
}

pub struct WinRdpLauncher;

impl Default for WinRdpLauncher {
    fn default() -> Self {
        Self
    }
}

impl WinRdpLauncher {
    pub fn new() -> Self {
        Self
    }

    fn temp_dir() -> std::path::PathBuf {
        std::env::temp_dir().join("RemoteDesktopPlus")
    }

    /// 生成唯一 .rdp 文件名：`host_port_pid_seq_rand.rdp`（现版同规则，防并发覆盖）。
    fn write_rdp_file(opt: &RdpOptions) -> std::io::Result<std::path::PathBuf> {
        use std::sync::atomic::{AtomicU32, Ordering};
        static SEQ: AtomicU32 = AtomicU32::new(0);
        let dir = Self::temp_dir();
        std::fs::create_dir_all(&dir)?;
        let safe_host: String = opt
            .host
            .chars()
            .map(|c| {
                if matches!(c, '\\' | '/' | ':' | '*' | '?' | '"' | '<' | '>' | '|') {
                    '_'
                } else {
                    c
                }
            })
            .collect();
        let seq = SEQ.fetch_add(1, Ordering::Relaxed) + 1;
        let pid = std::process::id();
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.subsec_nanos())
            .unwrap_or(0);
        let name = format!("{safe_host}_{}_{pid}_{seq}_{nanos:08x}.rdp", opt.port);
        let path = dir.join(name);
        // mstsc 要求 UTF-16LE（带 BOM）。现版 File.WriteAllText(..., Encoding.Unicode) 同格式。
        let content = build_rdp_content(opt);
        let mut bytes: Vec<u8> = vec![0xFF, 0xFE];
        for u in content.encode_utf16() {
            bytes.extend_from_slice(&u.to_le_bytes());
        }
        std::fs::write(&path, bytes)?;
        Ok(path)
    }

    /// 供测试直接断言 .rdp 落盘内容（无需真的拉起 mstsc）。
    pub fn write_rdp_for_test(opt: &RdpOptions) -> std::io::Result<std::path::PathBuf> {
        Self::write_rdp_file(opt)
    }
}

impl RdpLauncher for WinRdpLauncher {
    fn launch(&self, opt: &RdpOptions) -> LaunchResult<()> {
        let target = cred::build_target(&opt.host);
        // 只在有非空密码时写凭据：写空 Blob 会让 mstsc 拿着空密码去认证而报错，而不是弹出密码框；
        // 同理，空密码连接结束时也不能删掉用户自己在 Windows 凭据管理器里存好的 TERMSRV 凭据。
        let wrote_cred = !opt.secret.is_empty() && !opt.user_name.is_empty();
        if wrote_cred && !cred::write_generic(&target, &opt.user_name, &opt.secret) {
            // 与现版一致：失败不静默，但不阻断（mstsc 会退化为弹窗要密码）
            eprintln!("RDP 凭据写入失败，mstsc 将改为交互式询问密码: {target}");
        }
        if wrote_cred {
            acquire(&opt.host);
        }

        let rdp_path = match Self::write_rdp_file(opt) {
            Ok(p) => p,
            Err(e) => {
                if wrote_cred && release(&opt.host) {
                    cred::delete_generic(&target);
                }
                return Err(LaunchError(format!("写入 .rdp 失败: {e}")));
            }
        };

        let child = std::process::Command::new("mstsc.exe")
            .arg(&rdp_path)
            .spawn()
            .map_err(|e| {
                if wrote_cred && release(&opt.host) {
                    cred::delete_generic(&target);
                }
                let _ = std::fs::remove_file(&rdp_path);
                LaunchError(format!("启动 mstsc 失败: {e}"))
            })?;
        drop(child); // mstsc 是独立 GUI 进程，关闭会话由用户控制

        // 延迟清理：删临时 .rdp + 仅清理本次写入了非空密码的主机凭据（同主机并发引用计数保护）
        let host = opt.host.clone();
        std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(CLEANUP_DELAY_MS));
            let _ = std::fs::remove_file(&rdp_path);
            if wrote_cred {
                if release(&host) {
                    cred::delete_generic(&cred::build_target(&host));
                } else {
                    eprintln!("RDP 凭据仍被同主机其他活跃连接引用，本轮不清理: {host}");
                }
            }
        });
        Ok(())
    }
}
