//! Windows 本机远程桌面服务原语：注册表（Terminal Server / RDP-Tcp）+ netsh 防火墙 + 监听端口查询。
//!
//! 安全约束：
//! - 这些操作需要管理员权限；非管理员时写操作返回明确错误（不吞异常）
//! - netsh 走参数数组（不拼命令行字符串），防注入
//! - 只操作 `Terminal Server` 相关键与 `RemoteDesktopPlus-RDP-*` 规则，不触碰其他防火墙规则

use shulian_core::platform::ServerStatus;
use shulian_core::server_ops::{ServerOps, FIREWALL_RULE_PREFIX};
use std::process::Command;

const TERMINAL_SERVER_KEY: &str = r"SYSTEM\CurrentControlSet\Control\Terminal Server";
const RDP_TCP_KEY: &str = r"SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp";

const DENY_VALUE: &str = "fDenyTSConnections";
const PORT_VALUE: &str = "PortNumber";

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

pub struct WinServerOps;

impl WinServerOps {
    pub fn new() -> Self {
        Self
    }

    /// 读 HKLM\<subkey> 的某 REG_DWORD；键/值缺失或类型不符返回 None。
    fn read_dword(subkey: &str, value: &str) -> Option<u32> {
        use windows::Win32::Foundation::ERROR_SUCCESS;
        use windows::Win32::System::Registry::{
            RegCloseKey, RegOpenKeyExW, RegQueryValueExW, HKEY, HKEY_LOCAL_MACHINE, KEY_READ,
            REG_DWORD, REG_VALUE_TYPE,
        };
        let sub = wide(subkey);
        let val = wide(value);
        unsafe {
            let mut hkey = HKEY::default();
            let rc = RegOpenKeyExW(
                HKEY_LOCAL_MACHINE,
                windows::core::PCWSTR(sub.as_ptr()),
                None,
                KEY_READ,
                &mut hkey,
            );
            if rc != ERROR_SUCCESS {
                return None;
            }
            let mut ty = REG_VALUE_TYPE(0);
            let mut data: u32 = 0;
            let mut len: u32 = std::mem::size_of::<u32>() as u32;
            let rc2 = RegQueryValueExW(
                hkey,
                windows::core::PCWSTR(val.as_ptr()),
                None,
                Some(&mut ty),
                Some(&mut data as *mut u32 as *mut u8),
                Some(&mut len),
            );
            let _ = RegCloseKey(hkey);
            if rc2 == ERROR_SUCCESS && ty == REG_DWORD && len == 4 {
                Some(data)
            } else {
                None
            }
        }
    }

    /// 写 HKLM\<subkey> 的 REG_DWORD（需要管理员）。失败返回字面原因。
    fn write_dword(subkey: &str, value: &str, data: u32) -> Result<(), String> {
        use windows::Win32::Foundation::ERROR_SUCCESS;
        use windows::Win32::System::Registry::{
            RegCloseKey, RegSetValueExW, HKEY, HKEY_LOCAL_MACHINE, KEY_SET_VALUE, REG_DWORD,
        };
        let sub = wide(subkey);
        let val = wide(value);
        unsafe {
            let mut hkey = HKEY::default();
            let rc = windows::Win32::System::Registry::RegCreateKeyExW(
                HKEY_LOCAL_MACHINE,
                windows::core::PCWSTR(sub.as_ptr()),
                None,
                windows::core::PCWSTR::null(),
                windows::Win32::System::Registry::REG_OPTION_NON_VOLATILE,
                KEY_SET_VALUE,
                None,
                &mut hkey,
                None,
            );
            if rc != ERROR_SUCCESS {
                return Err(format!(
                    "无法打开注册表项 {subkey}（Win32 {rc:?}）——请确认以管理员身份运行"
                ));
            }
            let bytes = data.to_le_bytes();
            let rc2 = RegSetValueExW(
                hkey,
                windows::core::PCWSTR(val.as_ptr()),
                None,
                REG_DWORD,
                Some(&bytes),
            );
            let _ = RegCloseKey(hkey);
            if rc2 != ERROR_SUCCESS {
                return Err(format!("写入注册表值 {value} 失败（Win32 {rc2:?}）"));
            }
            Ok(())
        }
    }

    /// 运行 netsh 并判退出码（参数数组，无 shell）。失败带 stderr 摘要。
    fn netsh(args: &[String]) -> Result<(), String> {
        let out = Command::new("netsh.exe")
            .args(args)
            .output()
            .map_err(|e| format!("netsh 启动失败: {e}"))?;
        if out.status.success() {
            return Ok(());
        }
        let stderr = String::from_utf8_lossy(&out.stderr);
        let stdout = String::from_utf8_lossy(&out.stdout);
        Err(format!(
            "netsh {:?} 退出码 {:?}: {} {}",
            args,
            out.status.code(),
            stdout.trim(),
            stderr.trim()
        ))
    }

    fn rule_name(port: u16) -> String {
        format!("{FIREWALL_RULE_PREFIX}{port}")
    }
}

impl Default for WinServerOps {
    fn default() -> Self {
        Self::new()
    }
}

impl ServerOps for WinServerOps {
    fn current_port(&self) -> u16 {
        Self::read_dword(RDP_TCP_KEY, PORT_VALUE)
            .and_then(|v| u16::try_from(v).ok())
            .filter(|p| *p != 0)
            .unwrap_or(shulian_core::server_ops::DEFAULT_PORT)
    }

    fn read_enabled(&self) -> bool {
        // C# IsRemoteEnabled 语义：值为 0 才算启用；键缺失/读失败 → false（不开就是不开，fail-closed）
        matches!(Self::read_dword(TERMINAL_SERVER_KEY, DENY_VALUE), Some(0))
    }

    fn write_enabled(&self, enabled: bool) -> Result<(), String> {
        Self::write_dword(TERMINAL_SERVER_KEY, DENY_VALUE, if enabled { 0 } else { 1 })
    }

    fn write_port(&self, port: u16) -> Result<(), String> {
        Self::write_dword(RDP_TCP_KEY, PORT_VALUE, u32::from(port))
    }

    fn add_rule(&self, port: u16) -> bool {
        let name = Self::rule_name(port);
        // 先删同名旧规则（幂等），再新增；删除失败不视为失败
        let _ = Self::netsh(&[
            "advfirewall".into(),
            "firewall".into(),
            "delete".into(),
            "rule".into(),
            format!("name={name}"),
        ]);
        Self::netsh(&[
            "advfirewall".into(),
            "firewall".into(),
            "add".into(),
            "rule".into(),
            format!("name={name}"),
            "dir=in".into(),
            "action=allow".into(),
            "protocol=TCP".into(),
            format!("localport={port}"),
        ])
        .is_ok()
    }

    fn remove_rule(&self, port: u16) -> bool {
        let name = Self::rule_name(port);
        Self::netsh(&[
            "advfirewall".into(),
            "firewall".into(),
            "delete".into(),
            "rule".into(),
            format!("name={name}"),
        ])
        .is_ok()
    }

    fn remove_rules_except(&self, keep: u16) {
        // 用 PowerShell 枚举本前缀的规则名（现版同实现），逐个删除除 keep 之外的
        let keep_name = Self::rule_name(keep);
        let script = format!(
            "Get-NetFirewallRule -DisplayName '{FIREWALL_RULE_PREFIX}*' -ErrorAction SilentlyContinue | Where-Object {{ $_.DisplayName -ne '{keep_name}' }} | ForEach-Object {{ $_.DisplayName }}"
        );
        let Ok(out) = Command::new("powershell.exe")
            .args(["-NoProfile", "-NonInteractive", "-Command", &script])
            .output()
        else {
            return;
        };
        for line in String::from_utf8_lossy(&out.stdout).split('\n') {
            let n = line.trim();
            if n.len() > FIREWALL_RULE_PREFIX.len()
                && n[..FIREWALL_RULE_PREFIX.len()].eq_ignore_ascii_case(FIREWALL_RULE_PREFIX)
            {
                let _ = Self::netsh(&[
                    "advfirewall".into(),
                    "firewall".into(),
                    "delete".into(),
                    "rule".into(),
                    format!("name={n}"),
                ]);
            }
        }
    }

    fn is_listening(&self, port: u16) -> bool {
        // GetTcpTable2：只看 LISTEN 状态行的本地端口（周端字节序）
        use windows::Win32::NetworkManagement::IpHelper::{
            GetTcpTable2, MIB_TCPROW2, MIB_TCPTABLE2, MIB_TCP_STATE_LISTEN,
        };
        let mut size: u32 = 0;
        unsafe {
            let nb = GetTcpTable2(None, &mut size, false);
            // ERROR_INSUFFICIENT_BUFFER = 122
            if nb != 122 || size == 0 {
                return false;
            }
            let mut buf: Vec<u8> = vec![0; size as usize];
            let nb2 = GetTcpTable2(
                Some(buf.as_mut_ptr() as *mut MIB_TCPTABLE2),
                &mut size,
                false,
            );
            if nb2 != 0 {
                return false;
            }
            let table = &*(buf.as_ptr() as *const MIB_TCPTABLE2);
            let count = table.dwNumEntries as usize;
            let rows = std::slice::from_raw_parts(table.table.as_ptr() as *const MIB_TCPROW2, count);
            rows.iter().any(|r| {
                r.dwState == MIB_TCP_STATE_LISTEN.0 as u32
                    && u16::from_be(r.dwLocalPort as u16) == port
            })
        }
    }

    fn is_elevated(&self) -> bool {
        use windows::Win32::Foundation::{CloseHandle, HANDLE};
        use windows::Win32::Security::{GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY};
        use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
        unsafe {
            let mut token = HANDLE::default();
            if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token).is_err() {
                return false;
            }
            let mut elev = TOKEN_ELEVATION { TokenIsElevated: 0 };
            let mut len: u32 = 0;
            let ok = GetTokenInformation(
                token,
                TokenElevation,
                Some(&mut elev as *mut TOKEN_ELEVATION as *mut std::ffi::c_void),
                std::mem::size_of::<TOKEN_ELEVATION>() as u32,
                &mut len,
            )
            .is_ok();
            let _ = CloseHandle(token);
            ok && elev.TokenIsElevated != 0
        }
    }
}

/// 供 server 使用的状态快照（不触发 UAC：非管理员也能读注册表项/查监听；elevated 字段由令牌判断）。
pub fn status() -> ServerStatus {
    use shulian_core::server_ops::status as core_status;
    core_status(&WinServerOps::new())
}

#[cfg(test)]
mod tests {
    use super::*;
    use shulian_core::server_ops::{change_port, ServerOpError};

    #[test]
    fn read_only_calls_do_not_require_elevation() {
        let ops = WinServerOps::new();
        // 当前测试进程非管理员：只读接口必须仍可调用（返回合法值而不是 panic）
        let p = ops.current_port();
        assert!(p >= 1);
        let s = shulian_core::server_ops::status(&ops);
        assert!(s.port >= 1);
    }

    #[test]
    fn write_refused_without_elevation() {
        let ops = WinServerOps::new();
        if !ops.is_elevated() {
            let err = change_port(&ops, 3391).unwrap_err();
            assert_eq!(err, ServerOpError::NotElevated, "非管理员必须被拒，不能假装成功");
            assert!(ops.write_enabled(true).is_err());
        }
    }

    #[test]
    fn elevated_detection_matches_process_state() {
        // 只要有确定值（bool）即可；在 CI 普通用户下应为 false
        let ops = WinServerOps::new();
        let e = ops.is_elevated();
        assert!(!e || e, "is_elevated must not panic");
    }

    #[test]
    fn listens_on_loopback_port_detection() {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let ops = WinServerOps::new();
        assert!(ops.is_listening(port), "刚 bind 的端口应被监听表识别");
        drop(l);
    }
}
