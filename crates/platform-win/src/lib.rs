//! platform-win：Windows 平台实现（DPAPI 凭据保护 / CredWriteW / mstsc 拉起 / RDP 注册表）。
//!
//! 兼容性红线（与现版逐字节一致）：
//! - DPAPI 熵 `RemoteDesktopPlus.Salt.v1`，作用域 CurrentUser → 密文前缀 `D1$`
//! - 凭据 target `TERMSRV/<host>`，类型 GENERIC，Blob 为 UTF-16LE
//! - 密码绝不进进程命令行（mstsc 只接收 .rdp 路径）

#![cfg(windows)]

pub mod helper_client;
pub mod launcher;
pub mod server_admin;

use shulian_core::crypto::{CryptoError, LocalProtector, Result as CryptoResult, PREFIX_DPAPI};

const DPAPI_ENTROPY: &[u8] = b"RemoteDesktopPlus.Salt.v1";

/// DPAPI 实现：CryptProtectData / CryptUnprotectData(CurrentUser)。
pub struct DpapiProtector;

impl LocalProtector for DpapiProtector {
    fn protect(&self, plain: &str) -> CryptoResult<String> {
        use base64::Engine;
        use windows::core::PCWSTR;
        use windows::Win32::Foundation::{LocalFree, HLOCAL};
        use windows::Win32::Security::Cryptography::{
            CryptProtectData, CRYPT_INTEGER_BLOB,
        };

        let data = plain.as_bytes();
        let in_blob = CRYPT_INTEGER_BLOB {
            cbData: data.len() as u32,
            pbData: data.as_ptr() as *mut u8,
        };
        let ent_blob = CRYPT_INTEGER_BLOB {
            cbData: DPAPI_ENTROPY.len() as u32,
            pbData: DPAPI_ENTROPY.as_ptr() as *mut u8,
        };
        let mut out = CRYPT_INTEGER_BLOB::default();
        unsafe {
            CryptProtectData(&in_blob, PCWSTR::null(), Some(&ent_blob), None, None, 0, &mut out)
                .map_err(|e| CryptoError::Platform(format!("CryptProtectData: {e}")))?;
        }
        let bytes = unsafe { std::slice::from_raw_parts(out.pbData, out.cbData as usize) }.to_vec();
        unsafe {
            LocalFree(Some(HLOCAL(out.pbData as *mut _)));
        }
        Ok(base64::engine::general_purpose::STANDARD.encode(bytes))
    }

    fn unprotect(&self, cipher_b64: &str) -> CryptoResult<String> {
        use base64::Engine;
        use windows::Win32::Foundation::{LocalFree, HLOCAL};
        use windows::Win32::Security::Cryptography::{
            CryptUnprotectData, CRYPT_INTEGER_BLOB,
        };

        let raw = base64::engine::general_purpose::STANDARD
            .decode(cipher_b64.trim())
            .map_err(|e| CryptoError::BadFormat(e.to_string()))?;
        let in_blob = CRYPT_INTEGER_BLOB {
            cbData: raw.len() as u32,
            pbData: raw.as_ptr() as *mut u8,
        };
        let ent_blob = CRYPT_INTEGER_BLOB {
            cbData: DPAPI_ENTROPY.len() as u32,
            pbData: DPAPI_ENTROPY.as_ptr() as *mut u8,
        };
        let mut out = CRYPT_INTEGER_BLOB::default();
        unsafe {
            CryptUnprotectData(&in_blob, None, Some(&ent_blob), None, None, 0, &mut out)
                .map_err(|_| CryptoError::Decrypt)?;
        }
        let bytes = unsafe { std::slice::from_raw_parts(out.pbData, out.cbData as usize) }.to_vec();
        unsafe {
            LocalFree(Some(HLOCAL(out.pbData as *mut _)));
        }
        String::from_utf8(bytes).map_err(|e| CryptoError::BadFormat(e.to_string()))
    }

    fn prefix(&self) -> &'static str {
        PREFIX_DPAPI
    }
}

/// Windows 凭据管理器（advapi32 CredWriteW / CredDeleteW）。
/// 现版只用这两个函数，删除失败一律吞掉（对齐 C# CredentialStore）。
pub mod cred {
    use windows::core::PCWSTR;
    use windows::Win32::Security::Credentials::{
        CredDeleteW, CredWriteW, CREDENTIALW, CRED_TYPE_GENERIC, CRED_PERSIST_LOCAL_MACHINE,
    };

    fn to_wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    /// 写入通用凭据。失败返回 false（不抛异常）。
    pub fn write_generic(target: &str, user_name: &str, secret: &str) -> bool {
        if target.is_empty() {
            return false;
        }
        let target_w = to_wide(target);
        let user_w = to_wide(user_name);
        // CredentialBlob 是 UTF-16LE 字节（对齐 C# Encoding.Unicode.GetBytes）
        let blob: Vec<u8> = secret.encode_utf16().flat_map(|u| u.to_le_bytes()).collect();
        let cred = CREDENTIALW {
            Flags: windows::Win32::Security::Credentials::CRED_FLAGS(0),
            Type: CRED_TYPE_GENERIC,
            TargetName: windows::core::PWSTR(target_w.as_ptr() as *mut u16),
            Comment: windows::core::PWSTR::null(),
            LastWritten: windows::Win32::Foundation::FILETIME::default(),
            CredentialBlobSize: blob.len() as u32,
            CredentialBlob: blob.as_ptr() as *mut u8,
            Persist: CRED_PERSIST_LOCAL_MACHINE,
            AttributeCount: 0,
            Attributes: std::ptr::null_mut(),
            TargetAlias: windows::core::PWSTR::null(),
            UserName: windows::core::PWSTR(user_w.as_ptr() as *mut u16),
        };
        unsafe { CredWriteW(&cred, 0).is_ok() }
    }

    pub fn delete_generic(target: &str) -> bool {
        if target.is_empty() {
            return false;
        }
        let target_w = to_wide(target);
        unsafe { CredDeleteW(PCWSTR(target_w.as_ptr()), CRED_TYPE_GENERIC, None).is_ok() }
    }

    /// mstsc 只认这个前缀。
    pub fn build_target(host: &str) -> String {
        format!("TERMSRV/{host}")
    }
}

/// 供上层使用的 Windows 保护器工厂。
pub fn protector() -> Box<dyn LocalProtector + Send + Sync> {
    Box::new(DpapiProtector)
}

/// 「修复凭证」：删除 TERMSRV/<host> 的系统凭据，下次连接重新写入。
pub fn clear_credential(host: &str) -> bool {
    cred::delete_generic(&cred::build_target(host))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dpapi_roundtrip() {
        let p = DpapiProtector;
        let c = p.protect("pw-测试-123").unwrap();
        assert!(!c.contains("pw-测试-123"));
        assert_eq!(p.unprotect(&c).unwrap(), "pw-测试-123");
    }

    #[test]
    fn dpapi_rejects_garbage() {
        let p = DpapiProtector;
        assert!(p.unprotect("bm90LWRwYXBp").is_err());
    }

    #[test]
    fn prefix_is_d1() {
        assert_eq!(DpapiProtector.prefix(), "D1$");
    }

    #[test]
    fn cred_target_format() {
        assert_eq!(cred::build_target("10.0.0.5"), "TERMSRV/10.0.0.5");
    }
}

#[cfg(test)]
mod launcher_tests {
    use super::launcher::WinRdpLauncher;
    use shulian_core::rdp::RdpOptions;

    fn opts() -> RdpOptions {
        RdpOptions {
            host: "10.9.9.9".into(),
            port: 3389,
            user_name: "Administrator".into(),
            secret: "TOPSECRET".into(),
            width: Some(1280),
            height: Some(720),
            redirect_local_drive: false,
            local_drive_letter: String::new(),
            force_console: false,
            verify_server_cert: false,
            redirect_clipboard: true,
            advanced: shulian_core::rdp::AdvancedOptions::default(),
        }
    }

    #[test]
    fn rdp_file_written_as_utf16le_without_secret() {
        let path = WinRdpLauncher::write_rdp_for_test(&opts()).unwrap();
        assert!(path.exists());
        let bytes = std::fs::read(&path).unwrap();
        assert_eq!(&bytes[..2], &[0xFF, 0xFE]);
        let text: String = String::from_utf16_lossy(
            &bytes[2..]
                .chunks(2)
                .map(|c| u16::from_le_bytes([c[0], c[1]]))
                .collect::<Vec<u16>>(),
        );
        assert!(text.contains("full address:s:10.9.9.9:3389"));
        assert!(text.contains("desktopwidth:i:1280"));
        assert!(!text.contains("TOPSECRET"));
        let name = path.file_name().unwrap().to_string_lossy().to_string();
        assert!(name.starts_with("10.9.9.9_3389_"));
        assert!(name.ends_with(".rdp"));
        std::fs::remove_file(&path).unwrap();
    }
}
