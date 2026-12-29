//! 凭据加密（对应 C# S08 CryptoService）。
//!
//! 密文前缀语义（与现版逐字节兼容）：
//! - `D1$`：DPAPI（CurrentUser）—— 仅 Windows，密文 `base64(DPAPI(plain, entropy))`
//! - `M1$`：主密码派生密钥 —— `base64(nonce12 || tag16 || cipher)`
//! - `L1$`：本机派生机密（machine-id）—— Linux 端前缀，打包格式同 M1$
//!
//! 无前缀的旧值按 DPAPI 处理（对齐 C# TryDecrypt 的 else 分支）。

use aes_gcm::aead::{Aead, KeyInit, OsRng};
use aes_gcm::{AeadCore, Aes256Gcm, Key, Nonce};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use pbkdf2::pbkdf2_hmac;
use sha2::{Digest, Sha256};

pub const PREFIX_DPAPI: &str = "D1$";
pub const PREFIX_MASTER: &str = "M1$";
pub const PREFIX_LOCAL: &str = "L1$";

pub const PBKDF2_ITER: u32 = 200_000;
pub const KEY_BYTES: usize = 32;
pub const SALT_BYTES: usize = 16;
pub const NONCE_BYTES: usize = 12;
pub const TAG_BYTES: usize = 16;

/// DPAPI 熵，与现版一致（改一个字节旧密文全解不开）。
pub const DPAPI_ENTROPY: &[u8] = b"RemoteDesktopPlus.Salt.v1";

#[derive(Debug)]
pub enum CryptoError {
    BadFormat(String),
    Decrypt,
    Locked,
    Platform(String),
}

impl std::fmt::Display for CryptoError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            CryptoError::BadFormat(m) => write!(f, "密文格式错误: {m}"),
            CryptoError::Decrypt => write!(f, "解密失败"),
            CryptoError::Locked => write!(f, "主密码未解锁"),
            CryptoError::Platform(m) => write!(f, "平台加密不可用: {m}"),
        }
    }
}

impl std::error::Error for CryptoError {}

pub type Result<T> = std::result::Result<T, CryptoError>;

/// PBKDF2-HMAC-SHA256 派生 32 字节密钥。
pub fn derive_key(secret: &str, salt: &[u8]) -> [u8; KEY_BYTES] {
    let mut out = [0u8; KEY_BYTES];
    pbkdf2_hmac::<Sha256>(secret.as_bytes(), salt, PBKDF2_ITER, &mut out);
    out
}

/// 打包格式：`base64(nonce || tag || cipher)`。与 C# AesGcmEncrypt 一致。
pub fn aes_gcm_encrypt(plain: &str, key: &[u8; KEY_BYTES]) -> Result<String> {
    let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(key));
    let nonce = Aes256Gcm::generate_nonce(&mut OsRng);
    let ct = cipher
        .encrypt(&nonce, plain.as_bytes())
        .map_err(|_| CryptoError::Decrypt)?;
    let (body, tag) = ct.split_at(ct.len() - TAG_BYTES);
    let mut packed = Vec::with_capacity(NONCE_BYTES + TAG_BYTES + body.len());
    packed.extend_from_slice(&nonce);
    packed.extend_from_slice(tag);
    packed.extend_from_slice(body);
    Ok(B64.encode(packed))
}

pub fn aes_gcm_decrypt(cipher_b64: &str, key: &[u8; KEY_BYTES]) -> Result<String> {
    let packed = B64
        .decode(cipher_b64.trim())
        .map_err(|e| CryptoError::BadFormat(e.to_string()))?;
    if packed.len() < NONCE_BYTES + TAG_BYTES {
        return Err(CryptoError::BadFormat("密文长度不足".into()));
    }
    let nonce = Nonce::from_slice(&packed[..NONCE_BYTES]);
    let tag = &packed[NONCE_BYTES..NONCE_BYTES + TAG_BYTES];
    let body = &packed[NONCE_BYTES + TAG_BYTES..];
    let mut combined = Vec::with_capacity(body.len() + TAG_BYTES);
    combined.extend_from_slice(body);
    combined.extend_from_slice(tag);
    let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(key));
    let plain = cipher
        .decrypt(nonce, combined.as_ref())
        .map_err(|_| CryptoError::Decrypt)?;
    String::from_utf8(plain).map_err(|e| CryptoError::BadFormat(e.to_string()))
}

/// 本机密钥：`SHA256(machine_id || "remote-desktop-plus/v1")`，与机器绑定。
/// 域串与 B′ 分支（Linux 信创版）逐字节一致：老 L1$ 密文可直接解。
pub fn local_key(machine_id: &str) -> [u8; KEY_BYTES] {
    let mut h = Sha256::new();
    h.update(machine_id.as_bytes());
    h.update(b"remote-desktop-plus/v1");
    h.finalize().into()
}

/// 启动密码散列（与 C# HashLaunchPassword 同算法）。
pub fn hash_launch_secret(secret: &str, salt: &[u8]) -> String {
    B64.encode(derive_key(secret, salt))
}

/// 定时安全比较（对齐 CryptographicOperations.FixedTimeEquals）。
pub fn verify_launch_secret(secret: &str, hash_b64: &str, salt_b64: &str) -> bool {
    let (Ok(salt), Ok(hash)) = (B64.decode(salt_b64.trim()), B64.decode(hash_b64.trim())) else {
        return false;
    };
    let actual = derive_key(secret, &salt);
    constant_time_eq(&actual, &hash)
}

pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

pub fn b64_encode(bytes: &[u8]) -> String {
    B64.encode(bytes)
}

pub fn b64_decode(text: &str) -> Result<Vec<u8>> {
    B64.decode(text.trim())
        .map_err(|e| CryptoError::BadFormat(e.to_string()))
}

/// 16 字节随机盐（OsRng）。
pub fn random_bytes_16() -> [u8; 16] {
    use aes_gcm::aead::rand_core::RngCore;
    let mut out = [0u8; 16];
    OsRng.fill_bytes(&mut out);
    out
}

/// 12 字节随机数（nonce 用）。
pub fn random_bytes_12() -> [u8; 12] {
    use aes_gcm::aead::rand_core::RngCore;
    let mut out = [0u8; 12];
    OsRng.fill_bytes(&mut out);
    out
}

/// 平台无关的「本机加密」实现（Linux 走 machine-id，测试用内存密钥）。
/// 打包格式与 M1$ 相同：`base64(nonce || tag || cipher)`，便于共用解密逻辑。
pub struct AesLocalProtector {
    key: [u8; KEY_BYTES],
    prefix: &'static str,
}

impl AesLocalProtector {
    pub fn new(machine_id: &str, prefix: &'static str) -> Self {
        Self {
            key: local_key(machine_id),
            prefix,
        }
    }
}

impl LocalProtector for AesLocalProtector {
    fn protect(&self, plain: &str) -> Result<String> {
        aes_gcm_encrypt(plain, &self.key)
    }
    fn unprotect(&self, cipher_b64: &str) -> Result<String> {
        aes_gcm_decrypt(cipher_b64, &self.key)
    }
    fn prefix(&self) -> &'static str {
        self.prefix
    }
}

/// 平台相关的“本机加密”通道。Windows 走 DPAPI（D1$），Linux 走 machine-id（L1$）。
pub trait LocalProtector {
    fn protect(&self, plain: &str) -> Result<String>;
    fn unprotect(&self, cipher_b64: &str) -> Result<String>;
    /// 该实现产出的密文前缀（D1$ / L1$）。
    fn prefix(&self) -> &'static str;
}

/// 密文形态解析结果。
pub enum CipherShape {
    Dpapi(String),
    Master(String),
    Local(String),
}

pub fn split_cipher(cipher: &str) -> CipherShape {
    if let Some(rest) = cipher.strip_prefix(PREFIX_MASTER) {
        CipherShape::Master(rest.to_string())
    } else if let Some(rest) = cipher.strip_prefix(PREFIX_LOCAL) {
        CipherShape::Local(rest.to_string())
    } else if let Some(rest) = cipher.strip_prefix(PREFIX_DPAPI) {
        CipherShape::Dpapi(rest.to_string())
    } else {
        CipherShape::Dpapi(cipher.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aes_gcm_roundtrip() {
        let key = derive_key("master-pw", b"0123456789abcdef");
        let c = aes_gcm_encrypt("hello-密码", &key).unwrap();
        assert_eq!(aes_gcm_decrypt(&c, &key).unwrap(), "hello-密码");
    }

    #[test]
    fn aes_gcm_rejects_tampered() {
        let key = derive_key("master-pw", b"0123456789abcdef");
        let c = aes_gcm_encrypt("x", &key).unwrap();
        let mut raw = B64.decode(&c).unwrap();
        raw[20] ^= 0xff;
        assert!(aes_gcm_decrypt(&B64.encode(&raw), &key).is_err());
    }

    #[test]
    fn packed_layout_is_nonce_tag_cipher() {
        let key = derive_key("k", b"0123456789abcdef");
        let c = aes_gcm_encrypt("abc", &key).unwrap();
        let raw = B64.decode(&c).unwrap();
        assert_eq!(raw.len(), 12 + 16 + 3);
    }

    #[test]
    fn launch_secret_verify() {
        let salt = b"0123456789abcdef";
        let h = hash_launch_secret("pw123", salt);
        assert!(verify_launch_secret("pw123", &h, &B64.encode(salt)));
        assert!(!verify_launch_secret("pw124", &h, &B64.encode(salt)));
    }

    #[test]
    fn cipher_prefix_shapes() {
        assert!(matches!(split_cipher("M1$abc"), CipherShape::Master(s) if s == "abc"));
        assert!(matches!(split_cipher("D1$abc"), CipherShape::Dpapi(s) if s == "abc"));
        assert!(matches!(split_cipher("L1$abc"), CipherShape::Local(s) if s == "abc"));
        assert!(matches!(split_cipher("legacy"), CipherShape::Dpapi(s) if s == "legacy"));
    }
}
