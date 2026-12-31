//! 更新清单校验与签名验证（规格照抄现版 C# `UpdateChecker.cs`）。
//!
//! 与现版逐条对齐：
//! - 验签载荷 = `tool_id\nversion\nasset\nsha256\nsize\n`
//! - 签名 = Ed25519(Payload)，Base64 文本文件；公钥 32 字节 Base64 配置项
//! - 清单：schema==1、tool_id/repository/tag 匹配、asset == `{asset_prefix}-{version}-setup.exe`、
//!   0 < size ≤ 4GiB、version 严格 x.y.z 且大于当前
//! - SHA-256 必须是 64 位十六进制

use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};

pub const MAX_SIZE: u64 = 4 * 1024 * 1024 * 1024;

#[derive(Debug, Clone, Deserialize)]
pub struct ToolConfig {
    pub tool_id: String,
    pub tool_name: String,
    pub version: String,
    pub repository: String,
    pub asset_prefix: String,
    pub executable: String,
    #[serde(default)]
    pub arguments: Vec<String>,
    #[serde(default)]
    pub processes: Vec<String>,
    pub public_key: String,
    #[serde(default = "default_update_seconds")]
    pub update_seconds: u64,
    #[serde(default)]
    pub release_tag: Option<String>,
    #[serde(default = "default_true")]
    pub launch_on_start: bool,
    /// 包内预置的 GitHub 加速镜像前缀；缺省时由 net 层内置列表兜底，空数组显式禁用镜像。
    #[serde(default)]
    pub mirrors: Option<Vec<String>>,
}

fn default_update_seconds() -> u64 {
    1800
}
fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct UpdateManifest {
    pub schema: u32,
    pub tool_id: String,
    pub version: String,
    pub asset: String,
    pub sha256: String,
    pub size: u64,
    pub repository: String,
    pub tag: String,
}

impl UpdateManifest {
    /// 验签载荷（与 C# SigningPayload 逐字节一致）。
    pub fn signing_payload(&self) -> Vec<u8> {
        format!(
            "{}\n{}\n{}\n{}\n{}\n",
            self.tool_id, self.version, self.asset, self.sha256, self.size
        )
        .into_bytes()
    }
}

fn strict_version(v: &str) -> bool {
    let parts: Vec<&str> = v.split('.').collect();
    parts.len() == 3 && parts.iter().all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
}

fn parse_version(v: &str) -> Option<(u64, u64, u64)> {
    let parts: Vec<&str> = v.split('.').collect();
    if parts.len() != 3 || !parts.iter().all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit())) {
        return None;
    }
    Some((
        parts[0].parse().ok()?,
        parts[1].parse().ok()?,
        parts[2].parse().ok()?,
    ))
}

fn valid_token(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'.' || b == b'-')
}

/// 配置合法性校验（对应 C# ValidateConfig）。出错带字面原因。
pub fn validate_config(c: &ToolConfig) -> Result<(), String> {
    if !valid_token(&c.tool_id) {
        return Err("tool_id 不合法".into());
    }
    if c.tool_name.trim().is_empty() {
        return Err("tool_name 为空".into());
    }
    if c.executable.is_empty()
        || c.executable.contains("..")
        || c.executable.contains('/')
        || c.executable.contains('\\')
        || std::path::Path::new(&c.executable).is_absolute()
    {
        return Err("executable 必须是安装目录内的相对文件名".into());
    }
    let repo_parts: Vec<&str> = c.repository.split('/').collect();
    if repo_parts.len() != 2 || !repo_parts.iter().all(|p| !p.is_empty() && p != &"..") {
        return Err("repository 必须是 owner/repo".into());
    }
    if !strict_version(&c.version) {
        return Err("当前版本号必须是严格的 x.y.z".into());
    }
    if !valid_token(&c.asset_prefix) {
        return Err("asset_prefix 不合法".into());
    }
    if let Some(t) = &c.release_tag {
        if !t.is_empty() && !valid_token(t) {
            return Err("release_tag 不合法".into());
        }
    }
    let pk = base64::Engine::decode(&base64::engine::general_purpose::STANDARD, c.public_key.trim())
        .map_err(|_| "public_key 不是合法 Base64".to_string())?;
    if pk.len() != 32 {
        return Err("public_key 必须是 32 字节 Ed25519 公钥".into());
    }
    Ok(())
}

/// 验签：signature_b64 必须是 64 字节；载荷按清单字段重建。
pub fn verify_manifest(cfg: &ToolConfig, manifest: &UpdateManifest, signature_b64: &str) -> Result<(), String> {
    let pk_bytes = base64::Engine::decode(
        &base64::engine::general_purpose::STANDARD,
        cfg.public_key.trim(),
    )
    .map_err(|_| "public_key 不是合法 Base64".to_string())?;
    let pk_arr: [u8; 32] = pk_bytes
        .try_into()
        .map_err(|_| "public_key 长度错误".to_string())?;
    let vk = VerifyingKey::from_bytes(&pk_arr).map_err(|_| "public_key 不是合法 Ed25519 公钥".to_string())?;

    let sig_bytes = base64::Engine::decode(
        &base64::engine::general_purpose::STANDARD,
        signature_b64.trim(),
    )
    .map_err(|_| "签名不是合法 Base64".to_string())?;
    let sig_arr: [u8; 64] = sig_bytes
        .try_into()
        .map_err(|_| "签名长度错误（应为 64 字节）".to_string())?;
    let sig = Signature::from_bytes(&sig_arr);
    vk.verify(&manifest.signing_payload(), &sig)
        .map_err(|_| "更新清单签名无效，已阻止安装。".to_string())
}

/// 清单业务校验（签名通过之后）：字段模式、仓库/工具匹配、版本递增。
/// 返回 Ok(true) = 有新版本可升；Ok(false) = 远端版本不高于当前（跳过）；Err = 清单非法。
pub fn validate_manifest(cfg: &ToolConfig, m: &UpdateManifest) -> Result<bool, String> {
    let expected_tag = match &cfg.release_tag {
        Some(t) if !t.is_empty() => t.clone(),
        _ => format!("v{}", m.version),
    };
    if m.schema != 1
        || m.tool_id != cfg.tool_id
        || m.repository != cfg.repository
        || m.asset != format!("{}-{}-setup.exe", cfg.asset_prefix, m.version)
        || m.size == 0
        || m.size > MAX_SIZE
        || m.tag != expected_tag
        || !strict_version(&m.version)
    {
        return Err("更新清单与当前工具不匹配或字段非法。".into());
    }
    if m.sha256.len() != 64 || !m.sha256.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("更新包 SHA-256 格式错误。".into());
    }
    let latest = parse_version(&m.version).ok_or_else(|| "更新版本号必须是严格的 x.y.z".to_string())?;
    let current = parse_version(&cfg.version).ok_or_else(|| "当前版本号必须是严格的 x.y.z".to_string())?;
    Ok(latest > current)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};

    fn cfg_with(pk_b64: &str, version: &str) -> ToolConfig {
        ToolConfig {
            tool_id: "shulian".into(),
            tool_name: "Tolink".into(),
            version: version.into(),
            repository: "CodeCoreLab/tolink-dotnet".into(),
            asset_prefix: "shulian".into(),
            executable: "shulian-server.exe".into(),
            arguments: vec![],
            processes: vec![],
            public_key: pk_b64.into(),
            update_seconds: 1800,
            release_tag: None,
            launch_on_start: true,
            mirrors: None,
        }
    }

    fn keypair() -> (SigningKey, String) {
        // 固定种子：测试可复现（非生产密钥）
        let seed = [7u8; 32];
        let sk = SigningKey::from_bytes(&seed);
        let pk = base64::Engine::encode(&base64::engine::general_purpose::STANDARD, sk.verifying_key().as_bytes());
        (sk, pk)
    }

    fn manifest(version: &str) -> UpdateManifest {
        UpdateManifest {
            schema: 1,
            tool_id: "shulian".into(),
            version: version.into(),
            asset: format!("shulian-{version}-setup.exe"),
            sha256: "a".repeat(64),
            size: 12345,
            repository: "CodeCoreLab/tolink-dotnet".into(),
            tag: format!("v{version}"),
        }
    }

    fn sign(sk: &SigningKey, m: &UpdateManifest) -> String {
        let sig = sk.sign(&m.signing_payload());
        base64::Engine::encode(&base64::engine::general_purpose::STANDARD, sig.to_bytes())
    }

    #[test]
    fn config_validation() {
        let (_, pk) = keypair();
        assert!(validate_config(&cfg_with(&pk, "1.0.0")).is_ok());
        let mut bad = cfg_with(&pk, "1.0");
        assert!(validate_config(&bad).is_err());
        bad = cfg_with(&pk, "1.0.0");
        bad.executable = "../evil.exe".into();
        assert!(validate_config(&bad).is_err());
        bad = cfg_with(&pk, "1.0.0");
        bad.repository = "onlyone".into();
        assert!(validate_config(&bad).is_err());
    }

    #[test]
    fn good_signature_verifies_and_tamper_is_rejected() {
        let (sk, pk) = keypair();
        let cfg = cfg_with(&pk, "1.0.0");
        let m = manifest("1.0.1");
        let sig = sign(&sk, &m);
        assert!(verify_manifest(&cfg, &m, &sig).is_ok());

        // 篡改任一字段 → 验签失败
        let mut forged = m.clone();
        forged.sha256 = "b".repeat(64);
        let err = verify_manifest(&cfg, &forged, &sig).unwrap_err();
        assert!(err.contains("签名无效"));

        // 篡改版本
        let mut forged2 = m.clone();
        forged2.version = "9.9.9".into();
        assert!(verify_manifest(&cfg, &forged2, &sig).is_err());

        // 换公钥 → 拒
        let (sk2, _) = {
            let sk2 = SigningKey::from_bytes(&[9u8; 32]);
            let pk2 = base64::Engine::encode(&base64::engine::general_purpose::STANDARD, sk2.verifying_key().as_bytes());
            (sk2, pk2)
        };
        let cfg2 = cfg_with(
            &base64::Engine::encode(&base64::engine::general_purpose::STANDARD, sk2.verifying_key().as_bytes()),
            "1.0.0",
        );
        assert!(verify_manifest(&cfg2, &m, &sig).is_err());
    }

    #[test]
    fn manifest_validation_rules() {
        let (_, pk) = keypair();
        let cfg = cfg_with(&pk, "1.0.0");
        assert!(validate_manifest(&cfg, &manifest("1.0.1")).unwrap());
        assert!(!validate_manifest(&cfg, &manifest("1.0.0")).unwrap());
        // 版本回退 → 不升（Ok(false)）
        let mut older = manifest("0.9.9");
        older.tag = "v0.9.9".into();
        assert!(!validate_manifest(&cfg, &older).unwrap());
        // schema / tool_id / tag / asset 不匹配 → 拒
        let mut bad = manifest("1.0.1");
        bad.schema = 2;
        assert!(validate_manifest(&cfg, &bad).is_err());
        let mut bad = manifest("1.0.1");
        bad.tool_id = "other".into();
        assert!(validate_manifest(&cfg, &bad).is_err());
        let mut bad = manifest("1.0.1");
        bad.tag = "v9".into();
        assert!(validate_manifest(&cfg, &bad).is_err());
        let mut bad = manifest("1.0.1");
        bad.asset = "other-1.0.1-setup.exe".into();
        assert!(validate_manifest(&cfg, &bad).is_err());
        let mut bad = manifest("1.0.1");
        bad.sha256 = "zz".repeat(32);
        assert!(validate_manifest(&cfg, &bad).is_err());
    }

    #[test]
    fn release_tag_channel_must_match() {
        let (sk, pk) = keypair();
        let mut cfg = cfg_with(&pk, "1.0.0");
        cfg.release_tag = Some("beta".into());
        let mut m = manifest("1.0.1");
        m.tag = "beta".into();
        let sig = sign(&sk, &m);
        assert!(verify_manifest(&cfg, &m, &sig).is_ok());
        assert!(validate_manifest(&cfg, &m).unwrap());
    }

    #[test]
    fn signing_payload_matches_csharp_format() {
        let m = manifest("2.3.4");
        let p = String::from_utf8(m.signing_payload()).unwrap();
        assert_eq!(p, format!("shulian\n2.3.4\nshulian-2.3.4-setup.exe\n{}\n12345\n", "a".repeat(64)));
    }
}
