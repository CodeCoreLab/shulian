//! 更新器 HTTP 层：拉清单 + 验签、流式下载 + 边下边算 SHA-256。
//!
//! 对齐现版 C# UpdateChecker：
//! - 仅 HTTPS（允许 http://127.0.0.1 / localhost 回环，供本地夹具测试）
//! - 默认 base = https://github.com，可用 `STARCODEDEV_UPDATE_BASE_URL` /
//!   `STARCODEDEV_UPDATE_DOWNLOAD_BASE_URL` 覆盖（发布链与测试在用）
//! - 清单元数据 30s 超时、≤1MiB；签名文件 ≤4KiB
//! - 重定向最多 6 次；ureq 自带跟随（默认 10），我们显式设 max_redirects(6) + 每次跳转仍是 https 校验
//!   （ureq 的每个 hop 都走同一 agent 的 TLS，因此 https 约束自动成立；http 回环仅用于测试）
//! - 下载边读边算 SHA-256，超清单 size 立即中止；长度/哈希不符 → 删目标文件

use std::fs::File;
use std::io::{Read, Write};
use std::path::Path;
use std::time::Duration;

use sha2::{Digest, Sha256};
use ureq::tls::{RootCerts, TlsConfig, TlsProvider};

use crate::manifest::{validate_manifest, verify_manifest, ToolConfig, UpdateManifest};

#[derive(Debug)]
pub struct UpdaterError(pub String);

impl std::fmt::Display for UpdaterError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}
impl std::error::Error for UpdaterError {}

pub type UpResult<T> = Result<T, UpdaterError>;

fn e<T>(msg: impl Into<String>) -> UpResult<T> {
    Err(UpdaterError(msg.into()))
}

/// 校验 URL 协议：https 一律允许；http 只允许回环（127.0.0.1 / localhost / [::1]）。
pub fn validate_url(url: &str) -> UpResult<()> {
    let lower = url.to_ascii_lowercase();
    if lower.starts_with("https://") {
        return Ok(());
    }
    if let Some(rest) = lower.strip_prefix("http://") {
        let host = rest.split('/').next().unwrap_or("");
        let host_no_port = host.split(':').next().unwrap_or("");
        if host_no_port == "127.0.0.1" || host_no_port == "localhost" || host_no_port == "[::1]" {
            return Ok(());
        }
    }
    e(format!("更新地址必须是 HTTPS（仅回环允许 HTTP）: {url}"))
}

fn base_url(env_key: &str) -> String {
    std::env::var(env_key)
        .ok()
        .filter(|v| !v.trim().is_empty())
        .unwrap_or_else(|| "https://github.com".to_string())
        .trim_end_matches('/')
        .to_string()
}

/// 构造 ureq Agent：rustls + ring provider（免 cmake），重定向 6 次。
fn agent(timeout: Duration) -> ureq::Agent {
    // 安装进程级默认 provider；失败（已装过）不影响
    #[allow(deprecated)]
    let _ = rustls::crypto::ring::default_provider().install_default();
    let tls = TlsConfig::builder()
        .provider(TlsProvider::Rustls)
        .root_certs(RootCerts::WebPki)
        .build();
    ureq::Agent::config_builder()
        .timeout_global(Some(timeout))
        .max_redirects(6)
        .tls_config(tls)
        .build()
        .into()
}

fn get_limited(agent: &ureq::Agent, url: &str, max_bytes: u64) -> UpResult<Vec<u8>> {
    validate_url(url)?;
    let mut resp = match agent.get(url).call() {
        Ok(r) => r,
        Err(ureq::Error::StatusCode(code)) => {
            return e(format!("下载 {url} 失败：HTTP {code}"));
        }
        Err(err) => return e(format!("下载 {url} 失败：{err}")),
    };
    if resp.status().as_u16() != 200 {
        return e(format!("下载 {url} 返回非 200：{}", resp.status().as_u16()));
    }
    if let Some(len) = resp.body().content_length() {
        if len > max_bytes {
            return e("下载超过允许大小。");
        }
    }
    let mut buf = Vec::new();
    let mut reader = resp.body_mut().as_reader();
    let mut chunk = [0u8; 16 * 1024];
    loop {
        let n = reader
            .read(&mut chunk)
            .map_err(|err| UpdaterError(format!("读取响应体失败: {err}")))?;
        if n == 0 {
            break;
        }
        if (buf.len() as u64) + (n as u64) > max_bytes {
            return e("下载超过允许大小。");
        }
        buf.extend_from_slice(&chunk[..n]);
    }
    Ok(buf)
}

/// 拉最新清单并验签+校验；无更新返回 Ok(None)；有更新返回 Ok(Some(manifest))。
pub fn latest(cfg: &ToolConfig) -> UpResult<Option<UpdateManifest>> {
    let base = base_url("STARCODEDEV_UPDATE_BASE_URL");
    let channel = match cfg.release_tag.as_deref() {
        Some(t) if !t.trim().is_empty() => format!("tags/{}", urlencode(t)),
        _ => "latest".to_string(),
    };
    let prefix = if channel == "latest" {
        format!("{base}/{}/releases/latest/download/", cfg.repository)
    } else {
        format!(
            "{base}/{}/releases/download/{}/",
            cfg.repository,
            urlencode(cfg.release_tag.as_deref().unwrap_or(""))
        )
    };
    let agent = agent(Duration::from_secs(30));
    let m_bytes = get_limited(&agent, &format!("{prefix}update.json"), 1024 * 1024)?;
    let manifest: UpdateManifest = serde_json::from_slice(&m_bytes)
        .map_err(|err| UpdaterError(format!("更新清单解析失败: {err}")))?;
    let sig_bytes = get_limited(&agent, &format!("{prefix}update.json.sig"), 4096)?;
    let sig_text = String::from_utf8(sig_bytes)
        .map_err(|_| UpdaterError("签名文件不是 UTF-8 文本".into()))?;
    verify_manifest(cfg, &manifest, &sig_text).map_err(UpdaterError)?;
    if !validate_manifest(cfg, &manifest).map_err(UpdaterError)? {
        return Ok(None);
    }
    Ok(Some(manifest))
}

/// 流式下载 + 校验（长度与 SHA-256 双对齐）；失败删除半成品。
pub fn download(_cfg: &ToolConfig, manifest: &UpdateManifest, target: &Path, timeout: Duration) -> UpResult<()> {
    let download_base = base_url("STARCODEDEV_UPDATE_DOWNLOAD_BASE_URL");
    let url = format!(
        "{download_base}/{}/releases/download/{}/{}",
        manifest.repository,
        urlencode(&manifest.tag),
        urlencode(&manifest.asset)
    );
    validate_url(&url)?;
    let agent = agent(timeout);
    let result = (|| -> UpResult<()> {
        let mut resp = match agent.get(&url).call() {
            Ok(r) => r,
            Err(ureq::Error::StatusCode(code)) => return e(format!("下载更新包失败：HTTP {code}")),
            Err(err) => return e(format!("下载更新包失败：{err}")),
        };
        if resp.status().as_u16() != 200 {
            return e(format!("下载更新包返回非 200：{}", resp.status().as_u16()));
        }
        if let Some(len) = resp.body().content_length() {
            if len > manifest.size {
                return e("更新包大小超过清单，已阻止安装。");
            }
        }
        let mut file = File::create(target).map_err(|err| UpdaterError(format!("创建目标文件失败: {err}")))?;
        let mut hasher = Sha256::new();
        let mut reader = resp.body_mut().as_reader();
        let mut buf = [0u8; 64 * 1024];
        let mut total: u64 = 0;
        loop {
            let n = reader
                .read(&mut buf)
                .map_err(|err| UpdaterError(format!("读取更新包流失败: {err}")))?;
            if n == 0 {
                break;
            }
            total += n as u64;
            if total > manifest.size {
                return e("更新包大小超过清单，已阻止安装。");
            }
            hasher.update(&buf[..n]);
            file.write_all(&buf[..n])
                .map_err(|err| UpdaterError(format!("写入目标文件失败: {err}")))?;
        }
        file.flush().ok();
        file.sync_all().ok();
        drop(file);
        let digest = hasher.finalize();
        let hex: String = digest.iter().map(|b| format!("{b:02x}")).collect();
        if total != manifest.size || !hex.eq_ignore_ascii_case(&manifest.sha256) {
            return e("更新包大小或 SHA-256 不匹配，已阻止安装。");
        }
        Ok(())
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(target);
    }
    result
}

/// 极简 percent-encode（只处理路径/查询里会出事的字符）。
fn urlencode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => out.push(b as char),
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn url_validation_only_https_or_loopback() {
        assert!(validate_url("https://github.com/x/y").is_ok());
        assert!(validate_url("http://127.0.0.1:8080/update.json").is_ok());
        assert!(validate_url("http://localhost:9/x").is_ok());
        assert!(validate_url("http://example.com/x").is_err());
        assert!(validate_url("file:///c:/x").is_err());
    }

    #[test]
    fn urlencode_handles_spaces_and_slashes() {
        assert_eq!(urlencode("a b/c"), "a%20b%2Fc");
        assert_eq!(urlencode("v1.0.0"), "v1.0.0");
    }
}
