//! 更新器 HTTP 层：拉清单 + 验签、流式下载 + 边下边算 SHA-256。
//!
//! 对齐现版 C# UpdateChecker：
//! - 仅 HTTPS（允许 http://127.0.0.1 / localhost 回环，供本地夹具测试）
//! - 默认 base = https://github.com，可用 `STARCODEDEV_UPDATE_BASE_URL` /
//!   `STARCODEDEV_UPDATE_DOWNLOAD_BASE_URL` 覆盖（发布链与测试在用）
//! - 内置加速镜像链：预置 `ghproxy.net`、`gh-proxy.com` 按预设顺序依次尝试；整条镜像链路最多
//!   执行 1 次重试（共 2 轮候选遍历）；仍失败回退 GitHub 直连兜底。
//!   镜像前缀来源优先级：环境变量 `STARCODEDEV_UPDATE_MIRRORS`（逗号/分号分隔，设为空串禁用镜像）
//!   > `update-config.json` 的 `mirrors` 非空数组 > 内置列表。仅当直连 base 为默认 `https://github.com`
//!   （或显式设置了 `STARCODEDEV_UPDATE_MIRRORS`）时启用镜像；指向本地回环等非 GitHub base 时不自动套镜像。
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
use crate::Log;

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

/// 校验 URL 协议：https 一律允许；http 只允许精确回环主机（127.0.0.1 / localhost / ::1）。
/// 用标准 URI 解析而非前缀字符串匹配：防止 `http://127.0.0.1@evil.com`（userinfo 伪装）
/// 或 `http://127.0.0.1.evil.com`（域名后缀伪装）绕过回环校验。
pub fn validate_url(url: &str) -> UpResult<()> {
    if url.chars().any(|c| c.is_control() || c == '\\' || c == ' ') {
        return e(format!("更新地址含非法字符: {url}"));
    }
    let uri: ureq::http::Uri = url
        .parse()
        .map_err(|_| UpdaterError(format!("更新地址不是合法 URI: {url}")))?;
    let scheme = uri.scheme_str().unwrap_or("").to_ascii_lowercase();
    let host = uri.host().unwrap_or("").to_ascii_lowercase();
    if let Some(auth) = uri.authority() {
        if auth.as_str().contains('@') {
            return e(format!("更新地址不允许包含 userinfo 凭据: {url}"));
        }
    }
    match scheme.as_str() {
        "https" => {
            if host.is_empty() {
                return e(format!("HTTPS 地址缺少主机名: {url}"));
            }
            Ok(())
        }
        "http" => {
            if matches!(host.as_str(), "127.0.0.1" | "localhost" | "::1") {
                Ok(())
            } else {
                e(format!("更新地址必须是 HTTPS（仅回环允许 HTTP）: {url}"))
            }
        }
        _ => e(format!("更新地址必须是 HTTPS（仅回环允许 HTTP）: {url}")),
    }
}

/// 手动跟随重定向（最多 6 次），每一跳重新执行 `validate_url`，拒绝 HTTPS → HTTP 降级跳转。
/// 返回最终非重定向响应（调用方校验 200）。
fn follow_checked(agent: &ureq::Agent, url: &str) -> UpResult<ureq::http::Response<ureq::Body>> {
    let mut current = url.to_string();
    for _ in 0..=6 {
        validate_url(&current)?;
        let resp = match agent.get(&current).call() {
            Ok(r) => r,
            Err(ureq::Error::StatusCode(code)) => {
                return e(format!("下载 {current} 失败：HTTP {code}"));
            }
            Err(err) => return e(format!("下载 {current} 失败：{err}")),
        };
        let status = resp.status().as_u16();
        if (300..400).contains(&status) {
            let loc = resp
                .headers()
                .get("location")
                .and_then(|v| v.to_str().ok())
                .ok_or_else(|| UpdaterError(format!("HTTP {status} 重定向缺少 Location 头")))?
                .to_string();
            current = resolve_redirect(&current, &loc)?;
            continue;
        }
        return Ok(resp);
    }
    e("更新下载重定向次数超过上限（6 次）")
}

/// 解析相对/绝对 Location 到新的绝对 URL（支持绝对 http(s)://、协议相对 //host/path、绝对路径 /path、
/// 相对路径、`?query`，并规范化 `.`/`..` 路径段；fragment 不参与请求会被剥离）。
fn resolve_redirect(base: &str, loc: &str) -> UpResult<String> {
    let loc = loc.trim();
    if loc.is_empty() {
        return e("Location 跳转目标为空");
    }
    if loc.chars().any(|c| c.is_control() || c.is_whitespace() || c == '\\') {
        return e(format!("非法的 Location 跳转目标: {loc}"));
    }
    // fragment 仅客户端使用，不发送给服务端；纯 #fragment 指向当前地址（去 fragment）
    let base_no_frag = base.split('#').next().unwrap_or(base);
    let loc = loc.split('#').next().unwrap_or("");
    if loc.is_empty() {
        return Ok(base_no_frag.to_string());
    }
    let lower = loc.to_ascii_lowercase();
    if lower.starts_with("http://") || lower.starts_with("https://") {
        return Ok(loc.to_string());
    }
    // 其他 scheme（file:/ftp:/javascript: 等）一律拒绝
    if let Some(colon) = loc.find(':') {
        let slash = loc.find('/').unwrap_or(usize::MAX);
        if colon < slash {
            return e(format!("Location 跳转只允许 http/https 目标: {loc}"));
        }
    }
    let b: ureq::http::Uri = base_no_frag
        .parse()
        .map_err(|_| UpdaterError("基础 URL 解析失败".into()))?;
    let scheme = b.scheme_str().unwrap_or("https");
    let auth = b.authority().map(|a| a.as_str()).unwrap_or("");
    let base_path = b.path();
    if loc.starts_with("//") {
        return Ok(format!("{scheme}:{loc}"));
    }
    let (loc_path, loc_query) = match loc.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (loc, None),
    };
    let path = if loc_path.is_empty() {
        // 只带查询串：沿用基准路径
        base_path.to_string()
    } else if loc_path.starts_with('/') {
        normalize_path(loc_path)
    } else {
        let dir = base_path.rsplit_once('/').map(|(d, _)| d).unwrap_or("");
        normalize_path(&format!("{dir}/{loc_path}"))
    };
    let query = loc_query.map(|q| format!("?{q}")).unwrap_or_default();
    Ok(format!("{scheme}://{auth}{path}{query}"))
}

/// 按 RFC 3986 remove_dot_segments 语义消解路径中的 `.` / `..` / 重复斜杠，保留末尾斜杠。
fn normalize_path(path: &str) -> String {
    let trailing_slash = path.ends_with('/');
    let mut segs: Vec<&str> = Vec::new();
    for seg in path.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                segs.pop();
            }
            s => segs.push(s),
        }
    }
    let mut out = format!("/{}", segs.join("/"));
    if trailing_slash && !out.ends_with('/') {
        out.push('/');
    }
    out
}

fn base_url(env_key: &str) -> String {
    std::env::var(env_key)
        .ok()
        .filter(|v| !v.trim().is_empty())
        .unwrap_or_else(|| GITHUB_BASE.to_string())
        .trim_end_matches('/')
        .to_string()
}

const GITHUB_BASE: &str = "https://github.com";
/// 镜像链路最大重试次数（1 = 首轮失败后整条镜像链再完整跑 1 轮，随后回退直连）。
const MAX_MIRROR_RETRIES: usize = 1;
/// 预置 GitHub 加速镜像前缀（与 C# UpdateChecker.BuiltInMirrors 一致）。
pub const BUILTIN_MIRRORS: [&str; 2] = ["https://ghproxy.net", "https://gh-proxy.com"];

/// 构造镜像路由候选前缀：`<镜像前缀>/<直连 base>`，按预设顺序去重。
/// 非 HTTPS（非回环 HTTP）或非法地址直接忽略，不进入候选。
pub fn build_mirror_bases(direct_base: &str, cfg: &ToolConfig) -> Vec<String> {
    let direct = direct_base.trim_end_matches('/');
    let configured = std::env::var("STARCODEDEV_UPDATE_MIRRORS").ok();
    let prefixes: Vec<String> = match configured {
        Some(raw) => raw
            .split([',', ';'])
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect(),
        None => {
            if !direct.eq_ignore_ascii_case(GITHUB_BASE) {
                return Vec::new();
            }
            match cfg.mirrors.as_ref().filter(|v| !v.is_empty()) {
                Some(list) => list.clone(),
                None => BUILTIN_MIRRORS.iter().map(|s| s.to_string()).collect(),
            }
        }
    };

    let mut out: Vec<String> = Vec::new();
    for raw in prefixes {
        let prefix = raw.trim().trim_end_matches('/');
        if prefix.is_empty() {
            continue;
        }
        let candidate = format!("{prefix}/{direct}");
        if candidate.eq_ignore_ascii_case(&format!("{direct}/")) {
            continue;
        }
        if validate_url(&candidate).is_err() {
            Log::init(&cfg.tool_id).write(&format!("忽略非法加速镜像地址：{raw}"));
            continue;
        }
        if !out.iter().any(|x| x.eq_ignore_ascii_case(&candidate)) {
            out.push(candidate);
        }
    }
    out
}

/// 更新路由核心：镜像按序尝试 → 整条链路最多重试 1 次 → 回退直连兜底。
/// 仅请求返回 Err 才切换下一个候选；返回 Ok（含 Ok(None) 无更新）立即视为成功返回。
fn with_mirror_route<T, F>(direct_base: &str, cfg: &ToolConfig, request: F) -> UpResult<T>
where
    F: Fn(&str) -> UpResult<T>,
{
    let direct = direct_base.trim_end_matches('/');
    let mirrors = build_mirror_bases(direct, cfg);
    if mirrors.is_empty() {
        return request(direct);
    }
    for round in 0..=MAX_MIRROR_RETRIES {
        for m in &mirrors {
            match request(m) {
                Ok(v) => return Ok(v),
                Err(err) => {
                    Log::init(&cfg.tool_id).write(&format!(
                        "加速镜像请求失败（{m}，第 {} 轮）：{}，切换下一个候选。",
                        round + 1,
                        err.0
                    ));
                }
            }
        }
    }
    match request(direct) {
        Ok(v) => Ok(v),
        Err(err) => {
            Log::init(&cfg.tool_id).write(&format!(
                "加速镜像链路不可用，回退直连仍失败：{}",
                err.0
            ));
            Err(err)
        }
    }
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
        // 关闭自动跟随：改由 follow_checked 逐跳校验协议（禁 HTTPS→HTTP 降级）
        .max_redirects(0)
        .tls_config(tls)
        .build()
        .into()
}

fn get_limited(agent: &ureq::Agent, url: &str, max_bytes: u64) -> UpResult<Vec<u8>> {
    validate_url(url)?;
    let mut resp = follow_checked(agent, url)?;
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
/// 经内置加速镜像链路由（镜像按序 → 重试 1 次 → GitHub 直连）。
pub fn latest(cfg: &ToolConfig) -> UpResult<Option<UpdateManifest>> {
    let direct_base = base_url("STARCODEDEV_UPDATE_BASE_URL");
    with_mirror_route(&direct_base, cfg, |route_base| latest_from_base(cfg, route_base))
}

fn latest_from_base(cfg: &ToolConfig, route_base: &str) -> UpResult<Option<UpdateManifest>> {
    let channel = match cfg.release_tag.as_deref() {
        Some(t) if !t.trim().is_empty() => format!("tags/{}", urlencode(t)),
        _ => "latest".to_string(),
    };
    let prefix = if channel == "latest" {
        format!("{route_base}/{}/releases/latest/download/", cfg.repository)
    } else {
        format!(
            "{route_base}/{}/releases/download/{}/",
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
/// 与清单请求共用同一条加速镜像链：镜像按序 → 重试 1 次 → GitHub 直连。
pub fn download(cfg: &ToolConfig, manifest: &UpdateManifest, target: &Path, timeout: Duration) -> UpResult<()> {
    let direct_base = base_url("STARCODEDEV_UPDATE_DOWNLOAD_BASE_URL");
    with_mirror_route(&direct_base, cfg, |route_base| {
        download_from_base(manifest, target, route_base, timeout)
    })
}

fn download_from_base(manifest: &UpdateManifest, target: &Path, route_base: &str, timeout: Duration) -> UpResult<()> {
    let url = format!(
        "{route_base}/{}/releases/download/{}/{}",
        manifest.repository,
        urlencode(&manifest.tag),
        urlencode(&manifest.asset)
    );
    validate_url(&url)?;
    let agent = agent(timeout);
    let result = (|| -> UpResult<()> {
        let mut resp = follow_checked(&agent, &url).map_err(|err| UpdaterError(format!("下载更新包失败：{err}")))?;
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
    fn url_validation_rejects_userinfo_and_suffix_deception() {
        assert!(validate_url("http://127.0.0.1@evil.com/x").is_err());
        assert!(validate_url("http://127.0.0.1.evil.com/x").is_err());
        assert!(validate_url("http://localhost.evil.com/x").is_err());
        assert!(validate_url("http://user:pw@127.0.0.1/x").is_err());
        assert!(validate_url("https://github.com:443/x").is_ok());
        assert!(validate_url("https:///path-only").is_err());
    }

    #[test]
    fn redirect_resolution_handles_relative_and_https_to_http_checked_by_caller() {
        assert_eq!(
            resolve_redirect("https://github.com/o/r/releases/latest/download/a", "/o/r/releases/download/v1/b").unwrap(),
            "https://github.com/o/r/releases/download/v1/b"
        );
        assert_eq!(
            resolve_redirect("https://github.com/o/r/releases/latest/download/update.json", "other.json").unwrap(),
            "https://github.com/o/r/releases/latest/download/other.json"
        );
        assert_eq!(
            resolve_redirect("https://github.com/a", "//objects.githubusercontent.com/x").unwrap(),
            "https://objects.githubusercontent.com/x"
        );
        // 降级 http 跳转会被 follow_checked 的 validate_url 拒绝
        assert!(validate_url(&resolve_redirect("https://github.com/a", "http://evil.com/x").unwrap()).is_err());
    }

    #[test]
    fn redirect_resolution_normalizes_dot_segments_and_rejects_bad_targets() {
        // `..` 与 `.` 规范化（含逃逸根）
        assert_eq!(
            resolve_redirect("https://github.com/o/r/download/a", "../v2/b").unwrap(),
            "https://github.com/o/r/v2/b"
        );
        assert_eq!(
            resolve_redirect("https://github.com/o/r/a", "../../../x").unwrap(),
            "https://github.com/x"
        );
        assert_eq!(
            resolve_redirect("https://github.com/o/r/a", "./b/").unwrap(),
            "https://github.com/o/r/b/"
        );
        // 仅查询串沿用基准路径
        assert_eq!(
            resolve_redirect("https://github.com/o/r/a?x=1", "?y=2").unwrap(),
            "https://github.com/o/r/a?y=2"
        );
        // fragment 剥离；纯 fragment 指向基准（去 fragment）
        assert_eq!(
            resolve_redirect("https://github.com/o/r/a", "/b/c#frag").unwrap(),
            "https://github.com/b/c"
        );
        assert_eq!(
            resolve_redirect("https://github.com/o/r/a?x=1#top", "#top").unwrap(),
            "https://github.com/o/r/a?x=1"
        );
        // 非 http(s) scheme 与非法字符拒绝
        assert!(resolve_redirect("https://github.com/a", "file:///c:/x").is_err());
        assert!(resolve_redirect("https://github.com/a", "javascript:alert(1)").is_err());
        assert!(resolve_redirect("https://github.com/a", "").is_err());
        assert!(resolve_redirect("https://github.com/a", "/b c").is_err());
        assert!(resolve_redirect("https://github.com/a", "HTTP://evil.com/x").is_ok());
        // 协议相对 + 非默认端口保留
        assert_eq!(
            resolve_redirect("http://127.0.0.1:8080/a/b", "//127.0.0.1:8080/c").unwrap(),
            "http://127.0.0.1:8080/c"
        );
    }

    #[test]
    fn urlencode_handles_spaces_and_slashes() {
        assert_eq!(urlencode("a b/c"), "a%20b%2Fc");
        assert_eq!(urlencode("v1.0.0"), "v1.0.0");
    }
}
