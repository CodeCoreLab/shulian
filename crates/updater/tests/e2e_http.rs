//! 本地夹具端到端：起一个最小 HTTP 服务（127.0.0.1）提供 update.json / .sig / 安装包，
//! 走真实的 `latest()` + `download()` 全链路：验签通过 → 下载 → SHA-256 校验；篡改签名/哈希 → 被拒。

use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::Mutex;
use std::time::Duration;

/// 两个用例都改全局 env（UREQ 读 STARCODEDEV_UPDATE_BASE_URL），必须串行
static ENV_LOCK: Mutex<()> = Mutex::new(());

use ed25519_dalek::{Signer, SigningKey};
use shulian_updater::manifest::{ToolConfig, UpdateManifest};
use shulian_updater::net::{download, latest};

/// 极简 HTTP 夹具：返回一个路由表 {(path, bytes)}。
fn serve(routes: Vec<(String, Vec<u8>)>) -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for stream in l.incoming() {
            let Ok(mut s) = stream else { continue };
            let mut buf = [0u8; 4096];
            let n = s.read(&mut buf).unwrap_or(0);
            let req = String::from_utf8_lossy(&buf[..n]).to_string();
            let path = req
                .lines()
                .next()
                .unwrap_or("")
                .split_whitespace()
                .nth(1)
                .unwrap_or("/")
                .to_string();
            let body = routes
                .iter()
                .find(|(p, _)| *p == path)
                .map(|(_, b)| b.clone());
            let resp = match body {
                Some(b) => {
                    let mut r = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        b.len()
                    )
                    .into_bytes();
                    r.extend_from_slice(&b);
                    r
                }
                None => b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec(),
            };
            let _ = s.write_all(&resp);
        }
    });
    port
}

fn cfg(pk_b64: &str) -> ToolConfig {
    ToolConfig {
        tool_id: "shulian".into(),
        tool_name: "枢联".into(),
        version: "1.0.0".into(),
        repository: "CodeCoreLab/xmtool".into(),
        asset_prefix: "shulian".into(),
        executable: "shulian-server.exe".into(),
        arguments: vec![],
        processes: vec![],
        public_key: pk_b64.into(),
        update_seconds: 1800,
        release_tag: None,
        launch_on_start: true,
    }
}

struct Fixture {
    port: u16,
    manifest: UpdateManifest,
    sk: SigningKey,
    payload: Vec<u8>,
}

fn fixture(version: &str, payload: Vec<u8>) -> Fixture {
    let sk = SigningKey::from_bytes(&[42u8; 32]);
    let sha = {
        use sha2::{Digest, Sha256};
        let mut h = Sha256::new();
        h.update(&payload);
        h.finalize().iter().map(|b| format!("{b:02x}")).collect::<String>()
    };
    let manifest = UpdateManifest {
        schema: 1,
        tool_id: "shulian".into(),
        version: version.into(),
        asset: format!("shulian-{version}-setup.exe"),
        sha256: sha,
        size: payload.len() as u64,
        repository: "CodeCoreLab/xmtool".into(),
        tag: format!("v{version}"),
    };
    let sig = sk.sign(&manifest.signing_payload());
    let sig_b64 = base64::Engine::encode(&base64::engine::general_purpose::STANDARD, sig.to_bytes());
    let routes = vec![
        (
            "/CodeCoreLab/xmtool/releases/latest/download/update.json".to_string(),
            serde_json::to_vec(&manifest).unwrap(),
        ),
        (
            "/CodeCoreLab/xmtool/releases/latest/download/update.json.sig".to_string(),
            sig_b64.into_bytes(),
        ),
        (
            format!(
                "/CodeCoreLab/xmtool/releases/download/v{version}/shulian-{version}-setup.exe"
            ),
            payload.clone(),
        ),
    ];
    let port = serve(routes);
    Fixture { port, manifest, sk, payload }
}

#[test]
fn e2e_latest_and_download_through_local_http() {
    let _g = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let f = fixture("1.0.1", b"FAKE-INSTALLER-PAYLOAD-0123456789".to_vec());
    let pk = base64::Engine::encode(
        &base64::engine::general_purpose::STANDARD,
        f.sk.verifying_key().as_bytes(),
    );
    // 指向本地夹具（回环 http 允许）
    std::env::set_var("STARCODEDEV_UPDATE_BASE_URL", format!("http://127.0.0.1:{}", f.port));
    std::env::set_var(
        "STARCODEDEV_UPDATE_DOWNLOAD_BASE_URL",
        format!("http://127.0.0.1:{}", f.port),
    );

    let cfg = cfg(&pk);
    let m = latest(&cfg).expect("latest 应成功").expect("应有新版本");
    assert_eq!(m.version, "1.0.1");
    assert_eq!(m.size, f.payload.len() as u64);

    let out = std::env::temp_dir().join(format!("shulian-e2e-{}.exe", std::process::id()));
    let _ = std::fs::remove_file(&out);
    download(&cfg, &m, &out, Duration::from_secs(20)).expect("下载校验应通过");
    assert_eq!(std::fs::read(&out).unwrap(), f.payload);
    let _ = std::fs::remove_file(&out);

    // 篡改清单哈希（签名还是旧载荷的）→ verify_manifest 必须拒
    let mut bad = f.manifest.clone();
    bad.sha256 = "0".repeat(64);
    let orig_sig = f.sk.sign(&f.manifest.signing_payload());
    let sig_b64 = base64::Engine::encode(
        &base64::engine::general_purpose::STANDARD,
        orig_sig.to_bytes(),
    );
    assert!(shulian_updater::manifest::verify_manifest(&cfg, &bad, &sig_b64).is_err());
}

#[test]
fn e2e_download_rejects_tampered_payload() {
    let _g = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let mut payload = b"ORIGINAL-PAYLOAD".to_vec();
    let f = fixture("1.0.2", payload.clone());
    let pk = base64::Engine::encode(
        &base64::engine::general_purpose::STANDARD,
        f.sk.verifying_key().as_bytes(),
    );
    std::env::set_var("STARCODEDEV_UPDATE_BASE_URL", format!("http://127.0.0.1:{}", f.port));
    std::env::set_var(
        "STARCODEDEV_UPDATE_DOWNLOAD_BASE_URL",
        format!("http://127.0.0.1:{}", f.port),
    );
    let cfg = cfg(&pk);
    let m = latest(&cfg).unwrap().unwrap();

    // 服务器返回的字节被篡改（长度相同）→ 下载仍 200，但 SHA-256 不符必须拒并删文件
    let out = std::env::temp_dir().join(format!("shulian-e2e-bad-{}.exe", std::process::id()));
    let _ = std::fs::remove_file(&out);
    // 用清单的 sha 对不上真实 payload
    let mut tampered = m.clone();
    tampered.sha256 = "f".repeat(64);
    payload.clear();
    let r = download(&cfg, &tampered, &out, Duration::from_secs(20));
    assert!(r.is_err(), "哈希不符必须被拒");
    assert!(!out.exists(), "失败后必须删掉半成品");
}
