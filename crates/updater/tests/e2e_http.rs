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

/// 极简 HTTP 夹具：返回一个路由表 {(path, bytes)}，并支持 {(path, Location)} 302 跳转。
fn serve(routes: Vec<(String, Vec<u8>)>) -> u16 {
    serve_redirects(routes, vec![])
}

fn serve_redirects(routes: Vec<(String, Vec<u8>)>, redirects: Vec<(String, String)>) -> u16 {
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
            let redirect_to = redirects.iter().find(|(p, _)| *p == path).map(|(_, to)| to.clone());
            if let Some(loc) = redirect_to {
                let r = format!(
                    "HTTP/1.1 302 Found\r\nLocation: {loc}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                );
                let _ = s.write_all(r.as_bytes());
                continue;
            }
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
        tool_name: "Tolink".into(),
        version: "1.0.0".into(),
        repository: "CodeCoreLab/tolink-dotnet".into(),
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
        repository: "CodeCoreLab/tolink-dotnet".into(),
        tag: format!("v{version}"),
    };
    let sig = sk.sign(&manifest.signing_payload());
    let sig_b64 = base64::Engine::encode(&base64::engine::general_purpose::STANDARD, sig.to_bytes());
    let routes = vec![
        (
            "/CodeCoreLab/tolink-dotnet/releases/latest/download/update.json".to_string(),
            serde_json::to_vec(&manifest).unwrap(),
        ),
        (
            "/CodeCoreLab/tolink-dotnet/releases/latest/download/update.json.sig".to_string(),
            sig_b64.into_bytes(),
        ),
        (
            format!(
                "/CodeCoreLab/tolink-dotnet/releases/download/v{version}/shulian-{version}-setup.exe"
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

#[test]
fn e2e_follows_relative_redirects_and_rejects_downgrade_and_loops() {
    let _g = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let f = fixture("1.0.3", b"REDIRECTED-PAYLOAD".to_vec());
    let pk = base64::Engine::encode(
        &base64::engine::general_purpose::STANDARD,
        f.sk.verifying_key().as_bytes(),
    );
    let pkg_rel = "/CodeCoreLab/tolink-dotnet/releases/v1.0.3/shulian-1.0.3-setup.exe".to_string();
    let orig_asset =
        "/CodeCoreLab/tolink-dotnet/releases/download/v1.0.3/shulian-1.0.3-setup.exe".to_string();
    let orig_json = "/CodeCoreLab/tolink-dotnet/releases/latest/download/update.json".to_string();
    let orig_sig = "/CodeCoreLab/tolink-dotnet/releases/latest/download/update.json.sig".to_string();

    // 1) 三类 Location 混合：../ 相对路径、绝对路径、同目录裸文件名
    let redirects = vec![
        (orig_asset.clone(), "../../v1.0.3/shulian-1.0.3-setup.exe".to_string()),
        (orig_json.clone(), "/mirror/update.json".to_string()),
        (orig_sig.clone(), "sig-real".to_string()),
    ];
    let sig_b64 = base64::Engine::encode(
        &base64::engine::general_purpose::STANDARD,
        f.sk.sign(&f.manifest.signing_payload()).to_bytes(),
    )
    .into_bytes();
    let port = serve_redirects(
        vec![
            ("/mirror/update.json".to_string(), serde_json::to_vec(&f.manifest).unwrap()),
            (
                "/CodeCoreLab/tolink-dotnet/releases/latest/download/sig-real".to_string(),
                sig_b64,
            ),
            (pkg_rel, f.payload.clone()),
        ],
        redirects,
    );
    let base = format!("http://127.0.0.1:{port}");
    std::env::set_var("STARCODEDEV_UPDATE_BASE_URL", &base);
    std::env::set_var("STARCODEDEV_UPDATE_DOWNLOAD_BASE_URL", &base);
    let cfg = cfg(&pk);

    let m = latest(&cfg).expect("带重定向的 latest 应成功").expect("应有新版本");
    assert_eq!(m.version, "1.0.3");

    let out = std::env::temp_dir().join(format!("shulian-e2e-redir-{}.exe", std::process::id()));
    let _ = std::fs::remove_file(&out);
    download(&cfg, &m, &out, Duration::from_secs(20)).expect("经相对跳转下载应通过");
    assert_eq!(std::fs::read(&out).unwrap(), f.payload);
    let _ = std::fs::remove_file(&out);

    let asset_route = format!(
        "/{}/releases/download/{}/{}",
        m.repository, m.tag, m.asset
    );

    // 2) 死循环跳转超过 6 跳必须失败，且不写半成品
    let p2 = serve_redirects(
        vec![],
        vec![
            (asset_route.clone(), "/loop-a".to_string()),
            ("/loop-a".to_string(), "/loop-b".to_string()),
            ("/loop-b".to_string(), "/loop-a".to_string()),
        ],
    );
    std::env::set_var("STARCODEDEV_UPDATE_DOWNLOAD_BASE_URL", format!("http://127.0.0.1:{p2}"));
    let err = download(&cfg, &m, &out, Duration::from_secs(10)).unwrap_err().to_string();
    assert!(err.contains("重定向次数超过上限"), "错误应指向跳数上限，实际: {err}");
    assert!(!out.exists());

    // 3) 跳转到非回环 http（降级）与 userinfo 伪装必须被拦下（不发起外网请求）
    for (loc, expect_sub) in [
        ("http://evil.invalid/pkg", "HTTPS"),
        ("http://127.0.0.1@evil.invalid/x", "userinfo"),
        ("file:///c:/windows/win.ini", "只允许 http/https"),
    ] {
        let p3 = serve_redirects(vec![], vec![(asset_route.clone(), loc.to_string())]);
        std::env::set_var("STARCODEDEV_UPDATE_DOWNLOAD_BASE_URL", format!("http://127.0.0.1:{p3}"));
        let err = download(&cfg, &m, &out, Duration::from_secs(5)).unwrap_err().to_string();
        assert!(err.contains(expect_sub), "恶意跳转 {loc} 拒绝原因不符预期: {err}");
        assert!(!out.exists());
    }

    std::env::remove_var("STARCODEDEV_UPDATE_BASE_URL");
    std::env::remove_var("STARCODEDEV_UPDATE_DOWNLOAD_BASE_URL");
}

/// 真进程级验证 close_app：只关闭安装目录内同名进程，外部目录同名进程不动。
#[cfg(windows)]
#[test]
fn close_app_only_terminates_processes_inside_install_dir() {
    use std::process::Command;
    use std::time::{Duration, Instant};

    let base = std::env::temp_dir().join(format!("shulian-closeapp-test-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    let dir_a = base.join("install");
    let dir_b = base.join("elsewhere");
    std::fs::create_dir_all(&dir_a).unwrap();
    std::fs::create_dir_all(&dir_b).unwrap();

    // 复制系统 ping.exe 为测试目标名，用 -t 参数使其常驻且 CREATE_NO_WINDOW 无窗口运行
    let sys_ping = std::env::var("SystemRoot")
        .map(|r| format!(r"{r}\System32\PING.EXE"))
        .unwrap_or_else(|_| r"C:\Windows\System32\PING.EXE".to_string());
    std::fs::copy(&sys_ping, dir_a.join("app-under-test.exe")).unwrap();
    std::fs::copy(&sys_ping, dir_b.join("app-under-test.exe")).unwrap();

    let spawn_ping = |dir: &std::path::Path| {
        use std::os::windows::process::CommandExt;
        Command::new(dir.join("app-under-test.exe"))
            .args(["-t", "127.0.0.1"])
            .creation_flags(0x0800_0000)
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .unwrap()
    };
    let mut child_a = spawn_ping(&dir_a);
    let mut child_b = spawn_ping(&dir_b);
    std::thread::sleep(Duration::from_millis(400));

    let cfg = ToolConfig {
        tool_id: "shulian".into(),
        tool_name: "Tolink".into(),
        version: "1.0.0".into(),
        repository: "CodeCoreLab/tolink".into(),
        asset_prefix: "shulian".into(),
        executable: "app-under-test.exe".into(),
        arguments: vec![],
        processes: vec![],
        public_key: base64::Engine::encode(
            &base64::engine::general_purpose::STANDARD,
            [1u8; 32],
        ),
        update_seconds: 1800,
        release_tag: None,
        launch_on_start: true,
    };

    let n = shulian_updater::proc::close_app(&cfg, &dir_a);
    assert_eq!(n, 1, "应命中安装目录内恰好 1 个目标进程");

    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        match child_a.try_wait() {
            Ok(Some(_)) => break,
            _ => std::thread::sleep(Duration::from_millis(100)),
        }
    }
    assert!(child_a.try_wait().unwrap().is_some(), "安装目录 A 内的进程必须已被关闭");
    assert!(child_b.try_wait().unwrap().is_none(), "外部目录 B 内的同名进程绝不能被误杀");

    let _ = child_b.kill();
    let _ = child_b.wait();
    let _ = child_a.kill();
    let _ = std::fs::remove_dir_all(&base);
}
