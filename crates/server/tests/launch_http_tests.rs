//! 启动密码门禁 + 本机远程桌面 API 的 HTTP 层测试。

use axum::body::Body;
use axum::http::{Request, StatusCode};
use axum::Router;
use http_body_util::BodyExt;
use shulian_core::crypto::AesLocalProtector;
use shulian_core::db::Database;
use shulian_core::service::Repo;
use shulian_server::{router, AppState};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use tower::ServiceExt;

static SEQ: AtomicU32 = AtomicU32::new(0);
/// 包装 Router 的测试夹具：析构时先释放内部 AppState/Repo（关闭 SQLite 连接），再删测试库文件。
/// 避免 Windows 上句柄未关导致 remove_file 静默失败留下垃圾文件。
struct TestApp {
    router: Option<Router>,
    paths: Vec<std::path::PathBuf>,
}

impl Drop for TestApp {
    fn drop(&mut self) {
        self.router.take();
        for p in &self.paths {
            shulian_core::db::cleanup_test_files(p);
        }
    }
}

impl std::ops::Deref for TestApp {
    type Target = Router;
    fn deref(&self) -> &Router { self.router.as_ref().unwrap() }
}



fn state() -> Arc<AppState> {
    let n = SEQ.fetch_add(1, Ordering::Relaxed);
    let mut p = std::env::temp_dir();
    p.push(format!("shulian-lhttp-{}-{}.db", std::process::id(), n));
    shulian_core::db::cleanup_test_files(&p);
    let db = Database::open(&p).unwrap();
    let protector = AesLocalProtector::new(b"", "machine-test-003", "L1$");
    Arc::new(AppState {
        repo: Mutex::new(Repo::new(db, Box::new(protector))),
        token: "tok".into(),
        launcher: Arc::new(shulian_core::platform::UnavailableLauncher),
        admin: Arc::new(shulian_core::platform::UnavailableServerAdmin),
        on_settings_changed: None,
        local_admin_lock: tokio::sync::Mutex::new(()),
    })
}

fn app() -> TestApp {
    let st = state();
    let p = st.repo.lock().unwrap().db.path().to_path_buf();
    TestApp { router: Some(router(st)), paths: vec![p] }
}

async fn jreq(app: &Router, method: &str, uri: &str, token: Option<&str>, body: Option<&str>) -> axum::response::Response {
    let mut b = Request::builder().method(method).uri(uri);
    if let Some(t) = token {
        b = b.header("x-shulian-token", t);
    }
    if body.is_some() {
        b = b.header("content-type", "application/json");
    }
    let req = b
        .body(body.map(|s| Body::from(s.to_string())).unwrap_or_else(Body::empty))
        .unwrap();
    app.clone().oneshot(req).await.unwrap()
}

async fn body_json(resp: axum::response::Response) -> serde_json::Value {
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null)
}

#[tokio::test]
async fn launch_set_then_state_reports_configured() {
    let app = app();
    let resp = jreq(
        &app,
        "POST",
        "/api/launch/set",
        Some("tok"),
        Some(r#"{"new_secret":"gate-pw","old_secret":"","remove":false}"#),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let resp = jreq(&app, "GET", "/api/state", Some("tok"), None).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let v = body_json(resp).await;
    assert_eq!(v["launch_configured"], true);
    assert_eq!(v["launch_unlocked"], true);
    assert_eq!(v["launch_locked_seconds"], 0);
}


#[tokio::test]
async fn launch_unlock_wrong_then_right() {
    let app = app();
    let r = jreq(
        &app,
        "POST",
        "/api/launch/set",
        Some("tok"),
        Some(r#"{"new_secret":"right-gate","old_secret":"","remove":false}"#),
    )
    .await;
    assert_eq!(r.status(), StatusCode::OK);

    let resp = jreq(
        &app,
        "POST",
        "/api/launch/unlock",
        Some("tok"),
        Some(r#"{"secret":"wrong"}"#),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    let v = body_json(resp).await;
    assert_eq!(v["remaining"], 4);

    let resp = jreq(
        &app,
        "POST",
        "/api/launch/unlock",
        Some("tok"),
        Some(r#"{"secret":"right-gate"}"#),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
}


#[tokio::test]
async fn launch_set_requires_old_when_already_configured() {
    let app = app();
    let _ = jreq(
        &app,
        "POST",
        "/api/launch/set",
        Some("tok"),
        Some(r#"{"new_secret":"first","old_secret":"","remove":false}"#),
    )
    .await;
    let resp = jreq(
        &app,
        "POST",
        "/api/launch/set",
        Some("tok"),
        Some(r#"{"new_secret":"second","old_secret":"bad","remove":false}"#),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    let resp = jreq(
        &app,
        "POST",
        "/api/launch/set",
        Some("tok"),
        Some(r#"{"new_secret":"second","old_secret":"first","remove":false}"#),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
}


#[tokio::test]
async fn launch_routes_require_token() {
    let app = app();
    let resp = jreq(&app, "POST", "/api/launch/unlock", None, Some(r#"{"secret":"x"}"#)).await;
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    let resp = jreq(&app, "POST", "/api/launch/set", None, Some(r#"{"new_secret":"x"}"#)).await;
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
}


#[tokio::test]
async fn local_rdp_without_platform_reports_error() {
    let app = app();
    let resp = jreq(&app, "GET", "/api/local-rdp/status", Some("tok"), None).await;
    assert_eq!(resp.status(), StatusCode::BAD_GATEWAY);
    let resp = jreq(
        &app,
        "POST",
        "/api/local-rdp/port",
        Some("tok"),
        Some(r#"{"port":0}"#),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    let resp = jreq(
        &app,
        "POST",
        "/api/local-rdp/port",
        Some("tok"),
        Some(r#"{"port":3390}"#),
    )
    .await;
    // UnavailableServerAdmin → 502（不假成功）
    assert_eq!(resp.status(), StatusCode::BAD_GATEWAY);
}


/// 门禁生效的最关键一条：配置启动密码 → 重开进程（新 Repo）→ 业务接口 423，只有 state/launch 放行。
#[tokio::test]
async fn gate_blocks_business_routes_in_new_session() {
    // 用同一个库路径构造两个 sessions
    let n = SEQ.fetch_add(1, Ordering::Relaxed);
    let mut p = std::env::temp_dir();
    p.push(format!("shulian-lhttp-gate-{}-{}.db", std::process::id(), n));
    shulian_core::db::cleanup_test_files(&p);

    let mk = |path: std::path::PathBuf| -> Arc<AppState> {
        let db = Database::open(&path).unwrap();
        Arc::new(AppState {
            repo: Mutex::new(Repo::new(db, Box::new(AesLocalProtector::new(b"", "m", "L1$")))),
            token: "tok".into(),
            launcher: Arc::new(shulian_core::platform::UnavailableLauncher),
            admin: Arc::new(shulian_core::platform::UnavailableServerAdmin),
            on_settings_changed: None,
            local_admin_lock: tokio::sync::Mutex::new(()),
        })
    };

    let app1 = router(mk(p.clone()));
    let r = jreq(
        &app1,
        "POST",
        "/api/launch/set",
        Some("tok"),
        Some(r#"{"new_secret":"s3cret","old_secret":"","remove":false}"#),
    )
    .await;
    assert_eq!(r.status(), StatusCode::OK);
    drop(app1); // 释放连接

    // 新会话：门禁关
    let app2 = router(mk(p.clone()));
    let resp = jreq(&app2, "GET", "/api/state", Some("tok"), None).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let v = body_json(resp).await;
    assert_eq!(v["launch_configured"], true);
    assert_eq!(v["launch_unlocked"], false);

    // 业务接口被 423 拦截
    let resp = jreq(&app2, "GET", "/api/connections", Some("tok"), None).await;
    assert_eq!(resp.status(), StatusCode::LOCKED);
    let v = body_json(resp).await;
    assert_eq!(v["code"], "launch_locked");

    // 解锁后放行
    let resp = jreq(
        &app2,
        "POST",
        "/api/launch/unlock",
        Some("tok"),
        Some(r#"{"secret":"s3cret"}"#),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let resp = jreq(&app2, "GET", "/api/connections", Some("tok"), None).await;
    assert_eq!(resp.status(), StatusCode::OK);

    drop(app2);
    shulian_core::db::cleanup_test_files(&p);
}

