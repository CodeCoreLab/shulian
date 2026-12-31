//! HTTP 层集成测试：鉴权、CRUD、导出 .rdp 不含密码、探活并发上限。
//!
//! 用真实的 axum Router + tower::ServiceExt::oneshot（不必起端口）。

use axum::body::Body;
use axum::http::{Request, StatusCode};
use axum::Router;
use http_body_util::BodyExt;
use shulian_core::crypto::AesLocalProtector;
use shulian_core::db::Database;
use shulian_core::service::Repo;
use shulian_server::{router, AppState};
use std::sync::{Arc, Mutex};
use tower::ServiceExt;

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

impl TestApp {
    fn clone_app(&self) -> Router {
        self.router.as_ref().unwrap().clone()
    }
}

fn state(token: &str, p: &std::path::Path) -> Arc<AppState> {
    let db = Database::open(p).unwrap();
    let protector = AesLocalProtector::new(b"", "machine-test-002", "L1$");
    Arc::new(AppState {
        repo: Mutex::new(Repo::new(db, Box::new(protector))),
        token: token.to_string(),
        launcher: Arc::new(shulian_core::platform::UnavailableLauncher),
        admin: Arc::new(shulian_core::platform::UnavailableServerAdmin),
        on_settings_changed: None,
        local_admin_lock: tokio::sync::Mutex::new(()),
    })
}

fn app(token: &str) -> TestApp {
    static SEQ: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
    let n = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let p = std::env::temp_dir().join(format!("shulian-http-{}-{n}.db", std::process::id()));
    let _ = std::fs::remove_file(&p);
    TestApp { router: Some(router(state(token, &p))), paths: vec![p] }
}

async fn body_json(resp: axum::response::Response) -> serde_json::Value {
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null)
}

async fn body_text(resp: axum::response::Response) -> String {
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    String::from_utf8_lossy(&bytes).to_string()
}

#[tokio::test]
async fn auth_required_and_rejects_wrong_token() {
    let app = app("tok123");
    let resp = app.clone_app().oneshot(Request::builder().uri("/api/state").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

    let resp = app.clone_app().oneshot(
            Request::builder()
                .uri("/api/state")
                .header("x-shulian-token", "wrong")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

    let resp = app.clone_app().oneshot(
            Request::builder()
                .uri("/api/state")
                .header("x-shulian-token", "tok123")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
}


#[tokio::test]
async fn crud_and_no_secret_leak_in_responses() {
    let app = app("tok");
    let create = Request::builder()
        .method("POST")
        .uri("/api/connections")
        .header("x-shulian-token", "tok")
        .header("content-type", "application/json")
        .body(Body::from(
            r#"{"host":"10.0.0.7","port":3389,"user_name":"admin","secret":"SUPERSECRET","remark":"r","group_name":"g"}"#,
        ))
        .unwrap();
    let resp = app.clone_app().oneshot(create).await.unwrap();
    assert_eq!(resp.status(), StatusCode::CREATED);
    let text = body_text(resp).await;
    assert!(!text.contains("SUPERSECRET"), "响应不应回显密码");

    // 列表同样不能回显密码
    let resp = app.clone_app().oneshot(
            Request::builder()
                .uri("/api/connections")
                .header("x-shulian-token", "tok")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let list = body_text(resp).await;
    assert!(!list.contains("SUPERSECRET"));
    let v: serde_json::Value = serde_json::from_str(&list).unwrap();
    assert_eq!(v[0]["secret_prefix"], "L1$");
    assert_eq!(v[0]["has_secret"], true);

    // 导出 .rdp 也不含密码
    let resp = app.clone_app().oneshot(
            Request::builder()
                .uri("/api/connections/1/rdp")
                .header("x-shulian-token", "tok")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let rdp = body_text(resp).await;
    assert!(!rdp.contains("SUPERSECRET"));
    assert!(rdp.starts_with("full address:s:10.0.0.7:3389"));

    // 删除
    let resp = app.clone_app().oneshot(
            Request::builder()
                .method("DELETE")
                .uri("/api/connections/1")
                .header("x-shulian-token", "tok")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
}


#[tokio::test]
async fn unlock_returns_400_without_master() {
    let app = app("tok");
    let resp = app.clone_app().oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/session/unlock")
                .header("x-shulian-token", "tok")
                .header("content-type", "application/json")
                .body(Body::from(r#"{"pw":"x"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    let v = body_json(resp).await;
    assert!(v["error"].as_str().unwrap().contains("主密码"));
}


#[tokio::test]
async fn connect_without_backend_reports_error_not_success() {
    let app = app("tok");
    let create = Request::builder()
        .method("POST")
        .uri("/api/connections")
        .header("x-shulian-token", "tok")
        .header("content-type", "application/json")
        .body(Body::from(r#"{"host":"127.0.0.1","port":3389,"user_name":"u","secret":"p"}"#))
        .unwrap();
    let _ = app.clone_app().oneshot(create).await.unwrap();
    let resp = app.clone_app().oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/connections/1/connect")
                .header("x-shulian-token", "tok")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_GATEWAY);
}


#[tokio::test]
async fn static_and_traversal() {
    let app = app("tok");
    let resp = app.clone_app().oneshot(Request::builder().uri("/").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    let resp = app.clone_app().oneshot(Request::builder().uri("/assets/../../Cargo.toml").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert!(resp.status() == StatusCode::BAD_REQUEST || resp.status() == StatusCode::NOT_FOUND);
}

