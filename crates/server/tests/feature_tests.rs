//! 新增功能 HTTP 测试：全量设置（17 原生项 + 窗口行为 + 预设）、主密码设置/移除、
//! 修复凭证、批量连接、sort_mode=recent 生效、连接回写 last_connected_at。
//!
//! 真实 axum Router + oneshot；launcher 用记录的假实现验证「调用次数/参数」。
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use axum::body::Body;
use axum::http::{Request, StatusCode};
use axum::Router;
use http_body_util::BodyExt;
use shulian_core::crypto::AesLocalProtector;
use shulian_core::db::Database;
use shulian_core::platform::{LaunchError, LaunchResult, RdpLauncher};
use shulian_core::rdp::RdpOptions;
use shulian_core::service::Repo;
use shulian_server::{router, AppState};
use tower::ServiceExt;

static SEQ: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);

fn tmp_db(tag: &str) -> std::path::PathBuf {
    let n = SEQ.fetch_add(1, Ordering::Relaxed);
    let mut p = std::env::temp_dir();
    p.push(format!("shulian-feat-{tag}-{}-{n}.db", std::process::id()));
        p
}

/// 记录每次 launch 的参数（拿 RdpOptions 断言 .rdp 高级项与分组覆盖是否生效）。
struct RecordingLauncher {
    calls: Mutex<Vec<RdpOptions>>,
    fail: AtomicUsize,
}

impl RecordingLauncher {
    fn new() -> Self {
        Self { calls: Mutex::new(Vec::new()), fail: AtomicUsize::new(0) }
    }
}

impl RdpLauncher for RecordingLauncher {
    fn launch(&self, opt: &RdpOptions) -> LaunchResult<()> {
        if self.fail.load(Ordering::Relaxed) > 0 {
            return Err(LaunchError("模拟连接失败".into()));
        }
        self.calls.lock().unwrap().push(opt.clone());
        Ok(())
    }
}

fn state_with(db_path: &std::path::Path, token: &str, launcher: Arc<RecordingLauncher>) -> Arc<AppState> {
    let db = Database::open(db_path).unwrap();
    let protector = AesLocalProtector::new(b"", "machine-feat-001", "L1$");
    Arc::new(AppState {
        repo: Mutex::new(Repo::new(db, Box::new(protector))),
        token: token.to_string(),
        launcher,
        admin: Arc::new(shulian_core::platform::UnavailableServerAdmin),
        on_settings_changed: None,
        local_admin_lock: tokio::sync::Mutex::new(()),
    })
}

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

fn app_with(path: &std::path::Path, launcher: Arc<RecordingLauncher>) -> TestApp {
    TestApp { router: Some(router(state_with(path, "tok", launcher))), paths: vec![path.to_path_buf()] }
}

async fn req(app: &Router, method: &str, uri: &str, body: Option<&str>) -> (StatusCode, String) {
    let mut b = Request::builder().method(method).uri(uri).header("x-shulian-token", "tok");
    if body.is_some() {
        b = b.header("content-type", "application/json");
    }
    let resp = app
        .clone()
        .oneshot(b.body(body.map(|s| Body::from(s.to_string())).unwrap_or_else(Body::empty)).unwrap())
        .await
        .unwrap();
    let status = resp.status();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    (status, String::from_utf8_lossy(&bytes).to_string())
}

async fn json_of(app: &Router, method: &str, uri: &str, body: Option<&str>) -> serde_json::Value {
    let (_, t) = req(app, method, uri, body).await;
    serde_json::from_str(&t).unwrap_or(serde_json::Value::Null)
}

fn rdp_lines(body: &str) -> Vec<String> {
    body.split("\r\n").filter(|l| !l.is_empty()).map(|s| s.to_string()).collect()
}

#[tokio::test]
async fn settings_full_payload_roundtrip_and_patch_semantics() {
    let p = tmp_db("settings");
    let launcher = Arc::new(RecordingLauncher::new());
    let app = app_with(&p, launcher);

    // 缺省 GET：全量默认值 + 11 个预设
    let v = json_of(&app, "GET", "/api/settings", None).await;
    let d = &v["defaults"];
    assert_eq!(d["resolution"], "1920*1080");
    assert_eq!(d["redirect_drive"], true);
    assert_eq!(d["sort_mode"], "manual");
    assert_eq!(d["close_to_tray"], true);
    assert_eq!(d["minimize_to_tray"], true);
    assert_eq!(d["esc_to_tray"], false);
    assert_eq!(d["topmost"], false);
    assert_eq!(d["auto_start"], false);
    assert_eq!(d["advanced"]["ColorDepth"], 32);
    assert_eq!(d["advanced"]["AuthLevel"], 2);
    assert_eq!(d["advanced"]["ConnectionType"], 7);
    assert_eq!(v["resolution_presets"].as_array().unwrap().len(), 11);
    assert_eq!(v["resolution_presets"][0], "全屏");

    // PATCH 语义：只发 sort_mode + advanced，其余字段保留原值
    let (code, _) = req(
        &app,
        "PUT",
        "/api/settings",
        Some(r#"{"sort_mode":"recent","advanced":{"UseMultiMon":true,"ColorDepth":16,"AuthLevel":0,"UseWebAuth":true}}"#),
    )
    .await;
    assert_eq!(code, StatusCode::OK);
    let d2 = json_of(&app, "GET", "/api/settings", None).await["defaults"].clone();
    assert_eq!(d2["sort_mode"], "recent");
    assert_eq!(d2["resolution"], "1920*1080", "未提交的字段必须保留");
    assert_eq!(d2["advanced"]["UseMultiMon"], true);
    assert_eq!(d2["advanced"]["ColorDepth"], 16);
    assert_eq!(d2["advanced"]["AuthLevel"], 0);
    assert_eq!(d2["advanced"]["UseWebAuth"], true);
    // PATCH 语义：advanced 内未提交的字段也保留旧值（KeyboardHook 默认即 2）
    assert_eq!(d2["advanced"]["KeyboardHook"], 2);
    assert_eq!(d2["advanced"]["ConnectionType"], 7);

    // 窗口行为全量写
    let (code, _) = req(
        &app,
        "PUT",
        "/api/settings",
        Some(r#"{"resolution":"1600*900","redirect_drive":false,"local_drive_letter":"D","force_console":true,"redirect_clipboard":false,"sort_mode":"manual","close_to_tray":false,"minimize_to_tray":false,"esc_to_tray":true,"topmost":true,"auto_start":true,"advanced":{"UseMultiMon":false,"ColorDepth":24,"ShowConnectionBar":false,"AudioMode":2,"KeyboardHook":0,"RedirectPrinters":false,"DisableWallpaper":true,"AllowFontSmoothing":false,"AllowDesktopComposition":false,"DisableFullWindowDrag":true,"DisableMenuAnims":true,"DisableThemes":true,"BitmapCachePersist":false,"AutoReconnect":false,"AuthLevel":1,"ConnectionType":3,"UseWebAuth":true}}"#),
    )
    .await;
    assert_eq!(code, StatusCode::OK);
    let d3 = json_of(&app, "GET", "/api/settings", None).await["defaults"].clone();
    assert_eq!(d3["resolution"], "1600*900");
    assert_eq!(d3["redirect_drive"], false);
    assert_eq!(d3["local_drive_letter"], "D");
    assert_eq!(d3["force_console"], true);
    assert_eq!(d3["redirect_clipboard"], false);
    assert_eq!(d3["close_to_tray"], false);
    assert_eq!(d3["minimize_to_tray"], false);
    assert_eq!(d3["esc_to_tray"], true);
    assert_eq!(d3["topmost"], true);
    assert_eq!(d3["auto_start"], true);
    assert_eq!(d3["advanced"]["ColorDepth"], 24);
    assert_eq!(d3["advanced"]["DisableWallpaper"], true);
    assert_eq!(d3["advanced"]["AudioMode"], 2);
    assert_eq!(d3["advanced"]["ConnectionType"], 3);
    assert_eq!(d3["advanced"]["AuthLevel"], 1);
    assert_eq!(d3["advanced"]["UseWebAuth"], true);

    // 部分 advanced 更新：只改 ColorDepth，保留上一次写入的 UseWebAuth=true / AudioMode=2
    let (code, _) = req(&app, "PUT", "/api/settings", Some(r#"{"advanced":{"ColorDepth":32}}"#)).await;
    assert_eq!(code, StatusCode::OK);
    let d_part = json_of(&app, "GET", "/api/settings", None).await["defaults"].clone();
    assert_eq!(d_part["advanced"]["ColorDepth"], 32);
    assert_eq!(d_part["advanced"]["UseWebAuth"], true);
    assert_eq!(d_part["advanced"]["AudioMode"], 2);
    assert_eq!(d_part["advanced"]["DisableWallpaper"], true);

    // 非法枚举 → 400 且不写库
    let (code, body) = req(&app, "PUT", "/api/settings", Some(r#"{"sort_mode":"bogus"}"#)).await;
    assert_eq!(code, StatusCode::BAD_REQUEST);
    assert!(body.contains("sort_mode"), "{body}");
    let (code, _) = req(&app, "PUT", "/api/settings", Some(r#"{"advanced":{"ColorDepth":20}}"#)).await;
    assert_eq!(code, StatusCode::BAD_REQUEST);
    let d4 = json_of(&app, "GET", "/api/settings", None).await["defaults"].clone();
    assert_eq!(d4["advanced"]["ColorDepth"], 32, "被拒请求不得改库");
    }

#[tokio::test]
async fn rdp_export_reflects_advanced_and_group_override() {
    let p = tmp_db("rdp");
    let launcher = Arc::new(RecordingLauncher::new());
    let app = app_with(&p, launcher);

    let (_, created) = req(
        &app,
        "POST",
        "/api/connections",
        Some(r#"{"host":"10.0.0.8","port":3389,"user_name":"u","secret":"TOPSECRET-XYZ","group_name":"prod"}"#),
    )
    .await;
    let id = serde_json::from_str::<serde_json::Value>(&created).unwrap()["id"].as_i64().unwrap();

    // 设置：分辨率 1600*900 + 高级项（16 位色 / 多显示器 / 禁壁纸 / 关闭剪贴板 / 认证 0 / web auth）
    let (code, _) = req(
        &app,
        "PUT",
        "/api/settings",
        Some(r#"{"resolution":"1600*900","redirect_drive":true,"local_drive_letter":"D","force_console":false,"redirect_clipboard":false,"advanced":{"UseMultiMon":true,"ColorDepth":16,"ShowConnectionBar":false,"AudioMode":2,"KeyboardHook":0,"RedirectPrinters":false,"DisableWallpaper":true,"AllowFontSmoothing":false,"AllowDesktopComposition":false,"DisableFullWindowDrag":true,"DisableMenuAnims":true,"DisableThemes":true,"BitmapCachePersist":false,"AutoReconnect":false,"AuthLevel":0,"ConnectionType":2,"UseWebAuth":true}}"#),
    )
    .await;
    assert_eq!(code, StatusCode::OK);

    // 分组覆盖：剪贴板开 + 分辨率 1920*1200
    let (code, _) = req(
        &app,
        "PUT",
        "/api/groups/prod",
        Some(r#"{"resolution":"1920*1200","redirect_clipboard":true}"#),
    )
    .await;
    assert_eq!(code, StatusCode::OK);

    let (code, rdp) = req(&app, "GET", &format!("/api/connections/{id}/rdp"), None).await;
    assert_eq!(code, StatusCode::OK);
    let lines = rdp_lines(&rdp);
    assert!(lines.contains(&"desktopwidth:i:1920".into()), "{rdp}");
    assert!(lines.contains(&"redirectclipboard:i:1".into()), "分组覆盖应优先于全局 false: {rdp}");
    for k in [
        "use multimon:i:1",
        "session bpp:i:16",
        "displayconnectionbar:i:0",
        "audiomode:i:2",
        "keyboardhook:i:0",
        "redirectprinters:i:0",
        "connection type:i:2",
        "disable wallpaper:i:1",
        "allow font smoothing:i:0",
        "allow desktop composition:i:0",
        "disable full window drag:i:1",
        "disable menu anims:i:1",
        "disable themes:i:1",
        "bitmapcachepersistenable:i:0",
        "autoreconnection enabled:i:0",
    ] {
        assert!(lines.contains(&k.to_string()), "缺少 {k}\n{rdp}");
    }
    // 同键两次：尾部最后一次为准（auth 0 / credssp 0）
    assert!(lines.iter().filter(|l| l.starts_with("authentication level")).count() == 2);
    assert_eq!(lines.last().unwrap(), "enablecredsspsupport:i:0");
    assert!(lines.contains(&"authentication level:i:0".into()));
    // 密码绝不出现在 .rdp 文本
    assert!(!rdp.contains("TOPSECRET-XYZ"));
    // 基础键仍在
    assert_eq!(lines[0], "full address:s:10.0.0.8:3389");
    assert!(lines.contains(&"drivestoredirect:s:D:\\;".into()));
    }

#[tokio::test]
async fn connect_writes_last_connected_and_recent_sort_applies() {
    let p = tmp_db("recent");
    let launcher = Arc::new(RecordingLauncher::new());
    let app = app_with(&p, launcher.clone());

    for h in ["a.local", "b.local", "c.local"] {
        let _ = req(&app, "POST", "/api/connections", Some(&format!(r#"{{"host":"{h}","port":3389,"secret":"x"}}"#))).await;
    }
    // 初始 manual：按 SortOrder/Id
    let list: Vec<serde_json::Value> = json_of(&app, "GET", "/api/connections", None).await.as_array().unwrap().clone();
    assert_eq!(list.iter().map(|c| c["host"].as_str().unwrap()).collect::<Vec<_>>(), ["a.local", "b.local", "c.local"]);
    assert_eq!(list[0]["last_connected_at"], 0);

    // 连接 b（id=2）
    let (code, body) = req(&app, "POST", "/api/connections/2/connect", None).await;
    assert_eq!(code, StatusCode::OK, "{body}");
    // 回写 last_connected_at > 0（manual 排序下顺序不变）
    let list: Vec<serde_json::Value> = json_of(&app, "GET", "/api/connections", None).await.as_array().unwrap().clone();
    assert!(list[1]["last_connected_at"].as_i64().unwrap() > 0, "{list:?}");
    assert_eq!(list[0]["host"], "a.local");

    // 切 sort_mode=recent：b 排最前（最近连接优先）
    let _ = req(&app, "PUT", "/api/settings", Some(r#"{"sort_mode":"recent"}"#)).await;
    let list: Vec<serde_json::Value> = json_of(&app, "GET", "/api/connections", None).await.as_array().unwrap().clone();
    assert_eq!(list[0]["host"], "b.local", "recent 排序：最近连接应排第一");
    // 再连接 c → c 排第一（last_connected_at 是 Unix 秒粒度，跨秒才严格有序，等 1.1s）
    tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
    let _ = req(&app, "POST", "/api/connections/3/connect", None).await;
    let list: Vec<serde_json::Value> = json_of(&app, "GET", "/api/connections", None).await.as_array().unwrap().clone();
    assert_eq!(list[0]["host"], "c.local");
    assert_eq!(list[1]["host"], "b.local");
    // 失败连接不回写时间
    launcher.fail.store(1, Ordering::Relaxed);
    let (code, _) = req(&app, "POST", "/api/connections/1/connect", None).await;
    assert_eq!(code, StatusCode::BAD_GATEWAY);
    let list: Vec<serde_json::Value> = json_of(&app, "GET", "/api/connections", None).await.as_array().unwrap().clone();
    assert_eq!(list.iter().find(|c| c["host"] == "a.local").unwrap()["last_connected_at"], 0);
    }

#[tokio::test]
async fn master_password_set_change_remove_flow() {
    let p = tmp_db("master");
    let launcher = Arc::new(RecordingLauncher::new());
    let app = app_with(&p, launcher.clone());
    let _ = req(&app, "POST", "/api/connections", Some(r#"{"host":"a.local","port":3389,"secret":"pw-a"}"#)).await;
    let _ = req(&app, "POST", "/api/connections", Some(r#"{"host":"b.local","port":3389,"secret":"pw-b"}"#)).await;

    // 设置主密码（首次无需旧密码）→ 全部条目 M1$
    let (code, body) = req(&app, "POST", "/api/master/set", Some(r#"{"new_pw":"master-1","old_pw":""}"#)).await;
    assert_eq!(code, StatusCode::OK, "{body}");
    let v: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["reencrypted"], 2);
    let list: Vec<serde_json::Value> = json_of(&app, "GET", "/api/connections", None).await.as_array().unwrap().clone();
    assert!(list.iter().all(|c| c["secret_prefix"] == "M1$"), "{list:?}");
    let st = json_of(&app, "GET", "/api/state", None).await;
    assert_eq!(st["master_configured"], true);
    assert_eq!(st["unlocked"], true);
    // 密文可解（连接仍能读到明文，且 .rdp 不回显）
    let (code, _) = req(&app, "POST", "/api/connections/1/connect", None).await;
    assert_eq!(code, StatusCode::OK);
    assert_eq!(launcher.calls.lock().unwrap().last().unwrap().secret, "pw-a");

    // 锁定 → 未解锁态：走未解锁分支改主密码，旧密码错 → 400
    let (code, _) = req(&app, "POST", "/api/session/lock", None).await;
    assert_eq!(code, StatusCode::OK);
    let st = json_of(&app, "GET", "/api/state", None).await;
    assert_eq!(st["unlocked"], false);
    let (code, body) = req(&app, "POST", "/api/master/set", Some(r#"{"new_pw":"master-2","old_pw":"wrong"}"#)).await;
    assert_eq!(code, StatusCode::BAD_REQUEST);
    assert!(body.contains("原主密码不正确"), "{body}");
    // 旧密码正确 → 改密成功（M1$ 换新密钥重加密）
    let (code, body) = req(&app, "POST", "/api/master/set", Some(r#"{"new_pw":"master-2","old_pw":"master-1"}"#)).await;
    assert_eq!(code, StatusCode::OK, "{body}");
    assert!(json_of(&app, "GET", "/api/state", None).await["unlocked"] == true);

    // 新主密码在重启（新 Repo）后可解锁：构造新 app 共享同一 DB 文件
    let app2 = app_with(&p, launcher.clone());
    let st = json_of(&app2, "GET", "/api/state", None).await;
    assert_eq!(st["master_configured"], true);
    assert_eq!(st["unlocked"], false);
    let (code, _) = req(&app2, "POST", "/api/session/unlock", Some(r#"{"pw":"master-1"}"#)).await;
    assert_eq!(code, StatusCode::BAD_REQUEST, "旧主密码必须失效");
    let (code, _) = req(&app2, "POST", "/api/session/unlock", Some(r#"{"pw":"master-2"}"#)).await;
    assert_eq!(code, StatusCode::OK);
    let (code, _) = req(&app2, "POST", "/api/connections/2/connect", None).await;
    assert_eq!(code, StatusCode::OK);
    assert_eq!(launcher.calls.lock().unwrap().last().unwrap().secret, "pw-b");

    // 移除主密码（已解锁直接成功）→ 回退 L1$
    let (code, body) = req(&app2, "POST", "/api/master/set", Some(r#"{"new_pw":"","old_pw":""}"#)).await;
    assert_eq!(code, StatusCode::OK, "{body}");
    let list: Vec<serde_json::Value> = json_of(&app2, "GET", "/api/connections", None).await.as_array().unwrap().clone();
    assert!(list.iter().all(|c| c["secret_prefix"] == "L1$"), "{list:?}");
    assert_eq!(json_of(&app2, "GET", "/api/state", None).await["master_configured"], false);
    // 解锁后仍可连接（L1$ 本机密钥）
    let (code, _) = req(&app2, "POST", "/api/connections/1/connect", None).await;
    assert_eq!(code, StatusCode::OK);
    }

#[tokio::test]
async fn batch_connect_and_repair_credential() {
    let p = tmp_db("batch");
    let launcher = Arc::new(RecordingLauncher::new());
    let app = app_with(&p, launcher.clone());
    for h in ["a.local", "b.local", "c.local"] {
        let _ = req(&app, "POST", "/api/connections", Some(&format!(r#"{{"host":"{h}","port":3389,"secret":"s"}}"#))).await;
    }

    // 空 ids → 400
    let (code, _) = req(&app, "POST", "/api/connections/batch-connect", Some(r#"{"ids":[]}"#)).await;
    assert_eq!(code, StatusCode::BAD_REQUEST);
    // 单条不存在 → 不中断其余，结果里标 ok=false
    let (code, body) = req(&app, "POST", "/api/connections/batch-connect", Some(r#"{"ids":[1,999,3]}"#)).await;
    assert_eq!(code, StatusCode::OK, "{body}");
    let v: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["ok_count"], 2);
    let results = v["results"].as_array().unwrap();
    assert_eq!(results.len(), 3);
    assert_eq!(results[0]["ok"], true);
    assert_eq!(results[1]["ok"], false);
    assert_eq!(results[2]["ok"], true);
    assert_eq!(launcher.calls.lock().unwrap().len(), 2, "只应拉起成功条目");
    // 批量连接同样回写 last_connected_at
    let list: Vec<serde_json::Value> = json_of(&app, "GET", "/api/connections", None).await.as_array().unwrap().clone();
    assert!(list[0]["last_connected_at"].as_i64().unwrap() > 0);
    assert_eq!(list[1]["last_connected_at"], 0, "未连接的 b 不应回写");

    // 修复凭证：空主机 400；正常主机 200
    let (code, _) = req(&app, "POST", "/api/credentials/repair", Some(r#"{"host":"  "}"#)).await;
    assert_eq!(code, StatusCode::BAD_REQUEST);
    let (code, body) = req(&app, "POST", "/api/credentials/repair", Some(r#"{"host":"a.local"}"#)).await;
    assert_eq!(code, StatusCode::OK, "{body}");
    let v: serde_json::Value = serde_json::from_str(&body).unwrap();
    // 测试 app 未安装平台钩子 → cleared=false，ok=false（不再假报 ok:true）；消息里回主机名
    assert_eq!(v["cleared"], false);
    assert_eq!(v["ok"], false);
    assert!(v["message"].as_str().unwrap().contains("a.local"));
    }

#[tokio::test]
async fn new_routes_require_token() {
    let p = tmp_db("routes-token");
    let launcher = Arc::new(RecordingLauncher::new());
    let app = app_with(&p, launcher);
    for (m, uri, body) in [
        ("POST", "/api/connections/batch-connect", Some(r#"{"ids":[1]}"#)),
        ("POST", "/api/credentials/repair", Some(r#"{"host":"a"}"#)),
        ("POST", "/api/master/set", Some(r#"{"new_pw":"x"}"#)),
    ] {
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(m)
                    .uri(uri)
                    .header("content-type", "application/json")
                    .body(Body::from(body.unwrap().to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED, "{m} {uri}");
    }
    }


#[tokio::test]
async fn backup_export_and_import_roundtrip_via_http() {
    let p = tmp_db("backup-http");
    let launcher = Arc::new(RecordingLauncher::new());

    // 准备：库 A（2 条连接 + 设置 1600*900），导出备份字节
    let app_a = app_with(&p, launcher.clone());
    let _ = req(&app_a, "POST", "/api/connections", Some(r#"{"host":"a.local","port":3389,"secret":"pw-a"}"#)).await;
    let _ = req(&app_a, "POST", "/api/connections", Some(r#"{"host":"b.local","port":3390,"secret":"pw-b"}"#)).await;
    let _ = req(&app_a, "PUT", "/api/settings", Some(r#"{"resolution":"1600*900","sort_mode":"recent"}"#)).await;
    let (code, backup_bytes) = req_bytes(&app_a, "GET", "/api/backup/export", "tok", None).await;
    assert_eq!(code, StatusCode::OK);
    assert!(backup_bytes.len() > 1024, "导出应是完整 SQLite 文件");
    assert_eq!(&backup_bytes[..16], b"SQLite format 3\0");

    // 库 B（独立文件）：只有 1 条连接，且设置不同
    let p2 = tmp_db("backup-http2");
    let app_b = app_with(&p2, launcher.clone());
    let _ = req(&app_b, "POST", "/api/connections", Some(r#"{"host":"only.local","port":3389,"secret":"pw-x"}"#)).await;
    let _ = req(&app_b, "PUT", "/api/settings", Some(r#"{"resolution":"1024*768"}"#)).await;
    let list: Vec<serde_json::Value> = json_of(&app_b, "GET", "/api/connections", None).await.as_array().unwrap().clone();
    assert_eq!(list.len(), 1);

    // 导入备份到库 B → 变成 A 的内容
    let (code, body) = post_raw(&app_b, "/api/backup/import", "tok", backup_bytes.clone()).await;
    assert_eq!(code, StatusCode::OK, "{body}");
    let v: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["ok"], true);
    assert_eq!(v["count"], 2);
    let list: Vec<serde_json::Value> = json_of(&app_b, "GET", "/api/connections", None).await.as_array().unwrap().clone();
    assert_eq!(list.iter().map(|c| c["host"].as_str().unwrap()).collect::<Vec<_>>(), ["a.local", "b.local"]);
    // 设置也跟着换（1600*900 + recent）
    let st = json_of(&app_b, "GET", "/api/settings", None).await;
    assert_eq!(st["defaults"]["resolution"], "1600*900");
    assert_eq!(st["defaults"]["sort_mode"], "recent");
    // 导入后的密文可解密（连接成功 = 明文可用）
    let (code, _) = req(&app_b, "POST", "/api/connections/1/connect", None).await;
    assert_eq!(code, StatusCode::OK);
    assert_eq!(launcher.calls.lock().unwrap().last().unwrap().secret, "pw-a");

    // 非法文件：原库不动
    let (code, body) = post_raw(&app_b, "/api/backup/import", "tok", b"this is not sqlite".to_vec()).await;
    assert_eq!(code, StatusCode::BAD_REQUEST, "{body}");
    let list: Vec<serde_json::Value> = json_of(&app_b, "GET", "/api/connections", None).await.as_array().unwrap().clone();
    assert_eq!(list.len(), 2, "非法导入后原库必须保持 2 条");
    // 空体：400
    let (code, _) = post_raw(&app_b, "/api/backup/import", "tok", Vec::new()).await;
    assert_eq!(code, StatusCode::BAD_REQUEST);

    // 无令牌：401（导出与导入都要鉴权）
    let (code, _) = req_bytes(&app_b, "GET", "/api/backup/export", "bad", None).await;
    assert_eq!(code, StatusCode::UNAUTHORIZED);
    let (code, _) = post_raw(&app_b, "/api/backup/import", "bad", backup_bytes.clone()).await;
    assert_eq!(code, StatusCode::UNAUTHORIZED);

        shulian_core::db::cleanup_test_files(&p2);
}

#[tokio::test]
async fn backup_import_resets_master_and_launch_gate() {
    // 目标库无主密码；导入一个「有启动密码 + 有主密码」的库 → 门禁重新关上、主密码需重新解锁
    let p_src = tmp_db("backup-src-master");
    let launcher = Arc::new(RecordingLauncher::new());
    let app_src = app_with(&p_src, launcher.clone());
    let _ = req(&app_src, "POST", "/api/connections", Some(r#"{"host":"m.local","port":3389,"secret":"pw-m"}"#)).await;
    let (code, body) = req(&app_src, "POST", "/api/master/set", Some(r#"{"new_pw":"M@ster-1","old_pw":""}"#)).await;
    assert_eq!(code, StatusCode::OK, "{body}");
    let (code, body) = req(&app_src, "POST", "/api/launch/set", Some(r#"{"new_secret":"S3ttings-Pw1","old_secret":"","remove":false}"#)).await;
    assert_eq!(code, StatusCode::OK, "{body}");
    let (code, backup) = req_bytes(&app_src, "GET", "/api/backup/export", "tok", None).await;
    assert_eq!(code, StatusCode::OK);

    let p_dst = tmp_db("backup-dst-master");
    let app_dst = app_with(&p_dst, launcher.clone());
    let (code, body) = post_raw(&app_dst, "/api/backup/import", "tok", backup).await;
    assert_eq!(code, StatusCode::OK, "{body}");
    let v: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["master_configured"], true);
    assert_eq!(v["launch_configured"], true);
    assert_eq!(v["launch_unlocked"], false, "导入带启动密码的库后门禁必须重新关上");
    // 导入响应之后的本会话业务接口应 423（门禁重关）
    let (code, _) = req(&app_dst, "GET", "/api/connections", None).await;
    assert_eq!(code, StatusCode::LOCKED);
    // 启动密码解锁后可读
    let (code, _) = req(&app_dst, "POST", "/api/launch/unlock", Some(r#"{"secret":"S3ttings-Pw1"}"#)).await;
    assert_eq!(code, StatusCode::OK);
    let list: Vec<serde_json::Value> = json_of(&app_dst, "GET", "/api/connections", None).await.as_array().unwrap().clone();
    assert_eq!(list.len(), 1);
    assert_eq!(list[0]["secret_prefix"], "M1$");
    // 导入后主密码解锁态被清空：未解锁时 /api/state 显示 unlocked=false
    assert_eq!(json_of(&app_dst, "GET", "/api/state", None).await["unlocked"], false);
    // 用主密码解锁 → 能解密并连接
    let (code, body) = req(&app_dst, "POST", "/api/session/unlock", Some(r#"{"pw":"M@ster-1"}"#)).await;
    assert_eq!(code, StatusCode::OK, "{body}");
    let (code, _) = req(&app_dst, "POST", "/api/connections/1/connect", None).await;
    assert_eq!(code, StatusCode::OK);
    assert_eq!(launcher.calls.lock().unwrap().last().unwrap().secret, "pw-m");

    shulian_core::db::cleanup_test_files(&p_src);
    shulian_core::db::cleanup_test_files(&p_dst);
}

/// 发原始字节请求体（非 JSON），返回 (状态码, 响应字节)。
async fn req_bytes(app: &Router, method: &str, uri: &str, token: &str, body: Option<Vec<u8>>) -> (StatusCode, Vec<u8>) {
    let mut b = Request::builder().method(method).uri(uri).header("x-shulian-token", token);
    if body.is_some() {
        b = b.header("content-type", "application/octet-stream");
    }
    let resp = app
        .clone()
        .oneshot(b.body(body.map(Body::from).unwrap_or_else(Body::empty)).unwrap())
        .await
        .unwrap();
    let status = resp.status();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    (status, bytes.to_vec())
}

async fn post_raw(app: &Router, uri: &str, token: &str, body: Vec<u8>) -> (StatusCode, String) {
    let (code, bytes) = req_bytes(app, "POST", uri, token, Some(body)).await;
    (code, String::from_utf8_lossy(&bytes).to_string())
}

#[tokio::test]
async fn master_locked_connect_returns_409_code_master_locked() {
    let p = tmp_db("mlock-http");
    let launcher = Arc::new(RecordingLauncher::new());
    let app = app_with(&p, launcher);
    req(&app, "POST", "/api/connections", Some(r#"{"host":"m1.local","port":3389,"secret":"pw"}"#)).await;
    req(&app, "POST", "/api/master/set", Some(r#"{"new_pw":"mpw","old_pw":""}"#)).await;

    // 新 Repo（未解锁主密码）共享同一 DB 文件
    let app2 = app_with(&p, Arc::new(RecordingLauncher::new()));
    let (code, body) = req(&app2, "POST", "/api/connections/1/connect", None).await;
    assert_eq!(code, StatusCode::CONFLICT, "{body}");
    let v: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["code"], "master_locked", "{body}");

    // 未解锁时写入新密码也是 400（提示解锁），不是 423（不能误触启动门禁框）
    let (code, _) = req(&app2, "POST", "/api/connections", Some(r#"{"host":"x.local","secret":"p"}"#)).await;
    assert_eq!(code, StatusCode::BAD_REQUEST);
    }

#[tokio::test]
async fn update_and_connect_missing_id_return_404() {
    let p = tmp_db("404");
    let app = app_with(&p, Arc::new(RecordingLauncher::new()));
    let (code, _) = req(&app, "PUT", "/api/connections/8888", Some(r#"{"host":"h"}"#)).await;
    assert_eq!(code, StatusCode::NOT_FOUND);
    let (code, _) = req(&app, "POST", "/api/connections/8888/connect", None).await;
    assert_eq!(code, StatusCode::NOT_FOUND);
    let (code, _) = req(&app, "GET", "/api/connections/8888/rdp", None).await;
    assert_eq!(code, StatusCode::NOT_FOUND);
    }

#[tokio::test]
async fn settings_route_triggers_change_hook_and_validates_resolution() {
    let p = tmp_db("hook");
    let db = Database::open(&p).unwrap();
    let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
    let seen_cb = seen.clone();
    let state = Arc::new(AppState {
        repo: Mutex::new(Repo::new(db, Box::new(AesLocalProtector::new(b"", "m", "L1$")))),
        token: "tok".into(),
        launcher: Arc::new(RecordingLauncher::new()),
        admin: Arc::new(shulian_core::platform::UnavailableServerAdmin),
        on_settings_changed: Some(Arc::new(move |s| {
            seen_cb.lock().unwrap().push(s.topmost);
        })),
        local_admin_lock: tokio::sync::Mutex::new(()),
    });
    let app = TestApp { router: Some(router(state)), paths: vec![p.clone()] };
    let (code, _) = req(&app, "PUT", "/api/settings", Some(r#"{"topmost":true}"#)).await;
    assert_eq!(code, StatusCode::OK);
    assert_eq!(seen.lock().unwrap().as_slice(), &[true], "保存设置后必须触发 on_settings_changed");

    // 非法分辨率拒绝且不动库
    let (code, body) = req(&app, "PUT", "/api/settings", Some(r#"{"resolution":"abc*def"}"#)).await;
    assert_eq!(code, StatusCode::BAD_REQUEST, "{body}");
    // 「全屏」保存后原样保留（不被归一化成默认 1920*1080）
    let (code, _) = req(&app, "PUT", "/api/settings", Some(r#"{"resolution":"全屏"}"#)).await;
    assert_eq!(code, StatusCode::OK);
    assert_eq!(json_of(&app, "GET", "/api/settings", None).await["defaults"]["resolution"], "全屏");
    // local-rdp 非法端口类型/范围全部 400 中文错误而非 422
    let (code, body) = req(&app, "POST", "/api/local-rdp/port", Some(r#"{"port":70000}"#)).await;
    assert_eq!(code, StatusCode::BAD_REQUEST);
    assert!(body.contains("端口范围"), "{body}");
    }

#[tokio::test]
async fn group_list_endpoint_and_case_insensitive_override() {
    let p = tmp_db("groups");
    let app = app_with(&p, Arc::new(RecordingLauncher::new()));
    let (code, _) = req(&app, "PUT", "/api/groups/Prod", Some(r#"{"resolution":"全屏","redirect_local_drive":false}"#)).await;
    assert_eq!(code, StatusCode::OK);
    let list = json_of(&app, "GET", "/api/groups", None).await;
    assert_eq!(list.as_array().unwrap().len(), 1);
    assert_eq!(list[0], "Prod");
    // 大小写不同读取命中同一组
    let g = json_of(&app, "GET", "/api/groups/prod", None).await;
    assert_eq!(g["resolution"], "全屏");
    assert_eq!(g["redirect_local_drive"], false);
    // 空组名 400
    let (code, _) = req(&app, "PUT", "/api/groups/%20%20", Some(r#"{"resolution":"1920*1080"}"#)).await;
    assert_eq!(code, StatusCode::BAD_REQUEST);
    // 全继承清除
    req(&app, "PUT", "/api/groups/PROD", Some(r#"{}"#)).await;
    assert_eq!(json_of(&app, "GET", "/api/groups", None).await.as_array().unwrap().len(), 0);
    }
