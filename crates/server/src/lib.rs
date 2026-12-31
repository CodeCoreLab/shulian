//! shulian-server：本地 HTTP 服务（形态 A / Tauri 壳共用）。
//!
//! 安全边界：
//! - 只绑 127.0.0.1（随机端口或固定端口）
//! - 所有 /api/* 要求 `X-Shulian-Token` 头（启动期随机 128-bit，常量时间比较）
//! - 静态 UI 嵌入二进制（rust-embed），不读磁盘路径，避免目录穿越面

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, Path, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post, put};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use shulian_core::model::{ConnectionItem, GroupOptions};
use shulian_core::platform::{LocalServerAdmin, RdpLauncher};
use shulian_core::service::{ConnectionForm, Repo};
use shulian_core::settings::AppSettings;
use shulian_core::rdp::{self, GlobalDefaults, RdpOptions};

/// 运行期状态。Repo 含主密码解锁态，必须串行访问（桌面单用户，锁粒度到请求即可）。
pub struct AppState {
    pub repo: Mutex<Repo>,
    pub token: String,
    pub launcher: Arc<dyn RdpLauncher>,
    /// 本机远程桌面服务管理（Windows：只读走注册表，写走 helper + UAC）。
    pub admin: Arc<dyn LocalServerAdmin>,
    /// 设置保存/备份导入成功后的可选回调（Tauri 壳据此即时应用置顶/托盘/自启行为，无需重启）。
    pub on_settings_changed: Option<SettingsChangeHook>,
    /// 串行化本机远程桌面写操作（改端口/启停）：防止并发请求交错执行 xrdp.ini 改写与 systemctl restart。
    pub local_admin_lock: tokio::sync::Mutex<()>,
}

impl AppState {
    fn notify_settings_changed(&self, s: &AppSettings) {
        if let Some(cb) = &self.on_settings_changed {
            cb(s);
        }
    }
}

pub type Shared = Arc<AppState>;

/// 设置变更回调类型（窗口行为实时同步给桌面壳）。
pub type SettingsChangeHook = Arc<dyn Fn(&AppSettings) + Send + Sync>;

#[derive(Debug)]
pub struct ApiError {
    pub error: String,
    pub status: StatusCode,
    pub code: Option<&'static str>,
}

impl ApiError {
    pub fn new(status: StatusCode, msg: impl Into<String>) -> Self {
        Self { error: msg.into(), status, code: None }
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        match self.code {
            Some(c) => (self.status, Json(json!({ "error": self.error, "code": c }))).into_response(),
            None => (self.status, Json(json!({ "error": self.error }))).into_response(),
        }
    }
}

impl From<shulian_core::service::ServiceError> for ApiError {
    fn from(e: shulian_core::service::ServiceError) -> Self {
        use shulian_core::service::ServiceError;
        let status = match e {
            ServiceError::NotFound(_) => StatusCode::NOT_FOUND,
            ServiceError::Db(_) => StatusCode::INTERNAL_SERVER_ERROR,
            // 主密码未解锁 ≠ 启动密码门禁（后者用 423 弹门禁框）；用 409 + master_locked 区分
            ServiceError::Crypto(shulian_core::crypto::CryptoError::Locked) => StatusCode::CONFLICT,
            ServiceError::Crypto(_) | ServiceError::Invalid(_) => StatusCode::BAD_REQUEST,
        };
        // 数据库/底层内部错误不回显 SQL/路径细节，统一简明提示；业务与加密提示原样透出
        let msg = match (&status, &e) {
            (s, _) if *s == StatusCode::INTERNAL_SERVER_ERROR => "数据库操作失败，请检查数据库文件与磁盘空间".to_string(),
            _ => e.to_string(),
        };
        let code = match e {
            ServiceError::Crypto(shulian_core::crypto::CryptoError::Locked) => Some("master_locked"),
            _ => None,
        };
        ApiError { error: msg, status, code }
    }
}

fn err(code: StatusCode, msg: impl Into<String>) -> Response {
    (code, Json(json!({ "error": msg.into() }))).into_response()
}

/// 鉴权：缺失/不匹配一律 401，不回显期望值。
fn require_token(state: &Shared, headers: &HeaderMap) -> Result<(), Response> {
    let got = headers
        .get("x-shulian-token")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if shulian_core::service::token_eq(got, &state.token) {
        Ok(())
    } else {
        Err(err(StatusCode::UNAUTHORIZED, "缺少或无效的会话令牌"))
    }
}

/// 鉴权 + 启动密码门禁。
/// 顺序：先校验会话令牌（否则 401）；再查启动密码门禁（未通过 → 423）。
/// 门禁只放行 `/api/state`、`/api/launch/*`（白名单），其余业务路由全部拦截。
fn lock_repo(st: &Shared) -> Result<std::sync::MutexGuard<'_, Repo>, Response> {
    st.repo
        .lock()
        .map_err(|_| err(StatusCode::INTERNAL_SERVER_ERROR, "服务内部状态锁异常，请重启服务"))
}

fn guard(state: &Shared, headers: &HeaderMap) -> Result<(), Response> {
    require_token(state, headers)?;
    let open = {
        match state.repo.lock() {
            Ok(repo) => repo.launch_gate_open(),
            Err(_) => return Err(err(StatusCode::INTERNAL_SERVER_ERROR, "服务内部状态锁异常，请重启服务")),
        }
    };
    if open {
        Ok(())
    } else {
        Err((
            StatusCode::LOCKED,
            Json(json!({"error": "启动密码未解锁", "code": "launch_locked"})),
        )
            .into_response())
    }
}

#[derive(Debug, Deserialize)]
pub struct CreateReq {
    #[serde(flatten)]
    pub form: ConnectionFormDto,
}

#[derive(Debug, Clone, Deserialize, Serialize, Default)]
pub struct ConnectionFormDto {
    pub host: String,
    #[serde(default = "default_port")]
    pub port: i32,
    #[serde(default)]
    pub user_name: String,
    #[serde(default)]
    pub secret: String,
    #[serde(default)]
    pub remark: String,
    #[serde(default)]
    pub group_name: String,
}

fn default_port() -> i32 {
    3389
}

impl From<ConnectionFormDto> for ConnectionForm {
    fn from(d: ConnectionFormDto) -> Self {
        ConnectionForm {
            host: d.host,
            port: d.port,
            user_name: d.user_name,
            secret: d.secret,
            remark: d.remark,
            group_name: d.group_name,
        }
    }
}

/// 对外输出：永不返回密文与明文密码。
#[derive(Debug, Serialize)]
struct ConnectionView {
    id: i64,
    host: String,
    port: i32,
    user_name: String,
    remark: String,
    sort_order: i32,
    group_name: String,
    last_connected_at: i64,
    protocol: String,
    has_secret: bool,
    secret_prefix: String,
}

impl From<&ConnectionItem> for ConnectionView {
    fn from(c: &ConnectionItem) -> Self {
        Self {
            id: c.id,
            host: c.host.clone(),
            port: c.port,
            user_name: c.user_name.clone(),
            remark: c.remark.clone(),
            sort_order: c.sort_order,
            group_name: c.group_name.clone(),
            last_connected_at: c.last_connected_at,
            protocol: c.protocol.clone(),
            has_secret: !c.secret_cipher.is_empty(),
            secret_prefix: c.secret_cipher.chars().take(3).collect(),
        }
    }
}

#[derive(Debug, Serialize)]
struct StateResp {
    master_configured: bool,
    unlocked: bool,
    count: usize,
    version: &'static str,
    /// 是否配置了启动密码
    launch_configured: bool,
    /// 门禁是否放行（未配置 或 本会话已解锁）
    launch_unlocked: bool,
    /// 若处于锁定态，剩余秒数（0 = 未锁定）
    launch_locked_seconds: u64,
}

async fn get_state(State(st): State<Shared>, h: HeaderMap) -> Response {
    // /api/state 只需令牌：它是启动密码门禁的「状态查询」，门禁关着也必须能取
    if let Err(resp) = require_token(&st, &h) {
        return resp;
    }
    let repo = match lock_repo(&st) { Ok(r) => r, Err(resp) => return resp };
    let gate_open = repo.launch_gate_open();
    let count = if gate_open { repo.list_connections().map(|v| v.len()).unwrap_or(0) } else { 0 };
    Json(StateResp {
        master_configured: repo.is_master_configured(),
        unlocked: repo.has_master_key(),
        count,
        version: env!("CARGO_PKG_VERSION"),
        launch_configured: repo.launch_secret_configured(),
        launch_unlocked: repo.launch_gate_open(),
        launch_locked_seconds: now_launch_lock_remaining(&repo),
    })
    .into_response()
}

/// 当前时间（Unix 秒）下的启动密码锁定剩余秒数。
fn now_launch_lock_remaining(repo: &Repo) -> u64 {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    repo.launch_locked_remaining(now)
}

fn now_unix() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

#[derive(Debug, Deserialize)]
struct LaunchUnlockReq {
    secret: String,
}

/// 启动密码解锁（门禁关着也能调）。
async fn launch_unlock(
    State(st): State<Shared>,
    h: HeaderMap,
    Json(body): Json<LaunchUnlockReq>,
) -> Response {
    if let Err(resp) = require_token(&st, &h) {
        return resp;
    }
    let mut repo = match lock_repo(&st) { Ok(r) => r, Err(resp) => return resp };
    use shulian_core::service_launch::LaunchUnlock;
    match repo.unlock_launch(&body.secret, now_unix()) {
        LaunchUnlock::Ok | LaunchUnlock::NotConfigured => Json(json!({"ok": true})).into_response(),
        LaunchUnlock::Wrong { remaining } => (
            StatusCode::BAD_REQUEST,
            Json(json!({"error": format!("启动密码错误，剩余 {remaining} 次尝试"), "remaining": remaining, "code": "wrong"})),
        )
            .into_response(),
        LaunchUnlock::Locked { seconds } => (
            StatusCode::LOCKED,
            Json(json!({"error": format!("启动密码已锁定，请 {} 秒后重试", seconds), "seconds": seconds, "code": "locked"})),
        )
            .into_response(),
    }
}

#[derive(Debug, Deserialize)]
struct LaunchSetReq {
    /// 新密码；为空 = 想移除启动密码（走 remove）。
    new_secret: String,
    #[serde(default)]
    old_secret: String,
    #[serde(default)]
    remove: bool,
}

/// 设置/修改/移除启动密码（门禁关着也能调：改密码本身用 old_secret 校验）。
async fn launch_set(
    State(st): State<Shared>,
    h: HeaderMap,
    Json(body): Json<LaunchSetReq>,
) -> Response {
    if let Err(resp) = require_token(&st, &h) {
        return resp;
    }
    let mut repo = match lock_repo(&st) { Ok(r) => r, Err(resp) => return resp };
    let r = if body.remove {
        repo.remove_launch_secret(&body.old_secret).map(|_| "已移除启动密码")
    } else {
        repo.set_launch_secret(
            &body.new_secret,
            if body.old_secret.is_empty() { None } else { Some(&body.old_secret) },
            now_unix(),
        )
        .map(|_| "已保存启动密码")
    };
    match r {
        Ok(msg) => Json(json!({"ok": true, "message": msg})).into_response(),
        Err(e) => ApiError::from(e).into_response(),
    }
}

#[derive(Debug, Deserialize)]
struct UnlockReq {
    pw: String,
}

async fn unlock(State(st): State<Shared>, h: HeaderMap, Json(body): Json<UnlockReq>) -> Response {
    if let Err(resp) = guard(&st, &h) {
        return resp;
    }
    let mut repo = match lock_repo(&st) { Ok(r) => r, Err(resp) => return resp };
    let ok = repo.unlock_master(&body.pw);
    if ok {
        Json(json!({"ok": true})).into_response()
    } else {
        err(StatusCode::BAD_REQUEST, "主密码错误或未配置")
    }
}

async fn lock(State(st): State<Shared>, h: HeaderMap) -> Response {
    if let Err(resp) = guard(&st, &h) {
        return resp;
    }
    let mut repo = match lock_repo(&st) { Ok(r) => r, Err(resp) => return resp };
    repo.lock_all();
    Json(json!({"ok": true, "launch_unlocked": repo.launch_gate_open()})).into_response()
}

async fn list_connections(State(st): State<Shared>, h: HeaderMap) -> Response {
    if let Err(resp) = guard(&st, &h) {
        return resp;
    }
    let repo = match lock_repo(&st) { Ok(r) => r, Err(resp) => return resp };
    match repo.list_connections() {
        Ok(list) => {
            let views: Vec<ConnectionView> = list.iter().map(ConnectionView::from).collect();
            Json(views).into_response()
        }
        Err(e) => ApiError::from(e).into_response(),
    }
}

async fn create_connection(
    State(st): State<Shared>,
    h: HeaderMap,
    Json(dto): Json<ConnectionFormDto>,
) -> Response {
    if let Err(resp) = guard(&st, &h) {
        return resp;
    }
    let repo = match lock_repo(&st) { Ok(r) => r, Err(resp) => return resp };
    match repo.create_connection(&ConnectionForm::from(dto)) {
        Ok(item) => (StatusCode::CREATED, Json(ConnectionView::from(&item))).into_response(),
        Err(e) => ApiError::from(e).into_response(),
    }
}

async fn update_connection(
    State(st): State<Shared>,
    h: HeaderMap,
    Path(id): Path<i64>,
    Json(dto): Json<ConnectionFormDto>,
) -> Response {
    if let Err(resp) = guard(&st, &h) {
        return resp;
    }
    let repo = match lock_repo(&st) { Ok(r) => r, Err(resp) => return resp };
    match repo.update_connection(id, &ConnectionForm::from(dto)) {
        Ok(item) => Json(ConnectionView::from(&item)).into_response(),
        Err(e) => ApiError::from(e).into_response(),
    }
}

async fn delete_connection(State(st): State<Shared>, h: HeaderMap, Path(id): Path<i64>) -> Response {
    if let Err(resp) = guard(&st, &h) {
        return resp;
    }
    let repo = match lock_repo(&st) { Ok(r) => r, Err(resp) => return resp };
    match repo.delete_connection(id) {
        Ok(()) => Json(json!({"ok": true})).into_response(),
        Err(e) => ApiError::from(e).into_response(),
    }
}

#[derive(Debug, Deserialize)]
struct ReorderReq {
    ids: Vec<i64>,
}

async fn reorder(State(st): State<Shared>, h: HeaderMap, Json(body): Json<ReorderReq>) -> Response {
    if let Err(resp) = guard(&st, &h) {
        return resp;
    }
    let repo = match lock_repo(&st) { Ok(r) => r, Err(resp) => return resp };
    match repo.reorder(&body.ids) {
        Ok(()) => Json(json!({"ok": true})).into_response(),
        Err(e) => ApiError::from(e).into_response(),
    }
}

#[derive(Debug, Deserialize)]
struct ProbeReq {
    #[serde(default)]
    ids: Option<Vec<i64>>,
}

#[derive(Debug, Serialize)]
struct ProbeResult {
    id: i64,
    online: bool,
}

/// 批量探活：20 并发上限（与现版 SemaphoreSlim(20) 一致）。用 spawn_blocking 避免阻塞 tokio worker。
async fn probe(State(st): State<Shared>, h: HeaderMap, Json(body): Json<ProbeReq>) -> Response {
    if let Err(resp) = guard(&st, &h) {
        return resp;
    }
    let targets: Vec<(i64, String, i32)> = {
        let repo = match lock_repo(&st) { Ok(r) => r, Err(resp) => return resp };
        match repo.list_connections() {
            Ok(list) => list
                .into_iter()
                .filter(|c| match &body.ids {
                    Some(ids) => ids.contains(&c.id),
                    None => true,
                })
                .map(|c| (c.id, c.host, c.port))
                .collect(),
            Err(e) => return ApiError::from(e).into_response(),
        }
    };
    let sem = Arc::new(tokio::sync::Semaphore::new(shulian_core::probe::MAX_CONCURRENCY));
    let mut tasks = Vec::with_capacity(targets.len());
    for (id, host, port) in targets {
        let sem = sem.clone();
        tasks.push(tokio::spawn(async move {
            let _permit = sem.acquire_owned().await.ok();
            let online = tokio::task::spawn_blocking(move || {
                shulian_core::probe::probe(&host, port, shulian_core::probe::DEFAULT_TIMEOUT_MS)
            })
            .await
            .unwrap_or(false);
            ProbeResult { id, online }
        }));
    }
    let mut out = Vec::new();
    for t in tasks {
        if let Ok(r) = t.await {
            out.push(r);
        }
    }
    Json(out).into_response()
}

#[derive(Debug, Serialize)]
struct SettingsResp {
    defaults: AppSettings,
    /// 原版分辨率预设（11 项，首项「全屏」）
    resolution_presets: &'static [&'static str],
}

fn read_settings(repo: &Repo) -> AppSettings {
    AppSettings::load(&repo.db)
}

fn read_global(repo: &Repo) -> GlobalDefaultsView {
    let s = read_settings(repo);
    GlobalDefaultsView::from_settings(&s)
}

/// 全局设置 → RDP 合并用的默认值。
struct GlobalDefaultsView {
    resolution: String,
    redirect_drive: bool,
    local_drive_letter: String,
    force_console: bool,
    verify_server_cert: bool,
    redirect_clipboard: bool,
    advanced: shulian_core::rdp::AdvancedOptions,
}

impl GlobalDefaultsView {
    fn from_settings(s: &AppSettings) -> Self {
        Self {
            resolution: s.resolution.clone(),
            redirect_drive: s.redirect_drive,
            local_drive_letter: s.local_drive_letter.clone(),
            force_console: s.force_console,
            verify_server_cert: s.verify_server_cert,
            redirect_clipboard: s.redirect_clipboard,
            advanced: s.advanced.clone(),
        }
    }
    fn to_rdp_defaults(&self) -> GlobalDefaults {
        let (w, h) = rdp::parse_resolution(&self.resolution);
        GlobalDefaults {
            width: w,
            height: h,
            redirect_local_drive: self.redirect_drive,
            local_drive_letter: self.local_drive_letter.clone(),
            force_console: self.force_console,
            verify_server_cert: self.verify_server_cert,
            redirect_clipboard: self.redirect_clipboard,
            advanced: self.advanced.clone(),
        }
    }
}

async fn get_settings(State(st): State<Shared>, h: HeaderMap) -> Response {
    if let Err(resp) = guard(&st, &h) {
        return resp;
    }
    let repo = match lock_repo(&st) { Ok(r) => r, Err(resp) => return resp };
    Json(SettingsResp {
        defaults: read_settings(&repo),
        resolution_presets: &shulian_core::settings::RESOLUTION_PRESETS,
    })
    .into_response()
}

/// 全量写入。缺省字段按当前值补齐（PATCH 语义），校验失败 400 不写库。
#[derive(Debug, Deserialize)]
struct PutSettingsReq {
    #[serde(default)]
    resolution: Option<String>,
    #[serde(default)]
    redirect_drive: Option<bool>,
    #[serde(default)]
    local_drive_letter: Option<String>,
    #[serde(default)]
    force_console: Option<bool>,
    #[serde(default)]
    redirect_clipboard: Option<bool>,
    #[serde(default)]
    sort_mode: Option<String>,
    #[serde(default)]
    auto_start: Option<bool>,
    #[serde(default)]
    close_to_tray: Option<bool>,
    #[serde(default)]
    minimize_to_tray: Option<bool>,
    #[serde(default)]
    esc_to_tray: Option<bool>,
    #[serde(default)]
    topmost: Option<bool>,
    #[serde(default)]
    verify_server_cert: Option<bool>,
    #[serde(default)]
    advanced: Option<Value>,
}

/// 把 camelCase / snake_case 的 advanced 键映射到 PascalCase（前端与 C# 用 PascalCase）。
fn canonical_advanced_key(k: &str) -> &str {
    const MAP: &[(&str, &str)] = &[
        ("is_preset", "IsPreset"), ("IsPreset", "IsPreset"), ("isPreset", "IsPreset"),
        ("use_multi_mon", "UseMultiMon"), ("useMultiMon", "UseMultiMon"), ("UseMultiMon", "UseMultiMon"),
        ("color_depth", "ColorDepth"), ("colorDepth", "ColorDepth"), ("ColorDepth", "ColorDepth"),
        ("show_connection_bar", "ShowConnectionBar"), ("showConnectionBar", "ShowConnectionBar"), ("ShowConnectionBar", "ShowConnectionBar"),
        ("audio_mode", "AudioMode"), ("audioMode", "AudioMode"), ("AudioMode", "AudioMode"),
        ("keyboard_hook", "KeyboardHook"), ("keyboardHook", "KeyboardHook"), ("KeyboardHook", "KeyboardHook"),
        ("redirect_printers", "RedirectPrinters"), ("redirectPrinters", "RedirectPrinters"), ("RedirectPrinters", "RedirectPrinters"),
        ("disable_wallpaper", "DisableWallpaper"), ("disableWallpaper", "DisableWallpaper"), ("DisableWallpaper", "DisableWallpaper"),
        ("allow_font_smoothing", "AllowFontSmoothing"), ("allowFontSmoothing", "AllowFontSmoothing"), ("AllowFontSmoothing", "AllowFontSmoothing"),
        ("allow_desktop_composition", "AllowDesktopComposition"), ("allowDesktopComposition", "AllowDesktopComposition"), ("AllowDesktopComposition", "AllowDesktopComposition"),
        ("disable_full_window_drag", "DisableFullWindowDrag"), ("disableFullWindowDrag", "DisableFullWindowDrag"), ("DisableFullWindowDrag", "DisableFullWindowDrag"),
        ("disable_menu_anims", "DisableMenuAnims"), ("disableMenuAnims", "DisableMenuAnims"), ("DisableMenuAnims", "DisableMenuAnims"),
        ("disable_themes", "DisableThemes"), ("disableThemes", "DisableThemes"), ("DisableThemes", "DisableThemes"),
        ("bitmap_cache_persist", "BitmapCachePersist"), ("bitmapCachePersist", "BitmapCachePersist"), ("BitmapCachePersist", "BitmapCachePersist"),
        ("auto_reconnect", "AutoReconnect"), ("autoReconnect", "AutoReconnect"), ("AutoReconnect", "AutoReconnect"),
        ("auth_level", "AuthLevel"), ("authLevel", "AuthLevel"), ("AuthLevel", "AuthLevel"),
        ("connection_type", "ConnectionType"), ("connectionType", "ConnectionType"), ("ConnectionType", "ConnectionType"),
        ("use_web_auth", "UseWebAuth"), ("useWebAuth", "UseWebAuth"), ("UseWebAuth", "UseWebAuth"),
    ];
    MAP.iter().find(|(from, _)| *from == k).map(|(_, to)| *to).unwrap_or(k)
}

async fn put_settings(State(st): State<Shared>, h: HeaderMap, Json(b): Json<PutSettingsReq>) -> Response {
    if let Err(resp) = guard(&st, &h) {
        return resp;
    }
    let repo = match lock_repo(&st) { Ok(r) => r, Err(resp) => return resp };
    let mut s = AppSettings::load(&repo.db);
    if let Some(v) = b.resolution {
        match shulian_core::settings::normalize_resolution(&v) {
            Ok(norm) => s.resolution = norm,
            Err(m) => return err(StatusCode::BAD_REQUEST, m),
        }
    }
    if let Some(v) = b.redirect_drive { s.redirect_drive = v; }
    if let Some(v) = b.local_drive_letter {
        let t = v.trim();
        s.local_drive_letter = if t.is_empty() || t == "全部盘符" { "*".into() } else { t.to_string() };
    }
    if let Some(v) = b.force_console { s.force_console = v; }
    if let Some(v) = b.redirect_clipboard { s.redirect_clipboard = v; }
    if let Some(v) = b.sort_mode { s.sort_mode = v; }
    if let Some(v) = b.auto_start { s.auto_start = v; }
    if let Some(v) = b.close_to_tray { s.close_to_tray = v; }
    if let Some(v) = b.minimize_to_tray { s.minimize_to_tray = v; }
    if let Some(v) = b.esc_to_tray { s.esc_to_tray = v; }
    if let Some(v) = b.topmost { s.topmost = v; }
    if let Some(v) = b.verify_server_cert { s.verify_server_cert = v; }
    if let Some(v) = b.advanced {
        let mut cur = serde_json::to_value(&s.advanced).unwrap_or_else(|_| json!({}));
        if !v.is_object() {
            return err(StatusCode::BAD_REQUEST, "advanced 必须是对象");
        }
        if let (Some(obj), Some(cur_obj)) = (v.as_object(), cur.as_object_mut()) {
            for (k, val) in obj {
                // 兼容 camelCase 键名
                let canonical = canonical_advanced_key(k);
                cur_obj.insert(canonical.to_string(), val.clone());
            }
        }
        match serde_json::from_value::<shulian_core::rdp::AdvancedOptions>(cur) {
            Ok(adv) => s.advanced = adv,
            Err(_) => return err(StatusCode::BAD_REQUEST, "advanced 字段类型不正确"),
        }
    }
    if let Err(m) = s.validate() {
        return err(StatusCode::BAD_REQUEST, m);
    }
    let saved_snapshot = s.clone();
    match s.save(&repo.db) {
        Ok(()) => {
            drop(repo);
            st.notify_settings_changed(&saved_snapshot);
            Json(json!({"ok": true, "defaults": s})).into_response()
        }
        Err(e) => ApiError::from(shulian_core::service::ServiceError::Db(e)).into_response(),
    }
}

async fn list_group_names(State(st): State<Shared>, h: HeaderMap) -> Response {
    if let Err(resp) = guard(&st, &h) {
        return resp;
    }
    let repo = match lock_repo(&st) { Ok(r) => r, Err(resp) => return resp };
    match repo.db.group_override_names() {
        Ok(names) => Json(names).into_response(),
        Err(e) => ApiError::from(shulian_core::service::ServiceError::Db(e)).into_response(),
    }
}

async fn get_group(State(st): State<Shared>, h: HeaderMap, Path(name): Path<String>) -> Response {
    if let Err(resp) = guard(&st, &h) {
        return resp;
    }
    let repo = match lock_repo(&st) { Ok(r) => r, Err(resp) => return resp };
    match repo.group_override(&name) {
        Ok(Some(o)) => Json(o).into_response(),
        Ok(None) => Json(Value::Null).into_response(),
        Err(e) => ApiError::from(e).into_response(),
    }
}

async fn put_group(
    State(st): State<Shared>,
    h: HeaderMap,
    Path(name): Path<String>,
    Json(o): Json<GroupOptions>,
) -> Response {
    if let Err(resp) = guard(&st, &h) {
        return resp;
    }
    if name.trim().is_empty() {
        return err(StatusCode::BAD_REQUEST, "分组名不能为空");
    }
    if name.chars().count() > shulian_core::service::MAX_GROUP_LEN {
        return err(StatusCode::BAD_REQUEST, "分组名超长");
    }
    let repo = match lock_repo(&st) { Ok(r) => r, Err(resp) => return resp };
    let mut opt = o.clone();
    if let Some(res) = o.resolution.as_deref() {
        if res.trim().is_empty() {
            opt.resolution = None;
        } else {
            match shulian_core::settings::normalize_resolution(res) {
                Ok(norm) => opt.resolution = Some(norm),
                Err(m) => return err(StatusCode::BAD_REQUEST, m),
            }
        }
    }
    match repo.set_group_override(&name, Some(&opt)) {
        Ok(()) => Json(json!({"ok": true})).into_response(),
        Err(e) => ApiError::from(e).into_response(),
    }
}

async fn connect(State(st): State<Shared>, h: HeaderMap, Path(id): Path<i64>) -> Response {
    if let Err(resp) = guard(&st, &h) {
        return resp;
    }
    let (opt, host, port) = {
        let repo = match lock_repo(&st) { Ok(r) => r, Err(resp) => return resp };
        let (item, plain) = match repo.connection_credentials(id) {
            Ok(v) => v,
            Err(e) => return ApiError::from(e).into_response(),
        };
        let g = read_global(&repo);
        let defaults = g.to_rdp_defaults();
        let group = repo.group_override(&item.group_name).ok().flatten();
        (
            rdp::effective_options(&item.host, item.port, &item.user_name, &plain, &defaults, group.as_ref()),
            item.host.clone(),
            item.port,
        )
    };
    let launcher = st.launcher.clone();
    let res = tokio::task::spawn_blocking(move || launcher.launch(&opt)).await;
    match res {
        Ok(Ok(())) => {
            // 原版语义：连接即视为成功发起，回写最后连接时间（「最近连接」列与排序立即生效）
            let repo = match lock_repo(&st) { Ok(r) => r, Err(resp) => return resp };
            let _ = repo.touch_last_connected(id, now_unix());
            Json(json!({"ok": true, "host": host, "port": port})).into_response()
        }
        Ok(Err(e)) => err(StatusCode::BAD_GATEWAY, e.to_string()),
        Err(e) => err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

// ---- 批量连接（原版 BatchConnect：逐条串行发起，单条失败不中断其余）----

#[derive(Debug, Deserialize)]
struct BatchConnectReq {
    ids: Vec<i64>,
}

async fn batch_connect(State(st): State<Shared>, h: HeaderMap, Json(b): Json<BatchConnectReq>) -> Response {
    if let Err(resp) = guard(&st, &h) {
        return resp;
    }
    if b.ids.is_empty() {
        return err(StatusCode::BAD_REQUEST, "请先选择要连接的记录。");
    }
    let mut results = Vec::with_capacity(b.ids.len());
    for id in b.ids {
        // 逐条：解密 → 合并选项 → 拉起；串行避免同主机凭据写入互相覆盖（原版同注释）
        let (opt, host, port) = {
            let repo = match lock_repo(&st) { Ok(r) => r, Err(resp) => return resp };
            match repo.connection_credentials(id) {
                Ok((item, plain)) => {
                    let g = read_global(&repo);
                    let defaults = g.to_rdp_defaults();
                    let group = repo.group_override(&item.group_name).ok().flatten();
                    (
                        rdp::effective_options(
                            &item.host, item.port, &item.user_name, &plain, &defaults, group.as_ref(),
                        ),
                        item.host.clone(),
                        item.port,
                    )
                }
                Err(e) => {
                    let master_locked = matches!(e, shulian_core::service::ServiceError::Crypto(shulian_core::crypto::CryptoError::Locked));
                    results.push(json!({"id": id, "ok": false, "error": e.to_string(), "code": if master_locked { "master_locked" } else { "launch_failed" }}));
                    continue;
                }
            }
        };
        let launcher = st.launcher.clone();
        let res = tokio::task::spawn_blocking(move || launcher.launch(&opt)).await;
        match res {
            Ok(Ok(())) => {
                let repo = match lock_repo(&st) { Ok(r) => r, Err(resp) => return resp };
                let _ = repo.touch_last_connected(id, now_unix());
                results.push(json!({"id": id, "ok": true, "host": host, "port": port}));
            }
            Ok(Err(e)) => results.push(json!({"id": id, "ok": false, "error": e.to_string()})),
            Err(e) => results.push(json!({"id": id, "ok": false, "error": e.to_string()})),
        }
    }
    let ok_count = results.iter().filter(|r| r["ok"] == true).count();
    Json(json!({"results": results, "ok_count": ok_count}))
        .into_response()
}

// ---- 修复凭证（删除系统凭据存储里的旧凭据，下次连接重新写入）----

#[derive(Debug, Deserialize)]
struct RepairCredentialReq {
    host: String,
}

async fn repair_credential(State(st): State<Shared>, h: HeaderMap, Json(b): Json<RepairCredentialReq>) -> Response {
    if let Err(resp) = guard(&st, &h) {
        return resp;
    }
    let host = b.host.trim().to_string();
    if host.is_empty() {
        return err(StatusCode::BAD_REQUEST, "请先选择或输入主机。");
    }
    let cleared = {
        let repo = match lock_repo(&st) { Ok(r) => r, Err(resp) => return resp };
        repo.repair_credential(&host)
    };
    if cleared {
        Json(json!({"ok": true, "cleared": true, "message": format!("已清理 {host} 的旧凭证，下次连接时会重新保存。")})).into_response()
    } else {
        Json(json!({"ok": false, "cleared": false, "message": format!("{host} 未找到已保存的旧凭证（或删除失败），无需清理。")})).into_response()
    }
}

// ---- 主密码（设置 / 修改 / 移除；对齐原版 MasterPasswordWindow 语义）----

#[derive(Debug, Deserialize)]
struct MasterSetReq {
    /// 新主密码；空串 = 移除主密码
    new_pw: String,
    #[serde(default)]
    old_pw: String,
}

async fn master_set(State(st): State<Shared>, h: HeaderMap, Json(b): Json<MasterSetReq>) -> Response {
    if let Err(resp) = guard(&st, &h) {
        return resp;
    }
    let mut repo = match lock_repo(&st) { Ok(r) => r, Err(resp) => return resp };
    // 原版护栏：已配置且本会话未解锁时，必须先用旧主密码解锁
    if repo.is_master_configured() && !repo.has_master_key() && !repo.unlock_master(&b.old_pw) {
        return err(StatusCode::BAD_REQUEST, "原主密码不正确。");
    }
    if b.new_pw.chars().count() > shulian_core::service::MAX_PASSWORD_LEN {
        return err(StatusCode::BAD_REQUEST, "主密码超长");
    }
    if b.new_pw.is_empty() {
        return match repo.remove_master_secret() {
            Ok(n) => Json(json!({"ok": true, "message": "主密码已移除。", "reencrypted": n})).into_response(),
            Err(e) => ApiError::from(e).into_response(),
        };
    }
    match repo.set_master_secret(&b.new_pw) {
        Ok(n) => Json(json!({"ok": true, "message": "主密码已保存。", "reencrypted": n})).into_response(),
        Err(e) => ApiError::from(e).into_response(),
    }
}

/// 导出 .rdp 文本（不含密码；现版同语义）。
async fn export_rdp(State(st): State<Shared>, h: HeaderMap, Path(id): Path<i64>) -> Response {
    if let Err(resp) = guard(&st, &h) {
        return resp;
    }
    let repo = match lock_repo(&st) { Ok(r) => r, Err(resp) => return resp };
    let (item, plain) = match repo.connection_credentials(id) {
        Ok(v) => v,
        Err(e) => return ApiError::from(e).into_response(),
    };
    let g = read_global(&repo);
    let defaults = g.to_rdp_defaults();
    let group = repo.group_override(&item.group_name).ok().flatten();
    let opt: RdpOptions = rdp::effective_options(
        &item.host, item.port, &item.user_name, &plain, &defaults, group.as_ref(),
    );
    let content = rdp::build_rdp_content(&opt);
    // HTTP 响应保持 UTF-8 文本（API 与前端 fetch 直接消费）；
    // 前端下载落盘时编码为 UTF-16LE(BOM)，与 mstsc 双击打开的原生格式一致（中文用户名不乱码）。
    let safe_host: String = item
        .host
        .chars()
        .map(|c| if matches!(c, '\\' | '/' | ':' | '*' | '?' | '"' | '<' | '>' | '|' | '\r' | '\n') { '_' } else { c })
        .collect();
    let fname = format!("{safe_host}_{}.rdp", item.port);
    (
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, "text/plain; charset=utf-8".to_string()),
            (header::CONTENT_DISPOSITION, format!("attachment; filename=\"{fname}\"")),
            (header::CACHE_CONTROL, "no-store".to_string()),
        ],
        content,
    )
        .into_response()
}

// ---- 本机远程桌面服务（需管理员：写操作走 helper + UAC，只读不弹 UAC）----

async fn local_rdp_status(State(st): State<Shared>, h: HeaderMap) -> Response {
    if let Err(resp) = guard(&st, &h) {
        return resp;
    }
    let admin = st.admin.clone();
    match tokio::task::spawn_blocking(move || admin.status()).await {
        Ok(Ok(s)) => Json(json!({
            "enabled": s.enabled,
            "port": s.port,
            "listening": s.listening,
            "elevated": s.elevated,
            "platform": if cfg!(windows) { "windows" } else { "linux" },
        }))
        .into_response(),
        Ok(Err(e)) => err(StatusCode::BAD_GATEWAY, e.to_string()),
        Err(e) => err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

#[derive(Debug, Deserialize)]
struct LocalEnabledReq {
    enabled: bool,
}

async fn local_rdp_enabled(
    State(st): State<Shared>,
    h: HeaderMap,
    Json(b): Json<LocalEnabledReq>,
) -> Response {
    if let Err(resp) = guard(&st, &h) {
        return resp;
    }
    let _permit = st.local_admin_lock.lock().await;
    let admin = st.admin.clone();
    match tokio::task::spawn_blocking(move || admin.set_enabled(b.enabled)).await {
        Ok(Ok(())) => Json(json!({"ok": true})).into_response(),
        Ok(Err(e)) => err(StatusCode::BAD_GATEWAY, e.to_string()),
        Err(e) => err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

#[derive(Debug, Deserialize)]
struct LocalPortReq {
    port: i64,
}

async fn local_rdp_port(
    State(st): State<Shared>,
    h: HeaderMap,
    Json(b): Json<LocalPortReq>,
) -> Response {
    if let Err(resp) = guard(&st, &h) {
        return resp;
    }
    if !(1..=65535).contains(&b.port) {
        return err(StatusCode::BAD_REQUEST, "端口范围必须在 1 到 65535 之间。");
    }
    let _permit = st.local_admin_lock.lock().await;
    let admin = st.admin.clone();
    let port = b.port as u16;
    match tokio::task::spawn_blocking(move || admin.set_port(port)).await {
        Ok(Ok(())) => Json(json!({"ok": true})).into_response(),
        Ok(Err(e)) => err(StatusCode::BAD_GATEWAY, e.to_string()),
        Err(e) => err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

// ---- 检查更新（Rust 版：调用同目录 StarCodeDevUpdater.exe --check，只验签不安装）----

/// 同目录更新器文件名（与安装包/便携包约定一致）。
const UPDATER_EXE: &str = if cfg!(windows) { "StarCodeDevUpdater.exe" } else { "StarCodeDevUpdater" };

/// `--check` 子进程的硬超时：更新器内部 HTTP 超时为清单/签名各 30s，这里给 75s 兜底，
/// 防止网络栈卡住时无限等待（期间持有 local_admin_lock，会阻塞本机远程桌面写操作）。
const UPDATE_CHECK_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(75);

/// 同目录更新器路径（便携目录可能不带更新器 → None）。
fn updater_path() -> Option<std::path::PathBuf> {
    std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|d| d.join(UPDATER_EXE)))
        .filter(|p| p.is_file())
}

/// 运行 `StarCodeDevUpdater.exe --check`，解析其 stdout 中的 `SHULIAN_UPDATE_CHECK {json}` 行。
/// 超时后杀死子进程并返回错误；更新器缺失时返回明确提示而不是报内部错误。
fn run_update_check() -> Result<serde_json::Value, String> {
    let exe = updater_path()
        .ok_or_else(|| "未找到更新器（StarCodeDevUpdater），当前目录可能不是完整安装包".to_string())?;
    let mut child = std::process::Command::new(&exe)
        .arg("--check")
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .spawn()
        .map_err(|e| format!("启动更新器失败: {e}"))?;
    let deadline = std::time::Instant::now() + UPDATE_CHECK_TIMEOUT;
    loop {
        match child.try_wait() {
            Ok(Some(_)) => break,
            Ok(None) if std::time::Instant::now() >= deadline => {
                let _ = child.kill();
                let _ = child.wait();
                return Err("检查更新超时（网络不通或更新服务器无响应）".into());
            }
            Ok(None) => std::thread::sleep(std::time::Duration::from_millis(150)),
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!("等待更新器失败: {e}"));
            }
        }
    }
    let mut text = String::new();
    if let Some(mut out) = child.stdout.take() {
        use std::io::Read;
        let _ = out.read_to_string(&mut text);
    }
    let line = text
        .lines()
        .rev()
        .find(|l| l.starts_with("SHULIAN_UPDATE_CHECK "))
        .ok_or_else(|| "更新器未返回检查结果（可能网络不通或清单不可达）".to_string())?;
    let json_part = line.trim_start_matches("SHULIAN_UPDATE_CHECK ").trim();
    serde_json::from_str(json_part).map_err(|e| format!("解析更新结果失败: {e}"))
}

/// 立即更新：拉起同目录更新器 `--once`（发现新版本即下载、校验、关闭业务进程、静默安装并重启）。
/// 更新器独立运行，本接口只负责启动它并立即返回；安装阶段会关闭当前进程。
async fn update_apply(State(st): State<Shared>, h: HeaderMap) -> Response {
    if let Err(resp) = guard(&st, &h) {
        return resp;
    }
    let exe = match updater_path() {
        Some(e) => e,
        None => return err(StatusCode::BAD_GATEWAY, "未找到更新器（StarCodeDevUpdater），当前目录可能不是完整安装包"),
    };
    let mut cmd = std::process::Command::new(&exe);
    cmd.arg("--once").stdin(std::process::Stdio::null());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000); // CREATE_NO_WINDOW：不弹黑框
    }
    match cmd.spawn() {
        Ok(_) => Json(json!({"ok": true, "message": "已开始更新，程序将自动重新启动"})).into_response(),
        Err(e) => err(StatusCode::BAD_GATEWAY, format!("启动更新器失败: {e}")),
    }
}

/// 检查更新：返回 `{ok, update_available, version?, size?, asset?, error?}`。
/// 只读操作：不下载安装包、不关闭进程、不安装。
async fn update_check(State(st): State<Shared>, h: HeaderMap) -> Response {
    if let Err(resp) = guard(&st, &h) {
        return resp;
    }
    let _permit = st.local_admin_lock.lock().await;
    match tokio::task::spawn_blocking(run_update_check).await {
        Ok(Ok(v)) => {
            // 更新器自身的错误（ok=false）也按 200 返回，由前端按 error 字段提示
            let status = if v.get("ok").and_then(|b| b.as_bool()).unwrap_or(false) {
                StatusCode::OK
            } else {
                StatusCode::BAD_GATEWAY
            };
            (status, Json(v)).into_response()
        }
        Ok(Err(e)) => err(StatusCode::BAD_GATEWAY, e),
        Err(e) => err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

// ---- 备份导出 / 导入（原版 BackupService：整库 .db 文件）----

/// 导出：`VACUUM INTO` 生成一致快照 → 回传二进制。
/// 先落临时文件（VACUUM INTO 需要路径），读完即删；SQLite 的 WAL 由 VACUUM 自己合并。
async fn backup_export(State(st): State<Shared>, h: HeaderMap) -> Response {
    if let Err(resp) = guard(&st, &h) {
        return resp;
    }
    // 唯一临时文件名（pid + 纳秒 + 原子序号），避免并发导出互相覆盖/误删
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let stamp = (nanos / 1_000_000_000) as u64;
    let tmp = std::env::temp_dir().join(format!(
        "shulian-export-{}-{nanos}.db",
        std::process::id()
    ));
    // 在同一个锁内用当前 Repo 的数据库连接做 VACUUM INTO：拿到引擎内一致快照，含 WAL 中未 checkpoint 的数据
    let res = {
        let repo = match lock_repo(&st) { Ok(r) => r, Err(resp) => return resp };
        shulian_core::db::backup_export_conn(&repo.db, &tmp)
    };
    if let Err(e) = res {
        let _ = std::fs::remove_file(&tmp);
        return err(StatusCode::INTERNAL_SERVER_ERROR, format!("导出失败: {e}"));
    }
    match std::fs::read(&tmp) {
        Ok(bytes) => {
            let _ = std::fs::remove_file(&tmp);
            let fname = format!("shulian-backup-{stamp}.db");
            (
                StatusCode::OK,
                [
                    (header::CONTENT_TYPE, "application/vnd.sqlite3".to_string()),
                    (header::CONTENT_DISPOSITION, format!("attachment; filename=\"{fname}\"")),
                    (header::CACHE_CONTROL, "no-store".to_string()),
                ],
                bytes,
            )
                .into_response()
        }
        Err(e) => {
            let _ = std::fs::remove_file(&tmp);
            err(StatusCode::INTERNAL_SERVER_ERROR, format!("导出读取失败: {e}"))
        }
    }
}

/// 导入上限：备份是整库文件，桌面单机库一般 <1MB；给 32MB 足够且防内存打爆。
const BACKUP_IMPORT_MAX: usize = 32 * 1024 * 1024;

/// 导入：整库覆盖。请求体 = 备份文件的原始字节（Content-Type 任意）。
/// - 需要过门禁（guard）：启动密码锁着不能导入（否则绕过锁屏换库）
/// - 导入成功后会话级解锁态清零：主密码要重新解锁；新库有启动密码则门禁重新关上
/// - 失败（非 SQLite/表缺失/损坏）→ 原库不动，返回 400
async fn backup_import(
    State(st): State<Shared>,
    h: HeaderMap,
    body: Bytes,
) -> Response {
    if let Err(resp) = guard(&st, &h) {
        return resp;
    }
    if body.is_empty() {
        return err(StatusCode::BAD_REQUEST, "导入文件为空");
    }
    if body.len() > BACKUP_IMPORT_MAX {
        return err(StatusCode::PAYLOAD_TOO_LARGE, "导入文件过大（上限 32MB）");
    }
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let tmp = std::env::temp_dir().join(format!(
        "shulian-import-{}-{nanos}.db",
        std::process::id()
    ));
    if let Err(e) = std::fs::write(&tmp, &body) {
        let _ = std::fs::remove_file(&tmp);
        return err(StatusCode::INTERNAL_SERVER_ERROR, format!("写临时文件失败: {e}"));
    }
    drop(body);
    let (res, status_json) = {
        let mut repo = match lock_repo(&st) { Ok(r) => r, Err(resp) => return resp };
        match repo.import_backup(&tmp) {
            Ok(n) => (
                Ok(n),
                json!({
                    "master_configured": repo.is_master_configured(),
                    "launch_configured": repo.launch_secret_configured(),
                    "launch_unlocked": repo.launch_gate_open(),
                    "unlocked": repo.has_master_key(),
                }),
            ),
            Err(e) => (Err(e), json!({})),
        }
    };
    let _ = std::fs::remove_file(&tmp);
    match res {
        Ok(n) => {
            let new_s = {
                let repo = match lock_repo(&st) { Ok(r) => r, Err(resp) => return resp };
                AppSettings::load(&repo.db)
            };
            st.notify_settings_changed(&new_s);
            let mut out = json!({
                "ok": true,
                "count": n,
                "message": format!("已导入 {n} 条连接"),
            });
            if let (Some(a), Some(b)) = (out.as_object_mut(), status_json.as_object()) {
                for (k, v) in b {
                    a.insert(k.clone(), v.clone());
                }
            }
            Json(out).into_response()
        }
        Err(shulian_core::service::ServiceError::Db(db_e)) => {
            err(StatusCode::BAD_REQUEST, format!("导入失败（原数据未改动）: {db_e}"))
        }
        Err(e) => err(StatusCode::BAD_REQUEST, format!("导入失败（原数据未改动）: {e}")),
    }
}

// ---- 静态 UI（嵌入二进制）----

#[derive(rust_embed::RustEmbed)]
#[folder = "../../ui/assets"]
struct UiAssets;

async fn index() -> Response {
    match UiAssets::get("index.html") {
        Some(f) => (
            StatusCode::OK,
            [(header::CONTENT_TYPE, "text/html; charset=utf-8")],
            f.data.into_owned(),
        )
            .into_response(),
        None => err(StatusCode::NOT_FOUND, "UI 未构建（ui/index.html 缺失）"),
    }
}

async fn asset(Path(path): Path<String>) -> Response {
    // 拒绝路径穿越
    if path.contains("..") || path.starts_with('/') {
        return err(StatusCode::BAD_REQUEST, "非法路径");
    }
    match UiAssets::get(&path) {
        Some(f) => {
            let mime = mime_guess::from_path(&path).first_or_octet_stream();
            (
                StatusCode::OK,
                [(header::CONTENT_TYPE, mime.as_ref())],
                f.data.into_owned(),
            )
                .into_response()
        }
        None => err(StatusCode::NOT_FOUND, "资源不存在"),
    }
}

/// 空 favicon：避免浏览器默认请求 /favicon.ico 产生 404 噪音。
async fn favicon() -> Response {
    (StatusCode::NO_CONTENT).into_response()
}

/// 探活：免令牌（CI / 壳探活用），只回状态码与极简文本，不泄露任何业务数据。
async fn healthz() -> Response {
    (StatusCode::OK, "ok").into_response()
}

/// 安全响应头：禁 MIME 嗅探；禁被 iframe 嵌套（防点击劫持诱导改端口/删除连接）。
async fn security_headers(req: axum::extract::Request, next: axum::middleware::Next) -> Response {
    let mut resp = next.run(req).await;
    let h = resp.headers_mut();
    h.entry("x-content-type-options").or_insert(axum::http::HeaderValue::from_static("nosniff"));
    h.entry("x-frame-options").or_insert(axum::http::HeaderValue::from_static("DENY"));
    h.entry("referrer-policy").or_insert(axum::http::HeaderValue::from_static("no-referrer"));
    resp
}

pub fn router(state: Shared) -> Router {
    Router::new()
        .route("/", get(index))
        .route("/healthz", get(healthz))
        .route("/favicon.ico", get(favicon))
        .route("/api/state", get(get_state))
        .route("/api/launch/unlock", post(launch_unlock))
        .route("/api/launch/set", post(launch_set))
        .route("/api/local-rdp/status", get(local_rdp_status))
        .route("/api/local-rdp/enabled", post(local_rdp_enabled))
        .route("/api/local-rdp/port", post(local_rdp_port))
        .route("/api/session/unlock", post(unlock))
        .route("/api/session/lock", post(lock))
        .route("/api/connections", get(list_connections).post(create_connection))
        .route("/api/connections/reorder", post(reorder))
        .route("/api/connections/{id}", put(update_connection).delete(delete_connection))
        .route("/api/connections/{id}/connect", post(connect))
        .route("/api/connections/{id}/rdp", get(export_rdp))
        .route("/api/connections/batch-connect", post(batch_connect))
        .route("/api/credentials/repair", post(repair_credential))
        .route("/api/master/set", post(master_set))
        .route("/api/probe", post(probe))
        .route("/api/settings", get(get_settings).put(put_settings))
        .route("/api/update/check", post(update_check))
        .route("/api/update/apply", post(update_apply))
        .route("/api/backup/export", get(backup_export))
        .route(
            "/api/backup/import",
            post(backup_import).layer(DefaultBodyLimit::max(BACKUP_IMPORT_MAX)),
        )
        .route("/api/groups", get(list_group_names))
        .route("/api/groups/{name}", get(get_group).put(put_group))
        .route("/assets/{*path}", get(asset))
        .layer(axum::middleware::from_fn(security_headers))
        .with_state(state)
}

/// 启动装配：注册平台凭据清理器（「修复凭证」用），幂等。
pub fn install_platform_hooks() {
    #[cfg(windows)]
    shulian_core::platform::install_credential_cleaner(shulian_platform_win::clear_credential);
    #[cfg(not(windows))]
    shulian_core::platform::install_credential_cleaner(shulian_platform_linux::clear_credential);
}

/// 平台本机保护器（D1$/L1$）工厂：Windows=DPAPI；Linux=machine-id 派生 L1$。
#[cfg(windows)]
pub fn platform_protector() -> Box<dyn shulian_core::crypto::LocalProtector + Send + Sync> {
    shulian_platform_win::protector()
}

#[cfg(not(windows))]
pub fn platform_protector() -> Box<dyn shulian_core::crypto::LocalProtector + Send + Sync> {
    shulian_platform_linux::protector()
}

/// 平台 RDP 拉起器工厂：Windows=mstsc 后端；Linux=xfreerdp；其他=占位。
#[cfg(windows)]
pub fn platform_launcher() -> Arc<dyn RdpLauncher> {
    Arc::new(shulian_platform_win::launcher::WinRdpLauncher::new())
}

#[cfg(not(windows))]
pub fn platform_launcher() -> Arc<dyn RdpLauncher> {
    // 每次连接时重新探测 FreeRDP：用户在应用运行期间 `brew install freerdp` 后无需重启即可用；
    // 探测失败时把带安装提示的原始错误透传给前端，不再退化成「platform-* 未注册」。
    Arc::new(shulian_core::platform::LazyLauncher::new(|| {
        shulian_platform_linux::XFreeRdpLauncher::new()
            .map(|l| Arc::new(l) as Arc<dyn RdpLauncher>)
    }))
}

/// 平台本机远程桌面管理工厂：Windows 走 helper（写）+ 注册表（读）；其他平台占位。
#[cfg(windows)]
pub fn platform_admin() -> Arc<dyn LocalServerAdmin> {
    Arc::new(shulian_platform_win::helper_client::WinServerAdmin::new())
}

#[cfg(not(windows))]
pub fn platform_admin() -> Arc<dyn LocalServerAdmin> {
    Arc::new(shulian_platform_linux::xrdp::XrdpAdmin::new())
}

/// 生成启动期随机令牌（128-bit hex）。
pub fn generate_token() -> String {
    use rand::RngCore;
    let mut b = [0u8; 16];
    rand::rng().fill_bytes(&mut b);
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// 绑定 127.0.0.1（端口 0 = 随机），返回监听地址。
pub async fn bind_loopback(preferred: u16) -> std::io::Result<(tokio::net::TcpListener, SocketAddr)> {
    let addr = SocketAddr::from(([127, 0, 0, 1], preferred));
    let l = tokio::net::TcpListener::bind(addr).await?;
    let local = l.local_addr()?;
    Ok((l, local))
}
