use std::collections::HashSet;
use std::fmt;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex};

use async_trait::async_trait;
use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, FromRequest, Path as AxumPath, Request, State};
use axum::http::{header, Method, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, patch, post, put};
use axum::{Json, Router};
use chrono::{SecondsFormat, Utc};
use serde::de::DeserializeOwned;
use serde::Deserialize;
use serde_json::{json, Value};
use tokio::sync::{oneshot, Mutex as AsyncMutex};
use tower_http::services::ServeDir;
use url::Url;

use crate::config::{default_env, is_loopback_host, EnvProvider, DEFAULT_HOST};
use crate::error::{AppError, AppResult};
use crate::models::{
    AddPageRequest, AppStateResponse, AuthStatus, HttpPagePatch, HttpSubscriberPatch,
    InternalPagePatch, LogLevel, PageConfig, ScrapeResult, ScrapedPost, SettingsPatch,
    SubscriberPatch,
};
use crate::services::facebook_scraper::FacebookScraper;
use crate::services::monitor::{
    MonitorDeps, MonitorService, PageScraperPort, PostNotifierPort, RssFetcherPort,
};
use crate::services::rss_fetcher::fetch_rss_posts;
use crate::services::store::Store;
use crate::services::telegram::{
    timing_safe_string_equal, MonitorControl, NotifyDeliverySummary, TelegramService,
};
use crate::utils::browser_finder::{find_browser_executable, get_browser_display_name};

/// Maximum allowed JSON payload size for `/api/*` endpoints (2 MB).
pub const MAX_API_BODY_BYTES: usize = 2 * 1024 * 1024;

/// Injectable spawner for the interactive `fb-login` child process (enables offline tests).
pub type SpawnLoginFn = Arc<dyn Fn(&PathBuf) -> AppResult<LoginProcessHandle> + Send + Sync>;

/// Running handle for a spawned interactive Facebook login child process.
pub struct LoginProcessHandle {
    pub pid: Option<u32>,
    pub wait_rx: oneshot::Receiver<Result<(), String>>,
    pub kill_fn: Box<dyn FnOnce() + Send>,
}

impl fmt::Debug for LoginProcessHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LoginProcessHandle")
            .field("pid", &self.pid)
            .finish()
    }
}

/// Configuration for building the Axum web application and its backing services.
pub struct AppConfig {
    pub data_dir: PathBuf,
    pub public_dir: PathBuf,
    pub host: String,
    pub api_token: String,
    pub env: Arc<dyn EnvProvider>,
    pub monitor_deps: Option<MonitorDeps>,
    pub spawn_login_fn: Option<SpawnLoginFn>,
}

impl Default for AppConfig {
    fn default() -> Self {
        Self {
            data_dir: PathBuf::from("data"),
            public_dir: PathBuf::from("public"),
            host: DEFAULT_HOST.to_string(),
            api_token: String::new(),
            env: default_env(),
            monitor_deps: None,
            spawn_login_fn: None,
        }
    }
}

/// Constructed application router and shared service handles returned by [`create_app`].
pub struct AppContext {
    pub router: Router,
    pub store: Arc<Store>,
    pub telegram: Arc<TelegramService>,
    pub monitor: Arc<MonitorService>,
}

struct ActiveLogin {
    session_id: u64,
    kill_fn: Option<Box<dyn FnOnce() + Send>>,
}

/// Tracks the single active interactive Facebook login window and serializes launch/cancel/clear.
pub struct LoginManager {
    op_lock: AsyncMutex<()>,
    active: StdMutex<Option<ActiveLogin>>,
    next_id: AtomicU64,
}

impl LoginManager {
    fn new() -> Self {
        Self {
            op_lock: AsyncMutex::new(()),
            active: StdMutex::new(None),
            next_id: AtomicU64::new(1),
        }
    }

    pub fn is_open(&self) -> bool {
        self.active
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .is_some()
    }

    fn register(&self, kill_fn: Box<dyn FnOnce() + Send>) -> u64 {
        let session_id = self.next_id.fetch_add(1, Ordering::SeqCst);
        let mut guard = self
            .active
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        *guard = Some(ActiveLogin {
            session_id,
            kill_fn: Some(kill_fn),
        });
        session_id
    }

    /// Removes the active login entry only if it still matches `session_id`.
    /// Returns `true` if cleared by this call, `false` if already cancelled/replaced.
    fn clear_if_matches(&self, session_id: u64) -> bool {
        let mut guard = self
            .active
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if guard.as_ref().map(|a| a.session_id) == Some(session_id) {
            *guard = None;
            true
        } else {
            false
        }
    }

    /// Cancels and invokes the kill callback for any active login child process.
    fn cancel_active(&self) -> bool {
        let taken = {
            let mut guard = self
                .active
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            guard.take()
        };
        if let Some(mut active) = taken {
            if let Some(kill) = active.kill_fn.take() {
                kill();
            }
            true
        } else {
            false
        }
    }
}

/// Shared Axum router state containing service handles, security configuration, and login manager.
#[derive(Clone)]
pub struct AppState {
    pub store: Arc<Store>,
    pub telegram: Arc<TelegramService>,
    pub monitor: Arc<MonitorService>,
    pub public_dir: PathBuf,
    pub host: String,
    pub api_token: String,
    allowed_hosts: Arc<HashSet<String>>,
    login_manager: Arc<LoginManager>,
    spawn_login_fn: Option<SpawnLoginFn>,
}

impl AppState {
    /// Builds the sanitized dashboard state payload returned by `GET /api/state` and mutating endpoints.
    /// Secrets (`telegramBotToken`, `botAccessPin`, `chromePath`, `pinVersion`) are NEVER exposed.
    pub fn build_state(&self) -> AppStateResponse {
        let raw_settings = self.store.get_settings();
        let masked_settings = self.store.get_masked_settings();
        let session_status = self.store.get_session_status();
        let custom_chrome = (!raw_settings.chrome_path.trim().is_empty())
            .then_some(raw_settings.chrome_path.as_str());
        let detected_browser_path = find_browser_executable(custom_chrome, self.store.env());
        let detected_browser_name = get_browser_display_name(detected_browser_path.as_deref());

        AppStateResponse {
            settings: masked_settings,
            pages: self.store.get_pages(),
            subscribers: self.store.get_subscribers(),
            posts: self.store.get_posts(30),
            logs: self.store.get_logs(50),
            monitor: self.monitor.get_status(),
            auth: AuthStatus {
                has_cookies: self.store.has_cookies_file(),
                has_auth_cookies: self.store.has_auth_cookies(),
                has_browser_profile: self.store.has_browser_profile(),
                fb_logged_in: session_status.logged_in,
                session_updated_at: session_status.updated_at,
                is_login_window_open: self.login_manager.is_open(),
                detected_browser_path,
                detected_browser_name: detected_browser_name.to_string(),
            },
        }
    }

    /// Terminates any active `fb-login` child process and removes any stale `data/fb-login.pid` tree.
    pub fn cancel_login_process(&self) {
        let pid_file = self.store.data_dir().join("fb-login.pid");
        if let Ok(raw_pid) = std::fs::read_to_string(&pid_file) {
            let trimmed = raw_pid.trim();
            if !trimmed.is_empty() && trimmed.bytes().all(|b| b.is_ascii_digit()) {
                if let Ok(browser_pid) = trimmed.parse::<u32>() {
                    if browser_pid > 0 {
                        kill_pid_tree_best_effort(browser_pid);
                    }
                }
            }
            let _ = std::fs::remove_file(&pid_file);
        }

        self.login_manager.cancel_active();
    }
}

// ===== Concrete MonitorService Port Adapters =====

struct ScraperAdapter {
    scraper: Arc<FacebookScraper>,
}

#[async_trait]
impl PageScraperPort for ScraperAdapter {
    async fn scrape_page(&self, page: &PageConfig, store: &Store) -> AppResult<ScrapeResult> {
        self.scraper.scrape_page(page, store).await
    }

    async fn close_browser(&self) {
        self.scraper.close_shared_browser().await;
    }
}

struct RssFetcherAdapter;

#[async_trait]
impl RssFetcherPort for RssFetcherAdapter {
    async fn fetch_rss(&self, rss_url: &str, max_posts: usize) -> AppResult<ScrapeResult> {
        fetch_rss_posts(rss_url, max_posts, None).await
    }
}

struct TelegramNotifierAdapter {
    telegram: Arc<TelegramService>,
}

#[async_trait]
impl PostNotifierPort for TelegramNotifierAdapter {
    async fn notify_post(
        &self,
        page: &PageConfig,
        post: &ScrapedPost,
    ) -> AppResult<NotifyDeliverySummary> {
        self.telegram.send_post_notification(page, post, None).await
    }
}

// ===== Host & Same-Origin Helpers (FB-C1) =====

/// Parses an HTTP `Host` header into `(lowercase_hostname, port)`.
/// Supports IPv4, hostnames, bracketed IPv6 (`[::1]:3456`), and unbracketed IPv6 (`::1`).
pub fn parse_host_header(host_header: &str) -> Option<(String, String)> {
    let raw = host_header.trim().to_ascii_lowercase();
    if raw.is_empty() {
        return None;
    }
    if raw
        .bytes()
        .any(|b| b <= 0x20 || b == 0x7F || b == b'/' || b == b'\\' || b == b'@')
    {
        return None;
    }

    if raw.starts_with('[') {
        let close_idx = raw.find(']')?;
        let hostname = &raw[1..close_idx];
        if hostname.is_empty() {
            return None;
        }
        let rest = &raw[close_idx + 1..];
        let port = if rest.is_empty() {
            String::new()
        } else {
            let p = rest.strip_prefix(':')?;
            if p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            p.to_string()
        };
        return Some((hostname.to_string(), port));
    }

    if let (Some(first_colon), Some(last_colon)) = (raw.find(':'), raw.rfind(':')) {
        if first_colon == last_colon {
            let hostname = &raw[..first_colon];
            let port = &raw[first_colon + 1..];
            if hostname.is_empty() {
                return None;
            }
            if !port.is_empty() && !port.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            return Some((hostname.to_string(), port.to_string()));
        }
    }

    Some((raw, String::new()))
}

/// Validates that an `Origin` or `Referer` header matches the request `Host` header (FB-C1).
/// Rejects `"null"`, non-http(s) schemes, port mismatches, and foreign hosts; allows loopback
/// peers (`127.0.0.1`, `localhost`, `::1`) on the same port.
pub fn is_same_origin_header(origin_or_referer: &str, req_host_header: &str) -> bool {
    let trimmed = origin_or_referer.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("null") {
        return false;
    }

    let Some((req_hostname, req_port_raw)) = parse_host_header(req_host_header) else {
        return false;
    };
    if req_hostname.is_empty() {
        return false;
    }

    let Ok(parsed) = Url::parse(trimmed) else {
        return false;
    };

    let scheme = parsed.scheme();
    if scheme != "http" && scheme != "https" {
        return false;
    }

    let Some(raw_origin_host) = parsed.host_str() else {
        return false;
    };
    let origin_host_lower = raw_origin_host.to_ascii_lowercase();
    let origin_host = origin_host_lower
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(&origin_host_lower);

    let Some(origin_port_num) = parsed.port_or_known_default() else {
        return false;
    };
    let origin_port = origin_port_num.to_string();
    let req_port = if req_port_raw.is_empty() {
        "80"
    } else {
        req_port_raw.as_str()
    };

    if origin_port != req_port {
        return false;
    }
    if origin_host == req_hostname {
        return true;
    }
    is_loopback_host(origin_host) && is_loopback_host(&req_hostname)
}

fn build_allowed_hosts(configured_host: &str) -> HashSet<String> {
    let mut allowed = HashSet::from([
        "127.0.0.1".to_string(),
        "localhost".to_string(),
        "::1".to_string(),
    ]);
    let normalized = configured_host.trim().to_ascii_lowercase();
    let stripped = normalized
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(&normalized);
    if !stripped.is_empty() && stripped != "0.0.0.0" && stripped != "::" {
        allowed.insert(stripped.to_string());
    }
    allowed
}

fn extract_request_host(req: &Request) -> Option<String> {
    let mut host_headers = req.headers().get_all(header::HOST).iter();
    if let Some(first) = host_headers.next() {
        // Reject duplicate Host headers to prevent host header ambiguity
        if host_headers.next().is_some() {
            return None;
        }
        let host_str = first.to_str().ok()?.trim();
        if host_str.is_empty() {
            return None;
        }
        if let Some(authority) = req.uri().authority() {
            if !authority.as_str().eq_ignore_ascii_case(host_str) {
                return None;
            }
        }
        return Some(host_str.to_string());
    }
    req.uri().authority().map(|a| a.as_str().to_string())
}

fn extract_bearer_token(auth_header: &str) -> Option<String> {
    let prefix = auth_header.get(..6)?;
    if !prefix.eq_ignore_ascii_case("bearer") {
        return None;
    }
    let rest = &auth_header[6..];
    let first_ch = rest.chars().next()?;
    if !first_ch.is_whitespace() {
        return None;
    }
    let token = rest.trim();
    if token.is_empty() {
        None
    } else {
        Some(token.to_string())
    }
}

fn json_error(status: StatusCode, message: impl Into<String>) -> Response {
    (
        status,
        Json(json!({
            "ok": false,
            "error": message.into(),
        })),
    )
        .into_response()
}

// ===== JSON Request Body Extractor (consistent JSON errors + empty-body tolerance) =====

struct ApiJson<T>(T);

#[axum::async_trait]
impl<S, T> FromRequest<S> for ApiJson<T>
where
    S: Send + Sync,
    T: DeserializeOwned,
{
    type Rejection = Response;

    async fn from_request(req: Request, state: &S) -> Result<Self, Self::Rejection> {
        let bytes = Bytes::from_request(req, state).await.map_err(|rej| {
            let status = rej.status();
            let message = if status == StatusCode::PAYLOAD_TOO_LARGE {
                "Dữ liệu gửi lên vượt quá giới hạn cho phép (2MB).".to_string()
            } else {
                format!("Không thể đọc dữ liệu yêu cầu: {}", rej.body_text())
            };
            json_error(status, message)
        })?;

        if bytes.iter().all(|b| b.is_ascii_whitespace()) {
            let empty_obj = serde_json::from_str::<T>("{}").map_err(|err| {
                json_error(StatusCode::BAD_REQUEST, format!("JSON không hợp lệ: {err}"))
            })?;
            return Ok(Self(empty_obj));
        }

        let parsed = serde_json::from_slice::<T>(&bytes).map_err(|err| {
            json_error(StatusCode::BAD_REQUEST, format!("JSON không hợp lệ: {err}"))
        })?;
        Ok(Self(parsed))
    }
}

// ===== Security Middleware on ALL /api/* Routes (FB-C1) =====

async fn api_security_middleware(
    State(state): State<AppState>,
    req: Request,
    next: Next,
) -> Response {
    // 1. Host header allowlist (ALL /api/* including GET /api/health — blocks DNS rebinding)
    let Some(raw_host) = extract_request_host(&req) else {
        return json_error(StatusCode::FORBIDDEN, "Forbidden host");
    };
    let Some((hostname, _port)) = parse_host_header(&raw_host) else {
        return json_error(StatusCode::FORBIDDEN, "Forbidden host");
    };
    if !state.allowed_hosts.contains(&hostname) {
        return json_error(StatusCode::FORBIDDEN, "Forbidden host");
    }

    // 2. Optional FB_API_TOKEN auth (ALL /api/* EXCEPT GET /api/health, timing-safe)
    let method = req.method().clone();
    let path = req.uri().path();
    let is_health_endpoint = method == Method::GET && (path == "/health" || path == "/api/health");

    if !state.api_token.is_empty() && !is_health_endpoint {
        let header_token = req
            .headers()
            .get("x-api-token")
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string);

        let bearer_token = req
            .headers()
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .and_then(extract_bearer_token);

        let Some(provided) = header_token.or(bearer_token) else {
            return json_error(StatusCode::UNAUTHORIZED, "Unauthorized: missing API token");
        };

        if !timing_safe_string_equal(&provided, &state.api_token) {
            return json_error(StatusCode::FORBIDDEN, "Forbidden: invalid API token");
        }
    }

    // 3. CSRF protection on ALL POST, PUT, PATCH, DELETE requests to /api/*
    if matches!(
        method,
        Method::POST | Method::PUT | Method::PATCH | Method::DELETE
    ) {
        if let Some(sfs_val) = req.headers().get("sec-fetch-site") {
            let sfs = sfs_val.to_str().unwrap_or("").trim().to_ascii_lowercase();
            if sfs == "cross-site" {
                return json_error(
                    StatusCode::FORBIDDEN,
                    "CSRF check failed: cross-site request blocked",
                );
            }
        }

        if let Some(origin_val) = req.headers().get(header::ORIGIN) {
            let origin_str = origin_val.to_str().unwrap_or("");
            if !is_same_origin_header(origin_str, &raw_host) {
                return json_error(
                    StatusCode::FORBIDDEN,
                    "CSRF check failed: forbidden Origin",
                );
            }
        } else if let Some(referer_val) = req.headers().get(header::REFERER) {
            let referer_str = referer_val.to_str().unwrap_or("");
            if !is_same_origin_header(referer_str, &raw_host) {
                return json_error(
                    StatusCode::FORBIDDEN,
                    "CSRF check failed: forbidden Referer",
                );
            }
        }

        let xrw = req
            .headers()
            .get("x-requested-with")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
        if xrw != "fetch" && xrw != "xmlhttprequest" {
            return json_error(
                StatusCode::FORBIDDEN,
                "CSRF check failed: missing X-Requested-With header",
            );
        }
    }

    next.run(req).await
}

// ===== Request DTOs for Auxiliary Endpoints =====

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
struct TelegramTestRequest {
    telegram_bot_token: Option<String>,
    telegram_chat_id: Option<Value>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
struct DetectChatsRequest {
    telegram_bot_token: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
struct BulkToggleRequest {
    enabled: bool,
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
struct CheckPageRequest {
    force_notify_latest: bool,
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
struct SaveCookiesRequest {
    cookies_json: Option<String>,
}

fn value_to_non_empty_string(val: Option<&Value>) -> Option<String> {
    match val? {
        Value::String(s) => {
            let trimmed = s.trim();
            (!trimmed.is_empty()).then(|| trimmed.to_string())
        }
        Value::Number(n) => Some(n.to_string()),
        _ => None,
    }
}

// ===== REST Handlers =====

async fn handle_health() -> impl IntoResponse {
    let time = Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true);
    Json(json!({
        "ok": true,
        "time": time,
    }))
}

async fn handle_get_state(State(state): State<AppState>) -> impl IntoResponse {
    Json(state.build_state())
}

async fn handle_put_settings(
    State(state): State<AppState>,
    ApiJson(patch): ApiJson<SettingsPatch>,
) -> AppResult<impl IntoResponse> {
    if patch.chrome_path.is_some() {
        return Err(AppError::BadRequest(
            "chromePath chỉ có thể cấu hình qua biến môi trường CHROME_PATH.".to_string(),
        ));
    }

    state.store.update_settings(patch)?;
    state.monitor.restart_scheduler();
    state.telegram.restart_polling();
    let _ = state
        .store
        .add_log(LogLevel::Info, "Đã cập nhật cài đặt hệ thống.");

    Ok(Json(json!({
        "ok": true,
        "settings": state.store.get_masked_settings(),
        "state": state.build_state(),
    })))
}

async fn handle_telegram_test(
    State(state): State<AppState>,
    ApiJson(body): ApiJson<TelegramTestRequest>,
) -> Response {
    let token_override = body
        .telegram_bot_token
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let chat_id_override = value_to_non_empty_string(body.telegram_chat_id.as_ref());

    match state
        .telegram
        .send_test_message(token_override, chat_id_override.as_deref())
        .await
    {
        Ok(bot) => {
            let _ = state.store.add_log(
                LogLevel::Success,
                format!("Gửi tin nhắn thử nghiệm thành công qua bot @{}.", bot.username),
            );
            Json(json!({
                "ok": true,
                "bot": bot,
            }))
            .into_response()
        }
        Err(err) => {
            let _ = state
                .store
                .add_log(LogLevel::Error, format!("Kiểm tra Telegram thất bại: {err}"));
            json_error(StatusCode::BAD_REQUEST, err.to_string())
        }
    }
}

async fn handle_telegram_detect_chats(
    State(state): State<AppState>,
    ApiJson(body): ApiJson<DetectChatsRequest>,
) -> Response {
    let token_override = body
        .telegram_bot_token
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());

    match state.telegram.detect_recent_chats(token_override).await {
        Ok(chats) => Json(json!({
            "ok": true,
            "chats": chats,
        }))
        .into_response(),
        Err(err) => json_error(StatusCode::BAD_REQUEST, err.to_string()),
    }
}

async fn handle_get_pages(State(state): State<AppState>) -> impl IntoResponse {
    Json(json!({
        "ok": true,
        "pages": state.store.get_pages(),
    }))
}

async fn handle_add_page(
    State(state): State<AppState>,
    ApiJson(req): ApiJson<AddPageRequest>,
) -> AppResult<impl IntoResponse> {
    let page = state.store.add_page(req)?;
    let _ = state.store.add_log(
        LogLevel::Info,
        format!("Đã thêm trang \"{}\" ({}).", page.name, page.url),
    );
    Ok((
        StatusCode::CREATED,
        Json(json!({
            "ok": true,
            "page": page,
            "state": state.build_state(),
        })),
    ))
}

async fn handle_bulk_toggle_pages(
    State(state): State<AppState>,
    ApiJson(req): ApiJson<BulkToggleRequest>,
) -> AppResult<impl IntoResponse> {
    let pages = state.store.bulk_toggle_pages(req.enabled)?;
    let _ = state.store.add_log(
        LogLevel::Info,
        format!(
            "{} thông báo cho toàn bộ {} trang.",
            if req.enabled { "Đã bật" } else { "Đã tắt" },
            pages.len()
        ),
    );
    Ok(Json(json!({
        "ok": true,
        "state": state.build_state(),
    })))
}

async fn handle_patch_page(
    State(state): State<AppState>,
    AxumPath(id): AxumPath<String>,
    ApiJson(patch): ApiJson<HttpPagePatch>,
) -> AppResult<impl IntoResponse> {
    let enabled_changed = patch.enabled.is_some();
    let page = state
        .store
        .update_page(&id, InternalPagePatch::from(patch))?;
    if enabled_changed {
        let _ = state.store.add_log(
            LogLevel::Info,
            format!(
                "{} thông báo cho trang \"{}\".",
                if page.enabled { "Đã BẬT" } else { "Đã TẮT" },
                page.name
            ),
        );
    }
    Ok(Json(json!({
        "ok": true,
        "page": page,
        "state": state.build_state(),
    })))
}

async fn handle_delete_page(
    State(state): State<AppState>,
    AxumPath(id): AxumPath<String>,
) -> AppResult<impl IntoResponse> {
    let removed = state.store.remove_page(&id)?;
    let _ = state.store.add_log(
        LogLevel::Info,
        format!("Đã xóa trang \"{}\" khỏi danh sách theo dõi.", removed.name),
    );
    Ok(Json(json!({
        "ok": true,
        "removed": removed,
        "state": state.build_state(),
    })))
}

async fn handle_check_page(
    State(state): State<AppState>,
    AxumPath(id): AxumPath<String>,
    ApiJson(req): ApiJson<CheckPageRequest>,
) -> Response {
    match state
        .monitor
        .check_page(&id, req.force_notify_latest, false)
        .await
    {
        Ok(result) => {
            let ok = result.error.is_none();
            Json(json!({
                "ok": ok,
                "result": result,
                "state": state.build_state(),
            }))
            .into_response()
        }
        Err(err) => json_error(StatusCode::BAD_REQUEST, err.to_string()),
    }
}

async fn handle_check_all(State(state): State<AppState>) -> impl IntoResponse {
    let summary = state.monitor.check_all_enabled_pages(false).await;
    Json(json!({
        "ok": true,
        "summary": summary,
        "state": state.build_state(),
    }))
}

async fn handle_get_subscribers(State(state): State<AppState>) -> impl IntoResponse {
    Json(json!({
        "ok": true,
        "subscribers": state.store.get_subscribers(),
    }))
}

async fn handle_patch_subscriber(
    State(state): State<AppState>,
    AxumPath(chat_id): AxumPath<String>,
    ApiJson(patch): ApiJson<HttpSubscriberPatch>,
) -> AppResult<impl IntoResponse> {
    let sub = state
        .store
        .update_subscriber(&chat_id, SubscriberPatch::from(patch))?;
    let _ = state.store.add_log(
        LogLevel::Info,
        format!(
            "{} nhận thông báo cho tài khoản Telegram \"{}\" ({}).",
            if sub.enabled { "Đã BẬT" } else { "Đã TẮT" },
            sub.title,
            sub.chat_id
        ),
    );
    Ok(Json(json!({
        "ok": true,
        "subscriber": sub,
        "state": state.build_state(),
    })))
}

async fn handle_delete_subscriber(
    State(state): State<AppState>,
    AxumPath(chat_id): AxumPath<String>,
) -> AppResult<impl IntoResponse> {
    let removed = state.store.remove_subscriber(&chat_id)?;
    let _ = state.store.add_log(
        LogLevel::Info,
        format!(
            "Đã xóa tài khoản Telegram \"{}\" ({}).",
            removed.title, removed.chat_id
        ),
    );
    Ok(Json(json!({
        "ok": true,
        "removed": removed,
        "state": state.build_state(),
    })))
}

async fn handle_save_cookies(
    State(state): State<AppState>,
    ApiJson(req): ApiJson<SaveCookiesRequest>,
) -> AppResult<impl IntoResponse> {
    let count = state
        .store
        .save_cookies_json(req.cookies_json.as_deref().unwrap_or(""))?;
    let has_auth = state.store.has_auth_cookies();
    let _ = state.store.add_log(
        if has_auth {
            LogLevel::Success
        } else {
            LogLevel::Warn
        },
        if has_auth {
            format!("Đã lưu {count} Facebook cookies (đầy đủ phiên đăng nhập c_user + xs).")
        } else {
            format!("Đã lưu {count} cookies nhưng thiếu cookie xác thực (cần đủ cả c_user và xs — hãy đảm bảo bạn đã đăng nhập Facebook trước khi xuất cookies).")
        },
    );
    Ok(Json(json!({
        "ok": true,
        "count": count,
        "hasAuthCookies": has_auth,
        "state": state.build_state(),
    })))
}

async fn handle_delete_cookies(State(state): State<AppState>) -> AppResult<impl IntoResponse> {
    state.store.delete_cookies()?;
    let _ = state
        .store
        .add_log(LogLevel::Info, "Đã xóa file Facebook cookies.");
    Ok(Json(json!({
        "ok": true,
        "state": state.build_state(),
    })))
}

async fn handle_browser_login(State(state): State<AppState>) -> Response {
    let _op_guard = state.login_manager.op_lock.lock().await;

    let raw_settings = state.store.get_settings();
    let custom_chrome = (!raw_settings.chrome_path.trim().is_empty())
        .then_some(raw_settings.chrome_path.as_str());
    let detected = find_browser_executable(custom_chrome, state.store.env());
    let browser_name = get_browser_display_name(detected.as_deref());

    if state.login_manager.is_open() {
        return Json(json!({
            "ok": true,
            "message": format!("Cửa sổ {browser_name} đăng nhập Facebook đang mở sẵn. Hãy hoàn tất đăng nhập rồi đóng cửa sổ đó."),
            "state": state.build_state(),
        }))
        .into_response();
    }

    if state.monitor.is_checking() {
        return json_error(
            StatusCode::CONFLICT,
            "Hệ thống đang quét bài viết, vui lòng chờ vài giây rồi bấm lại.",
        );
    }

    // Await queued browser close BEFORE spawning fb-login so browser profile is never contended (FB-H3)
    state.monitor.close_browser_safely().await;

    let data_dir = state.store.data_dir().to_path_buf();
    let spawn_result = match &state.spawn_login_fn {
        Some(custom_spawn) => custom_spawn(&data_dir),
        None => spawn_default_fb_login(&data_dir),
    };

    let handle = match spawn_result {
        Ok(h) => h,
        Err(err) => {
            let _ = state.store.add_log(
                LogLevel::Error,
                format!("Không thể khởi chạy tiến trình đăng nhập {browser_name}: {err}"),
            );
            return json_error(StatusCode::INTERNAL_SERVER_ERROR, err.to_string());
        }
    };

    let session_id = state.login_manager.register(handle.kill_fn);
    let wait_rx = handle.wait_rx;
    let watcher_store = Arc::clone(&state.store);
    let watcher_monitor = Arc::clone(&state.monitor);
    let watcher_mgr = Arc::clone(&state.login_manager);
    let watcher_browser_name = browser_name.to_string();

    tokio::spawn(async move {
        match wait_rx.await {
            Ok(Err(err_msg)) => {
                // Async spawn/child error (FB-M4): clear window state gracefully and log
                let _ = watcher_mgr.clear_if_matches(session_id);
                let _ = watcher_store.add_log(
                    LogLevel::Error,
                    format!(
                        "Không thể khởi chạy tiến trình đăng nhập {watcher_browser_name}: {err_msg}"
                    ),
                );
            }
            Ok(Ok(())) => {
                // Only process normal completion if not already explicitly cancelled
                if !watcher_mgr.clear_if_matches(session_id) {
                    return;
                }
                let status = watcher_store.get_session_status();
                if status.logged_in || watcher_store.has_auth_cookies() {
                    let _ = watcher_store.add_log(
                        LogLevel::Success,
                        format!(
                            "Đã lưu phiên đăng nhập Facebook qua {watcher_browser_name} thành công! Đang tự động quét lại các trang đang bật..."
                        ),
                    );
                    let pending_pages: Vec<PageConfig> = watcher_store
                        .get_pages()
                        .into_iter()
                        .filter(|p| p.enabled && p.auth_required)
                        .collect();
                    if !pending_pages.is_empty() {
                        for page in pending_pages {
                            let _ = watcher_monitor.check_page(&page.id, false, false).await;
                        }
                    } else {
                        let _ = watcher_monitor.check_all_enabled_pages(true).await;
                    }
                } else {
                    let _ = watcher_store.add_log(
                        LogLevel::Info,
                        format!(
                            "Đã đóng cửa sổ đăng nhập {watcher_browser_name} (chưa phát hiện phiên đăng nhập Facebook mới)."
                        ),
                    );
                }
            }
            Err(_) => {
                // Wait sender dropped unexpectedly -> clear window state gracefully
                if watcher_mgr.clear_if_matches(session_id) {
                    let _ = watcher_store.add_log(
                        LogLevel::Info,
                        format!(
                            "Đã đóng cửa sổ đăng nhập {watcher_browser_name} (chưa phát hiện phiên đăng nhập Facebook mới)."
                        ),
                    );
                }
            }
        }
    });

    let _ = state.store.add_log(
        LogLevel::Info,
        format!(
            "Đã mở cửa sổ {browser_name} hồ sơ riêng để đăng nhập Facebook. Ngay khi đăng nhập xong, cửa sổ sẽ tự lưu và tự đóng."
        ),
    );

    Json(json!({
        "ok": true,
        "message": format!(
            "Đã mở cửa sổ {browser_name} riêng của tool. Hãy đăng nhập Facebook vào cửa sổ mới này — sau khi đăng nhập xong hệ thống sẽ tự lưu và tự đóng."
        ),
        "state": state.build_state(),
    }))
    .into_response()
}

async fn handle_browser_login_cancel(State(state): State<AppState>) -> impl IntoResponse {
    let _op_guard = state.login_manager.op_lock.lock().await;
    state.cancel_login_process();
    let _ = state
        .store
        .add_log(LogLevel::Info, "Đã đóng cửa sổ đăng nhập trình duyệt.");
    Json(json!({
        "ok": true,
        "state": state.build_state(),
    }))
}

async fn handle_delete_browser_session(State(state): State<AppState>) -> Response {
    let _op_guard = state.login_manager.op_lock.lock().await;

    if state.login_manager.is_open() {
        return json_error(
            StatusCode::CONFLICT,
            "Hãy đóng cửa sổ trình duyệt đăng nhập trước khi xóa phiên.",
        );
    }
    if state.monitor.is_checking() {
        return json_error(
            StatusCode::CONFLICT,
            "Hệ thống đang quét bài viết, vui lòng chờ vài giây rồi thử lại.",
        );
    }

    // Await queued browser close BEFORE wiping browser profile (FB-H3)
    state.monitor.close_browser_safely().await;

    if let Err(err) = state.store.clear_browser_profile() {
        return json_error(StatusCode::INTERNAL_SERVER_ERROR, err.to_string());
    }

    let _ = state
        .store
        .add_log(LogLevel::Info, "Đã xóa phiên đăng nhập trình duyệt Facebook.");

    Json(json!({
        "ok": true,
        "state": state.build_state(),
    }))
    .into_response()
}

async fn handle_api_not_found() -> Response {
    json_error(StatusCode::NOT_FOUND, "API endpoint not found")
}

// ===== Child Process Management for `fb-login` =====

fn resolve_fb_login_binary() -> Option<PathBuf> {
    let bin_name = if cfg!(windows) {
        "fb-login.exe"
    } else {
        "fb-login"
    };

    if let Ok(current_exe) = std::env::current_exe() {
        if let Some(dir) = current_exe.parent() {
            let sibling = dir.join(bin_name);
            if sibling.is_file() {
                return Some(sibling);
            }
            if let Some(parent_dir) = dir.parent() {
                let parent_sibling = parent_dir.join(bin_name);
                if parent_sibling.is_file() {
                    return Some(parent_sibling);
                }
            }
        }
    }

    [
        PathBuf::from("target").join("release").join(bin_name),
        PathBuf::from("target").join("debug").join(bin_name),
    ]
    .into_iter()
    .find(|candidate| candidate.is_file())
}

fn spawn_default_fb_login(data_dir: &Path) -> AppResult<LoginProcessHandle> {
    let login_bin = resolve_fb_login_binary().ok_or_else(|| {
        AppError::Internal(
            "Không tìm thấy tiến trình đăng nhập fb-login. Hãy biên dịch lại dự án (cargo build --release)."
                .to_string(),
        )
    })?;

    let mut cmd = tokio::process::Command::new(&login_bin);
    cmd.env("FB_LOGIN_MANAGED_BY_SERVER", "1")
        .env("FB_DATA_DIR", data_dir)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());

    #[cfg(windows)]
    {
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }

    let mut child = cmd
        .spawn()
        .map_err(|err| AppError::Internal(format!("Không thể khởi chạy fb-login: {err}")))?;
    let pid = child.id();

    let (wait_tx, wait_rx) = oneshot::channel::<Result<(), String>>();
    let (kill_tx, mut kill_rx) = oneshot::channel::<()>();

    tokio::spawn(async move {
        tokio::select! {
            status_res = child.wait() => {
                let result = match status_res {
                    Ok(_) => Ok(()),
                    Err(err) => Err(err.to_string()),
                };
                let _ = wait_tx.send(result);
            }
            _ = &mut kill_rx => {
                let _ = child.start_kill();
                let _ = child.wait().await;
                let _ = wait_tx.send(Ok(()));
            }
        }
    });

    let kill_fn: Box<dyn FnOnce() + Send> = Box::new(move || {
        if let Some(child_pid) = pid {
            kill_pid_tree_best_effort(child_pid);
        }
        let _ = kill_tx.send(());
    });

    Ok(LoginProcessHandle {
        pid,
        wait_rx,
        kill_fn,
    })
}

fn kill_pid_tree_best_effort(pid: u32) {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        let _ = std::process::Command::new("taskkill")
            .args(["/PID", &pid.to_string(), "/T", "/F"])
            .creation_flags(CREATE_NO_WINDOW)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn();
    }
    #[cfg(not(windows))]
    {
        let _ = std::process::Command::new("kill")
            .args(["-TERM", &pid.to_string()])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn();
    }
}

// ===== Router & Application Constructors =====

/// Builds the full Axum [`Router`] with `/api/*` security middleware, all 20 REST endpoints,
/// a 2 MB JSON body cap, and static dashboard file serving from `state.public_dir`.
pub fn build_router(state: AppState) -> Router {
    let api_router = Router::new()
        .route("/health", get(handle_health))
        .route("/state", get(handle_get_state))
        .route("/settings", put(handle_put_settings))
        .route("/telegram/test", post(handle_telegram_test))
        .route("/telegram/detect-chats", post(handle_telegram_detect_chats))
        .route("/pages", get(handle_get_pages).post(handle_add_page))
        .route("/pages/bulk-toggle", post(handle_bulk_toggle_pages))
        .route("/pages/:id", patch(handle_patch_page).delete(handle_delete_page))
        .route("/pages/:id/check", post(handle_check_page))
        .route("/check-all", post(handle_check_all))
        .route("/subscribers", get(handle_get_subscribers))
        .route(
            "/subscribers/:chatId",
            patch(handle_patch_subscriber).delete(handle_delete_subscriber),
        )
        .route("/cookies", post(handle_save_cookies).delete(handle_delete_cookies))
        .route("/browser/login", post(handle_browser_login))
        .route("/browser/login/cancel", post(handle_browser_login_cancel))
        .route("/browser/session", delete(handle_delete_browser_session))
        .fallback(handle_api_not_found)
        .layer(DefaultBodyLimit::max(MAX_API_BODY_BYTES))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            api_security_middleware,
        ))
        .with_state(state.clone());

    Router::new()
        .nest("/api", api_router)
        .fallback_service(ServeDir::new(&state.public_dir))
}

/// Constructs [`AppContext`] along with its [`AppState`] (used by `src/main.rs` for graceful
/// shutdown cleanup including terminating any active login child process).
pub fn create_app_with_state(config: AppConfig) -> AppResult<(AppContext, AppState)> {
    let store = Arc::new(Store::with_env(&config.data_dir, Arc::clone(&config.env))?);
    let telegram = TelegramService::new(Arc::clone(&store));
    let login_manager = Arc::new(LoginManager::new());

    let monitor_deps = match config.monitor_deps {
        Some(mut deps) => {
            let user_is_open = deps.is_login_window_open;
            let mgr = Arc::clone(&login_manager);
            deps.is_login_window_open = Arc::new(move || mgr.is_open() || user_is_open());
            deps
        }
        None => {
            let scraper = Arc::new(FacebookScraper::new());
            let mgr = Arc::clone(&login_manager);
            MonitorDeps {
                scraper: Arc::new(ScraperAdapter { scraper }),
                rss_fetcher: Arc::new(RssFetcherAdapter),
                notifier: Arc::new(TelegramNotifierAdapter {
                    telegram: Arc::clone(&telegram),
                }),
                is_login_window_open: Arc::new(move || mgr.is_open()),
                now_ms_fn: Arc::new(|| Utc::now().timestamp_millis()),
            }
        }
    };

    let monitor = MonitorService::new(Arc::clone(&store), monitor_deps);
    telegram.attach_monitor(Arc::clone(&monitor) as Arc<dyn MonitorControl>);

    let allowed_hosts = Arc::new(build_allowed_hosts(&config.host));
    let state = AppState {
        store: Arc::clone(&store),
        telegram: Arc::clone(&telegram),
        monitor: Arc::clone(&monitor),
        public_dir: config.public_dir,
        host: config.host,
        api_token: config.api_token.trim().to_string(),
        allowed_hosts,
        login_manager,
        spawn_login_fn: config.spawn_login_fn,
    };

    let router = build_router(state.clone());
    let ctx = AppContext {
        router,
        store,
        telegram,
        monitor,
    };

    Ok((ctx, state))
}

/// Constructs the complete Axum router and wired `Store`, `TelegramService`, and `MonitorService`.
pub fn create_app(config: AppConfig) -> AppResult<AppContext> {
    create_app_with_state(config).map(|(ctx, _)| ctx)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, Ordering as AtomicOrdering};

    use axum::body::Body;
    use http_body_util::BodyExt;
    use tempfile::TempDir;
    use tower::ServiceExt;

    use crate::config::MockEnv;
    use crate::models::UpsertSubscriberInput;

    struct MockScraper {
        events: Arc<StdMutex<Vec<String>>>,
        posts: Vec<ScrapedPost>,
    }

    impl MockScraper {
        fn new(events: Arc<StdMutex<Vec<String>>>) -> Self {
            Self {
                events,
                posts: vec![ScrapedPost {
                    post_id: "fb_1001".to_string(),
                    url: "https://www.facebook.com/quocanhld/posts/1001".to_string(),
                    text: "Bài viết thử nghiệm".to_string(),
                    image_url: None,
                    timestamp_text: "5 phút".to_string(),
                    creation_time: None,
                    is_pinned: false,
                }],
            }
        }
    }

    #[async_trait]
    impl PageScraperPort for MockScraper {
        async fn scrape_page(&self, _page: &PageConfig, _store: &Store) -> AppResult<ScrapeResult> {
            Ok(ScrapeResult {
                page_title: Some("Mock Page".to_string()),
                posts: self.posts.clone(),
            })
        }

        async fn close_browser(&self) {
            self.events
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .push("closeBrowser".to_string());
        }
    }

    struct MockRssFetcher;

    #[async_trait]
    impl RssFetcherPort for MockRssFetcher {
        async fn fetch_rss(&self, _rss_url: &str, _max_posts: usize) -> AppResult<ScrapeResult> {
            Ok(ScrapeResult::default())
        }
    }

    struct MockNotifier;

    #[async_trait]
    impl PostNotifierPort for MockNotifier {
        async fn notify_post(
            &self,
            _page: &PageConfig,
            _post: &ScrapedPost,
        ) -> AppResult<NotifyDeliverySummary> {
            Ok(NotifyDeliverySummary {
                delivered: 1,
                total: 1,
            })
        }
    }

    struct TestHarness {
        _dir: TempDir,
        ctx: AppContext,
    }

    fn make_harness(
        host: &str,
        api_token: &str,
        spawn_login_fn: Option<SpawnLoginFn>,
    ) -> TestHarness {
        make_harness_with_events(
            host,
            api_token,
            Arc::new(StdMutex::new(Vec::new())),
            spawn_login_fn,
        )
    }

    fn make_harness_with_events(
        host: &str,
        api_token: &str,
        events: Arc<StdMutex<Vec<String>>>,
        spawn_login_fn: Option<SpawnLoginFn>,
    ) -> TestHarness {
        let dir = TempDir::new().expect("create temp dir");
        let data_dir = dir.path().join("data");
        let public_dir = dir.path().join("public");
        std::fs::create_dir_all(&public_dir).expect("create public dir");
        std::fs::write(
            public_dir.join("index.html"),
            "<!doctype html><html><title>FB → Telegram Notifier</title></html>",
        )
        .expect("write index.html");
        std::fs::write(dir.path().join(".env"), "TELEGRAM_BOT_TOKEN=secret\n")
            .expect("write sibling .env");

        let deps = MonitorDeps {
            scraper: Arc::new(MockScraper::new(events)),
            rss_fetcher: Arc::new(MockRssFetcher),
            notifier: Arc::new(MockNotifier),
            is_login_window_open: Arc::new(|| false),
            now_ms_fn: Arc::new(|| 1_700_000_000_000),
        };

        let ctx = create_app(AppConfig {
            data_dir,
            public_dir,
            host: host.to_string(),
            api_token: api_token.to_string(),
            env: Arc::new(MockEnv::new()),
            monitor_deps: Some(deps),
            spawn_login_fn,
        })
        .expect("create_app");

        TestHarness { _dir: dir, ctx }
    }

    async fn send_req(
        router: &Router,
        method: Method,
        uri: &str,
        headers: &[(&str, &str)],
        body: Option<Vec<u8>>,
    ) -> (StatusCode, String, Option<Value>) {
        let mut builder = Request::builder().method(method).uri(uri);
        let mut has_host = false;
        let mut has_ct = false;
        for (k, v) in headers {
            if k.eq_ignore_ascii_case("host") {
                has_host = true;
            }
            if k.eq_ignore_ascii_case("content-type") {
                has_ct = true;
            }
            builder = builder.header(*k, *v);
        }
        if !has_host {
            builder = builder.header("host", "127.0.0.1:3456");
        }
        if body.is_some() && !has_ct {
            builder = builder.header("content-type", "application/json");
        }
        let req = builder
            .body(Body::from(body.unwrap_or_default()))
            .expect("build request");

        let resp = router.clone().oneshot(req).await.expect("oneshot");
        let status = resp.status();
        let bytes = resp
            .into_body()
            .collect()
            .await
            .expect("collect body")
            .to_bytes();
        let text = String::from_utf8_lossy(&bytes).into_owned();
        let parsed = serde_json::from_str::<Value>(&text).ok();
        (status, text, parsed)
    }

    #[test]
    fn parse_host_header_and_same_origin_checks() {
        assert_eq!(
            parse_host_header("127.0.0.1:3456"),
            Some(("127.0.0.1".to_string(), "3456".to_string()))
        );
        assert_eq!(
            parse_host_header("LOCALHOST"),
            Some(("localhost".to_string(), String::new()))
        );
        assert_eq!(
            parse_host_header("[::1]:3456"),
            Some(("::1".to_string(), "3456".to_string()))
        );
        assert_eq!(
            parse_host_header("::1"),
            Some(("::1".to_string(), String::new()))
        );
        assert_eq!(parse_host_header(""), None);
        assert_eq!(parse_host_header("[::1"), None);
        assert_eq!(parse_host_header("[::1]evil"), None);
        assert_eq!(parse_host_header("evil.com:notaport"), None);

        // Same-origin & loopback peer equivalence on same port
        assert!(is_same_origin_header(
            "http://127.0.0.1:3456",
            "127.0.0.1:3456"
        ));
        assert!(is_same_origin_header(
            "http://localhost:3456",
            "127.0.0.1:3456"
        ));
        assert!(is_same_origin_header(
            "http://[::1]:3456/page",
            "127.0.0.1:3456"
        ));
        assert!(is_same_origin_header("http://localhost", "127.0.0.1"));

        // Rejected origins / referers
        assert!(!is_same_origin_header("null", "127.0.0.1:3456"));
        assert!(!is_same_origin_header("   ", "127.0.0.1:3456"));
        assert!(!is_same_origin_header(
            "http://127.0.0.1:9999",
            "127.0.0.1:3456"
        ));
        assert!(!is_same_origin_header(
            "https://evil.example.com:3456",
            "127.0.0.1:3456"
        ));
        assert!(!is_same_origin_header(
            "javascript:alert(1)",
            "127.0.0.1:3456"
        ));
    }

    #[tokio::test]
    async fn health_exempt_from_token_and_host_guard_blocks_spoofing() {
        let h = make_harness("127.0.0.1", "super-secret-token", None);

        // Spoofed Host rejected with 403 even on /api/health
        let (status, _, body) = send_req(
            &h.ctx.router,
            Method::GET,
            "/api/health",
            &[("host", "evil.com:3456")],
            None,
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(body.as_ref().and_then(|v| v.get("ok")), Some(&json!(false)));

        // Missing Host header rejected with 403
        let req_no_host = Request::builder()
            .method(Method::GET)
            .uri("/api/health")
            .body(Body::empty())
            .expect("req");
        let resp_no_host = h.ctx.router.clone().oneshot(req_no_host).await.expect("ok");
        assert_eq!(resp_no_host.status(), StatusCode::FORBIDDEN);

        // Valid loopback hosts succeed on /api/health WITHOUT API token
        for host in ["127.0.0.1:3456", "localhost:3456", "[::1]:3456"] {
            let (status, _, body) = send_req(
                &h.ctx.router,
                Method::GET,
                "/api/health",
                &[("host", host)],
                None,
            )
            .await;
            assert_eq!(status, StatusCode::OK, "host={host}");
            let json = body.expect("json");
            assert_eq!(json["ok"], json!(true));
            assert!(json["time"].as_str().is_some_and(|t| !t.is_empty()));
        }
    }

    #[tokio::test]
    async fn api_token_auth_and_static_serving() {
        let h = make_harness("127.0.0.1", "my-secret-api-token-123", None);

        // Static dashboard accessible without token, while .env / data/ are never exposed
        let (status, text, _) = send_req(&h.ctx.router, Method::GET, "/", &[], None).await;
        assert_eq!(status, StatusCode::OK);
        assert!(text.contains("FB → Telegram Notifier"));

        for forbidden_path in ["/.env", "/../.env", "/data/store.json", "/../data/store.json"] {
            let (st, _, _) =
                send_req(&h.ctx.router, Method::GET, forbidden_path, &[], None).await;
            assert_ne!(st, StatusCode::OK, "must not expose {forbidden_path}");
        }

        // Missing token -> 401
        let (status, _, body) =
            send_req(&h.ctx.router, Method::GET, "/api/state", &[], None).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert_eq!(body.as_ref().and_then(|v| v.get("ok")), Some(&json!(false)));

        // Wrong token -> 403
        let (status, _, _) = send_req(
            &h.ctx.router,
            Method::GET,
            "/api/state",
            &[("x-api-token", "wrong-token")],
            None,
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN);

        // Valid X-API-Token -> 200
        let (status, _, _) = send_req(
            &h.ctx.router,
            Method::GET,
            "/api/state",
            &[("x-api-token", "my-secret-api-token-123")],
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK);

        // Valid Authorization: Bearer (case-insensitive) -> 200
        let (status, _, _) = send_req(
            &h.ctx.router,
            Method::GET,
            "/api/state",
            &[("authorization", "bearer my-secret-api-token-123")],
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
    }

    #[tokio::test]
    async fn csrf_guard_blocks_forged_mutating_requests() {
        let h = make_harness("127.0.0.1", "tok-123", None);
        let payload = Some(br#"{"enabled":false}"#.to_vec());

        // Missing X-Requested-With -> 403 even with valid API token
        let (status, _, body) = send_req(
            &h.ctx.router,
            Method::POST,
            "/api/pages/bulk-toggle",
            &[("x-api-token", "tok-123")],
            payload.clone(),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert!(body
            .and_then(|v| v["error"].as_str().map(str::to_string))
            .unwrap_or_default()
            .contains("X-Requested-With"));

        // Sec-Fetch-Site: cross-site -> 403
        let (status, _, _) = send_req(
            &h.ctx.router,
            Method::POST,
            "/api/pages/bulk-toggle",
            &[
                ("x-api-token", "tok-123"),
                ("x-requested-with", "fetch"),
                ("sec-fetch-site", "cross-site"),
            ],
            payload.clone(),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN);

        // Foreign Origin -> 403
        let (status, _, _) = send_req(
            &h.ctx.router,
            Method::POST,
            "/api/pages/bulk-toggle",
            &[
                ("x-api-token", "tok-123"),
                ("x-requested-with", "fetch"),
                ("origin", "https://evil.example.com"),
            ],
            payload.clone(),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN);

        // Null Origin -> 403
        let (status, _, _) = send_req(
            &h.ctx.router,
            Method::POST,
            "/api/pages/bulk-toggle",
            &[
                ("x-api-token", "tok-123"),
                ("x-requested-with", "fetch"),
                ("origin", "null"),
            ],
            payload.clone(),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN);

        // Foreign Referer -> 403
        let (status, _, _) = send_req(
            &h.ctx.router,
            Method::POST,
            "/api/pages/bulk-toggle",
            &[
                ("x-api-token", "tok-123"),
                ("x-requested-with", "fetch"),
                ("referer", "http://attacker.local:3456/form.html"),
            ],
            payload.clone(),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN);

        // Valid same-origin POST with X-Requested-With: fetch -> 200
        let (status, _, body) = send_req(
            &h.ctx.router,
            Method::POST,
            "/api/pages/bulk-toggle",
            &[
                ("x-api-token", "tok-123"),
                ("x-requested-with", "fetch"),
                ("origin", "http://localhost:3456"),
                ("sec-fetch-site", "same-origin"),
            ],
            payload,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body.as_ref().and_then(|v| v.get("ok")), Some(&json!(true)));
    }

    #[tokio::test]
    async fn state_and_settings_mask_secrets_and_reject_chrome_path() {
        let h = make_harness("127.0.0.1", "", None);

        let body_bytes = serde_json::to_vec(&json!({
            "telegramBotToken": "123456789:ABCDEF_SECRET_TOKEN_XYZ",
            "telegramChatId": "555666777",
            "botAccessPin": "8492",
            "enableBotCommands": false,
            "autoCheckEnabled": false
        }))
        .expect("serialize");

        let (status, text, parsed) = send_req(
            &h.ctx.router,
            Method::PUT,
            "/api/settings",
            &[("x-requested-with", "fetch")],
            Some(body_bytes),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let json = parsed.expect("json");
        assert_eq!(json["settings"]["telegramBotToken"], json!(""));
        assert_eq!(json["settings"]["hasTelegramBotToken"], json!(true));
        assert_eq!(json["settings"]["telegramBotTokenHint"], json!("1234..._XYZ"));
        assert_eq!(json["settings"]["botAccessPin"], json!(""));
        assert_eq!(json["settings"]["hasBotAccessPin"], json!(true));
        assert_eq!(json["settings"]["chromePath"], json!(""));
        assert!(json["settings"].get("pinVersion").is_none());
        assert!(!text.contains("ABCDEF_SECRET_TOKEN"));
        assert!(!text.contains("8492"));

        // GET /api/state also masks all secrets
        let (status, state_text, state_parsed) =
            send_req(&h.ctx.router, Method::GET, "/api/state", &[], None).await;
        assert_eq!(status, StatusCode::OK);
        let state_json = state_parsed.expect("state json");
        assert_eq!(state_json["settings"]["telegramBotToken"], json!(""));
        assert_eq!(state_json["settings"]["hasTelegramBotToken"], json!(true));
        assert_eq!(state_json["settings"]["botAccessPin"], json!(""));
        assert_eq!(state_json["settings"]["hasBotAccessPin"], json!(true));
        assert!(state_json["settings"].get("pinVersion").is_none());
        assert!(!state_text.contains("ABCDEF_SECRET_TOKEN"));
        assert!(!state_text.contains("8492"));

        // Submitting empty secrets preserves existing secrets
        let preserve_bytes = serde_json::to_vec(&json!({
            "telegramBotToken": "",
            "botAccessPin": "",
            "enableBotCommands": false,
            "autoCheckEnabled": false
        }))
        .expect("serialize");
        let (status, _, _) = send_req(
            &h.ctx.router,
            Method::PUT,
            "/api/settings",
            &[("x-requested-with", "fetch")],
            Some(preserve_bytes),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            h.ctx.store.get_settings().telegram_bot_token,
            "123456789:ABCDEF_SECRET_TOKEN_XYZ"
        );
        assert_eq!(h.ctx.store.get_settings().bot_access_pin, "8492");

        // Reject chromePath string AND explicit chromePath: null with 400
        for bad in [
            json!({ "chromePath": "C:\\Windows\\System32\\calc.exe" }),
            json!({ "chromePath": null }),
            json!({ "chromePath": "" }),
        ] {
            let (status, _, err_json) = send_req(
                &h.ctx.router,
                Method::PUT,
                "/api/settings",
                &[("x-requested-with", "fetch")],
                Some(serde_json::to_vec(&bad).expect("serialize")),
            )
            .await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "payload={bad}");
            assert!(err_json
                .and_then(|v| v["error"].as_str().map(str::to_string))
                .unwrap_or_default()
                .contains("CHROME_PATH"));
        }

        // maxPostAgeMinutes blank/null/non-numeric preserves existing value; "0" sets 0
        h.ctx
            .store
            .update_settings(SettingsPatch {
                max_post_age_minutes: Some(json!(45)),
                ..Default::default()
            })
            .expect("seed max_post_age_minutes");

        for val in [json!(""), json!("   "), Value::Null, json!("not-a-number")] {
            let payload = serde_json::to_vec(&json!({
                "maxPostAgeMinutes": val,
                "enableBotCommands": false,
                "autoCheckEnabled": false
            }))
            .expect("serialize");
            let (status, _, _) = send_req(
                &h.ctx.router,
                Method::PUT,
                "/api/settings",
                &[("x-requested-with", "fetch")],
                Some(payload),
            )
            .await;
            assert_eq!(status, StatusCode::OK);
            assert_eq!(h.ctx.store.get_settings().max_post_age_minutes, 45);
        }

        let zero_payload = serde_json::to_vec(&json!({
            "maxPostAgeMinutes": "0",
            "enableBotCommands": false,
            "autoCheckEnabled": false
        }))
        .expect("serialize");
        let (status, _, _) = send_req(
            &h.ctx.router,
            Method::PUT,
            "/api/settings",
            &[("x-requested-with", "fetch")],
            Some(zero_payload),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(h.ctx.store.get_settings().max_post_age_minutes, 0);

        h.ctx.telegram.stop_polling();
        h.ctx.monitor.stop_scheduler(false).await;
    }

    #[tokio::test]
    async fn patch_page_enforces_fb_m6_allowlist_and_pages_crud() {
        let h = make_harness("127.0.0.1", "", None);

        // Seed internal state on default page
        h.ctx
            .store
            .update_page(
                "page_quocanhld",
                InternalPagePatch {
                    seen_post_ids: Some(vec!["fb_100".to_string(), "fb_101".to_string()]),
                    last_post_id: Some(Some("fb_101".to_string())),
                    consecutive_errors: Some(2),
                    ..Default::default()
                },
            )
            .expect("seed internal state");

        // Attempt to inject internal fields via HTTP PATCH
        let patch_body = serde_json::to_vec(&json!({
            "name": "Updated Name",
            "seenPostIds": [],
            "seenFingerprints": ["injected"],
            "lastPostId": "hacked",
            "authRequired": true,
            "consecutiveErrors": 999
        }))
        .expect("serialize");

        let (status, _, _) = send_req(
            &h.ctx.router,
            Method::PATCH,
            "/api/pages/page_quocanhld",
            &[("x-requested-with", "fetch")],
            Some(patch_body),
        )
        .await;
        assert_eq!(status, StatusCode::OK);

        let page = h.ctx.store.get_page("page_quocanhld").expect("page exists");
        assert_eq!(page.name, "Updated Name");
        assert_eq!(page.seen_post_ids, vec!["fb_100", "fb_101"]);
        assert_eq!(page.last_post_id.as_deref(), Some("fb_101"));
        assert!(!page.auth_required);
        assert_eq!(page.consecutive_errors, 2);

        // POST /api/pages -> 201
        let add_body = serde_json::to_vec(&json!({
            "url": "https://www.facebook.com/vtv24",
            "name": "VTV24",
            "enabled": false
        }))
        .expect("serialize");
        let (status, _, added) = send_req(
            &h.ctx.router,
            Method::POST,
            "/api/pages",
            &[("x-requested-with", "fetch")],
            Some(add_body),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED);
        let added_json = added.expect("added json");
        let new_id = added_json["page"]["id"].as_str().expect("id").to_string();
        assert_eq!(added_json["page"]["slug"], json!("vtv24"));

        // POST /api/pages/:id/check with empty body -> 200
        let (status, _, check_json) = send_req(
            &h.ctx.router,
            Method::POST,
            &format!("/api/pages/{new_id}/check"),
            &[("x-requested-with", "fetch")],
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(check_json.expect("json")["ok"], json!(true));

        // POST /api/check-all with empty body -> 200
        let (status, _, summary_json) = send_req(
            &h.ctx.router,
            Method::POST,
            "/api/check-all",
            &[("x-requested-with", "fetch")],
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(summary_json.expect("json")["ok"], json!(true));

        // DELETE /api/pages/:id -> 200, second delete -> 404
        let (status, _, _) = send_req(
            &h.ctx.router,
            Method::DELETE,
            &format!("/api/pages/{new_id}"),
            &[("x-requested-with", "fetch")],
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK);

        let (status, _, _) = send_req(
            &h.ctx.router,
            Method::DELETE,
            &format!("/api/pages/{new_id}"),
            &[("x-requested-with", "fetch")],
            None,
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn subscribers_and_cookies_endpoints_work() {
        let h = make_harness("127.0.0.1", "", None);

        h.ctx
            .store
            .upsert_subscriber(UpsertSubscriberInput {
                chat_id: "777".to_string(),
                title: Some("Alice".to_string()),
                ..Default::default()
            })
            .expect("upsert");

        let (status, _, subs) =
            send_req(&h.ctx.router, Method::GET, "/api/subscribers", &[], None).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(subs.expect("json")["subscribers"].as_array().map(Vec::len), Some(1));

        let (status, _, _) = send_req(
            &h.ctx.router,
            Method::PATCH,
            "/api/subscribers/777",
            &[("x-requested-with", "fetch")],
            Some(br#"{"enabled":false,"pinVersion":999,"pinDigest":"forged"}"#.to_vec()),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let sub = h.ctx.store.get_subscriber("777").expect("sub");
        assert!(!sub.enabled);
        assert_ne!(sub.pin_version, 999);
        assert_ne!(sub.pin_digest, "forged");

        let (status, _, _) = send_req(
            &h.ctx.router,
            Method::DELETE,
            "/api/subscribers/777",
            &[("x-requested-with", "fetch")],
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert!(h.ctx.store.get_subscriber("777").is_none());

        // Cookies save & delete
        let (status, _, ck) = send_req(
            &h.ctx.router,
            Method::POST,
            "/api/cookies",
            &[("x-requested-with", "fetch")],
            Some(br#"{"cookiesJson":"c_user=12345; xs=secret_xs"}"#.to_vec()),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let ck_json = ck.expect("ck json");
        assert_eq!(ck_json["count"], json!(2));
        assert_eq!(ck_json["hasAuthCookies"], json!(true));

        let (status, _, _) = send_req(
            &h.ctx.router,
            Method::DELETE,
            "/api/cookies",
            &[("x-requested-with", "fetch")],
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert!(!h.ctx.store.has_cookies_file());
    }

    #[tokio::test]
    async fn browser_login_awaits_close_handles_async_error_cancel_and_session_delete() {
        type WaitTxSlot = Arc<StdMutex<Option<oneshot::Sender<Result<(), String>>>>>;
        let wait_tx_slot: WaitTxSlot = Arc::new(StdMutex::new(None));
        let killed_flag = Arc::new(AtomicBool::new(false));
        let order = Arc::new(StdMutex::new(Vec::<String>::new()));

        let wait_tx_clone = Arc::clone(&wait_tx_slot);
        let killed_clone = Arc::clone(&killed_flag);
        let order_for_spawn = Arc::clone(&order);

        let spawn_fn: SpawnLoginFn = Arc::new(move |_data_dir| {
            order_for_spawn
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .push("spawn".to_string());
            let (tx, rx) = oneshot::channel();
            *wait_tx_clone
                .lock()
                .unwrap_or_else(|p| p.into_inner()) = Some(tx);
            let kf = Arc::clone(&killed_clone);
            Ok(LoginProcessHandle {
                pid: None,
                wait_rx: rx,
                kill_fn: Box::new(move || {
                    kf.store(true, AtomicOrdering::SeqCst);
                }),
            })
        });

        let h = make_harness_with_events("127.0.0.1", "", Arc::clone(&order), Some(spawn_fn));

        // 1. POST /api/browser/login awaits close_browser_safely BEFORE spawn
        let (status, _, login_json) = send_req(
            &h.ctx.router,
            Method::POST,
            "/api/browser/login",
            &[("x-requested-with", "fetch")],
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            login_json.expect("json")["state"]["auth"]["isLoginWindowOpen"],
            json!(true)
        );
        assert_eq!(
            *order.lock().unwrap_or_else(|p| p.into_inner()),
            vec!["closeBrowser".to_string(), "spawn".to_string()]
        );

        // 2. Duplicate POST /api/browser/login while already open does NOT spawn a second child
        let (status, _, dup_json) = send_req(
            &h.ctx.router,
            Method::POST,
            "/api/browser/login",
            &[("x-requested-with", "fetch")],
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(dup_json.expect("json")["ok"], json!(true));
        assert_eq!(
            *order.lock().unwrap_or_else(|p| p.into_inner()),
            vec!["closeBrowser".to_string(), "spawn".to_string()]
        );

        // 3. DELETE /api/browser/session while login open -> 409
        let (status, _, _) = send_req(
            &h.ctx.router,
            Method::DELETE,
            "/api/browser/session",
            &[("x-requested-with", "fetch")],
            None,
        )
        .await;
        assert_eq!(status, StatusCode::CONFLICT);

        // 4. Simulated async child error clears isLoginWindowOpen gracefully (FB-M4)
        let tx = wait_tx_slot
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .take()
            .expect("tx");
        let _ = tx.send(Err("ENOENT fake spawn failure".to_string()));
        tokio::time::sleep(std::time::Duration::from_millis(30)).await;

        let (status, _, state_after_err) =
            send_req(&h.ctx.router, Method::GET, "/api/state", &[], None).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            state_after_err.expect("json")["auth"]["isLoginWindowOpen"],
            json!(false)
        );

        // 5. DELETE /api/browser/session awaits closeBrowser and clears profile
        std::fs::create_dir_all(h.ctx.store.profile_dir()).expect("mkdir profile");
        std::fs::write(h.ctx.store.profile_dir().join("dummy"), "x").expect("write dummy");
        order.lock().unwrap_or_else(|p| p.into_inner()).clear();

        let (status, _, _) = send_req(
            &h.ctx.router,
            Method::DELETE,
            "/api/browser/session",
            &[("x-requested-with", "fetch")],
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            *order.lock().unwrap_or_else(|p| p.into_inner()),
            vec!["closeBrowser".to_string()]
        );
        assert!(!h.ctx.store.has_browser_profile());

        // 6. Launch again and cancel via POST /api/browser/login/cancel -> invokes kill_fn
        let (status, _, _) = send_req(
            &h.ctx.router,
            Method::POST,
            "/api/browser/login",
            &[("x-requested-with", "fetch")],
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK);

        let (status, _, cancel_json) = send_req(
            &h.ctx.router,
            Method::POST,
            "/api/browser/login/cancel",
            &[("x-requested-with", "fetch")],
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert!(killed_flag.load(AtomicOrdering::SeqCst));
        assert_eq!(
            cancel_json.expect("json")["state"]["auth"]["isLoginWindowOpen"],
            json!(false)
        );
    }

    #[tokio::test]
    async fn body_limit_and_custom_host_allowlist() {
        let h = make_harness("192.168.1.50", "", None);

        // Configured non-loopback host is accepted; unrelated foreign host is blocked
        let (status, _, _) = send_req(
            &h.ctx.router,
            Method::GET,
            "/api/health",
            &[("host", "192.168.1.50:3456")],
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK);

        let (status, _, _) = send_req(
            &h.ctx.router,
            Method::GET,
            "/api/health",
            &[("host", "other.lan:3456")],
            None,
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN);

        // Oversized body (> 2MB) fails cleanly with 413 JSON
        let oversized = vec![b'a'; MAX_API_BODY_BYTES + 1024];
        let (status, _, err_json) = send_req(
            &h.ctx.router,
            Method::POST,
            "/api/cookies",
            &[("x-requested-with", "fetch")],
            Some(oversized),
        )
        .await;
        assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
        assert_eq!(
            err_json.as_ref().and_then(|v| v.get("ok")),
            Some(&json!(false))
        );
    }
}
