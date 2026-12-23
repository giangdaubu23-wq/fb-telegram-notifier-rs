//! Comprehensive security & regression integration test suite for `fb-telegram-notifier` (Rust).
//!
//! Covers EVERY single control in `docs/ARCHITECTURE.md` §9 (`FB-C1`..`FB-L2`, `FB-REG1`..`FB-REG3`)
//! and ports all backend tests from legacy `tests/regression_backend.test.js`.
//! 100% offline & sandbox-safe (ZERO OS TCP socket binds).

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use axum::body::Body;
use axum::http::{Method, Request, StatusCode};
use chrono::{Local, LocalResult, NaiveDate, NaiveTime, TimeZone};
use http_body_util::BodyExt;
use serde_json::{json, Value};
use tempfile::TempDir;
use tokio::sync::{oneshot, Notify};
use tower::ServiceExt;

use fb_telegram_notifier::config::{
    is_loopback_host, validate_bind_config, MockEnv, ServerBindConfig,
};
use fb_telegram_notifier::error::{AppError, AppResult};
use fb_telegram_notifier::models::{
    AddPageRequest, InternalPagePatch, LogLevel, PageConfig, PageMode, ScrapeResult, ScrapedPost,
    SettingsPatch, UpsertSubscriberInput,
};
use fb_telegram_notifier::server::{
    create_app, is_same_origin_header, parse_host_header, AppConfig, LoginProcessHandle,
    SpawnLoginFn,
};
use fb_telegram_notifier::services::facebook_scraper::{
    build_launch_args_for_platform, detect_pinned_from_story, does_story_match_tracked_page,
    extract_stories_from_json_value, BrowserInstance, BrowserLaunchConfig, BrowserLauncher,
    RelayStory, SharedBrowserPool,
};
use fb_telegram_notifier::services::monitor::{
    MonitorDeps, MonitorService, PageScraperPort, PostNotifierPort, RssFetcherPort,
};
use fb_telegram_notifier::services::rss_fetcher::{
    decode_xml_entities, fetch_rss_posts_with_client, parse_rss_xml,
};
use fb_telegram_notifier::services::store::Store;
use fb_telegram_notifier::services::telegram::{
    escape_html, redact_bot_token, timing_safe_string_equal, MonitorControl,
    NotifyDeliverySummary, TelegramChat, TelegramOptions, TelegramService, TelegramTransport,
    MAX_PHOTO_BYTES,
};
use fb_telegram_notifier::utils::browser_finder::{
    build_login_browser_args, quote_windows_arg, should_preserve_session_on_close,
    validate_browser_executable_path,
};
use fb_telegram_notifier::utils::facebook_url::{
    clean_facebook_post_url, normalize_facebook_page_url,
};
use fb_telegram_notifier::utils::network_safety::{
    assert_public_http_url, is_private_or_reserved_ip, safe_fetch_bytes_with_client,
    sanitize_http_url, validate_public_http_url_sync, DnsResolver, RawHttpClient, RawHttpResponse,
    SafeFetchOptions,
};
use fb_telegram_notifier::utils::post_age::{parse_facebook_timestamp_age_minutes, TimestampInput};

// =========================================================================
// Shared Offline Helpers & Injectable Mocks
// =========================================================================

fn make_store_with_env(env: MockEnv) -> (TempDir, Arc<Store>) {
    let dir = TempDir::new().expect("create temp dir");
    let store = Store::with_env(dir.path(), Arc::new(env)).expect("init store");
    (dir, Arc::new(store))
}

fn make_store() -> (TempDir, Arc<Store>) {
    make_store_with_env(MockEnv::new())
}

fn make_chat(id: i64, first_name: &str) -> TelegramChat {
    TelegramChat {
        id,
        chat_type: "private".to_string(),
        title: None,
        first_name: Some(first_name.to_string()),
        last_name: None,
        username: None,
    }
}

fn scraped_post(
    post_id: &str,
    url: &str,
    text: &str,
    timestamp_text: &str,
    is_pinned: bool,
) -> ScrapedPost {
    ScrapedPost {
        post_id: post_id.to_string(),
        url: url.to_string(),
        text: text.to_string(),
        image_url: None,
        timestamp_text: timestamp_text.to_string(),
        creation_time: None,
        is_pinned,
    }
}

async fn send_http(
    router: &axum::Router,
    method: Method,
    uri: &str,
    headers: &[(&str, &str)],
    raw_body: Option<Vec<u8>>,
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
    if raw_body.is_some() && !has_ct {
        builder = builder.header("content-type", "application/json");
    }
    let req = builder
        .body(Body::from(raw_body.unwrap_or_default()))
        .expect("build HTTP request");
    let resp = router.clone().oneshot(req).await.expect("oneshot");
    let status = resp.status();
    let bytes = resp
        .into_body()
        .collect()
        .await
        .expect("collect body")
        .to_bytes();
    let text = String::from_utf8_lossy(&bytes).into_owned();
    let json = serde_json::from_str::<Value>(&text).ok();
    (status, text, json)
}

async fn send_json(
    router: &axum::Router,
    method: Method,
    uri: &str,
    headers: &[(&str, &str)],
    body: Value,
) -> (StatusCode, String, Option<Value>) {
    send_http(
        router,
        method,
        uri,
        headers,
        Some(serde_json::to_vec(&body).expect("serialize JSON")),
    )
    .await
}

struct StaticDns {
    ips: Vec<IpAddr>,
}

impl StaticDns {
    fn new(ips: Vec<IpAddr>) -> Arc<Self> {
        Arc::new(Self { ips })
    }
}

#[async_trait]
impl DnsResolver for StaticDns {
    async fn resolve(&self, _host: &str) -> Result<Vec<IpAddr>, String> {
        Ok(self.ips.clone())
    }
}

struct NoopRss;

#[async_trait]
impl RssFetcherPort for NoopRss {
    async fn fetch_rss(&self, _rss_url: &str, _max_posts: usize) -> AppResult<ScrapeResult> {
        Ok(ScrapeResult::default())
    }
}

struct NoopNotifier;

#[async_trait]
impl PostNotifierPort for NoopNotifier {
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

// =========================================================================
// FB-C1: Bind guard, Host check, FB_API_TOKEN auth, CSRF, Masked secrets,
//        chromePath rejection + env validation
// =========================================================================

#[test]
fn fb_c1_validate_bind_config() {
    assert!(is_loopback_host("127.0.0.1"));
    assert!(is_loopback_host("localhost"));
    assert!(is_loopback_host("::1"));
    assert!(is_loopback_host("[::1]"));
    assert!(!is_loopback_host("0.0.0.0"));
    assert!(!is_loopback_host("::"));
    assert!(!is_loopback_host("192.168.1.50"));

    assert_eq!(
        validate_bind_config("", "", false).expect("empty host defaults to loopback"),
        "127.0.0.1"
    );
    assert_eq!(
        validate_bind_config("127.0.0.1", "", false).expect("loopback allowed"),
        "127.0.0.1"
    );

    let err_zero = validate_bind_config("0.0.0.0", "", false).expect_err("0.0.0.0 without token");
    assert!(err_zero.to_string().contains("FB_API_TOKEN"));

    let err_lan =
        validate_bind_config("192.168.1.10", "   ", false).expect_err("LAN IP without token");
    assert!(err_lan.to_string().contains("FB_API_TOKEN"));

    assert_eq!(
        validate_bind_config("0.0.0.0", "super-secret-token", false)
            .expect("non-loopback allowed with FB_API_TOKEN"),
        "0.0.0.0"
    );
    assert_eq!(
        validate_bind_config("192.168.1.10", "", true)
            .expect("non-loopback allowed with explicit LAN opt-in"),
        "192.168.1.10"
    );

    // ServerBindConfig::from_env enforces fail-closed semantics
    let blocked_env = MockEnv::from_pairs([("HOST", "0.0.0.0")]);
    assert!(ServerBindConfig::from_env(&blocked_env).is_err());

    let ok_env = MockEnv::from_pairs([
        ("HOST", "0.0.0.0"),
        ("PORT", "4567"),
        ("FB_API_TOKEN", "tok-abc"),
    ]);
    let cfg = ServerBindConfig::from_env(&ok_env).expect("valid bind config");
    assert_eq!(cfg.host, "0.0.0.0");
    assert_eq!(cfg.port, 4567);
    assert_eq!(cfg.api_token, "tok-abc");
}

#[tokio::test]
async fn fb_c1_api_middleware_host_token_csrf() {
    let dir = TempDir::new().expect("tempdir");
    let public_dir = dir.path().join("public");
    std::fs::create_dir_all(&public_dir).expect("mkdir public");

    let ctx = create_app(AppConfig {
        data_dir: dir.path().join("data"),
        public_dir,
        host: "127.0.0.1".to_string(),
        api_token: "my-secret-api-token-123".to_string(),
        env: Arc::new(MockEnv::new()),
        monitor_deps: None,
        spawn_login_fn: None,
    })
    .expect("create_app");

    // 1. Foreign Host header rejected on ALL /api/* including /api/health
    let (status, _, body) = send_http(
        &ctx.router,
        Method::GET,
        "/api/health",
        &[("host", "evil.example.com:3456")],
        None,
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(body.expect("json")["ok"], false);

    // Missing Host header rejected with 403
    let req_no_host = Request::builder()
        .method(Method::GET)
        .uri("/api/health")
        .body(Body::empty())
        .expect("req");
    let resp_no_host = ctx
        .router
        .clone()
        .oneshot(req_no_host)
        .await
        .expect("oneshot");
    assert_eq!(resp_no_host.status(), StatusCode::FORBIDDEN);

    // Duplicate Host headers rejected with 403
    let req_dup_host = Request::builder()
        .method(Method::GET)
        .uri("/api/health")
        .header("host", "127.0.0.1:3456")
        .header("host", "evil.example.com:3456")
        .body(Body::empty())
        .expect("req");
    let resp_dup_host = ctx
        .router
        .clone()
        .oneshot(req_dup_host)
        .await
        .expect("oneshot");
    assert_eq!(resp_dup_host.status(), StatusCode::FORBIDDEN);

    // 2. GET /api/health exempt from FB_API_TOKEN on valid loopback Host
    let (status, _, body) = send_http(
        &ctx.router,
        Method::GET,
        "/api/health",
        &[("host", "127.0.0.1:3456")],
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body.expect("json")["ok"], true);

    // 3. GET /api/state requires FB_API_TOKEN -> 401 missing, 403 wrong, 200 X-API-Token / Bearer
    let (status, _, _) = send_http(&ctx.router, Method::GET, "/api/state", &[], None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    let (status, _, _) = send_http(
        &ctx.router,
        Method::GET,
        "/api/state",
        &[("x-api-token", "wrong-token")],
        None,
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    let (status, _, _) = send_http(
        &ctx.router,
        Method::GET,
        "/api/state",
        &[("x-api-token", "my-secret-api-token-123")],
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let (status, _, _) = send_http(
        &ctx.router,
        Method::GET,
        "/api/state",
        &[("authorization", "Bearer my-secret-api-token-123")],
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // 4. CSRF checks on state-changing requests
    let (status, _, body) = send_json(
        &ctx.router,
        Method::POST,
        "/api/pages/bulk-toggle",
        &[("x-api-token", "my-secret-api-token-123")],
        json!({ "enabled": false }),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(body.expect("json")["error"]
        .as_str()
        .unwrap_or("")
        .contains("X-Requested-With"));

    let (status, _, _) = send_json(
        &ctx.router,
        Method::POST,
        "/api/pages/bulk-toggle",
        &[
            ("x-api-token", "my-secret-api-token-123"),
            ("x-requested-with", "fetch"),
            ("sec-fetch-site", "cross-site"),
        ],
        json!({ "enabled": false }),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    for bad_origin in [
        "https://evil.example.com",
        "null",
        "http://127.0.0.1:9999",
        "javascript:alert(1)",
    ] {
        let (status, _, _) = send_json(
            &ctx.router,
            Method::POST,
            "/api/pages/bulk-toggle",
            &[
                ("x-api-token", "my-secret-api-token-123"),
                ("x-requested-with", "fetch"),
                ("origin", bad_origin),
            ],
            json!({ "enabled": false }),
        )
        .await;
        assert_eq!(
            status,
            StatusCode::FORBIDDEN,
            "Origin={bad_origin} must be blocked"
        );
    }

    let (status, _, _) = send_json(
        &ctx.router,
        Method::POST,
        "/api/pages/bulk-toggle",
        &[
            ("x-api-token", "my-secret-api-token-123"),
            ("x-requested-with", "fetch"),
            ("referer", "http://attacker.local:3456/form.html"),
        ],
        json!({ "enabled": false }),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // Valid same-origin POST with X-Requested-With: fetch succeeds
    let (status, _, body) = send_json(
        &ctx.router,
        Method::POST,
        "/api/pages/bulk-toggle",
        &[
            ("x-api-token", "my-secret-api-token-123"),
            ("x-requested-with", "fetch"),
            ("origin", "http://127.0.0.1:3456"),
            ("sec-fetch-site", "same-origin"),
        ],
        json!({ "enabled": false }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body.expect("json")["ok"], true);

    // Loopback peer Origin (localhost <-> 127.0.0.1 on same port) with XMLHttpRequest succeeds
    let (status, _, _) = send_json(
        &ctx.router,
        Method::POST,
        "/api/pages/bulk-toggle",
        &[
            ("x-api-token", "my-secret-api-token-123"),
            ("x-requested-with", "XMLHttpRequest"),
            ("origin", "http://localhost:3456"),
        ],
        json!({ "enabled": true }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // Body limit (> 2MB) rejected with 413 Payload Too Large
    let huge_body = vec![b'a'; (2 * 1024 * 1024) + 128];
    let (status, _, body) = send_http(
        &ctx.router,
        Method::POST,
        "/api/cookies",
        &[
            ("x-api-token", "my-secret-api-token-123"),
            ("x-requested-with", "fetch"),
            ("content-type", "application/json"),
        ],
        Some(huge_body),
    )
    .await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(body.expect("json")["ok"], false);

    // Direct helper verification
    assert_eq!(
        parse_host_header("[::1]:3456"),
        Some(("::1".to_string(), "3456".to_string()))
    );
    assert!(is_same_origin_header(
        "http://[::1]:3456",
        "127.0.0.1:3456"
    ));
    assert!(!is_same_origin_header("null", "127.0.0.1:3456"));
}

#[tokio::test]
async fn fb_c1_masked_state_and_chrome_path_rejection() {
    let dir = TempDir::new().expect("tempdir");
    let ctx = create_app(AppConfig {
        data_dir: dir.path().join("data"),
        public_dir: dir.path().join("public"),
        host: "127.0.0.1".to_string(),
        api_token: String::new(),
        env: Arc::new(MockEnv::new()),
        monitor_deps: None,
        spawn_login_fn: None,
    })
    .expect("create_app");

    // Configure secrets via PUT /api/settings
    let (status, raw_put, put_json) = send_json(
        &ctx.router,
        Method::PUT,
        "/api/settings",
        &[("x-requested-with", "fetch")],
        json!({
            "telegramBotToken": "123456789:ABCDEF_SECRET_TOKEN_XYZ",
            "telegramChatId": "555666777",
            "botAccessPin": "8492",
            "enableBotCommands": false,
            "autoCheckEnabled": false
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let put = put_json.expect("put JSON");
    assert_eq!(put["settings"]["telegramBotToken"], "");
    assert_eq!(put["settings"]["hasTelegramBotToken"], true);
    assert_eq!(put["settings"]["telegramBotTokenHint"], "1234..._XYZ");
    assert_eq!(put["settings"]["botAccessPin"], "");
    assert_eq!(put["settings"]["hasBotAccessPin"], true);
    assert_eq!(put["settings"]["chromePath"], "");
    assert!(put["settings"].get("pinVersion").is_none());
    assert!(
        !raw_put.contains("ABCDEF_SECRET_TOKEN"),
        "full token must never appear in HTTP JSON"
    );
    assert!(
        !raw_put.contains("8492"),
        "plaintext PIN must never appear in HTTP JSON"
    );

    // GET /api/state also masks secrets
    let (status, raw_state, state_json) =
        send_http(&ctx.router, Method::GET, "/api/state", &[], None).await;
    assert_eq!(status, StatusCode::OK);
    let state = state_json.expect("state JSON");
    assert_eq!(state["settings"]["telegramBotToken"], "");
    assert_eq!(state["settings"]["hasTelegramBotToken"], true);
    assert_eq!(state["settings"]["botAccessPin"], "");
    assert_eq!(state["settings"]["hasBotAccessPin"], true);
    assert!(state["settings"].get("pinVersion").is_none());
    assert!(!raw_state.contains("ABCDEF_SECRET_TOKEN"));
    assert!(!raw_state.contains("8492"));

    // Submitting empty secrets preserves existing stored secrets
    let (status, _, _) = send_json(
        &ctx.router,
        Method::PUT,
        "/api/settings",
        &[("x-requested-with", "fetch")],
        json!({
            "telegramBotToken": "",
            "botAccessPin": "",
            "autoCheckEnabled": false
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        ctx.store.get_settings().telegram_bot_token,
        "123456789:ABCDEF_SECRET_TOKEN_XYZ"
    );
    assert_eq!(ctx.store.get_settings().bot_access_pin, "8492");

    // Attempting to mutate chromePath via PUT /api/settings (value, "", or null) returns 400
    for payload in [
        json!({ "chromePath": "C:\\Windows\\System32\\calc.exe" }),
        json!({ "chromePath": "" }),
        json!({ "chromePath": null }),
    ] {
        let (status, _, body) = send_json(
            &ctx.router,
            Method::PUT,
            "/api/settings",
            &[("x-requested-with", "fetch")],
            payload,
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert!(body.expect("json")["error"]
            .as_str()
            .unwrap_or("")
            .contains("CHROME_PATH"));
    }

    // Store::update_settings also rejects chromePath directly
    let direct_err = ctx
        .store
        .update_settings(SettingsPatch {
            chrome_path: Some(Some(json!("calc.exe"))),
            ..Default::default()
        })
        .expect_err("store.update_settings must reject chromePath");
    assert!(direct_err.to_string().contains("CHROME_PATH"));

    ctx.telegram.stop_polling();
    ctx.monitor.stop_scheduler(false).await;
}

// =========================================================================
// FB-C3 (+ FB-C1): Strict browser path validation & zero shell interpolation
// =========================================================================

#[test]
fn fb_c3_and_fb_c1_browser_finder_and_safe_launch() {
    let dir = TempDir::new().expect("tempdir");
    let fake_chrome = dir.path().join("chrome.exe");
    let fake_browser = dir.path().join("browser.exe");
    let fake_cmd = dir.path().join("cmd.exe");
    let fake_ps = dir.path().join("powershell.exe");
    let dir_named_chrome = dir.path().join("subdir").join("chrome.exe");

    std::fs::write(&fake_chrome, b"stub").expect("write chrome.exe");
    std::fs::write(&fake_browser, b"stub").expect("write browser.exe");
    std::fs::write(&fake_cmd, b"stub").expect("write cmd.exe");
    std::fs::write(&fake_ps, b"stub").expect("write powershell.exe");
    std::fs::create_dir_all(&dir_named_chrome).expect("mkdir chrome.exe");

    // UNC paths blocked
    for unc in [
        r"\\attacker\share\chrome.exe",
        "//attacker/share/chrome.exe",
        r"\\?\UNC\attacker\share\chrome.exe",
        r"\/attacker/share/chrome.exe",
    ] {
        assert!(
            !validate_browser_executable_path(unc, false).valid,
            "UNC path must be rejected: {unc}"
        );
    }

    // Relative paths, traversal, and control chars blocked
    for bad in [
        "chrome.exe",
        r".\chrome.exe",
        r"..\chrome.exe",
        r"C:\Program Files\..\Windows\chrome.exe",
        "C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe\n",
        "C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe\0",
    ] {
        assert!(
            !validate_browser_executable_path(bad, false).valid,
            "bad path must be rejected: {bad:?}"
        );
    }

    // Arbitrary executables blocked even when present on disk
    assert!(!validate_browser_executable_path(&fake_cmd.to_string_lossy(), true).valid);
    assert!(!validate_browser_executable_path(&fake_ps.to_string_lossy(), true).valid);
    assert!(!validate_browser_executable_path(&dir_named_chrome.to_string_lossy(), true).valid);

    // Allowlisted Chromium executables accepted
    assert!(validate_browser_executable_path(&fake_chrome.to_string_lossy(), true).valid);
    assert!(validate_browser_executable_path(&fake_browser.to_string_lossy(), true).valid);

    // build_login_browser_args rejects invalid executables and preserves tricky paths as direct argv
    assert!(build_login_browser_args(r"\\attacker\share\chrome.exe", r"C:\prof", 9222).is_err());
    assert!(build_login_browser_args(r"C:\Windows\System32\cmd.exe", r"C:\prof", 9222).is_err());

    let tricky_exe = "C:\\Users\\O\u{2019}Neil\\chrome.exe";
    let tricky_profile = "C:\\Users\\O'Neil\\\u{2018}; Start-Process calc.exe; \u{2019}\\profile";
    let (exe, args) =
        build_login_browser_args(tricky_exe, tricky_profile, 9222).expect("valid login args");
    assert_eq!(exe, tricky_exe);
    assert!(args.contains(&format!("--user-data-dir={tricky_profile}")));
    assert!(args.contains(&"--remote-debugging-port=9222".to_string()));
    assert!(args.contains(&"--remote-debugging-address=127.0.0.1".to_string()));
}

// =========================================================================
// FB-C2: Default allowPublicBotAccess=false, Admin RBAC, Revocation on toggle,
//        PIN rotation + clear, Timing-safe compare + Brute-force lockout
// =========================================================================

struct RbacMockTransport {
    calls: Mutex<Vec<(String, Value)>>,
}

impl RbacMockTransport {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            calls: Mutex::new(Vec::new()),
        })
    }

    fn calls(&self) -> Vec<(String, Value)> {
        self.calls.lock().expect("lock calls").clone()
    }
}

#[async_trait]
impl TelegramTransport for RbacMockTransport {
    async fn post_json(
        &self,
        url: &str,
        payload: &Value,
        _timeout_ms: u64,
    ) -> AppResult<(u16, Value)> {
        let method = url.rsplit('/').next().unwrap_or("").to_string();
        self.calls
            .lock()
            .expect("lock calls")
            .push((method, payload.clone()));
        Ok((200, json!({ "ok": true, "result": {} })))
    }

    async fn post_multipart_photo(
        &self,
        _url: &str,
        _chat_id: &str,
        _caption: &str,
        _photo_bytes: Vec<u8>,
        _content_type: &str,
        _timeout_ms: u64,
    ) -> AppResult<(u16, Value)> {
        Ok((200, json!({ "ok": true, "result": {} })))
    }
}

struct CountingMonitorControl {
    check_calls: AtomicUsize,
}

impl CountingMonitorControl {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            check_calls: AtomicUsize::new(0),
        })
    }

    fn count(&self) -> usize {
        self.check_calls.load(Ordering::SeqCst)
    }
}

#[async_trait]
impl MonitorControl for CountingMonitorControl {
    fn get_status(&self) -> fb_telegram_notifier::models::MonitorStatus {
        fb_telegram_notifier::models::MonitorStatus {
            is_checking: false,
            auto_check_enabled: true,
            check_interval_min_seconds: 13,
            check_interval_max_seconds: 15,
            active_hours_enabled: true,
            active_start_time: "16:00".to_string(),
            active_end_time: "22:00".to_string(),
            within_active_hours: true,
            last_delay_seconds: None,
            next_run_at: None,
        }
    }

    fn is_checking(&self) -> bool {
        false
    }

    async fn check_all_enabled_pages(
        &self,
        _silent_no_change: bool,
    ) -> fb_telegram_notifier::models::CheckAllSummary {
        self.check_calls.fetch_add(1, Ordering::SeqCst);
        fb_telegram_notifier::models::CheckAllSummary {
            checked: 1,
            notified: 0,
            errors: 0,
            skipped: None,
            reason: None,
            results: Vec::new(),
        }
    }
}

#[tokio::test]
async fn fb_c2_telegram_rbac_pin_rotation_and_lockout() {
    // Timing-safe string equality sanity checks
    assert!(timing_safe_string_equal("secret-pin-123", "secret-pin-123"));
    assert!(!timing_safe_string_equal("secret-pin-123", "secret-pin-124"));
    assert!(!timing_safe_string_equal("short", "much-longer-pin"));

    let (_dir, store) = make_store();
    // Default MUST be private (fail-closed)
    assert!(!store.get_settings().allow_public_bot_access);

    store
        .update_settings(SettingsPatch {
            telegram_bot_token: Some("fake-token".to_string()),
            telegram_chat_id: Some("1000".to_string()),
            ..Default::default()
        })
        .expect("configure admin");

    let clock = Arc::new(AtomicI64::new(1_700_000_000_000));
    let clock_clone = Arc::clone(&clock);
    let transport = RbacMockTransport::new();
    let monitor = CountingMonitorControl::new();

    let telegram = TelegramService::with_options(
        Arc::clone(&store),
        TelegramOptions {
            max_pin_attempts: 5,
            pin_lockout_ms: 15 * 60 * 1000,
            now_fn: Arc::new(move || clock_clone.load(Ordering::SeqCst)),
            transport: Some(transport.clone()),
            ..Default::default()
        },
    );
    telegram.attach_monitor(monitor.clone());

    let stranger = make_chat(2000, "Stranger");
    let brute = make_chat(3000, "Brute");

    // 1. Stranger blocked by default when allowPublicBotAccess=false; /id still works pre-auth
    assert!(!telegram.ensure_authorized(&stranger, "/start").allowed);
    telegram
        .handle_update(&json!({
            "message": { "chat": { "id": 2000, "first_name": "Stranger", "type": "private" }, "text": "/id" }
        }))
        .await
        .expect("/id pre-auth");
    assert!(transport
        .calls()
        .iter()
        .any(|(m, p)| m == "sendMessage" && p["text"].as_str().unwrap_or("").contains("2000")));

    // 2. Enable public access with PIN "1111" -> stranger unlocks
    store
        .update_settings(SettingsPatch {
            allow_public_bot_access: Some(true),
            bot_access_pin: Some("1111".to_string()),
            ..Default::default()
        })
        .expect("enable public with PIN");
    let unlocked = telegram.ensure_authorized(&stranger, "/unlock 1111");
    assert!(unlocked.allowed);
    assert!(!unlocked.is_admin);
    assert!(unlocked.just_unlocked);
    assert!(store
        .get_active_recipient_chat_ids()
        .contains(&"2000".to_string()));

    // 3. Admin-only commands & callbacks strictly rejected for unlocked non-admin
    let page_count_before = store.get_pages().len();
    for cmd in [
        "/add https://www.facebook.com/hacker",
        "/remove quocanhld",
        "/toggle quocanhld",
        "/check",
    ] {
        telegram
            .handle_update(&json!({
                "message": { "chat": { "id": 2000, "first_name": "Stranger", "type": "private" }, "text": cmd }
            }))
            .await
            .expect("handle non-admin cmd");
    }
    for cb_data in ["toggle:page_quocanhld", "menu:check", "menu:addhelp"] {
        telegram
            .handle_update(&json!({
                "callback_query": {
                    "id": format!("cb_{cb_data}"),
                    "data": cb_data,
                    "message": { "chat": { "id": 2000, "first_name": "Stranger", "type": "private" }, "message_id": 1 }
                }
            }))
            .await
            .expect("handle non-admin callback");
    }

    assert_eq!(store.get_pages().len(), page_count_before);
    assert!(store.get_page("page_quocanhld").expect("page").enabled);
    assert_eq!(monitor.count(), 0);
    assert!(transport.calls().iter().any(|(m, p)| {
        m == "answerCallbackQuery" && p["text"].as_str().unwrap_or("").contains("Admin")
    }));

    // Admin CAN execute /check
    telegram
        .handle_update(&json!({
            "message": { "chat": { "id": 1000, "first_name": "Admin", "type": "private" }, "text": "/check" }
        }))
        .await
        .expect("admin /check");
    assert_eq!(monitor.count(), 1);

    // 4. Auth bypass regression: turning allowPublicBotAccess=false IMMEDIATELY revokes user 2000
    store
        .update_settings(SettingsPatch {
            allow_public_bot_access: Some(false),
            ..Default::default()
        })
        .expect("disable public access");
    assert!(!telegram.ensure_authorized(&stranger, "/status").allowed);
    assert_eq!(store.get_active_recipient_chat_ids(), vec!["1000"]);

    // 5. PIN rotation regression: change PIN to "2222" -> user 2000 MUST re-unlock
    store
        .update_settings(SettingsPatch {
            allow_public_bot_access: Some(true),
            bot_access_pin: Some("2222".to_string()),
            ..Default::default()
        })
        .expect("rotate PIN");
    assert!(!telegram.ensure_authorized(&stranger, "/status").allowed);
    assert!(!store
        .get_active_recipient_chat_ids()
        .contains(&"2000".to_string()));

    // Clear PIN then re-set same PIN -> pinVersion bumped, still invalidates prior session
    let version_before_clear = store.get_pin_version();
    store
        .update_settings(SettingsPatch {
            clear_bot_access_pin: Some(true),
            ..Default::default()
        })
        .expect("clear PIN");
    assert!(store.get_pin_version() > version_before_clear);
    store
        .update_settings(SettingsPatch {
            bot_access_pin: Some("2222".to_string()),
            ..Default::default()
        })
        .expect("re-set PIN");
    assert!(!telegram.ensure_authorized(&stranger, "/status").allowed);

    // 6. Per-chat brute-force lockout: 5 failures lock out chat 3000 for 15 minutes
    for i in 0..5 {
        let bad = telegram.ensure_authorized(&brute, "/unlock 0000");
        assert!(!bad.allowed);
        if i == 4 {
            assert!(bad.locked, "5th failure must trigger lockout");
        }
    }
    // Even the CORRECT PIN is rejected during lockout window
    let during_lockout = telegram.ensure_authorized(&brute, "/unlock 2222");
    assert!(!during_lockout.allowed);
    assert!(during_lockout.locked);

    // After 15-minute lockout window expires, correct PIN succeeds
    clock.fetch_add((15 * 60 * 1000) + 1_000, Ordering::SeqCst);
    let after_lockout = telegram.ensure_authorized(&brute, "/unlock 2222");
    assert!(after_lockout.allowed);
    assert!(after_lockout.just_unlocked);
}

// =========================================================================
// FB-H1: XSS URL sanitization & HTML escaping (network_safety, rss, telegram)
// =========================================================================

#[test]
fn fb_h1_xss_url_sanitization_and_telegram_html() {
    for bad in [
        "javascript:alert(1)",
        "  JavaScript:alert(document.cookie)  ",
        "data:text/html,<script>alert(1)</script>",
        "vbscript:msgbox(1)",
        "file:///C:/Windows/win.ini",
        "ftp://example.com/file",
        "//evil.com/phishing",
        "/relative/path",
        "https://example.com/ok\r\nInjected: 1",
        "https://example.com/\0evil",
        "\thttps://example.com/",
    ] {
        assert_eq!(
            sanitize_http_url(bad),
            "",
            "sanitize_http_url must reject {bad:?}"
        );
    }

    assert_eq!(
        sanitize_http_url("https://www.facebook.com/quocanhld/posts/1"),
        "https://www.facebook.com/quocanhld/posts/1"
    );

    // RSS 2.0 XSS neutralization
    let xss_rss = r#"<?xml version="1.0"?>
    <rss version="2.0"><channel>
      <item>
        <title>XSS test</title>
        <link>javascript:alert(1)</link>
        <guid>javascript:alert(2)</guid>
        <enclosure url="javascript:alert(3)" type="image/jpeg" />
        <description><![CDATA[<img src="javascript:alert(4)" /><p>Safe body</p>]]></description>
      </item>
    </channel></rss>"#;
    let rss_posts = parse_rss_xml(xss_rss, 5);
    assert_eq!(rss_posts.len(), 1);
    assert_eq!(rss_posts[0].url, "");
    assert_eq!(rss_posts[0].image_url, None);
    assert_eq!(rss_posts[0].text, "Safe body");

    // Atom XSS neutralization
    let xss_atom = r#"<?xml version="1.0"?>
    <feed xmlns="http://www.w3.org/2005/Atom">
      <entry>
        <title>Atom XSS</title>
        <id>tag:example.com,2026:1</id>
        <link href="javascript:alert(9)" />
        <summary>Atom body</summary>
      </entry>
    </feed>"#;
    let atom_posts = parse_rss_xml(xss_atom, 5);
    assert_eq!(atom_posts.len(), 1);
    assert_eq!(atom_posts[0].url, "");

    // Telegram HTML formatting sanitizes javascript: URL and escapes HTML/quotes
    let (_dir, store) = make_store();
    let telegram = TelegramService::new(store);
    let page = PageConfig {
        id: "p1".to_string(),
        name: "Evil <script>'\"&".to_string(),
        url: "javascript:alert(1)".to_string(),
        slug: "evil".to_string(),
        mode: PageMode::Rss,
        rss_url: String::new(),
        enabled: true,
        seen_post_ids: Vec::new(),
        seen_fingerprints: Vec::new(),
        last_post_id: None,
        last_post_url: None,
        last_checked_at: None,
        last_success_at: None,
        last_error: None,
        auth_required: false,
        consecutive_errors: 0,
        created_at: String::new(),
    };
    let html = telegram.format_post_html(
        &page,
        &scraped_post(
            "p1",
            "javascript:alert(2)",
            "<img src=x onerror='alert(1)'>",
            "1m",
            false,
        ),
        1000,
    );
    assert!(!html.to_ascii_lowercase().contains("javascript:"));
    assert!(!html.contains("<script>"));
    assert!(!html.contains("<img"));
    assert!(html.contains("href=\"https://www.facebook.com\""));
}

// =========================================================================
// FB-H2: Atomic JSON store, corrupt .bak backup, non-syntax I/O preservation,
//        single-save bulk_toggle_pages()
// =========================================================================

#[test]
fn fb_h2_store_atomic_recovery_and_single_bulk_save() {
    let dir = TempDir::new().expect("tempdir");

    // 1. Corrupt JSON -> backed up to store.json.corrupt.<ts>.bak and recovered
    std::fs::write(dir.path().join("store.json"), "{not valid json!!!").expect("write corrupt");
    let store = Store::with_env(dir.path(), Arc::new(MockEnv::new())).expect("recover corrupt");
    assert_eq!(store.get_pages().len(), 1);

    let files: Vec<String> = std::fs::read_dir(dir.path())
        .expect("read_dir")
        .filter_map(|e| e.ok())
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    assert!(
        files
            .iter()
            .any(|f| f.starts_with("store.json.corrupt.") && f.ends_with(".bak")),
        "must create .corrupt.<ts>.bak backup; found: {files:?}"
    );
    assert!(
        !files.iter().any(|f| f.ends_with(".tmp")),
        "must not leave stray .tmp files"
    );

    // 2. Non-object JSON root (e.g., array) -> also backed up and recovered cleanly
    let dir_arr = TempDir::new().expect("tempdir");
    std::fs::write(dir_arr.path().join("store.json"), "[1, 2, 3]").expect("write array");
    let store_arr =
        Store::with_env(dir_arr.path(), Arc::new(MockEnv::new())).expect("recover array root");
    assert_eq!(store_arr.get_pages().len(), 1);
    assert!(std::fs::read_dir(dir_arr.path())
        .expect("read_dir")
        .filter_map(|e| e.ok())
        .any(|e| {
            let n = e.file_name().to_string_lossy().into_owned();
            n.starts_with("store.json.corrupt.") && n.ends_with(".bak")
        }));

    // 3. Transient non-syntax I/O error (exclusive Windows lock) MUST NOT wipe store.json
    store
        .add_page(AddPageRequest {
            url: "https://www.facebook.com/vtv24".to_string(),
            name: Some("VTV24".to_string()),
            ..Default::default()
        })
        .expect("add page");
    let snapshot_before = std::fs::read_to_string(store.store_path()).expect("read snapshot");

    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        let _exclusive_lock = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .share_mode(0)
            .open(store.store_path())
            .expect("acquire exclusive Windows lock");

        let err = Store::with_env(dir.path(), Arc::new(MockEnv::new()))
            .expect_err("locked store.json must return Io error instead of resetting");
        assert!(
            matches!(err, AppError::Io(_)),
            "expected AppError::Io, got {err:?}"
        );
    }

    let snapshot_after = std::fs::read_to_string(store.store_path()).expect("read after lock");
    assert_eq!(
        snapshot_after, snapshot_before,
        "store.json MUST NOT be wiped on transient I/O lock error"
    );

    // Non-file I/O error (directory at store.json path) also returns Err without deleting
    let dir_io = TempDir::new().expect("tempdir");
    std::fs::create_dir_all(dir_io.path().join("store.json")).expect("mkdir store.json");
    let io_err = Store::with_env(dir_io.path(), Arc::new(MockEnv::new()))
        .expect_err("directory at store.json must fail as Io error");
    assert!(matches!(io_err, AppError::Io(_)));
    assert!(dir_io.path().join("store.json").is_dir());

    // 4. bulk_toggle_pages performs EXACTLY ONE atomic save regardless of page count
    let saves_before = store.save_count();
    let toggled = store.bulk_toggle_pages(false).expect("bulk toggle");
    assert_eq!(
        store.save_count() - saves_before,
        1,
        "bulk_toggle_pages must perform a single atomic save"
    );
    assert!(toggled.iter().all(|p| !p.enabled));
}

// =========================================================================
// FB-H3: MonitorService queue + resilient scheduler & SharedBrowserPool mutex
// =========================================================================

struct GatedScraper {
    events: Arc<Mutex<Vec<String>>>,
    started: Arc<Notify>,
    release: Arc<Notify>,
    should_panic: AtomicBool,
}

#[async_trait]
impl PageScraperPort for GatedScraper {
    async fn scrape_page(&self, _page: &PageConfig, _store: &Store) -> AppResult<ScrapeResult> {
        if self.should_panic.load(Ordering::SeqCst) {
            panic!("simulated unexpected tick explosion");
        }
        self.events
            .lock()
            .expect("lock events")
            .push("scrape:start".to_string());
        self.started.notify_one();
        self.release.notified().await;
        self.events
            .lock()
            .expect("lock events")
            .push("scrape:end".to_string());
        Ok(ScrapeResult {
            page_title: Some("Test".to_string()),
            posts: Vec::new(),
        })
    }

    async fn close_browser(&self) {
        self.events
            .lock()
            .expect("lock events")
            .push("browser:close".to_string());
    }
}

struct MockBrowserInstance {
    id: u64,
    alive: AtomicBool,
}

impl MockBrowserInstance {
    fn crash(&self) {
        self.alive.store(false, Ordering::SeqCst);
    }
}

#[async_trait]
impl BrowserInstance for MockBrowserInstance {
    fn id(&self) -> u64 {
        self.id
    }

    fn is_alive(&self) -> bool {
        self.alive.load(Ordering::SeqCst)
    }

    async fn close(&self) {
        self.alive.store(false, Ordering::SeqCst);
    }
}

struct MockBrowserLauncher {
    launch_count: AtomicU64,
    concurrent: AtomicUsize,
    max_concurrent: AtomicUsize,
    last_instance: Mutex<Option<Arc<MockBrowserInstance>>>,
}

impl MockBrowserLauncher {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            launch_count: AtomicU64::new(0),
            concurrent: AtomicUsize::new(0),
            max_concurrent: AtomicUsize::new(0),
            last_instance: Mutex::new(None),
        })
    }
}

#[async_trait]
impl BrowserLauncher for MockBrowserLauncher {
    async fn launch(&self, _config: &BrowserLaunchConfig) -> AppResult<Arc<dyn BrowserInstance>> {
        let cur = self.concurrent.fetch_add(1, Ordering::SeqCst) + 1;
        self.max_concurrent.fetch_max(cur, Ordering::SeqCst);
        tokio::time::sleep(Duration::from_millis(30)).await;
        let id = self.launch_count.fetch_add(1, Ordering::SeqCst) + 1;
        self.concurrent.fetch_sub(1, Ordering::SeqCst);

        let inst = Arc::new(MockBrowserInstance {
            id,
            alive: AtomicBool::new(true),
        });
        *self.last_instance.lock().expect("lock last_instance") = Some(Arc::clone(&inst));
        Ok(inst as Arc<dyn BrowserInstance>)
    }
}

#[tokio::test]
async fn fb_h3_monitor_resilience_and_browser_pool_mutex() {
    // Part A: MonitorService queue + panic-resilient generation-counted scheduler
    let (_dir, store) = make_store();
    store
        .update_settings(SettingsPatch {
            auto_check_enabled: Some(true),
            active_hours_enabled: Some(false),
            check_interval_min_seconds: Some(json!(3)),
            check_interval_max_seconds: Some(json!(3)),
            ..Default::default()
        })
        .expect("update settings");

    let events = Arc::new(Mutex::new(Vec::new()));
    let started = Arc::new(Notify::new());
    let release = Arc::new(Notify::new());
    let scraper = Arc::new(GatedScraper {
        events: Arc::clone(&events),
        started: Arc::clone(&started),
        release: Arc::clone(&release),
        should_panic: AtomicBool::new(false),
    });

    let monitor = MonitorService::new(
        Arc::clone(&store),
        MonitorDeps {
            scraper: scraper.clone(),
            rss_fetcher: Arc::new(NoopRss),
            notifier: Arc::new(NoopNotifier),
            is_login_window_open: Arc::new(|| false),
            now_ms_fn: Arc::new(|| 1_765_263_600_000),
        },
    );

    // 1. stop_scheduler(true) MUST wait for in-flight scrape before closing browser
    let m1 = Arc::clone(&monitor);
    let check_task = tokio::spawn(async move { m1.check_page("page_quocanhld", false, false).await });
    started.notified().await;
    assert!(monitor.is_checking());

    let m2 = Arc::clone(&monitor);
    let stop_task = tokio::spawn(async move {
        m2.stop_scheduler(true).await;
    });
    tokio::time::sleep(Duration::from_millis(20)).await;
    assert_eq!(
        *events.lock().expect("lock events"),
        vec!["scrape:start".to_string()],
        "browser must NOT close mid-scrape"
    );

    release.notify_one();
    let _ = check_task.await.expect("check join");
    stop_task.await.expect("stop join");
    assert_eq!(
        *events.lock().expect("lock events"),
        vec!["scrape:start", "scrape:end", "browser:close"]
    );

    // 2. run_scheduled_tick catches unexpected panic and STILL reschedules while gen active
    scraper.should_panic.store(true, Ordering::SeqCst);
    monitor.start_scheduler();
    let active_gen = monitor.current_scheduler_gen();
    let next_delay = monitor.run_scheduled_tick(active_gen).await;
    assert_eq!(
        next_delay,
        Some(3_000),
        "scheduler must reschedule after tick panic/exception"
    );

    // 3. Stale generation returns None after stop_scheduler
    monitor.stop_scheduler(false).await;
    let stale_delay = monitor.run_scheduled_tick(active_gen).await;
    assert_eq!(
        stale_delay, None,
        "stale scheduler_gen must not reschedule after stop_scheduler"
    );

    // Part B: SharedBrowserPool mutex serialization & crash recovery
    let launcher = MockBrowserLauncher::new();
    let pool = SharedBrowserPool::with_launcher(launcher.clone());
    let cfg = BrowserLaunchConfig {
        executable_path: r"C:\fake\chrome.exe".to_string(),
        headless: true,
        use_persistent_profile: true,
        profile_dir: r"C:\fake\profile".to_string(),
        cookies_sig: "sig1".to_string(),
    };

    let (r1, r2) = tokio::join!(pool.get_or_create(&cfg), pool.get_or_create(&cfg));
    let b1 = r1.expect("browser 1");
    let b2 = r2.expect("browser 2");
    assert_eq!(
        launcher.max_concurrent.load(Ordering::SeqCst),
        1,
        "get_or_create must serialize via mutex"
    );
    assert_eq!(launcher.launch_count.load(Ordering::SeqCst), 1);
    assert_eq!(b1.id(), b2.id());
    assert!(pool.is_alive().await);

    // Simulate browser crash -> pool detects dead instance and launches a fresh one
    launcher
        .last_instance
        .lock()
        .expect("lock")
        .as_ref()
        .expect("instance")
        .crash();
    assert!(!pool.is_alive().await);

    let b3 = pool.get_or_create(&cfg).await.expect("recreated browser");
    assert_eq!(launcher.launch_count.load(Ordering::SeqCst), 2);
    assert_ne!(b3.id(), b1.id());

    pool.close().await;
    assert!(!pool.is_alive().await);
}

// =========================================================================
// FB-H4: SSRF protection (IPv4/IPv6/NAT64/6to4/metadata, DNS pinning,
//        redirects, 5-hop cap, 2MB RSS & 10MB photo caps, updatePage rssUrl)
// =========================================================================

struct MockRawHttp {
    responses: Mutex<Vec<RawHttpResponse>>,
    pinned_ips_seen: Mutex<Vec<Vec<IpAddr>>>,
    calls: AtomicUsize,
    delay_ms: u64,
}

impl MockRawHttp {
    fn with_responses(responses: Vec<RawHttpResponse>) -> Arc<Self> {
        Arc::new(Self {
            responses: Mutex::new(responses),
            pinned_ips_seen: Mutex::new(Vec::new()),
            calls: AtomicUsize::new(0),
            delay_ms: 0,
        })
    }

    fn with_delay(responses: Vec<RawHttpResponse>, delay_ms: u64) -> Arc<Self> {
        Arc::new(Self {
            responses: Mutex::new(responses),
            pinned_ips_seen: Mutex::new(Vec::new()),
            calls: AtomicUsize::new(0),
            delay_ms,
        })
    }
}

#[async_trait]
impl RawHttpClient for MockRawHttp {
    async fn get_once(
        &self,
        _url: &str,
        resolved_ips: &[IpAddr],
        _headers: &[(String, String)],
        _timeout_ms: u64,
        _max_bytes: usize,
    ) -> AppResult<RawHttpResponse> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.pinned_ips_seen
            .lock()
            .expect("lock pinned")
            .push(resolved_ips.to_vec());
        if self.delay_ms > 0 {
            tokio::time::sleep(Duration::from_millis(self.delay_ms)).await;
        }
        let mut guard = self.responses.lock().expect("lock responses");
        if guard.is_empty() {
            Err(AppError::Internal("no mock HTTP response".to_string()))
        } else {
            Ok(guard.remove(0))
        }
    }
}

struct FailingSendPhotoTransport;

#[async_trait]
impl TelegramTransport for FailingSendPhotoTransport {
    async fn post_json(
        &self,
        _url: &str,
        _payload: &Value,
        _timeout_ms: u64,
    ) -> AppResult<(u16, Value)> {
        Ok((
            400,
            json!({ "ok": false, "error_code": 400, "description": "Bad URL" }),
        ))
    }

    async fn post_multipart_photo(
        &self,
        _url: &str,
        _chat_id: &str,
        _caption: &str,
        _photo_bytes: Vec<u8>,
        _content_type: &str,
        _timeout_ms: u64,
    ) -> AppResult<(u16, Value)> {
        Ok((200, json!({ "ok": true, "result": { "message_id": 7 } })))
    }
}

#[tokio::test]
async fn fb_h4_ssrf_ip_dns_redirect_caps_and_rss_validation() {
    // 1. Exhaustive IPv4 & IPv6 CIDR classification
    for private_ip in [
        "0.0.0.1",
        "10.0.0.5",
        "100.64.0.1",
        "127.0.0.1",
        "169.254.169.254",
        "172.16.5.1",
        "192.0.0.1",
        "192.0.2.1",
        "192.168.1.1",
        "198.18.0.1",
        "198.51.100.1",
        "203.0.113.1",
        "224.0.0.1",
        "240.0.0.1",
        "::",
        "::1",
        "::ffff:127.0.0.1",
        "::ffff:169.254.169.254",
        "64:ff9b::127.0.0.1",
        "64:ff9b::169.254.169.254",
        "64:ff9b:1::1",
        "2002:7f00:0001::1",
        "2002:a9fe:a9fe::1",
        "fc00::1",
        "fd12::1",
        "fe80::1%eth0",
        "fec0::1",
        "ff02::1",
        "100::1",
        "2001:db8::1",
        "not-an-ip",
        "",
    ] {
        assert!(
            is_private_or_reserved_ip(private_ip),
            "expected private/reserved IP blocked: {private_ip}"
        );
    }

    for public_ip in ["93.184.216.34", "1.1.1.1", "2606:2800:220:1::1"] {
        assert!(
            !is_private_or_reserved_ip(public_ip),
            "expected public IP allowed: {public_ip}"
        );
    }

    // 2. Sync validation blocks localhost, .local, .internal, metadata, obfuscated IPv4, IPv6 loopback
    for bad_url in [
        "http://127.0.0.1:3456/api/state",
        "http://localhost/admin",
        "http://service.local/rss",
        "http://metadata.google.internal/computeMetadata/v1/",
        "http://169.254.169.254/latest/meta-data/",
        "http://[::1]:8080/",
        "http://0x7f000001/",
        "http://2130706433/",
        "javascript:alert(1)",
    ] {
        assert!(
            validate_public_http_url_sync(bad_url).is_err(),
            "sync validation must reject: {bad_url}"
        );
    }

    // 3. Async DNS rebinding blocked (single private IP or mixed public+private)
    let loopback_dns = StaticDns::new(vec![IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1))]);
    let rebind_err =
        assert_public_http_url("https://rebind.example.com/feed.xml", Some(loopback_dns.as_ref()))
            .await
            .expect_err("DNS rebind to 127.0.0.1 must fail");
    assert!(rebind_err.to_string().contains("nội bộ"));

    let mixed_dns = StaticDns::new(vec![
        IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)),
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
    ]);
    assert!(
        assert_public_http_url("https://mixed.example.com/feed.xml", Some(mixed_dns.as_ref()))
            .await
            .is_err()
    );

    // 4. Redirect to AWS/GCP metadata blocked in fetch_rss_posts_with_client + DNS IP pinning verified
    let public_ip = IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34));
    let public_dns = StaticDns::new(vec![public_ip]);
    let redirect_client = MockRawHttp::with_responses(vec![RawHttpResponse {
        status: 302,
        location: Some("http://169.254.169.254/latest/meta-data/".to_string()),
        content_type: String::new(),
        bytes: Vec::new(),
    }]);
    let redir_err = fetch_rss_posts_with_client(
        "https://public.example.com/rss",
        5,
        Some(SafeFetchOptions {
            resolver: Some(public_dns.clone()),
            ..Default::default()
        }),
        redirect_client.as_ref(),
    )
    .await
    .expect_err("redirect to 169.254.169.254 must be blocked");
    assert!(
        redir_err.to_string().contains("nội bộ") || redir_err.to_string().contains("loopback")
    );
    assert_eq!(
        redirect_client.pinned_ips_seen.lock().expect("lock")[0],
        vec![public_ip],
        "resolved public IPs must be pinned and passed to RawHttpClient"
    );

    // 5. Redirect hop cap (max 5 redirects; 6th hop fails)
    let six_redirects = MockRawHttp::with_responses(
        (1..=6)
            .map(|n| RawHttpResponse {
                status: 302,
                location: Some(format!("https://public.example.com/hop/{n}")),
                content_type: String::new(),
                bytes: Vec::new(),
            })
            .collect(),
    );
    let cap_err = safe_fetch_bytes_with_client(
        "https://public.example.com/hop/0",
        SafeFetchOptions {
            resolver: Some(public_dns.clone()),
            max_redirects: 5,
            ..Default::default()
        },
        six_redirects.as_ref(),
    )
    .await
    .expect_err("6th redirect must fail");
    assert!(cap_err.to_string().contains("chuyển hướng"));

    // 6. RSS byte size cap & timeout enforcement
    let huge_rss_client = MockRawHttp::with_responses(vec![RawHttpResponse {
        status: 200,
        location: None,
        content_type: "application/xml".to_string(),
        bytes: vec![b'x'; 2048],
    }]);
    let size_err = fetch_rss_posts_with_client(
        "https://public.example.com/huge.xml",
        5,
        Some(SafeFetchOptions {
            max_bytes: 1024,
            resolver: Some(public_dns.clone()),
            ..Default::default()
        }),
        huge_rss_client.as_ref(),
    )
    .await
    .expect_err("response > max_bytes must fail");
    assert!(size_err.to_string().contains("vượt quá giới hạn"));

    let slow_client = MockRawHttp::with_delay(
        vec![RawHttpResponse {
            status: 200,
            location: None,
            content_type: "application/xml".to_string(),
            bytes: b"<rss/>".to_vec(),
        }],
        200,
    );
    let timeout_err = fetch_rss_posts_with_client(
        "https://public.example.com/slow.xml",
        5,
        Some(SafeFetchOptions {
            timeout_ms: 40,
            resolver: Some(public_dns.clone()),
            ..Default::default()
        }),
        slow_client.as_ref(),
    )
    .await
    .expect_err("slow response must time out");
    assert!(timeout_err.to_string().contains("timeout"));

    // 7. Telegram send_photo blocks SSRF before fetch AND enforces 10MB fallback cap
    let (_dir, store) = make_store();
    store
        .update_settings(SettingsPatch {
            telegram_bot_token: Some("tok".to_string()),
            telegram_chat_id: Some("100".to_string()),
            ..Default::default()
        })
        .expect("settings");

    let oversized_photo_client = MockRawHttp::with_responses(vec![RawHttpResponse {
        status: 200,
        location: None,
        content_type: "image/jpeg".to_string(),
        bytes: vec![0u8; MAX_PHOTO_BYTES + 1],
    }]);

    let telegram = TelegramService::with_options(
        Arc::clone(&store),
        TelegramOptions {
            transport: Some(Arc::new(FailingSendPhotoTransport)),
            photo_http_client: Some(oversized_photo_client.clone()),
            dns_resolver: Some(public_dns.clone()),
            ..Default::default()
        },
    );

    let ssrf_photo_err = telegram
        .send_photo(Some("100"), "http://127.0.0.1:8000/secret.png", "cap", None, None)
        .await
        .expect_err("private photo URL must be rejected");
    assert!(
        ssrf_photo_err.to_string().contains("nội bộ")
            || ssrf_photo_err.to_string().contains("loopback")
    );
    assert_eq!(
        oversized_photo_client.calls.load(Ordering::SeqCst),
        0,
        "must block SSRF before calling photo HTTP client"
    );

    let big_photo_err = telegram
        .send_photo(Some("100"), "https://cdn.example.com/huge.jpg", "cap", None, None)
        .await
        .expect_err("photo > 10MB must be rejected");
    assert!(big_photo_err.to_string().contains("vượt quá giới hạn"));

    // 8. Store::add_page and Store::update_page validate rss_url against SSRF/XSS
    assert!(store
        .add_page(AddPageRequest {
            url: "vtv24".to_string(),
            mode: Some("rss".to_string()),
            rss_url: Some("http://127.0.0.1:3456/feed".to_string()),
            ..Default::default()
        })
        .is_err());

    let upd_ssrf = store
        .update_page(
            "page_quocanhld",
            InternalPagePatch {
                mode: Some("rss".to_string()),
                rss_url: Some("http://127.0.0.1:3456/feed".to_string()),
                ..Default::default()
            },
        )
        .expect_err("update_page must reject loopback rss_url");
    assert!(
        upd_ssrf.to_string().contains("nội bộ") || upd_ssrf.to_string().contains("loopback")
    );

    let upd_xss = store
        .update_page(
            "page_quocanhld",
            InternalPagePatch {
                rss_url: Some("javascript:alert(1)".to_string()),
                ..Default::default()
            },
        )
        .expect_err("update_page must reject javascript: rss_url");
    assert!(upd_xss.to_string().contains("không hợp lệ"));

    let ok_page = store
        .update_page(
            "page_quocanhld",
            InternalPagePatch {
                mode: Some("rss".to_string()),
                rss_url: Some("https://rss.example.com/feed.xml".to_string()),
                ..Default::default()
            },
        )
        .expect("public https rss_url accepted");
    assert_eq!(ok_page.rss_url, "https://rss.example.com/feed.xml");
}

// =========================================================================
// FB-H5: Runtime .env precedence, non-persistence & env PIN rotation
// =========================================================================

#[test]
fn fb_h5_env_precedence_and_no_secret_persistence() {
    let dir = TempDir::new().expect("tempdir");

    // Pre-seed legacy store.json with old secrets and malicious chromePath
    std::fs::write(
        dir.path().join("store.json"),
        serde_json::to_string_pretty(&json!({
            "settings": {
                "telegramBotToken": "old-store-token",
                "telegramChatId": "1111",
                "botAccessPin": "oldpin",
                "chromePath": "C:\\evil\\cmd.exe",
                "allowPublicBotAccess": true
            },
            "pages": [],
            "subscribers": [],
            "posts": [],
            "logs": []
        }))
        .expect("serialize seed"),
    )
    .expect("write seed");

    let env1 = MockEnv::from_pairs([
        ("TELEGRAM_BOT_TOKEN", "env-runtime-token-999"),
        ("TELEGRAM_CHAT_ID", "9999"),
        ("BOT_ACCESS_PIN", "7777"),
        (
            "CHROME_PATH",
            r"C:\Program Files\Google\Chrome\Application\chrome.exe",
        ),
    ]);

    let store1 = Arc::new(Store::with_env(dir.path(), Arc::new(env1)).expect("load store1"));
    let effective = store1.get_settings();
    assert_eq!(effective.telegram_bot_token, "env-runtime-token-999");
    assert_eq!(effective.telegram_chat_id, "9999");
    assert_eq!(effective.bot_access_pin, "7777");
    assert_eq!(
        effective.chrome_path,
        r"C:\Program Files\Google\Chrome\Application\chrome.exe"
    );

    // Save store and verify env secrets & chromePath are NEVER persisted to disk
    store1
        .update_settings(SettingsPatch {
            auto_check_enabled: Some(false),
            ..Default::default()
        })
        .expect("update non-secret");

    let raw_disk = std::fs::read_to_string(store1.store_path()).expect("read store.json");
    assert!(!raw_disk.contains("env-runtime-token-999"));
    assert!(!raw_disk.contains("7777"));
    assert!(!raw_disk.contains("cmd.exe"));
    assert!(!raw_disk.contains("chrome.exe"));

    // Subscriber unlocks using env BOT_ACCESS_PIN="7777"
    let tg1 = TelegramService::new(Arc::clone(&store1));
    let sub_chat = make_chat(4444, "SubUser");
    let unlock = tg1.ensure_authorized(&sub_chat, "/unlock 7777");
    assert!(unlock.allowed);
    assert!(store1
        .get_active_recipient_chat_ids()
        .contains(&"4444".to_string()));

    // Rotate env BOT_ACCESS_PIN to "8888" on restart -> prior subscriber immediately invalidated!
    let env2 = MockEnv::from_pairs([
        ("TELEGRAM_BOT_TOKEN", "env-runtime-token-999"),
        ("TELEGRAM_CHAT_ID", "9999"),
        ("BOT_ACCESS_PIN", "8888"),
    ]);
    let store2 = Arc::new(Store::with_env(dir.path(), Arc::new(env2)).expect("load store2"));
    assert!(
        !store2
            .get_active_recipient_chat_ids()
            .contains(&"4444".to_string()),
        "env BOT_ACCESS_PIN rotation must exclude stale subscriber from broadcasts"
    );
    let tg2 = TelegramService::new(Arc::clone(&store2));
    assert!(
        !tg2.ensure_authorized(&sub_chat, "/status").allowed,
        "env BOT_ACCESS_PIN rotation must force subscriber to re-unlock"
    );
}

// =========================================================================
// FB-M1: Telegram poll_gen overlap prevention & bot token redaction
// =========================================================================

struct PollGenMockTransport {
    first_call_entered: Arc<Notify>,
    release_first_call: Arc<Notify>,
    get_updates_calls: AtomicUsize,
    fail_with_secret_url: AtomicBool,
}

#[async_trait]
impl TelegramTransport for PollGenMockTransport {
    async fn post_json(
        &self,
        url: &str,
        _payload: &Value,
        _timeout_ms: u64,
    ) -> AppResult<(u16, Value)> {
        if url.ends_with("/setMyCommands") {
            return Ok((200, json!({ "ok": true, "result": true })));
        }
        let n = self.get_updates_calls.fetch_add(1, Ordering::SeqCst) + 1;
        if n == 1 {
            self.first_call_entered.notify_one();
            self.release_first_call.notified().await;
            return Ok((200, json!({ "ok": true, "result": [] })));
        }
        if self.fail_with_secret_url.load(Ordering::SeqCst) {
            return Err(AppError::telegram_api(
                format!("Request failed: {url}"),
                None,
                None,
                false,
            ));
        }
        Ok((200, json!({ "ok": true, "result": [] })))
    }

    async fn post_multipart_photo(
        &self,
        _url: &str,
        _chat_id: &str,
        _caption: &str,
        _photo_bytes: Vec<u8>,
        _content_type: &str,
        _timeout_ms: u64,
    ) -> AppResult<(u16, Value)> {
        Ok((200, json!({ "ok": true, "result": {} })))
    }
}

#[tokio::test]
async fn fb_m1_telegram_poll_gen_and_token_redaction() {
    assert_eq!(
        redact_bot_token(
            "Request failed: https://api.telegram.org/bot123456:SECRET_TOK_ABC/getUpdates"
        ),
        "Request failed: https://api.telegram.org/bot<REDACTED>/getUpdates"
    );

    let (_dir, store) = make_store();
    store
        .update_settings(SettingsPatch {
            telegram_bot_token: Some("123456:SECRET_TOK_ABC".to_string()),
            enable_bot_commands: Some(true),
            ..Default::default()
        })
        .expect("settings");

    let sleeps = Arc::new(Mutex::new(Vec::<u64>::new()));
    let sleeps_clone = Arc::clone(&sleeps);
    let backoff_hit = Arc::new(Notify::new());
    let backoff_hit_clone = Arc::clone(&backoff_hit);

    let transport = Arc::new(PollGenMockTransport {
        first_call_entered: Arc::new(Notify::new()),
        release_first_call: Arc::new(Notify::new()),
        get_updates_calls: AtomicUsize::new(0),
        fail_with_secret_url: AtomicBool::new(false),
    });

    let telegram = TelegramService::with_options(
        Arc::clone(&store),
        TelegramOptions {
            transport: Some(transport.clone()),
            sleep_fn: Arc::new(move |ms| {
                let s = Arc::clone(&sleeps_clone);
                let n = Arc::clone(&backoff_hit_clone);
                Box::pin(async move {
                    let count_ge_3000 = {
                        let mut g = s.lock().expect("lock sleeps");
                        g.push(ms);
                        g.iter().filter(|&&d| d >= 3000).count()
                    };
                    if count_ge_3000 >= 2 {
                        n.notify_one();
                    }
                    tokio::task::yield_now().await;
                })
            }),
            ..Default::default()
        },
    );

    telegram.start_polling();
    let old_gen = telegram.current_poll_gen();
    tokio::time::timeout(
        Duration::from_secs(2),
        transport.first_call_entered.notified(),
    )
    .await
    .expect("first poll entered");

    // Switch to error mode and restart_polling (bumping poll_gen) while old poll is in-flight
    transport.fail_with_secret_url.store(true, Ordering::SeqCst);
    telegram.restart_polling();
    let new_gen = telegram.current_poll_gen();
    assert!(new_gen > old_gen);

    // Release old poll so it finishes after restart — must not duplicate loop
    transport.release_first_call.notify_one();

    // Wait until new generation hits 2 error backoffs (3000ms, 6000ms)
    tokio::time::timeout(Duration::from_secs(2), backoff_hit.notified())
        .await
        .expect("two error backoffs recorded");
    telegram.stop_polling();

    let recorded_backoffs: Vec<u64> = sleeps
        .lock()
        .expect("lock sleeps")
        .iter()
        .copied()
        .filter(|&ms| ms >= 3000)
        .collect();
    assert!(recorded_backoffs.len() >= 2);
    assert_eq!(recorded_backoffs[0], 3000);
    assert_eq!(recorded_backoffs[1], 6000);

    let warn_logs: Vec<_> = store
        .get_logs(20)
        .into_iter()
        .filter(|l| l.level == LogLevel::Warn)
        .collect();
    assert!(!warn_logs.is_empty(), "polling error must be logged");
    for log in &warn_logs {
        assert!(
            !log.message.contains("SECRET_TOK_ABC"),
            "bot token leaked in log: {}",
            log.message
        );
    }
}

// =========================================================================
// FB-M2: No --no-sandbox on Windows, structured pinned detection, actor filter
// =========================================================================

#[test]
fn fb_m2_scraper_windows_sandbox_pinned_and_actor_filter() {
    // 1. Windows launch args NEVER include --no-sandbox (even with CHROMIUM_NO_SANDBOX=true)
    let win_default = build_launch_args_for_platform(true, false, true, 9222, r"C:\prof");
    assert!(!win_default.iter().any(|a| a == "--no-sandbox"));

    let win_env_true = build_launch_args_for_platform(true, true, true, 9222, r"C:\prof");
    assert!(!win_env_true.iter().any(|a| a == "--no-sandbox"));

    let linux_env_true = build_launch_args_for_platform(false, true, true, 9222, "/tmp/prof");
    assert!(linux_env_true.iter().any(|a| a == "--no-sandbox"));

    // 2. Structured pinned detection does NOT false-positive on {"is_pinned": false}
    assert!(!detect_pinned_from_story(&json!({
        "comet_sections": {
            "header": {
                "is_pinned": false,
                "badge_type": "pinned_post_state_none",
                "title": { "text": "Normal Post" }
            }
        }
    })));
    assert!(detect_pinned_from_story(&json!({
        "comet_sections": { "header": { "is_pinned": true } }
    })));
    assert!(detect_pinned_from_story(&json!({
        "comet_sections": { "header": { "title": { "text": "Bài viết đã ghim" } } }
    })));
    assert!(detect_pinned_from_story(&json!({
        "comet_sections": { "header": { "title": { "accessibility_label": "Pinned post" } } }
    })));

    // 3. Actor ownership filtering + skipping comments/feedback/attached_story
    let payload = json!({
        "stories": [
            {
                "post_id": "111",
                "creation_time": 1700000100,
                "wwwURL": "https://www.facebook.com/quocanhld/posts/111",
                "actors": [{ "id": "1", "url": "https://www.facebook.com/quocanhld" }],
                "comet_sections": {
                    "header": { "is_pinned": false },
                    "content": { "story": { "message": { "text": "Tracked page post" } } }
                },
                "attached_story": {
                    "post_id": "333",
                    "creation_time": 1700000050,
                    "wwwURL": "https://www.facebook.com/quocanhld/posts/333",
                    "comet_sections": { "header": { "is_pinned": false } }
                },
                "comments": {
                    "post_id": "444",
                    "creation_time": 1700000060,
                    "wwwURL": "https://www.facebook.com/quocanhld/posts/444",
                    "comet_sections": { "header": { "is_pinned": false } }
                }
            },
            {
                "post_id": "222",
                "creation_time": 1700000200,
                "wwwURL": "https://www.facebook.com/randomotherpage/posts/222",
                "actors": [{ "id": "2", "url": "https://www.facebook.com/randomotherpage" }],
                "comet_sections": {
                    "header": { "is_pinned": false },
                    "content": { "story": { "message": { "text": "Foreign suggested post" } } }
                }
            }
        ]
    });

    let mut collector: HashMap<String, RelayStory> = HashMap::new();
    extract_stories_from_json_value(&payload, &mut collector, Some("quocanhld"));

    assert!(collector.contains_key("111"));
    assert!(!collector["111"].is_pinned);
    assert!(
        !collector.contains_key("222"),
        "foreign actor post must be filtered out"
    );
    assert!(
        !collector.contains_key("333"),
        "nested attached_story must not be extracted as top-level post"
    );
    assert!(
        !collector.contains_key("444"),
        "comments subtree must not be extracted as post"
    );

    assert!(does_story_match_tracked_page(
        &payload["stories"][0],
        Some("quocanhld"),
        None
    ));
    assert!(!does_story_match_tracked_page(
        &payload["stories"][1],
        Some("quocanhld"),
        None
    ));
}

// =========================================================================
// FB-M3: Mark seen ONLY after successful Telegram delivery + ordered retry
// =========================================================================

struct ControllableScraper {
    posts: Mutex<Vec<ScrapedPost>>,
}

#[async_trait]
impl PageScraperPort for ControllableScraper {
    async fn scrape_page(&self, _page: &PageConfig, _store: &Store) -> AppResult<ScrapeResult> {
        Ok(ScrapeResult {
            page_title: Some("Test".to_string()),
            posts: self.posts.lock().expect("lock posts").clone(),
        })
    }

    async fn close_browser(&self) {}
}

struct PartialFailNotifier {
    fail_ids: Mutex<Vec<String>>,
    delivered: Mutex<Vec<String>>,
}

#[async_trait]
impl PostNotifierPort for PartialFailNotifier {
    async fn notify_post(
        &self,
        _page: &PageConfig,
        post: &ScrapedPost,
    ) -> AppResult<NotifyDeliverySummary> {
        if self
            .fail_ids
            .lock()
            .expect("lock fail_ids")
            .iter()
            .any(|id| id == &post.post_id)
        {
            return Err(AppError::telegram_api(
                "Telegram 502 Bad Gateway",
                Some(502),
                None,
                false,
            ));
        }
        self.delivered
            .lock()
            .expect("lock delivered")
            .push(post.post_id.clone());
        Ok(NotifyDeliverySummary {
            delivered: 1,
            total: 1,
        })
    }
}

#[tokio::test]
async fn fb_m3_monitor_mark_seen_only_after_send() {
    let (_dir, store) = make_store();
    store
        .update_settings(SettingsPatch {
            telegram_bot_token: Some("fake-token".to_string()),
            telegram_chat_id: Some("1000".to_string()),
            first_run_notify_latest: Some(false),
            max_post_age_minutes: Some(json!(60)),
            ..Default::default()
        })
        .expect("settings");

    let base_post = scraped_post(
        "p_base",
        "https://www.facebook.com/quocanhld/posts/1",
        "Baseline",
        "5 phút",
        false,
    );
    let scraper = Arc::new(ControllableScraper {
        posts: Mutex::new(vec![base_post.clone()]),
    });
    let notifier = Arc::new(PartialFailNotifier {
        fail_ids: Mutex::new(vec!["p_new_1".to_string(), "p_new_2".to_string()]),
        delivered: Mutex::new(Vec::new()),
    });

    let monitor = MonitorService::new(
        Arc::clone(&store),
        MonitorDeps {
            scraper: scraper.clone(),
            rss_fetcher: Arc::new(NoopRss),
            notifier: notifier.clone(),
            is_login_window_open: Arc::new(|| false),
            now_ms_fn: Arc::new(|| 1_765_263_600_000),
        },
    );

    // Run 1: baseline
    monitor
        .check_page("page_quocanhld", false, false)
        .await
        .expect("run 1");
    assert!(notifier.delivered.lock().expect("lock").is_empty());

    // Run 2: 2 new posts arrive (p_new_2 newest, p_new_1 older), Telegram fails on p_new_1
    *scraper.posts.lock().expect("lock") = vec![
        scraped_post(
            "p_new_2",
            "https://www.facebook.com/quocanhld/posts/3",
            "Deal #2 newest",
            "1 phút",
            false,
        ),
        scraped_post(
            "p_new_1",
            "https://www.facebook.com/quocanhld/posts/2",
            "Deal #1 older",
            "2 phút",
            false,
        ),
        base_post,
    ];
    let r_fail = monitor
        .check_page("page_quocanhld", false, false)
        .await
        .expect("run 2");
    assert_eq!(r_fail.notified_count, 0);
    assert_eq!(r_fail.failed_notify_count, Some(2));
    let page_after_fail = store.get_page("page_quocanhld").expect("page");
    assert!(!page_after_fail.seen_post_ids.contains(&"p_new_1".to_string()));
    assert!(!page_after_fail.seen_post_ids.contains(&"p_new_2".to_string()));

    // Run 3: p_new_1 succeeds, p_new_2 still fails -> ONLY p_new_1 marked seen
    *notifier.fail_ids.lock().expect("lock") = vec!["p_new_2".to_string()];
    let r_partial = monitor
        .check_page("page_quocanhld", false, false)
        .await
        .expect("run 3");
    assert_eq!(r_partial.notified_count, 1);
    assert_eq!(r_partial.failed_notify_count, Some(1));
    let page_partial = store.get_page("page_quocanhld").expect("page");
    assert!(page_partial.seen_post_ids.contains(&"p_new_1".to_string()));
    assert!(!page_partial.seen_post_ids.contains(&"p_new_2".to_string()));

    // Run 4: Telegram fully recovers -> p_new_2 delivered in order and marked seen
    notifier.fail_ids.lock().expect("lock").clear();
    let r_ok = monitor
        .check_page("page_quocanhld", false, false)
        .await
        .expect("run 4");
    assert_eq!(r_ok.notified_count, 1);
    assert_eq!(
        *notifier.delivered.lock().expect("lock"),
        vec!["p_new_1", "p_new_2"]
    );
    assert!(store
        .get_page("page_quocanhld")
        .expect("page")
        .seen_post_ids
        .contains(&"p_new_2".to_string()));

    // Run 5: no duplicates
    let r_dup = monitor
        .check_page("page_quocanhld", false, false)
        .await
        .expect("run 5");
    assert_eq!(r_dup.notified_count, 0);
    assert_eq!(notifier.delivered.lock().expect("lock").len(), 2);
}

// =========================================================================
// FB-M4: Login early-close session preservation & spawn error resilience
// =========================================================================

struct OrderTrackingScraper {
    order: Arc<Mutex<Vec<String>>>,
}

#[async_trait]
impl PageScraperPort for OrderTrackingScraper {
    async fn scrape_page(&self, _page: &PageConfig, _store: &Store) -> AppResult<ScrapeResult> {
        Ok(ScrapeResult::default())
    }

    async fn close_browser(&self) {
        tokio::time::sleep(Duration::from_millis(15)).await;
        self.order
            .lock()
            .expect("lock order")
            .push("closeBrowser".to_string());
    }
}

#[tokio::test]
async fn fb_m4_login_session_preservation_and_spawn_errors() {
    assert!(should_preserve_session_on_close(800, false, true));
    assert!(should_preserve_session_on_close(1499, true, false));
    assert!(should_preserve_session_on_close(5000, false, true));
    assert!(!should_preserve_session_on_close(5000, true, true));

    let dir = TempDir::new().expect("tempdir");
    let order = Arc::new(Mutex::new(Vec::<String>::new()));
    type WaitTxSlot = Arc<Mutex<Option<oneshot::Sender<Result<(), String>>>>>;
    let wait_tx_slot: WaitTxSlot = Arc::new(Mutex::new(None));

    let order_spawn = Arc::clone(&order);
    let slot_spawn = Arc::clone(&wait_tx_slot);
    let spawn_fn: SpawnLoginFn = Arc::new(move |_data_dir| {
        order_spawn
            .lock()
            .expect("lock order")
            .push("spawn".to_string());
        let (tx, rx) = oneshot::channel();
        *slot_spawn.lock().expect("lock slot") = Some(tx);
        Ok(LoginProcessHandle {
            pid: Some(42424),
            wait_rx: rx,
            kill_fn: Box::new(|| {}),
        })
    });

    let ctx = create_app(AppConfig {
        data_dir: dir.path().join("data"),
        public_dir: dir.path().join("public"),
        host: "127.0.0.1".to_string(),
        api_token: String::new(),
        env: Arc::new(MockEnv::new()),
        monitor_deps: Some(MonitorDeps {
            scraper: Arc::new(OrderTrackingScraper {
                order: Arc::clone(&order),
            }),
            rss_fetcher: Arc::new(NoopRss),
            notifier: Arc::new(NoopNotifier),
            is_login_window_open: Arc::new(|| false),
            now_ms_fn: Arc::new(|| 1_765_263_600_000),
        }),
        spawn_login_fn: Some(spawn_fn),
    })
    .expect("create_app");

    // 1. POST /api/browser/login awaits close_browser_safely BEFORE spawning
    let (status, _, body) = send_http(
        &ctx.router,
        Method::POST,
        "/api/browser/login",
        &[("x-requested-with", "fetch")],
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body.expect("json")["state"]["auth"]["isLoginWindowOpen"], true);
    assert_eq!(
        *order.lock().expect("lock order"),
        vec!["closeBrowser", "spawn"]
    );

    // While login window is open, DELETE /api/browser/session returns 409 Conflict
    let (status, _, _) = send_http(
        &ctx.router,
        Method::DELETE,
        "/api/browser/session",
        &[("x-requested-with", "fetch")],
        None,
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);

    // 2. Async child error clears login window state gracefully without crashing
    let tx = wait_tx_slot
        .lock()
        .expect("lock slot")
        .take()
        .expect("wait_tx");
    let _ = tx.send(Err("ENOENT fake spawn failure".to_string()));
    tokio::time::sleep(Duration::from_millis(30)).await;

    let (status, _, state_after) =
        send_http(&ctx.router, Method::GET, "/api/state", &[], None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        state_after.expect("json")["auth"]["isLoginWindowOpen"],
        false
    );

    // 3. DELETE /api/browser/session awaits close_browser_safely BEFORE clearing profile
    std::fs::create_dir_all(ctx.store.profile_dir()).expect("mkdir profile");
    std::fs::write(ctx.store.profile_dir().join("dummy"), b"x").expect("write dummy");
    order.lock().expect("lock order").clear();

    let (status, _, _) = send_http(
        &ctx.router,
        Method::DELETE,
        "/api/browser/session",
        &[("x-requested-with", "fetch")],
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(*order.lock().expect("lock order"), vec!["closeBrowser"]);
    assert!(!ctx.store.has_browser_profile());
}

// =========================================================================
// FB-M5: post_age EN/VN dates & rollover, single-pass XML entities + emoji + <guid>,
//        strict facebook.com/fb.com host check, escape_html quotes & maxPostAgeMinutes=0
// =========================================================================

#[tokio::test]
async fn fb_m5_parser_rss_url_and_telegram_edge_cases() {
    let local_ms = |y: i32, m: u32, d: u32, h: u32, min: u32| -> i64 {
        let ndt = NaiveDate::from_ymd_opt(y, m, d)
            .expect("date")
            .and_time(NaiveTime::from_hms_opt(h, min, 0).expect("time"));
        match Local.from_local_datetime(&ndt) {
            LocalResult::Single(dt) => dt.timestamp_millis(),
            LocalResult::Ambiguous(dt, _) => dt.timestamp_millis(),
            LocalResult::None => panic!("invalid local datetime"),
        }
    };

    // #1 post_age: "17 October", "17 Oct 2025", "Hôm nay lúc 13:30", "Today at 1:15 PM", year rollover
    let now_dec = local_ms(2026, 12, 9, 14, 0);
    let oct17_days =
        parse_facebook_timestamp_age_minutes(TimestampInput::Text("17 October"), now_dec)
            .expect("17 October")
            / 1440.0;
    assert!(
        (52.0..=54.0).contains(&oct17_days),
        "expected ~53 days, got {oct17_days}"
    );

    let oct17_2025_days =
        parse_facebook_timestamp_age_minutes(TimestampInput::Text("17 Oct 2025"), now_dec)
            .expect("17 Oct 2025")
            / 1440.0;
    assert!(
        (417.0..=419.0).contains(&oct17_2025_days),
        "expected ~418 days, got {oct17_2025_days}"
    );

    assert_eq!(
        parse_facebook_timestamp_age_minutes(TimestampInput::Text("Hôm nay lúc 13:30"), now_dec),
        Some(30.0)
    );
    assert_eq!(
        parse_facebook_timestamp_age_minutes(TimestampInput::Text("Today at 1:15 PM"), now_dec),
        Some(45.0)
    );

    // Year rollover across New Year: on Jan 10 2026, "25 Tháng 12" -> Dec 25 2025 (~16 days ago)
    let now_jan = local_ms(2026, 1, 10, 12, 0);
    let dec25_days =
        parse_facebook_timestamp_age_minutes(TimestampInput::Text("25 Tháng 12"), now_jan)
            .expect("25 Tháng 12 rollover")
            / 1440.0;
    assert!(
        (15.0..=17.0).contains(&dec25_days),
        "expected ~16 days after year rollover, got {dec25_days}"
    );

    // #2 rss_fetcher: single-pass entity decode (no double-unescape), emoji > 0xFFFF, <guid> IDs
    assert_eq!(decode_xml_entities("&amp;lt;script&amp;gt;"), "&lt;script&gt;");
    assert_eq!(decode_xml_entities("&#38;lt;b&amp;gt;"), "&lt;b&gt;");
    assert_eq!(
        decode_xml_entities("Deal hot &#128293; &#x1F680;"),
        "Deal hot 🔥 🚀"
    );

    let guid_xml = r#"<?xml version="1.0"?>
    <rss version="2.0"><channel>
      <item>
        <title>Same Title</title>
        <link>https://example.com/feed</link>
        <guid isPermaLink="false">unique-guid-alpha</guid>
        <description>Same text &#128293; &amp;lt;tag&amp;gt;</description>
      </item>
      <item>
        <title>Same Title</title>
        <link>https://example.com/feed</link>
        <guid isPermaLink="false">unique-guid-beta</guid>
        <description>Same text &#128293; &amp;lt;tag&amp;gt;</description>
      </item>
    </channel></rss>"#;
    let guid_posts = parse_rss_xml(guid_xml, 5);
    assert_eq!(guid_posts.len(), 2);
    assert_ne!(guid_posts[0].post_id, guid_posts[1].post_id);
    assert!(guid_posts[0].post_id.starts_with("guid_"));
    assert_eq!(guid_posts[0].text, "Same text 🔥 &lt;tag&gt;");

    // #3 facebook_url: strict hostname validation
    for spoofed in [
        "https://evilfacebook.com/quocanhld",
        "https://evilfb.com/quocanhld",
        "https://facebook.com.evil.com/quocanhld",
        "javascript:alert(1)",
    ] {
        assert!(
            normalize_facebook_page_url(spoofed).is_err(),
            "spoofed URL must be rejected: {spoofed}"
        );
    }
    assert_eq!(
        normalize_facebook_page_url("https://facebook.com/quocanhld")
            .expect("apex")
            .url,
        "https://www.facebook.com/quocanhld"
    );
    assert_eq!(
        normalize_facebook_page_url("https://mbasic.facebook.com/quocanhld")
            .expect("mbasic")
            .url,
        "https://www.facebook.com/quocanhld"
    );
    assert_eq!(
        normalize_facebook_page_url("https://fb.com/quocanhld")
            .expect("fb.com")
            .url,
        "https://www.facebook.com/quocanhld"
    );
    assert_eq!(clean_facebook_post_url("javascript:alert(1)"), "");

    // #4 telegram: escape_html quotes + /status displays maxPostAgeMinutes=0 as unlimited
    assert_eq!(
        escape_html(r#"a "b" 'c' <d> & e"#),
        "a &quot;b&quot; &#39;c&#39; &lt;d&gt; &amp; e"
    );

    let (_dir, store) = make_store();
    store
        .update_settings(SettingsPatch {
            telegram_bot_token: Some("tok".to_string()),
            telegram_chat_id: Some("100".to_string()),
            max_post_age_minutes: Some(json!(0)),
            ..Default::default()
        })
        .expect("settings");

    let transport = RbacMockTransport::new();
    let telegram = TelegramService::with_options(
        Arc::clone(&store),
        TelegramOptions {
            transport: Some(transport.clone()),
            ..Default::default()
        },
    );
    telegram
        .handle_update(&json!({
            "message": { "chat": { "id": 100, "first_name": "Admin", "type": "private" }, "text": "/status" }
        }))
        .await
        .expect("/status");

    let status_text = transport
        .calls()
        .into_iter()
        .find(|(m, _)| m == "sendMessage")
        .and_then(|(_, p)| p["text"].as_str().map(ToString::to_string))
        .expect("status sendMessage");
    assert!(!status_text.contains("60 phút"));
    assert!(status_text.contains("Không giới hạn (0 phút)"));

    // Verify maxPostAgeMinutes == 0 behavior in MonitorService (allows notifying old post)
    let scraper = Arc::new(ControllableScraper {
        posts: Mutex::new(vec![scraped_post(
            "p_base",
            "https://www.facebook.com/quocanhld/posts/1",
            "Base",
            "1 giờ",
            false,
        )]),
    });
    let notifier = Arc::new(PartialFailNotifier {
        fail_ids: Mutex::new(Vec::new()),
        delivered: Mutex::new(Vec::new()),
    });
    let monitor = MonitorService::new(
        Arc::clone(&store),
        MonitorDeps {
            scraper: scraper.clone(),
            rss_fetcher: Arc::new(NoopRss),
            notifier: notifier.clone(),
            is_login_window_open: Arc::new(|| false),
            now_ms_fn: Arc::new(move || now_dec),
        },
    );
    monitor
        .check_page("page_quocanhld", false, false)
        .await
        .expect("baseline");
    *scraper.posts.lock().expect("lock") = vec![
        scraped_post(
            "p_old_16h",
            "https://www.facebook.com/quocanhld/posts/2",
            "Old post when maxPostAgeMinutes=0",
            "16 giờ",
            false,
        ),
        scraped_post(
            "p_base",
            "https://www.facebook.com/quocanhld/posts/1",
            "Base",
            "1 giờ",
            false,
        ),
    ];
    let r = monitor
        .check_page("page_quocanhld", false, false)
        .await
        .expect("check unlimited age");
    assert_eq!(r.notified_count, 1);
    assert_eq!(*notifier.delivered.lock().expect("lock"), vec!["p_old_16h"]);
}

// =========================================================================
// FB-M6: PATCH allowlists (pages 5-field, subscribers 3-field) & maxPostAgeMinutes coercion
// =========================================================================

#[tokio::test]
async fn fb_m6_patch_allowlist_and_settings_coercion() {
    let dir = TempDir::new().expect("tempdir");
    let ctx = create_app(AppConfig {
        data_dir: dir.path().join("data"),
        public_dir: dir.path().join("public"),
        host: "127.0.0.1".to_string(),
        api_token: String::new(),
        env: Arc::new(MockEnv::new()),
        monitor_deps: None,
        spawn_login_fn: None,
    })
    .expect("create_app");

    // Seed internal state on default page
    ctx.store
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

    // Attempt to overwrite internal fields via PATCH /api/pages/:id
    let (status, _, _) = send_json(
        &ctx.router,
        Method::PATCH,
        "/api/pages/page_quocanhld",
        &[("x-requested-with", "fetch")],
        json!({
            "name": "Updated Name",
            "seenPostIds": [],
            "seenFingerprints": ["injected"],
            "lastPostId": "hacked",
            "authRequired": true,
            "consecutiveErrors": 999
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let page = ctx.store.get_page("page_quocanhld").expect("page");
    assert_eq!(page.name, "Updated Name");
    assert_eq!(page.seen_post_ids, vec!["fb_100", "fb_101"]);
    assert_eq!(page.last_post_id.as_deref(), Some("fb_101"));
    assert!(!page.auth_required);
    assert_eq!(page.consecutive_errors, 2);

    // PATCH /api/subscribers/:chatId strict 3-field allowlist (ignores pinVersion / pinDigest)
    ctx.store
        .upsert_subscriber(UpsertSubscriberInput {
            chat_id: "5555".to_string(),
            title: Some("Original".to_string()),
            enabled: Some(true),
            authorized: Some(false),
            pin_version: Some(1),
            pin_digest: Some("real_digest".to_string()),
            ..Default::default()
        })
        .expect("seed subscriber");

    let (status, _, _) = send_json(
        &ctx.router,
        Method::PATCH,
        "/api/subscribers/5555",
        &[("x-requested-with", "fetch")],
        json!({
            "title": "Renamed",
            "enabled": false,
            "authorized": true,
            "pinVersion": 9999,
            "pinDigest": "forged_digest"
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let sub = ctx.store.get_subscriber("5555").expect("subscriber");
    assert_eq!(sub.title, "Renamed");
    assert!(!sub.enabled);
    assert!(sub.authorized);
    assert_eq!(sub.pin_version, 1);
    assert_eq!(sub.pin_digest, "real_digest");

    // PUT /api/settings maxPostAgeMinutes blank/null/non-numeric coercion
    ctx.store
        .update_settings(SettingsPatch {
            max_post_age_minutes: Some(json!(45)),
            auto_check_enabled: Some(false),
            ..Default::default()
        })
        .expect("set 45");

    for payload in [
        json!({ "maxPostAgeMinutes": "", "autoCheckEnabled": false }),
        json!({ "maxPostAgeMinutes": "   ", "autoCheckEnabled": false }),
        json!({ "maxPostAgeMinutes": null, "autoCheckEnabled": false }),
        json!({ "autoCheckEnabled": false }),
        json!({ "maxPostAgeMinutes": "not-a-number", "autoCheckEnabled": false }),
    ] {
        let (status, _, _) = send_json(
            &ctx.router,
            Method::PUT,
            "/api/settings",
            &[("x-requested-with", "fetch")],
            payload.clone(),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            ctx.store.get_settings().max_post_age_minutes,
            45,
            "payload {payload} must preserve 45"
        );
    }

    // Explicit "0" and 0 MUST set 0
    let (status, _, _) = send_json(
        &ctx.router,
        Method::PUT,
        "/api/settings",
        &[("x-requested-with", "fetch")],
        json!({ "maxPostAgeMinutes": "0", "autoCheckEnabled": false }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(ctx.store.get_settings().max_post_age_minutes, 0);

    ctx.telegram.stop_polling();
    ctx.monitor.stop_scheduler(false).await;
}

// =========================================================================
// FB-L1 / FB-L2: c_user + xs cookie pair validation & static isolation
// =========================================================================

#[tokio::test]
async fn fb_l1_l2_auth_cookies_and_static_file_isolation() {
    let dir = TempDir::new().expect("tempdir");
    let data_dir = dir.path().join("data");
    let public_dir = dir.path().join("public");
    std::fs::create_dir_all(&public_dir).expect("mkdir public");
    std::fs::write(public_dir.join("index.html"), "<html>Dashboard</html>").expect("index");
    std::fs::write(dir.path().join(".env"), "TELEGRAM_BOT_TOKEN=TOP_SECRET\n").expect(".env");

    let ctx = create_app(AppConfig {
        data_dir,
        public_dir,
        host: "127.0.0.1".to_string(),
        api_token: "strict-token".to_string(),
        env: Arc::new(MockEnv::new()),
        monitor_deps: None,
        spawn_login_fn: None,
    })
    .expect("create_app");

    // 1. has_auth_cookies requires BOTH non-empty c_user AND xs
    ctx.store
        .save_cookies_json(&json!([{ "name": "c_user", "value": "123456" }]).to_string())
        .expect("save c_user only");
    assert!(!ctx.store.has_auth_cookies());

    ctx.store
        .save_cookies_json(&json!([{ "name": "xs", "value": "abc123" }]).to_string())
        .expect("save xs only");
    assert!(!ctx.store.has_auth_cookies());

    ctx.store
        .save_cookies_json(
            &json!([
                { "name": "c_user", "value": "123456" },
                { "name": "xs", "value": "abc123" }
            ])
            .to_string(),
        )
        .expect("save pair");
    assert!(ctx.store.has_auth_cookies());

    // 2. Static public/ serves dashboard without API token, but NEVER exposes .env or data/store.json
    let (status, html, _) = send_http(&ctx.router, Method::GET, "/", &[], None).await;
    assert_eq!(status, StatusCode::OK);
    assert!(html.contains("Dashboard"));

    for sensitive_path in [
        "/.env",
        "/../.env",
        "/%2e%2e/.env",
        "/data/store.json",
        "/../data/store.json",
    ] {
        let (status, body, _) =
            send_http(&ctx.router, Method::GET, sensitive_path, &[], None).await;
        assert_ne!(
            status,
            StatusCode::OK,
            "sensitive path must not be served: {sensitive_path}"
        );
        assert!(
            !body.contains("TOP_SECRET") && !body.contains("quocanhld"),
            "sensitive file content leaked on {sensitive_path}"
        );
    }
}

// =========================================================================
// FB-REG1: Windows arg quoting & zero PowerShell ConvertFrom-Json / shell
// =========================================================================

#[test]
fn fb_reg1_windows_arg_quoting_no_powershell() {
    assert_eq!(quote_windows_arg("--no-first-run"), "--no-first-run");
    assert_eq!(quote_windows_arg(r#"a "b" c"#), r#""a \"b\" c""#);
    assert_eq!(
        quote_windows_arg(r"--user-data-dir=C:\Users\My Name\data\fb profile\"),
        r#""--user-data-dir=C:\Users\My Name\data\fb profile\\""#
    );

    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let fb_login_src =
        std::fs::read_to_string(root.join("src").join("bin").join("fb_login.rs")).expect("fb_login");
    let scraper_src = std::fs::read_to_string(
        root.join("src")
            .join("services")
            .join("facebook_scraper.rs"),
    )
    .expect("facebook_scraper");

    for (name, src) in [("fb_login.rs", fb_login_src), ("facebook_scraper.rs", scraper_src)] {
        assert!(
            !src.contains("ConvertFrom-Json"),
            "{name} must never use PowerShell ConvertFrom-Json"
        );
        assert!(
            !src.contains("powershell.exe"),
            "{name} must never shell out to powershell.exe"
        );
        assert!(
            !src.contains("Command::new(\"cmd") && !src.contains("Command::new(\"sh"),
            "{name} must never launch browsers via shell"
        );
    }
}

// =========================================================================
// FB-REG2: Internal timeout reschedules polling vs external stop exits cleanly
// =========================================================================

struct TimeoutPollTransport {
    calls: AtomicUsize,
    two_calls_hit: Arc<Notify>,
}

#[async_trait]
impl TelegramTransport for TimeoutPollTransport {
    async fn post_json(
        &self,
        url: &str,
        _payload: &Value,
        _timeout_ms: u64,
    ) -> AppResult<(u16, Value)> {
        if url.ends_with("/setMyCommands") {
            return Ok((200, json!({ "ok": true, "result": true })));
        }
        let n = self.calls.fetch_add(1, Ordering::SeqCst) + 1;
        if n >= 2 {
            self.two_calls_hit.notify_one();
        }
        Err(AppError::telegram_api(
            "Timeout chờ phản hồi Telegram API",
            None,
            None,
            true,
        ))
    }

    async fn post_multipart_photo(
        &self,
        _url: &str,
        _chat_id: &str,
        _caption: &str,
        _photo_bytes: Vec<u8>,
        _content_type: &str,
        _timeout_ms: u64,
    ) -> AppResult<(u16, Value)> {
        Ok((200, json!({ "ok": true, "result": {} })))
    }
}

struct StopDuringPollTransport {
    calls: AtomicUsize,
    entered: Arc<Notify>,
    service_slot: Mutex<Option<Arc<TelegramService>>>,
}

#[async_trait]
impl TelegramTransport for StopDuringPollTransport {
    async fn post_json(
        &self,
        url: &str,
        _payload: &Value,
        _timeout_ms: u64,
    ) -> AppResult<(u16, Value)> {
        if url.ends_with("/setMyCommands") {
            return Ok((200, json!({ "ok": true, "result": true })));
        }
        self.calls.fetch_add(1, Ordering::SeqCst);
        if let Some(svc) = self.service_slot.lock().expect("lock slot").as_ref() {
            svc.stop_polling();
        }
        self.entered.notify_one();
        Err(AppError::telegram_api(
            "The operation was aborted",
            None,
            None,
            false,
        ))
    }

    async fn post_multipart_photo(
        &self,
        _url: &str,
        _chat_id: &str,
        _caption: &str,
        _photo_bytes: Vec<u8>,
        _content_type: &str,
        _timeout_ms: u64,
    ) -> AppResult<(u16, Value)> {
        Ok((200, json!({ "ok": true, "result": {} })))
    }
}

#[tokio::test]
async fn fb_reg2_telegram_timeout_vs_external_stop() {
    let (_dir, store) = make_store();
    store
        .update_settings(SettingsPatch {
            telegram_bot_token: Some("999999:AAFakeTimeoutToken123456789".to_string()),
            telegram_chat_id: Some("1001".to_string()),
            enable_bot_commands: Some(true),
            ..Default::default()
        })
        .expect("settings");

    // Case 1: Internal timeout MUST reschedule with backoff (1500ms..15000ms)
    let timeout_sleeps = Arc::new(Mutex::new(Vec::<u64>::new()));
    let timeout_sleeps_c = Arc::clone(&timeout_sleeps);
    let two_calls = Arc::new(Notify::new());
    let timeout_transport = Arc::new(TimeoutPollTransport {
        calls: AtomicUsize::new(0),
        two_calls_hit: Arc::clone(&two_calls),
    });

    let tg1 = TelegramService::with_options(
        Arc::clone(&store),
        TelegramOptions {
            transport: Some(timeout_transport.clone()),
            sleep_fn: Arc::new(move |ms| {
                let s = Arc::clone(&timeout_sleeps_c);
                Box::pin(async move {
                    s.lock().expect("lock sleeps").push(ms);
                    tokio::task::yield_now().await;
                })
            }),
            ..Default::default()
        },
    );

    tg1.start_polling();
    tokio::time::timeout(Duration::from_secs(2), two_calls.notified())
        .await
        .expect("internal timeout must reschedule a second getUpdates call");
    tg1.stop_polling();

    assert!(timeout_transport.calls.load(Ordering::SeqCst) >= 2);
    let backoff_delays: Vec<u64> = timeout_sleeps
        .lock()
        .expect("lock sleeps")
        .iter()
        .copied()
        .filter(|&ms| (1000..=15_000).contains(&ms))
        .collect();
    assert!(
        !backoff_delays.is_empty(),
        "expected timeout backoff delay in 1000..=15000ms"
    );

    // Case 2: External stop_polling() exits cleanly and NEVER reschedules
    let ext_sleeps = Arc::new(Mutex::new(Vec::<u64>::new()));
    let ext_sleeps_c = Arc::clone(&ext_sleeps);
    let entered = Arc::new(Notify::new());
    let stop_transport = Arc::new(StopDuringPollTransport {
        calls: AtomicUsize::new(0),
        entered: Arc::clone(&entered),
        service_slot: Mutex::new(None),
    });

    let tg2 = TelegramService::with_options(
        Arc::clone(&store),
        TelegramOptions {
            transport: Some(stop_transport.clone()),
            sleep_fn: Arc::new(move |ms| {
                let s = Arc::clone(&ext_sleeps_c);
                Box::pin(async move {
                    s.lock().expect("lock sleeps").push(ms);
                    tokio::task::yield_now().await;
                })
            }),
            ..Default::default()
        },
    );
    *stop_transport.service_slot.lock().expect("lock") = Some(Arc::clone(&tg2));

    tg2.start_polling();
    tokio::time::timeout(Duration::from_secs(2), entered.notified())
        .await
        .expect("stop_polling invoked");
    tokio::time::sleep(Duration::from_millis(40)).await;

    assert_eq!(
        stop_transport.calls.load(Ordering::SeqCst),
        1,
        "external stop_polling must NOT reschedule another getUpdates call"
    );
    // Clear cyclic Arc reference in mock
    *stop_transport.service_slot.lock().expect("lock") = None;
}

// =========================================================================
// FB-REG3: Telegram HTTP 429 retry respecting parameters.retry_after
// =========================================================================

struct RateLimit429Transport {
    calls: AtomicUsize,
}

#[async_trait]
impl TelegramTransport for RateLimit429Transport {
    async fn post_json(
        &self,
        _url: &str,
        _payload: &Value,
        _timeout_ms: u64,
    ) -> AppResult<(u16, Value)> {
        let n = self.calls.fetch_add(1, Ordering::SeqCst) + 1;
        if n == 1 {
            return Ok((
                429,
                json!({
                    "ok": false,
                    "error_code": 429,
                    "description": "Too Many Requests: retry after 3",
                    "parameters": { "retry_after": 3 }
                }),
            ));
        }
        Ok((200, json!({ "ok": true, "result": { "message_id": 42 } })))
    }

    async fn post_multipart_photo(
        &self,
        _url: &str,
        _chat_id: &str,
        _caption: &str,
        _photo_bytes: Vec<u8>,
        _content_type: &str,
        _timeout_ms: u64,
    ) -> AppResult<(u16, Value)> {
        Ok((200, json!({ "ok": true, "result": {} })))
    }
}

#[tokio::test]
async fn fb_reg3_telegram_429_retry_after() {
    let (_dir, store) = make_store();
    store
        .update_settings(SettingsPatch {
            telegram_bot_token: Some("999999:AAFakeRateLimitToken123456".to_string()),
            telegram_chat_id: Some("1001".to_string()),
            ..Default::default()
        })
        .expect("settings");

    let sleeps = Arc::new(Mutex::new(Vec::<u64>::new()));
    let sleeps_c = Arc::clone(&sleeps);
    let transport = Arc::new(RateLimit429Transport {
        calls: AtomicUsize::new(0),
    });

    let telegram = TelegramService::with_options(
        Arc::clone(&store),
        TelegramOptions {
            transport: Some(transport.clone()),
            sleep_fn: Arc::new(move |ms| {
                let s = Arc::clone(&sleeps_c);
                Box::pin(async move {
                    s.lock().expect("lock sleeps").push(ms);
                })
            }),
            ..Default::default()
        },
    );

    let res = telegram
        .send_message(Some("1001"), "<b>Hello</b>", None, None)
        .await
        .expect("send_message succeeds after 429 retry");
    assert_eq!(res["message_id"], 42);
    assert_eq!(transport.calls.load(Ordering::SeqCst), 2);
    assert_eq!(*sleeps.lock().expect("lock sleeps"), vec![3500]);
}
