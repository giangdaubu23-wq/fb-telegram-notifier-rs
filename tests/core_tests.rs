//! Core functional parity integration tests for `fb-telegram-notifier` (Rust).
//!
//! Mirrors and expands all 12 tests from legacy `tests/core.test.js`, running 100% offline
//! and sandbox-safe (zero OS TCP socket binds; Axum tested directly via `tower::ServiceExt::oneshot`).

use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use axum::body::Body;
use axum::http::{Method, Request, StatusCode};
use chrono::{DateTime, Local, TimeZone};
use http_body_util::BodyExt;
use serde_json::{json, Value};
use tempfile::TempDir;
use tower::ServiceExt;

use fb_telegram_notifier::config::MockEnv;
use fb_telegram_notifier::error::{AppError, AppResult};
use fb_telegram_notifier::models::{
    AddPageRequest, LogLevel, NewPostRecord, PageConfig, PageMode, ScrapeResult, ScrapedPost,
    SettingsPatch, UpsertSubscriberInput,
};
use fb_telegram_notifier::server::{create_app, AppConfig};
use fb_telegram_notifier::services::monitor::{
    MonitorDeps, MonitorService, PageScraperPort, PostNotifierPort, RssFetcherPort,
};
use fb_telegram_notifier::services::rss_fetcher::parse_rss_xml;
use fb_telegram_notifier::services::store::Store;
use fb_telegram_notifier::services::telegram::{
    NotifyDeliverySummary, TelegramChat, TelegramOptions, TelegramService, TelegramTransport,
};
use fb_telegram_notifier::utils::facebook_url::{
    clean_facebook_post_url, extract_stable_post_id, normalize_facebook_page_url, NormalizedFbPage,
};
use fb_telegram_notifier::utils::post_age::{
    build_post_fingerprint, parse_facebook_timestamp_age_minutes, strip_vietnamese_diacritics,
    TimestampInput,
};
use fb_telegram_notifier::utils::schedule::{
    is_within_active_hours, is_within_active_hours_hm, pick_random_interval_ms,
    pick_random_interval_ms_with,
};

// =========================================================================
// Shared Offline Test Helpers
// =========================================================================

fn make_store() -> (TempDir, Arc<Store>) {
    let dir = TempDir::new().expect("create temp dir");
    let store = Store::with_env(dir.path(), Arc::new(MockEnv::new())).expect("init store");
    (dir, Arc::new(store))
}

fn scraped_post(
    post_id: &str,
    url: &str,
    text: &str,
    image_url: Option<&str>,
    timestamp_text: &str,
    is_pinned: bool,
) -> ScrapedPost {
    ScrapedPost {
        post_id: post_id.to_string(),
        url: url.to_string(),
        text: text.to_string(),
        image_url: image_url.map(ToString::to_string),
        timestamp_text: timestamp_text.to_string(),
        creation_time: None,
        is_pinned,
    }
}

struct DynamicMockScraper {
    outcome: Mutex<Result<ScrapeResult, (String, bool)>>,
}

impl DynamicMockScraper {
    fn with_result(title: Option<&str>, posts: Vec<ScrapedPost>) -> Arc<Self> {
        Arc::new(Self {
            outcome: Mutex::new(Ok(ScrapeResult {
                page_title: title.map(ToString::to_string),
                posts,
            })),
        })
    }

    fn with_error(message: &str, auth_required: bool) -> Arc<Self> {
        Arc::new(Self {
            outcome: Mutex::new(Err((message.to_string(), auth_required))),
        })
    }

    fn set_posts(&self, title: Option<&str>, posts: Vec<ScrapedPost>) {
        let mut guard = self.outcome.lock().expect("lock outcome");
        *guard = Ok(ScrapeResult {
            page_title: title.map(ToString::to_string),
            posts,
        });
    }
}

#[async_trait]
impl PageScraperPort for DynamicMockScraper {
    async fn scrape_page(&self, _page: &PageConfig, _store: &Store) -> AppResult<ScrapeResult> {
        let guard = self.outcome.lock().expect("lock outcome");
        match &*guard {
            Ok(res) => Ok(res.clone()),
            Err((msg, auth_req)) => Err(AppError::scraper(msg.clone(), *auth_req)),
        }
    }

    async fn close_browser(&self) {}
}

struct NoopRssFetcher;

#[async_trait]
impl RssFetcherPort for NoopRssFetcher {
    async fn fetch_rss(&self, _rss_url: &str, _max_posts: usize) -> AppResult<ScrapeResult> {
        Ok(ScrapeResult::default())
    }
}

#[derive(Debug, Clone)]
struct RecordedNotification {
    page_id: String,
    post_id: String,
    text: String,
}

struct RecordingNotifier {
    sent: Mutex<Vec<RecordedNotification>>,
}

impl RecordingNotifier {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            sent: Mutex::new(Vec::new()),
        })
    }

    fn records(&self) -> Vec<RecordedNotification> {
        self.sent.lock().expect("lock sent").clone()
    }
}

#[async_trait]
impl PostNotifierPort for RecordingNotifier {
    async fn notify_post(
        &self,
        page: &PageConfig,
        post: &ScrapedPost,
    ) -> AppResult<NotifyDeliverySummary> {
        self.sent
            .lock()
            .expect("lock sent")
            .push(RecordedNotification {
                page_id: page.id.clone(),
                post_id: post.post_id.clone(),
                text: post.text.clone(),
            });
        Ok(NotifyDeliverySummary {
            delivered: 1,
            total: 1,
        })
    }
}

struct BroadcastMockTransport {
    delivered_chat_ids: Mutex<Vec<String>>,
    blocked_chat_id: String,
}

impl BroadcastMockTransport {
    fn new(blocked_chat_id: &str) -> Arc<Self> {
        Arc::new(Self {
            delivered_chat_ids: Mutex::new(Vec::new()),
            blocked_chat_id: blocked_chat_id.to_string(),
        })
    }

    fn delivered(&self) -> Vec<String> {
        let mut ids = self.delivered_chat_ids.lock().expect("lock delivered").clone();
        ids.sort();
        ids
    }
}

#[async_trait]
impl TelegramTransport for BroadcastMockTransport {
    async fn post_json(
        &self,
        _url: &str,
        payload: &Value,
        _timeout_ms: u64,
    ) -> AppResult<(u16, Value)> {
        let chat_id = payload
            .get("chat_id")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        if chat_id == self.blocked_chat_id {
            return Ok((
                403,
                json!({
                    "ok": false,
                    "error_code": 403,
                    "description": "Forbidden: bot was blocked by the user"
                }),
            ));
        }
        self.delivered_chat_ids
            .lock()
            .expect("lock delivered")
            .push(chat_id);
        Ok((200, json!({ "ok": true, "result": { "message_id": 1 } })))
    }

    async fn post_multipart_photo(
        &self,
        _url: &str,
        chat_id: &str,
        _caption: &str,
        _photo_bytes: Vec<u8>,
        _content_type: &str,
        _timeout_ms: u64,
    ) -> AppResult<(u16, Value)> {
        self.delivered_chat_ids
            .lock()
            .expect("lock delivered")
            .push(chat_id.to_string());
        Ok((200, json!({ "ok": true, "result": { "message_id": 2 } })))
    }
}

async fn invoke_router(
    router: &axum::Router,
    method: Method,
    uri: &str,
    headers: &[(&str, &str)],
    json_body: Option<Value>,
) -> (StatusCode, String, Option<Value>) {
    let mut builder = Request::builder()
        .method(method)
        .uri(uri)
        .header("host", "127.0.0.1:3456");

    for (k, v) in headers {
        builder = builder.header(*k, *v);
    }

    let body = if let Some(val) = json_body {
        builder = builder.header("content-type", "application/json");
        Body::from(serde_json::to_vec(&val).expect("serialize JSON body"))
    } else {
        Body::empty()
    };

    let req = builder.body(body).expect("build request");
    let resp = router.clone().oneshot(req).await.expect("oneshot response");
    let status = resp.status();
    let bytes = resp
        .into_body()
        .collect()
        .await
        .expect("collect response body")
        .to_bytes();
    let text = String::from_utf8_lossy(&bytes).into_owned();
    let parsed = serde_json::from_str::<Value>(&text).ok();
    (status, text, parsed)
}

// =========================================================================
// Core Functional Parity Tests (mirroring legacy tests/core.test.js)
// =========================================================================

#[test]
fn core_01_normalize_facebook_page_url_handles_full_username_mobile_profile_and_subpaths() {
    assert_eq!(
        normalize_facebook_page_url("https://www.facebook.com/quocanhld").expect("www"),
        NormalizedFbPage {
            url: "https://www.facebook.com/quocanhld".to_string(),
            slug: "quocanhld".to_string(),
        }
    );

    assert_eq!(
        normalize_facebook_page_url("quocanhld").expect("username"),
        NormalizedFbPage {
            url: "https://www.facebook.com/quocanhld".to_string(),
            slug: "quocanhld".to_string(),
        }
    );

    assert_eq!(
        normalize_facebook_page_url("@quocanhld").expect("@username"),
        NormalizedFbPage {
            url: "https://www.facebook.com/quocanhld".to_string(),
            slug: "quocanhld".to_string(),
        }
    );

    assert_eq!(
        normalize_facebook_page_url("https://m.facebook.com/quocanhld/posts/").expect("m.fb"),
        NormalizedFbPage {
            url: "https://www.facebook.com/quocanhld".to_string(),
            slug: "quocanhld".to_string(),
        }
    );

    assert_eq!(
        normalize_facebook_page_url("https://www.facebook.com/profile.php?id=1000123456")
            .expect("profile.php"),
        NormalizedFbPage {
            url: "https://www.facebook.com/profile.php?id=1000123456".to_string(),
            slug: "1000123456".to_string(),
        }
    );

    let err = normalize_facebook_page_url("https://google.com/abc")
        .expect_err("non-Facebook domain must fail");
    assert!(
        err.to_string().contains("facebook.com"),
        "expected facebook.com in error: {err}"
    );
}

#[test]
fn core_02_clean_facebook_post_url_and_extract_stable_post_id_are_deterministic() {
    let dirty = "https://www.facebook.com/quocanhld/posts/pfbid02abc123?__cft__[0]=XYZ&__tn__=%2CO%2CP-R";
    let clean = clean_facebook_post_url(dirty);
    assert_eq!(clean, "https://www.facebook.com/quocanhld/posts/pfbid02abc123");
    assert_eq!(
        extract_stable_post_id(&clean, "hello", None),
        "fb_pfbid02abc123"
    );

    let permalink = "https://www.facebook.com/permalink.php?story_fbid=987654&id=111&__tn__=R";
    let clean_permalink = clean_facebook_post_url(permalink);
    assert_eq!(
        clean_permalink,
        "https://www.facebook.com/permalink.php?story_fbid=987654&id=111"
    );
    assert_eq!(
        extract_stable_post_id(&clean_permalink, "", None),
        "story_987654"
    );

    // UTF-8 safe deterministic fallback hash (Vietnamese + Emoji)
    let text_vn = "Bài viết tiếng Việt rất dài có dấu và biểu tượng 🔥 ".repeat(20);
    let h1 = extract_stable_post_id(
        "",
        &text_vn,
        Some("https://scontent.fbcdn.net/v/123.jpg?oh=AAA"),
    );
    let h2 = extract_stable_post_id(
        "",
        &text_vn,
        Some("https://scontent.fbcdn.net/v/123.jpg?oh=BBB"),
    );
    assert!(h1.starts_with("hash_"));
    assert_eq!(h1.len(), 21);
    assert_eq!(h1, h2);
}

#[test]
fn core_03_parse_rss_xml_extracts_rss2_and_atom_posts_with_images() {
    let sample_rss = r#"<?xml version="1.0" encoding="UTF-8"?>
    <rss version="2.0">
      <channel>
        <item>
          <title>Bài đăng test</title>
          <link>https://www.facebook.com/quocanhld/posts/123456</link>
          <description><![CDATA[<p>Xin chào mọi người!</p><img src="https://example.com/photo.jpg" />]]></description>
          <pubDate>Wed, 09 Dec 2026 10:00:00 GMT</pubDate>
        </item>
      </channel>
    </rss>"#;

    let posts = parse_rss_xml(sample_rss, 5);
    assert_eq!(posts.len(), 1);
    assert_eq!(posts[0].post_id, "fb_123456");
    assert_eq!(posts[0].text, "Xin chào mọi người!");
    assert_eq!(
        posts[0].image_url.as_deref(),
        Some("https://example.com/photo.jpg")
    );
    assert_eq!(posts[0].timestamp_text, "Wed, 09 Dec 2026 10:00:00 GMT");

    // Atom feed support
    let sample_atom = r#"<?xml version="1.0" encoding="UTF-8"?>
    <feed xmlns="http://www.w3.org/2005/Atom">
      <entry>
        <title>Atom Post</title>
        <id>tag:example.com,2026:entry-99</id>
        <link rel="alternate" href="https://www.facebook.com/quocanhld/posts/789012" />
        <summary><![CDATA[<p>Nội dung Atom 🔥</p>]]></summary>
        <updated>2026-12-09T12:00:00Z</updated>
      </entry>
    </feed>"#;

    let atom_posts = parse_rss_xml(sample_atom, 5);
    assert_eq!(atom_posts.len(), 1);
    assert_eq!(atom_posts[0].post_id, "fb_789012");
    assert_eq!(atom_posts[0].text, "Nội dung Atom 🔥");
    assert_eq!(atom_posts[0].timestamp_text, "2026-12-09T12:00:00Z");
}

#[tokio::test]
async fn core_04_monitor_first_run_baseline_pinned_posts_and_only_new_posts() {
    let (_dir, store) = make_store();
    store
        .update_settings(SettingsPatch {
            telegram_bot_token: Some("fake-token".to_string()),
            telegram_chat_id: Some("12345".to_string()),
            first_run_notify_latest: Some(false),
            ..Default::default()
        })
        .expect("update settings");

    let notifier = RecordingNotifier::new();
    let scraper = DynamicMockScraper::with_result(
        Some("Quốc Anh Official"),
        vec![
            scraped_post(
                "pinned_1",
                "https://www.facebook.com/quocanhld/posts/1",
                "Bài ghim",
                None,
                "",
                true,
            ),
            scraped_post(
                "post_10",
                "https://www.facebook.com/quocanhld/posts/10",
                "Bài cũ 10",
                None,
                "",
                false,
            ),
        ],
    );

    let monitor = MonitorService::new(
        Arc::clone(&store),
        MonitorDeps {
            scraper: scraper.clone(),
            rss_fetcher: Arc::new(NoopRssFetcher),
            notifier: notifier.clone(),
            is_login_window_open: Arc::new(|| false),
            now_ms_fn: Arc::new(|| 1_765_263_600_000),
        },
    );

    // Run 1: baseline only, no spam
    let r1 = monitor
        .check_page("page_quocanhld", false, false)
        .await
        .expect("check 1");
    assert_eq!(r1.is_first_run, Some(true));
    assert_eq!(r1.notified_count, 0);
    assert!(notifier.records().is_empty());

    // Run 2: new post arrives BELOW the pinned post
    scraper.set_posts(
        Some("Quốc Anh Official"),
        vec![
            scraped_post(
                "pinned_1",
                "https://www.facebook.com/quocanhld/posts/1",
                "Bài ghim",
                None,
                "",
                true,
            ),
            scraped_post(
                "post_11",
                "https://www.facebook.com/quocanhld/posts/11",
                "Bài mới tinh 11",
                None,
                "",
                false,
            ),
            scraped_post(
                "post_10",
                "https://www.facebook.com/quocanhld/posts/10",
                "Bài cũ 10",
                None,
                "",
                false,
            ),
        ],
    );

    let r2 = monitor
        .check_page("page_quocanhld", false, false)
        .await
        .expect("check 2");
    assert_eq!(r2.notified_count, 1);
    let sent = notifier.records();
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0].page_id, "page_quocanhld");
    assert_eq!(sent[0].post_id, "post_11");
    assert_eq!(sent[0].text, "Bài mới tinh 11");

    // Run 3: no new posts -> no duplicate notification
    let r3 = monitor
        .check_page("page_quocanhld", false, false)
        .await
        .expect("check 3");
    assert_eq!(r3.notified_count, 0);
    assert_eq!(notifier.records().len(), 1);
}

#[tokio::test]
async fn core_05_rest_api_allows_adding_toggling_checking_removing_pages_and_serves_dashboard() {
    let dir = TempDir::new().expect("tempdir");
    let public_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("public");

    let scraper = DynamicMockScraper::with_result(
        Some("Test Page"),
        vec![scraped_post(
            "p1",
            "https://www.facebook.com/test/posts/1",
            "Hello world",
            None,
            "1 phút",
            false,
        )],
    );

    let ctx = create_app(AppConfig {
        data_dir: dir.path().join("data"),
        public_dir,
        host: "127.0.0.1".to_string(),
        api_token: String::new(),
        env: Arc::new(MockEnv::new()),
        monitor_deps: Some(MonitorDeps {
            scraper,
            rss_fetcher: Arc::new(NoopRssFetcher),
            notifier: RecordingNotifier::new(),
            is_login_window_open: Arc::new(|| false),
            now_ms_fn: Arc::new(|| 1_765_263_600_000),
        }),
        spawn_login_fn: None,
    })
    .expect("create_app");

    // 1. Default page quocanhld present & secrets masked in /api/state
    let (status, _, state_opt) =
        invoke_router(&ctx.router, Method::GET, "/api/state", &[], None).await;
    assert_eq!(status, StatusCode::OK);
    let state = state_opt.expect("state JSON");
    assert_eq!(state["pages"].as_array().expect("pages array").len(), 1);
    assert_eq!(state["pages"][0]["url"], "https://www.facebook.com/quocanhld");
    assert_eq!(state["settings"]["telegramBotToken"], "");
    assert_eq!(state["settings"]["botAccessPin"], "");
    assert!(state["settings"]["hasTelegramBotToken"].is_boolean());
    assert!(state["settings"]["hasBotAccessPin"].is_boolean());

    // 2. Add new page (with CSRF header X-Requested-With: fetch)
    let (status, _, added_opt) = invoke_router(
        &ctx.router,
        Method::POST,
        "/api/pages",
        &[("x-requested-with", "fetch")],
        Some(json!({
            "url": "https://www.facebook.com/vtv24",
            "name": "VTV24",
            "enabled": false
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let added = added_opt.expect("added JSON");
    assert_eq!(added["page"]["slug"], "vtv24");
    assert_eq!(added["page"]["enabled"], false);
    let new_page_id = added["page"]["id"].as_str().expect("page id").to_string();

    // 3. Toggle page enabled -> true
    let (status, _, toggled_opt) = invoke_router(
        &ctx.router,
        Method::PATCH,
        &format!("/api/pages/{new_page_id}"),
        &[("x-requested-with", "fetch")],
        Some(json!({ "enabled": true })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let toggled = toggled_opt.expect("toggled JSON");
    assert_eq!(toggled["page"]["enabled"], true);

    // 4. Trigger single-page check via POST /api/pages/:id/check
    let (status, _, checked_opt) = invoke_router(
        &ctx.router,
        Method::POST,
        &format!("/api/pages/{new_page_id}/check"),
        &[("x-requested-with", "fetch")],
        Some(json!({})),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let checked = checked_opt.expect("check JSON");
    assert_eq!(checked["ok"], true);
    assert_eq!(checked["result"]["found"], 1);

    // 5. Static Web Dashboard returns HTML from public/index.html
    let (status, html, _) = invoke_router(&ctx.router, Method::GET, "/", &[], None).await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        html.contains("FB → Telegram Notifier"),
        "expected dashboard title in HTML"
    );

    // 6. Delete newly added page
    let (status, _, del_opt) = invoke_router(
        &ctx.router,
        Method::DELETE,
        &format!("/api/pages/{new_page_id}"),
        &[("x-requested-with", "fetch")],
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(del_opt.expect("delete JSON")["ok"], true);
    assert_eq!(ctx.store.get_pages().len(), 1);
}

#[test]
fn core_06_telegram_format_post_html_never_slices_html_tags_or_utf8_characters() {
    let (_dir, store) = make_store();
    let telegram = TelegramService::new(store);

    let page = PageConfig {
        id: "page_test".to_string(),
        name: "Test <Page>".to_string(),
        url: "https://www.facebook.com/test".to_string(),
        slug: "test".to_string(),
        mode: PageMode::Browser,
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

    let long_ascii = "A & B <tag> ".repeat(300);
    let html = telegram.format_post_html(
        &page,
        &scraped_post(
            "p1",
            "https://www.facebook.com/test/posts/1",
            &long_ascii,
            None,
            "1 giờ",
            false,
        ),
        1000,
    );
    assert!(
        html.encode_utf16().count() <= 1024,
        "UTF-16 caption length {} exceeds 1024",
        html.encode_utf16().count()
    );
    assert!(
        html.ends_with("Xem bài viết trên Facebook</a>"),
        "footer anchor tag must stay intact"
    );
    assert!(
        !html.contains("<tag>"),
        "raw HTML tags in post text must be escaped"
    );
    assert!(html.contains("Test &lt;Page&gt;"));

    // Multi-byte Vietnamese + Emoji truncation must never panic or exceed limit
    let long_unicode = "Khuyến mãi đặc biệt 🔥🎉 & <script>alert(1)</script> ".repeat(150);
    let html_unicode = telegram.format_post_html(
        &page,
        &scraped_post(
            "p2",
            "https://www.facebook.com/test/posts/2",
            &long_unicode,
            None,
            "Vừa xong",
            false,
        ),
        1000,
    );
    assert!(html_unicode.encode_utf16().count() <= 1024);
    assert!(html_unicode.ends_with("Xem bài viết trên Facebook</a>"));
    assert!(!html_unicode.contains("<script>"));
}

#[test]
fn core_07_store_save_cookies_json_accepts_cookie_editor_json_and_raw_header() {
    let (_dir, store) = make_store();

    let count1 = store
        .save_cookies_json("c_user=1000123456; xs=abc%3Adef; fr=xyz")
        .expect("raw cookie string");
    assert_eq!(count1, 3);
    assert!(store.has_auth_cookies());

    let count2 = store
        .save_cookies_json(
            &json!([{ "name": "c_user", "value": "999", "sameSite": "no_restriction" }]).to_string(),
        )
        .expect("JSON array");
    assert_eq!(count2, 1);
    assert_eq!(store.load_cookies()[0].same_site, "None");
    assert!(
        !store.has_auth_cookies(),
        "c_user alone without xs must not count as full auth cookies"
    );

    let count3 = store
        .save_cookies_json(
            &json!({
                "cookies": [
                    { "name": "c_user", "value": "1000123", "sameSite": "strict" },
                    { "name": "xs", "value": "token_xs", "sameSite": "lax" }
                ]
            })
            .to_string(),
        )
        .expect("object wrapper");
    assert_eq!(count3, 2);
    assert!(store.has_auth_cookies());
    assert_eq!(store.load_cookies()[0].same_site, "Strict");
}

#[tokio::test]
async fn core_08_monitor_deduplicates_repeated_identical_scrape_errors_in_logs() {
    let (_dir, store) = make_store();
    let scraper = DynamicMockScraper::with_error("Cần đăng nhập Facebook", true);

    let monitor = MonitorService::new(
        Arc::clone(&store),
        MonitorDeps {
            scraper,
            rss_fetcher: Arc::new(NoopRssFetcher),
            notifier: RecordingNotifier::new(),
            is_login_window_open: Arc::new(|| false),
            now_ms_fn: Arc::new(|| 1_765_263_600_000),
        },
    );

    for _ in 0..3 {
        let res = monitor
            .check_page("page_quocanhld", false, false)
            .await
            .expect("check returns Ok with error payload");
        assert_eq!(res.auth_required, Some(true));
        assert!(res.error.is_some());
    }

    let page = store.get_page("page_quocanhld").expect("default page");
    assert!(page.auth_required);
    assert_eq!(page.consecutive_errors, 3);

    let error_logs_3: Vec<_> = store
        .get_logs(50)
        .into_iter()
        .filter(|l| l.level == LogLevel::Error)
        .collect();
    assert_eq!(
        error_logs_3.len(),
        1,
        "identical consecutive scrape errors must be logged once until 6th occurrence"
    );

    // Trigger 3 more (4, 5, 6) -> 6th occurrence logs again
    for _ in 0..3 {
        let _ = monitor.check_page("page_quocanhld", false, false).await;
    }
    let error_logs_6: Vec<_> = store
        .get_logs(50)
        .into_iter()
        .filter(|l| l.level == LogLevel::Error)
        .collect();
    assert_eq!(error_logs_6.len(), 2);
}

#[test]
fn core_09_parse_facebook_timestamp_age_minutes_vn_en_iso_unix_and_fingerprints() {
    let now = DateTime::parse_from_rfc3339("2026-12-09T14:00:00+07:00")
        .expect("parse now")
        .timestamp_millis();

    assert_eq!(
        parse_facebook_timestamp_age_minutes(TimestampInput::Text("Vừa xong"), now),
        Some(0.0)
    );
    assert_eq!(
        parse_facebook_timestamp_age_minutes(TimestampInput::Text("Just now"), now),
        Some(0.0)
    );
    assert_eq!(
        parse_facebook_timestamp_age_minutes(TimestampInput::Text("12 phút"), now),
        Some(12.0)
    );
    assert_eq!(
        parse_facebook_timestamp_age_minutes(TimestampInput::Text("2 giờ"), now),
        Some(120.0)
    );
    assert_eq!(
        parse_facebook_timestamp_age_minutes(TimestampInput::Text("16 giờ"), now),
        Some(960.0)
    );
    assert_eq!(
        parse_facebook_timestamp_age_minutes(TimestampInput::Text("1 tuần"), now),
        Some(10_080.0)
    );

    let oct17_age = parse_facebook_timestamp_age_minutes(TimestampInput::Text("17 Tháng 10"), now)
        .expect("17 Tháng 10");
    assert!(
        oct17_age > 50.0 * 24.0 * 60.0,
        "expected >50 days, got {oct17_age} minutes"
    );

    // ISO 8601 & RFC 2822 & Unix seconds/ms
    assert_eq!(
        parse_facebook_timestamp_age_minutes(
            TimestampInput::Text("2026-12-09T13:30:00+07:00"),
            now
        ),
        Some(30.0)
    );
    assert_eq!(
        parse_facebook_timestamp_age_minutes(
            TimestampInput::Text("Wed, 09 Dec 2026 06:00:00 GMT"),
            now
        ),
        Some(60.0)
    );
    assert_eq!(
        parse_facebook_timestamp_age_minutes(TimestampInput::Unix((now / 1000) - 900), now),
        Some(15.0)
    );
    assert_eq!(
        parse_facebook_timestamp_age_minutes(TimestampInput::Unix(now - 900_000), now),
        Some(15.0)
    );

    // Diacritics & fingerprint stability across CDN query rotation and "Ẩn bớt"/"Xem thêm"
    assert_eq!(
        strip_vietnamese_diacritics("Hàng mới về hôm nay! Đẹp quá"),
        "Hang moi ve hom nay! dep qua"
    );
    let fp1 = build_post_fingerprint(
        "Hàng mới về hôm nay!",
        Some("https://scontent.fbcdn.net/v/999_n.jpg?oh=FIRST"),
    );
    let fp2 = build_post_fingerprint(
        "Hàng mới về hôm nay! Ẩn bớt",
        Some("https://scontent.fbcdn.net/v/999_n.jpg?oh=SECOND"),
    );
    assert!(fp1.is_some());
    assert_eq!(fp1, fp2);
}

#[tokio::test]
async fn core_10_monitor_never_notifies_old_scrolled_or_duplicate_fingerprint_posts() {
    let (_dir, store) = make_store();
    store
        .update_settings(SettingsPatch {
            telegram_bot_token: Some("fake-token".to_string()),
            telegram_chat_id: Some("12345".to_string()),
            first_run_notify_latest: Some(false),
            max_post_age_minutes: Some(json!(60)),
            ..Default::default()
        })
        .expect("update settings");

    let notifier = RecordingNotifier::new();
    let baseline = scraped_post(
        "post_base_1",
        "https://www.facebook.com/quocanhld/posts/100",
        "Bài mốc ban đầu",
        Some("https://scontent.fbcdn.net/v/123_n.jpg?oh=AAA"),
        "2 giờ",
        false,
    );
    let scraper = DynamicMockScraper::with_result(Some("Test"), vec![baseline.clone()]);

    let monitor = MonitorService::new(
        Arc::clone(&store),
        MonitorDeps {
            scraper: scraper.clone(),
            rss_fetcher: Arc::new(NoopRssFetcher),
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
    assert!(notifier.records().is_empty());

    // Run 2: 16h old post above baseline + older scrolled post below baseline -> 0 sent
    let feed_run2 = vec![
        scraped_post(
            "old_post_16h",
            "https://www.facebook.com/quocanhld/posts/99",
            "Bài cũ 16 giờ mới lộ ra sau khi đăng nhập",
            None,
            "16 giờ",
            false,
        ),
        scraped_post(
            "post_base_1",
            "https://www.facebook.com/quocanhld/posts/100",
            "Bài mốc ban đầu",
            Some("https://scontent.fbcdn.net/v/123_n.jpg?oh=BBB"),
            "2 giờ",
            false,
        ),
        scraped_post(
            "very_old_scrolled",
            "https://www.facebook.com/quocanhld/posts/50",
            "Bài cuộn sâu phía dưới",
            None,
            "",
            false,
        ),
    ];
    scraper.set_posts(Some("Test"), feed_run2.clone());
    monitor
        .check_page("page_quocanhld", false, false)
        .await
        .expect("run 2");
    assert!(
        notifier.records().is_empty(),
        "must NOT notify 16h old post or older scrolled post"
    );

    // Run 3: genuinely new post (5 phút) -> MUST notify
    let mut feed_run3 = vec![scraped_post(
        "brand_new_1",
        "https://www.facebook.com/quocanhld/posts/200",
        "Hàng mới về hôm nay!",
        Some("https://scontent.fbcdn.net/v/999_n.jpg?oh=FIRST"),
        "5 phút",
        false,
    )];
    feed_run3.extend(feed_run2.clone());
    scraper.set_posts(Some("Test"), feed_run3);
    monitor
        .check_page("page_quocanhld", false, false)
        .await
        .expect("run 3");
    let sent = notifier.records();
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0].post_id, "brand_new_1");

    // Run 4: same content & image with different postId & ?oh=SECOND -> MUST NOT duplicate
    let mut feed_run4 = vec![scraped_post(
        "brand_new_1_different_id_format",
        "https://www.facebook.com/photo/?fbid=999",
        "Hàng mới về hôm nay! Ẩn bớt",
        Some("https://scontent.fbcdn.net/v/999_n.jpg?oh=SECOND"),
        "10 phút",
        false,
    )];
    feed_run4.extend(feed_run2);
    scraper.set_posts(Some("Test"), feed_run4);
    monitor
        .check_page("page_quocanhld", false, false)
        .await
        .expect("run 4");
    assert_eq!(
        notifier.records().len(),
        1,
        "must NOT send duplicate when content/image fingerprint matches"
    );
}

#[tokio::test]
async fn core_11_telegram_multi_user_access_pin_lock_and_broadcast_auto_disables_403() {
    let (_dir, store) = make_store();
    store
        .update_settings(SettingsPatch {
            telegram_bot_token: Some("fake-token".to_string()),
            telegram_chat_id: Some("1000".to_string()),
            allow_public_bot_access: Some(true),
            clear_bot_access_pin: Some(true),
            send_photo: Some(false),
            ..Default::default()
        })
        .expect("update settings");

    let transport = BroadcastMockTransport::new("3000");
    let telegram = TelegramService::with_options(
        Arc::clone(&store),
        TelegramOptions {
            transport: Some(transport.clone()),
            ..Default::default()
        },
    );

    let chat_2000 = TelegramChat {
        id: 2000,
        chat_type: "private".to_string(),
        title: None,
        first_name: Some("Dien Thoai 2".to_string()),
        last_name: None,
        username: None,
    };
    let access1 = telegram.ensure_authorized(&chat_2000, "/start");
    assert!(access1.allowed);
    assert!(access1.is_new_subscriber);

    let chat_3000 = TelegramChat {
        id: 3000,
        chat_type: "private".to_string(),
        title: None,
        first_name: Some("User Blocked".to_string()),
        last_name: None,
        username: None,
    };
    let access2 = telegram.ensure_authorized(&chat_3000, "/start");
    assert!(access2.allowed);

    let page = store.get_page("page_quocanhld").expect("default page");
    let post = scraped_post(
        "p_bcast",
        "https://www.facebook.com/test/posts/1",
        "Bài mới!",
        None,
        "1 phút",
        false,
    );

    let summary = telegram
        .send_post_notification(&page, &post, None)
        .await
        .expect("broadcast succeeds for 2/3 recipients");
    assert_eq!(summary.delivered, 2);
    assert_eq!(summary.total, 3);
    assert_eq!(transport.delivered(), vec!["1000", "2000"]);
    assert!(
        !store
            .get_subscriber("3000")
            .expect("sub 3000 exists")
            .enabled,
        "blocked 403 subscriber must be auto-disabled"
    );

    // Enable PIN protection -> new guest denied until /unlock 9999
    store
        .update_settings(SettingsPatch {
            bot_access_pin: Some("9999".to_string()),
            ..Default::default()
        })
        .expect("set pin");

    let chat_4000 = TelegramChat {
        id: 4000,
        chat_type: "private".to_string(),
        title: None,
        first_name: Some("Guest".to_string()),
        last_name: None,
        username: None,
    };
    let denied = telegram.ensure_authorized(&chat_4000, "/start");
    assert!(!denied.allowed);

    let unlocked = telegram.ensure_authorized(&chat_4000, "/unlock 9999");
    assert!(unlocked.allowed);
    assert!(unlocked.just_unlocked);
}

#[test]
fn core_12_schedule_active_hours_daytime_overnight_and_random_jitter() {
    let local_dt = |h: u32, m: u32| {
        Local
            .with_ymd_and_hms(2026, 12, 9, h, m, 0)
            .earliest()
            .expect("valid local datetime")
    };

    // 16:00 - 22:00 half-open [start, end)
    assert!(!is_within_active_hours(local_dt(15, 59), "16:00", "22:00"));
    assert!(is_within_active_hours(local_dt(16, 0), "16:00", "22:00"));
    assert!(is_within_active_hours(local_dt(19, 30), "16:00", "22:00"));
    assert!(is_within_active_hours(local_dt(21, 59), "16:00", "22:00"));
    assert!(!is_within_active_hours(local_dt(22, 0), "16:00", "22:00"));

    // Overnight 22:00 - 06:00
    assert!(is_within_active_hours_hm(23, 0, "22:00", "06:00"));
    assert!(is_within_active_hours_hm(5, 59, "22:00", "06:00"));
    assert!(!is_within_active_hours_hm(6, 0, "22:00", "06:00"));
    assert!(!is_within_active_hours_hm(12, 0, "22:00", "06:00"));

    // Deterministic and randomized jitter within [13000, 15000]
    assert_eq!(pick_random_interval_ms_with(13, 15, 0.0), 13_000);
    assert_eq!(pick_random_interval_ms_with(13, 15, 0.999_999), 15_000);
    for _ in 0..50 {
        let ms = pick_random_interval_ms(13, 15);
        assert!(
            (13_000..=15_000).contains(&ms),
            "expected 13000..=15000, got {ms}"
        );
    }
}

#[test]
fn core_13_store_crud_pages_subscribers_posts_and_logs_caps() {
    let (_dir, store) = make_store();

    // Pages add / duplicate reject / remove
    let added = store
        .add_page(AddPageRequest {
            url: "vtv24".to_string(),
            name: Some("VTV24".to_string()),
            mode: Some("browser".to_string()),
            rss_url: None,
            enabled: Some(true),
        })
        .expect("add vtv24");
    assert_eq!(added.slug, "vtv24");
    assert!(store
        .add_page(AddPageRequest {
            url: "https://www.facebook.com/vtv24".to_string(),
            ..Default::default()
        })
        .is_err());
    let removed = store.remove_page("vtv24").expect("remove by slug");
    assert_eq!(removed.id, added.id);

    // Subscribers upsert / remove
    let up = store
        .upsert_subscriber(UpsertSubscriberInput {
            chat_id: "777".to_string(),
            title: Some("Phone".to_string()),
            username: Some("phone_user".to_string()),
            chat_type: Some("private".to_string()),
            enabled: Some(true),
            authorized: Some(true),
            pin_version: None,
            pin_digest: None,
        })
        .expect("upsert sub");
    assert!(up.is_new);
    assert_eq!(store.get_subscribers().len(), 1);
    store.remove_subscriber("777").expect("remove sub");
    assert!(store.get_subscribers().is_empty());

    // Posts cap (100) and logs cap (120)
    for i in 0..105 {
        store
            .add_post_record(NewPostRecord {
                page_id: "page_quocanhld".to_string(),
                page_name: "Quốc Anh".to_string(),
                post_id: format!("p_{i}"),
                url: format!("https://www.facebook.com/quocanhld/posts/{i}"),
                text: format!("Post {i}"),
                image_url: None,
                timestamp_text: "1 phút".to_string(),
                notified: true,
                notify_error: None,
                detected_at: None,
            })
            .expect("add post");
    }
    let posts = store.get_posts(200);
    assert_eq!(posts.len(), 100);
    assert_eq!(posts[0].post_id, "p_104");

    for i in 0..130 {
        store
            .add_log(LogLevel::Info, format!("Log #{i}"))
            .expect("add log");
    }
    let logs = store.get_logs(200);
    assert_eq!(logs.len(), 120);
    assert_eq!(logs[0].message, "Log #129");
}
