use std::collections::HashMap;
use std::fmt;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, RwLock, Weak};
use std::time::Duration;

use async_trait::async_trait;
use chrono::{DateTime, Local, Utc};
use futures_util::future::BoxFuture;
use regex::Regex;
use reqwest::multipart::{Form, Part};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use tokio::sync::watch;

use crate::error::{AppError, AppResult};
use crate::models::{
    AddPageRequest, CheckAllSummary, DetectedChat, InternalPagePatch, LogLevel, MonitorStatus,
    PageConfig, ScrapedPost, SubscriberPatch, TelegramBotInfo, UpsertSubscriberInput,
};
use crate::services::store::Store;
use crate::utils::network_safety::{
    assert_public_http_url, safe_fetch_bytes, safe_fetch_bytes_with_client, sanitize_http_url,
    validate_public_http_url_sync, DnsResolver, RawHttpClient, SafeFetchOptions,
};

pub const MAX_PHOTO_BYTES: usize = 10 * 1024 * 1024; // 10MB
pub const PHOTO_FETCH_TIMEOUT_MS: u64 = 15_000; // 15s
pub const DEFAULT_MAX_PIN_ATTEMPTS: u32 = 5;
pub const DEFAULT_PIN_LOCKOUT_MS: i64 = 15 * 60 * 1000; // 15 minutes

const DEFAULT_API_TIMEOUT_MS: u64 = 20_000;
const DEFAULT_MULTIPART_TIMEOUT_MS: u64 = 25_000;
const POLL_GET_UPDATES_TIMEOUT_MS: u64 = 28_000;
const POLL_GET_UPDATES_LONG_POLL_SECS: u64 = 20;
const POLL_INITIAL_DELAY_MS: u64 = 300;
const POLL_SUCCESS_DELAY_MS: u64 = 500;
const DEFAULT_MAX_RETRIES: u32 = 3;

const BROWSER_USER_AGENT: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/134.0.0.0 Safari/537.36";

fn bot_token_redact_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)/bot\d+:[A-Za-z0-9_-]+").expect("valid static bot token redaction regex")
    })
}

fn unlock_command_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?is)^/unlock(?:@\S+)?\s+(.+)$").expect("valid static /unlock command regex")
    })
}

/// Escapes HTML special characters for Telegram HTML parse mode (`&`, `<`, `>`, `"`, `'`)
/// (FB-H1, FB-M5 #4).
pub fn escape_html(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for ch in text.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}

/// Redacts Telegram Bot API tokens (`/bot<id>:<secret>`) from URLs and error messages (FB-M1).
pub fn redact_bot_token(text: &str) -> String {
    if text.is_empty() {
        return String::new();
    }
    bot_token_redact_regex()
        .replace_all(text, "/bot<REDACTED>")
        .into_owned()
}

/// Constant-time string comparison via SHA-256 digests + `subtle::ConstantTimeEq`,
/// preventing both timing leaks and length-based short-circuiting (FB-C1, FB-C2).
pub fn timing_safe_string_equal(a: &str, b: &str) -> bool {
    let hash_a = Sha256::digest(a.as_bytes());
    let hash_b = Sha256::digest(b.as_bytes());
    let hashes_eq = hash_a.as_slice().ct_eq(hash_b.as_slice());
    let lens_eq = (a.len() as u64).ct_eq(&(b.len() as u64));
    bool::from(hashes_eq & lens_eq)
}

/// Constant-time PIN verification helper backed by [`timing_safe_string_equal`] (FB-C2).
pub fn verify_pin_constant_time(candidate: &str, expected_pin: &str) -> bool {
    timing_safe_string_equal(candidate, expected_pin)
}

/// Formats a scraped Facebook post into safe Telegram HTML without ever slicing inside
/// HTML tags or multi-byte UTF-8 sequences, and sanitizes all URLs via `sanitize_http_url` (FB-H1).
pub fn format_post_message(
    page: &PageConfig,
    post: &ScrapedPost,
    max_total_length: usize,
) -> String {
    let display_name = if page.name.trim().is_empty() {
        page.slug.as_str()
    } else {
        page.name.as_str()
    };
    let page_name = escape_html(display_name);

    let safe_url = {
        let post_url = sanitize_http_url(&post.url);
        if !post_url.is_empty() {
            post_url
        } else {
            let page_url = sanitize_http_url(&page.url);
            if !page_url.is_empty() {
                page_url
            } else {
                "https://www.facebook.com".to_string()
            }
        }
    };
    let post_link = escape_html(&safe_url);

    let time_line = if post.timestamp_text.trim().is_empty() {
        String::new()
    } else {
        format!("\n🕒 <i>{}</i>", escape_html(&post.timestamp_text))
    };

    let header = format!("📢 <b>Bài đăng mới từ {page_name}</b>{time_line}\n\n");
    let footer = format!("\n\n🔗 <a href=\"{post_link}\">Xem bài viết trên Facebook</a>");

    let raw_text = post.text.trim();
    let header_len = header.encode_utf16().count();
    let footer_len = footer.encode_utf16().count();
    let budget = max_total_length
        .saturating_sub(header_len)
        .saturating_sub(footer_len)
        .saturating_sub(10)
        .max(80);

    let mut escaped = escape_html(raw_text);
    if escaped.encode_utf16().count() > budget {
        let raw_chars: Vec<char> = raw_text.chars().collect();
        let mut cut_len = raw_chars.len().min(budget);
        let target = budget.saturating_sub(3);
        while cut_len > 40 {
            let prefix: String = raw_chars[..cut_len].iter().collect();
            if escape_html(&prefix).encode_utf16().count() <= target {
                break;
            }
            let next_len = ((cut_len as f64) * 0.85).floor() as usize;
            if next_len >= cut_len {
                cut_len = cut_len.saturating_sub(1);
            } else {
                cut_len = next_len;
            }
        }
        let prefix: String = raw_chars[..cut_len].iter().collect();
        escaped = format!("{}...", escape_html(&prefix));
    }

    format!("{header}{escaped}{footer}")
}

fn format_local_now() -> String {
    Local::now().format("%H:%M:%S %d/%m/%Y").to_string()
}

fn format_iso_to_local(iso: &str) -> String {
    if let Ok(dt) = DateTime::parse_from_rfc3339(iso) {
        dt.with_timezone(&Local)
            .format("%H:%M:%S %d/%m/%Y")
            .to_string()
    } else {
        iso.to_string()
    }
}

fn redact_app_error(err: AppError) -> AppError {
    match err {
        AppError::BadRequest(msg) => AppError::BadRequest(redact_bot_token(&msg)),
        AppError::Unauthorized(msg) => AppError::Unauthorized(redact_bot_token(&msg)),
        AppError::Forbidden(msg) => AppError::Forbidden(redact_bot_token(&msg)),
        AppError::NotFound(msg) => AppError::NotFound(redact_bot_token(&msg)),
        AppError::Conflict(msg) => AppError::Conflict(redact_bot_token(&msg)),
        AppError::Scraper {
            message,
            auth_required,
        } => AppError::Scraper {
            message: redact_bot_token(&message),
            auth_required,
        },
        AppError::TelegramApi {
            message,
            error_code,
            retry_after,
            is_timeout,
        } => AppError::TelegramApi {
            message: redact_bot_token(&message),
            error_code,
            retry_after,
            is_timeout,
        },
        AppError::HttpUpstream { status, message } => AppError::HttpUpstream {
            status,
            message: redact_bot_token(&message),
        },
        AppError::Io(e) => AppError::Io(e),
        AppError::Internal(msg) => AppError::Internal(redact_bot_token(&msg)),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TelegramChat {
    pub id: i64,
    pub chat_type: String,
    pub title: Option<String>,
    pub first_name: Option<String>,
    pub last_name: Option<String>,
    pub username: Option<String>,
}

impl TelegramChat {
    fn from_json(value: &Value) -> Option<Self> {
        let obj = value.as_object()?;
        let id = obj
            .get("id")
            .and_then(|v| {
                v.as_i64()
                    .or_else(|| v.as_str().and_then(|s| s.trim().parse::<i64>().ok()))
            })?;
        let chat_type = obj
            .get("type")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .unwrap_or("private")
            .to_string();
        let title = obj
            .get("title")
            .and_then(Value::as_str)
            .map(ToString::to_string);
        let first_name = obj
            .get("first_name")
            .and_then(Value::as_str)
            .map(ToString::to_string);
        let last_name = obj
            .get("last_name")
            .and_then(Value::as_str)
            .map(ToString::to_string);
        let username = obj
            .get("username")
            .and_then(Value::as_str)
            .map(ToString::to_string);

        Some(Self {
            id,
            chat_type,
            title,
            first_name,
            last_name,
            username,
        })
    }

    fn display_title(&self) -> String {
        if let Some(ref title) = self.title {
            if !title.is_empty() {
                return title.clone();
            }
        }
        let mut name_parts = Vec::with_capacity(2);
        if let Some(ref first) = self.first_name {
            if !first.is_empty() {
                name_parts.push(first.as_str());
            }
        }
        if let Some(ref last) = self.last_name {
            if !last.is_empty() {
                name_parts.push(last.as_str());
            }
        }
        if !name_parts.is_empty() {
            return name_parts.join(" ");
        }
        if let Some(ref username) = self.username {
            if !username.is_empty() {
                return format!("@{username}");
            }
        }
        self.id.to_string()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthDecision {
    pub allowed: bool,
    pub is_admin: bool,
    pub locked: bool,
    pub just_unlocked: bool,
    pub is_new_subscriber: bool,
    pub reason: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NotifyDeliverySummary {
    pub delivered: usize,
    pub total: usize,
}

/// Callback trait allowing `TelegramService` to invoke `MonitorService` without circular ownership.
#[async_trait]
pub trait MonitorControl: Send + Sync {
    fn get_status(&self) -> MonitorStatus;
    fn is_checking(&self) -> bool;
    async fn check_all_enabled_pages(&self, silent_no_change: bool) -> CheckAllSummary;
}

/// Injectable Telegram Bot HTTP transport (enables deterministic offline tests for 429 retry,
/// timeout vs external abort, and command handling).
#[async_trait]
pub trait TelegramTransport: Send + Sync {
    async fn post_json(
        &self,
        url: &str,
        payload: &Value,
        timeout_ms: u64,
    ) -> AppResult<(u16, Value)>;

    async fn post_multipart_photo(
        &self,
        url: &str,
        chat_id: &str,
        caption: &str,
        photo_bytes: Vec<u8>,
        content_type: &str,
        timeout_ms: u64,
    ) -> AppResult<(u16, Value)>;
}

/// Production [`TelegramTransport`] backed by `reqwest` (`native-tls` / Windows Schannel).
#[derive(Debug, Clone)]
pub struct ReqwestTelegramTransport {
    client: reqwest::Client,
}

impl Default for ReqwestTelegramTransport {
    fn default() -> Self {
        Self::new()
    }
}

impl ReqwestTelegramTransport {
    pub fn new() -> Self {
        let client = reqwest::Client::builder()
            .build()
            .unwrap_or_else(|_| reqwest::Client::new());
        Self { client }
    }

    async fn parse_response(res: reqwest::Response) -> AppResult<(u16, Value)> {
        let status = res.status().as_u16();
        let bytes = res.bytes().await.map_err(|err| AppError::TelegramApi {
            message: redact_bot_token(&err.to_string()),
            error_code: Some(status),
            retry_after: None,
            is_timeout: err.is_timeout(),
        })?;
        let parsed = serde_json::from_slice::<Value>(&bytes).unwrap_or_else(|_| {
            json!({
                "ok": false,
                "error_code": status,
                "description": format!("Telegram API lỗi ({status})")
            })
        });
        Ok((status, parsed))
    }
}

#[async_trait]
impl TelegramTransport for ReqwestTelegramTransport {
    async fn post_json(
        &self,
        url: &str,
        payload: &Value,
        timeout_ms: u64,
    ) -> AppResult<(u16, Value)> {
        let res = self
            .client
            .post(url)
            .timeout(Duration::from_millis(timeout_ms.max(1)))
            .json(payload)
            .send()
            .await
            .map_err(|err| AppError::TelegramApi {
                message: redact_bot_token(&err.to_string()),
                error_code: None,
                retry_after: None,
                is_timeout: err.is_timeout(),
            })?;
        Self::parse_response(res).await
    }

    async fn post_multipart_photo(
        &self,
        url: &str,
        chat_id: &str,
        caption: &str,
        photo_bytes: Vec<u8>,
        content_type: &str,
        timeout_ms: u64,
    ) -> AppResult<(u16, Value)> {
        let safe_ct = sanitize_mime_type(content_type);
        let photo_part = Part::bytes(photo_bytes)
            .file_name("post.jpg")
            .mime_str(safe_ct)
            .map_err(|err| {
                AppError::BadRequest(format!("Content-Type hình ảnh không hợp lệ: {err}"))
            })?;

        let form = Form::new()
            .text("chat_id", chat_id.to_string())
            .text("caption", caption.to_string())
            .text("parse_mode", "HTML")
            .part("photo", photo_part);

        let res = self
            .client
            .post(url)
            .timeout(Duration::from_millis(timeout_ms.max(1)))
            .multipart(form)
            .send()
            .await
            .map_err(|err| AppError::TelegramApi {
                message: redact_bot_token(&err.to_string()),
                error_code: None,
                retry_after: None,
                is_timeout: err.is_timeout(),
            })?;
        Self::parse_response(res).await
    }
}

pub struct TelegramOptions {
    pub max_pin_attempts: u32,
    pub pin_lockout_ms: i64,
    pub now_fn: Arc<dyn Fn() -> i64 + Send + Sync>,
    pub sleep_fn: Arc<dyn Fn(u64) -> BoxFuture<'static, ()> + Send + Sync>,
    pub transport: Option<Arc<dyn TelegramTransport>>,
    pub photo_http_client: Option<Arc<dyn RawHttpClient>>,
    pub dns_resolver: Option<Arc<dyn DnsResolver>>,
}

impl fmt::Debug for TelegramOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TelegramOptions")
            .field("max_pin_attempts", &self.max_pin_attempts)
            .field("pin_lockout_ms", &self.pin_lockout_ms)
            .field("has_transport", &self.transport.is_some())
            .field("has_photo_http_client", &self.photo_http_client.is_some())
            .field("has_dns_resolver", &self.dns_resolver.is_some())
            .finish()
    }
}

impl Default for TelegramOptions {
    fn default() -> Self {
        Self {
            max_pin_attempts: DEFAULT_MAX_PIN_ATTEMPTS,
            pin_lockout_ms: DEFAULT_PIN_LOCKOUT_MS,
            now_fn: Arc::new(|| Utc::now().timestamp_millis()),
            sleep_fn: Arc::new(|ms| Box::pin(tokio::time::sleep(Duration::from_millis(ms)))),
            transport: None,
            photo_http_client: None,
            dns_resolver: None,
        }
    }
}

const MAX_PIN_ATTEMPT_ENTRIES: usize = 1000;

#[derive(Debug, Clone, Copy, Default)]
struct PinAttemptState {
    failures: u32,
    locked_until: i64,
    last_attempt_at: i64,
}

type PinLockoutMap = HashMap<String, PinAttemptState>;

struct MultipartPhotoParams<'a> {
    chat_id: &'a str,
    caption_html: &'a str,
    photo_bytes: &'a [u8],
    content_type: &'a str,
    token_override: Option<&'a str>,
    timeout_ms: u64,
    max_retries: u32,
}

struct MenuPayload {
    text: String,
    reply_markup: Value,
}

struct PollingResumeGuard {
    should_resume: bool,
    service: Weak<TelegramService>,
}

impl Drop for PollingResumeGuard {
    fn drop(&mut self) {
        if self.should_resume {
            if let Some(svc) = self.service.upgrade() {
                svc.start_polling();
            }
        }
    }
}

pub struct TelegramService {
    self_weak: Weak<TelegramService>,
    store: Arc<Store>,
    monitor: RwLock<Option<Arc<dyn MonitorControl>>>,

    polling: AtomicBool,
    poll_gen: AtomicU64,
    poll_error_count: AtomicU32,
    offset: AtomicI64,
    commands_registered: AtomicBool,
    poll_state_lock: Mutex<()>,
    poll_cancel_tx: watch::Sender<u64>,

    pin_attempts: Mutex<PinLockoutMap>,
    max_pin_attempts: u32,
    pin_lockout_ms: i64,
    now_fn: Arc<dyn Fn() -> i64 + Send + Sync>,
    sleep_fn: Arc<dyn Fn(u64) -> BoxFuture<'static, ()> + Send + Sync>,
    transport: Arc<dyn TelegramTransport>,
    photo_http_client: Option<Arc<dyn RawHttpClient>>,
    dns_resolver: Option<Arc<dyn DnsResolver>>,
}

impl fmt::Debug for TelegramService {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TelegramService")
            .field("polling", &self.polling.load(Ordering::SeqCst))
            .field("poll_gen", &self.poll_gen.load(Ordering::SeqCst))
            .field("offset", &self.offset.load(Ordering::SeqCst))
            .finish()
    }
}

async fn wait_cancelled(cancel_rx: &mut watch::Receiver<u64>, expected_gen: u64) {
    loop {
        if *cancel_rx.borrow_and_update() != expected_gen {
            return;
        }
        if cancel_rx.changed().await.is_err() {
            return;
        }
    }
}

fn sanitize_mime_type(raw: &str) -> &str {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return "image/jpeg";
    }
    let main = trimmed.split(';').next().unwrap_or("").trim();
    if main.contains('/')
        && !main.bytes().any(|b| b <= 0x20 || b == 0x7F)
        && Part::bytes(Vec::new()).mime_str(main).is_ok()
    {
        main
    } else {
        "image/jpeg"
    }
}

impl TelegramService {
    pub fn new(store: Arc<Store>) -> Arc<Self> {
        Self::with_options(store, TelegramOptions::default())
    }

    pub fn with_options(store: Arc<Store>, options: TelegramOptions) -> Arc<Self> {
        let max_pin_attempts = if options.max_pin_attempts == 0 {
            DEFAULT_MAX_PIN_ATTEMPTS
        } else {
            options.max_pin_attempts
        };
        let pin_lockout_ms = if options.pin_lockout_ms <= 0 {
            DEFAULT_PIN_LOCKOUT_MS
        } else {
            options.pin_lockout_ms
        };
        let transport = options
            .transport
            .unwrap_or_else(|| Arc::new(ReqwestTelegramTransport::new()));
        let (poll_cancel_tx, _) = watch::channel(0u64);

        Arc::new_cyclic(|weak_self| Self {
            self_weak: weak_self.clone(),
            store,
            monitor: RwLock::new(None),
            polling: AtomicBool::new(false),
            poll_gen: AtomicU64::new(0),
            poll_error_count: AtomicU32::new(0),
            offset: AtomicI64::new(0),
            commands_registered: AtomicBool::new(false),
            poll_state_lock: Mutex::new(()),
            poll_cancel_tx,
            pin_attempts: Mutex::new(HashMap::new()),
            max_pin_attempts,
            pin_lockout_ms,
            now_fn: options.now_fn,
            sleep_fn: options.sleep_fn,
            transport,
            photo_http_client: options.photo_http_client,
            dns_resolver: options.dns_resolver,
        })
    }

    pub fn attach_monitor(&self, monitor: Arc<dyn MonitorControl>) {
        let mut guard = self
            .monitor
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        *guard = Some(monitor);
    }

    fn get_monitor(&self) -> Option<Arc<dyn MonitorControl>> {
        let guard = self
            .monitor
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.clone()
    }

    fn resolve_token(&self, token_override: Option<&str>) -> AppResult<String> {
        if let Some(ov) = token_override {
            let trimmed = ov.trim();
            if !trimmed.is_empty() {
                return Ok(trimmed.to_string());
            }
        }
        let settings = self.store.get_settings();
        let token = settings.telegram_bot_token.trim();
        if token.is_empty() {
            return Err(AppError::BadRequest(
                "Chưa cấu hình Telegram Bot Token".to_string(),
            ));
        }
        Ok(token.to_string())
    }

    fn resolve_chat_id(&self, chat_id_override: Option<&str>) -> AppResult<String> {
        if let Some(cid) = chat_id_override {
            let trimmed = cid.trim();
            if !trimmed.is_empty() {
                return Ok(trimmed.to_string());
            }
        }
        let settings = self.store.get_settings();
        let cid = settings.telegram_chat_id.trim();
        if cid.is_empty() {
            return Err(AppError::BadRequest(
                "Chưa cấu hình Telegram Chat ID".to_string(),
            ));
        }
        Ok(cid.to_string())
    }

    fn is_poll_gen_active(&self, gen: u64) -> bool {
        self.polling.load(Ordering::SeqCst) && self.poll_gen.load(Ordering::SeqCst) == gen
    }

    pub fn format_post_html(
        &self,
        page: &PageConfig,
        post: &ScrapedPost,
        max_total_length: usize,
    ) -> String {
        format_post_message(page, post, max_total_length)
    }

    /// Calls a Telegram Bot API JSON method with timeout enforcement, token redaction,
    /// and HTTP 429 `retry_after` retry support (FB-M1, FB-REG3).
    pub async fn call_api(
        &self,
        method: &str,
        payload: Value,
        token_override: Option<&str>,
        timeout_ms: u64,
        max_retries: u32,
    ) -> AppResult<Value> {
        self.call_api_inner(method, payload, token_override, timeout_ms, max_retries, None)
            .await
    }

    async fn call_api_inner(
        &self,
        method: &str,
        payload: Value,
        token_override: Option<&str>,
        timeout_ms: u64,
        max_retries: u32,
        mut cancel: Option<(u64, &mut watch::Receiver<u64>)>,
    ) -> AppResult<Value> {
        let token = self.resolve_token(token_override)?;
        let url = format!("https://api.telegram.org/bot{token}/{method}");
        let attempts = max_retries.max(1);
        let eff_timeout = timeout_ms.max(1);

        for attempt in 1..=attempts {
            if let Some((gen, _)) = cancel.as_ref() {
                if !self.is_poll_gen_active(*gen) {
                    return Err(AppError::TelegramApi {
                        message: "Polling đã dừng".to_string(),
                        error_code: None,
                        retry_after: None,
                        is_timeout: false,
                    });
                }
            }

            let req_fut = tokio::time::timeout(
                Duration::from_millis(eff_timeout),
                self.transport.post_json(&url, &payload, eff_timeout),
            );

            let transport_res = if let Some((gen, cancel_rx)) = cancel.as_mut() {
                tokio::select! {
                    biased;
                    _ = wait_cancelled(cancel_rx, *gen) => {
                        return Err(AppError::TelegramApi {
                            message: "Polling đã dừng".to_string(),
                            error_code: None,
                            retry_after: None,
                            is_timeout: false,
                        });
                    }
                    res = req_fut => res,
                }
            } else {
                req_fut.await
            };

            let (status, json) = match transport_res {
                Ok(Ok(pair)) => pair,
                Ok(Err(err)) => return Err(redact_app_error(err)),
                Err(_) => {
                    return Err(AppError::TelegramApi {
                        message: "Timeout chờ phản hồi Telegram API".to_string(),
                        error_code: None,
                        retry_after: None,
                        is_timeout: true,
                    });
                }
            };

            if json.get("ok").and_then(Value::as_bool) == Some(true) {
                return Ok(json.get("result").cloned().unwrap_or(Value::Null));
            }

            let code = json
                .get("error_code")
                .and_then(Value::as_u64)
                .and_then(|v| u16::try_from(v).ok())
                .unwrap_or(status);
            let retry_after_raw = json
                .get("parameters")
                .and_then(|p| p.get("retry_after"))
                .and_then(|v| {
                    v.as_f64()
                        .or_else(|| v.as_str().and_then(|s| s.trim().parse::<f64>().ok()))
                })
                .filter(|v| v.is_finite() && *v > 0.0);

            if code == 429 && attempt < attempts {
                let wait_sec = match retry_after_raw {
                    Some(ra) => ra.min(60.0),
                    None => (f64::from(attempt) * 2.0).min(30.0),
                };
                let wait_ms = ((wait_sec + 0.5) * 1000.0).round() as u64;
                if let Some((gen, cancel_rx)) = cancel.as_mut() {
                    tokio::select! {
                        biased;
                        _ = wait_cancelled(cancel_rx, *gen) => {
                            return Err(AppError::TelegramApi {
                                message: "Polling đã dừng".to_string(),
                                error_code: None,
                                retry_after: None,
                                is_timeout: false,
                            });
                        }
                        _ = (self.sleep_fn)(wait_ms) => {}
                    }
                } else {
                    (self.sleep_fn)(wait_ms).await;
                }
                continue;
            }

            let desc = json
                .get("description")
                .and_then(Value::as_str)
                .map(ToString::to_string)
                .unwrap_or_else(|| format!("Telegram API lỗi ({status})"));

            return Err(AppError::TelegramApi {
                message: redact_bot_token(&desc),
                error_code: Some(code),
                retry_after: retry_after_raw.map(|v| v.ceil() as u64),
                is_timeout: false,
            });
        }

        Err(AppError::TelegramApi {
            message: "Telegram API vượt quá số lần thử lại".to_string(),
            error_code: None,
            retry_after: None,
            is_timeout: false,
        })
    }

    async fn call_api_multipart_photo(&self, params: MultipartPhotoParams<'_>) -> AppResult<Value> {
        let token = self.resolve_token(params.token_override)?;
        let url = format!("https://api.telegram.org/bot{token}/sendPhoto");
        let attempts = params.max_retries.max(1);
        let eff_timeout = params.timeout_ms.max(1);
        let safe_ct = sanitize_mime_type(params.content_type);

        for attempt in 1..=attempts {
            let transport_res = tokio::time::timeout(
                Duration::from_millis(eff_timeout),
                self.transport.post_multipart_photo(
                    &url,
                    params.chat_id,
                    params.caption_html,
                    params.photo_bytes.to_vec(),
                    safe_ct,
                    eff_timeout,
                ),
            )
            .await;

            let (status, json) = match transport_res {
                Ok(Ok(pair)) => pair,
                Ok(Err(err)) => return Err(redact_app_error(err)),
                Err(_) => {
                    return Err(AppError::TelegramApi {
                        message: "Timeout chờ phản hồi Telegram API".to_string(),
                        error_code: None,
                        retry_after: None,
                        is_timeout: true,
                    });
                }
            };

            if json.get("ok").and_then(Value::as_bool) == Some(true) {
                return Ok(json.get("result").cloned().unwrap_or(Value::Null));
            }

            let code = json
                .get("error_code")
                .and_then(Value::as_u64)
                .and_then(|v| u16::try_from(v).ok())
                .unwrap_or(status);
            let retry_after_raw = json
                .get("parameters")
                .and_then(|p| p.get("retry_after"))
                .and_then(|v| {
                    v.as_f64()
                        .or_else(|| v.as_str().and_then(|s| s.trim().parse::<f64>().ok()))
                })
                .filter(|v| v.is_finite() && *v > 0.0);

            if code == 429 && attempt < attempts {
                let wait_sec = match retry_after_raw {
                    Some(ra) => ra.min(60.0),
                    None => (f64::from(attempt) * 2.0).min(30.0),
                };
                let wait_ms = ((wait_sec + 0.5) * 1000.0).round() as u64;
                (self.sleep_fn)(wait_ms).await;
                continue;
            }

            let desc = json
                .get("description")
                .and_then(Value::as_str)
                .map(ToString::to_string)
                .unwrap_or_else(|| format!("Telegram API lỗi ({status})"));

            return Err(AppError::TelegramApi {
                message: redact_bot_token(&desc),
                error_code: Some(code),
                retry_after: retry_after_raw.map(|v| v.ceil() as u64),
                is_timeout: false,
            });
        }

        Err(AppError::TelegramApi {
            message: "Telegram API vượt quá số lần thử lại".to_string(),
            error_code: None,
            retry_after: None,
            is_timeout: false,
        })
    }

    pub async fn get_me(&self, token_override: Option<&str>) -> AppResult<TelegramBotInfo> {
        let val = self
            .call_api(
                "getMe",
                json!({}),
                token_override,
                DEFAULT_API_TIMEOUT_MS,
                DEFAULT_MAX_RETRIES,
            )
            .await?;
        serde_json::from_value::<TelegramBotInfo>(val).map_err(|err| {
            AppError::TelegramApi {
                message: format!("Phản hồi getMe không hợp lệ: {err}"),
                error_code: None,
                retry_after: None,
                is_timeout: false,
            }
        })
    }

    pub async fn register_bot_commands(&self) {
        let payload = json!({
            "commands": [
                { "command": "start", "description": "Mở menu chính & đăng ký nhận thông báo" },
                { "command": "list", "description": "Xem / quản lý danh sách trang Facebook" },
                { "command": "check", "description": "[Admin] Kiểm tra bài đăng mới ngay lập tức" },
                { "command": "latest", "description": "Xem bài mới nhất gần đây" },
                { "command": "add", "description": "[Admin] Thêm trang Facebook mới" },
                { "command": "notify", "description": "Bật/tắt nhận thông báo trên máy này" },
                { "command": "status", "description": "Xem trạng thái hệ thống" },
                { "command": "help", "description": "Hướng dẫn sử dụng" }
            ]
        });

        match self
            .call_api(
                "setMyCommands",
                payload,
                None,
                DEFAULT_API_TIMEOUT_MS,
                DEFAULT_MAX_RETRIES,
            )
            .await
        {
            Ok(_) => {
                self.commands_registered.store(true, Ordering::SeqCst);
            }
            Err(err) => {
                tracing::warn!(
                    "Không thể đăng ký menu lệnh Telegram: {}",
                    redact_bot_token(&err.to_string())
                );
            }
        }
    }

    pub async fn send_message(
        &self,
        chat_id: Option<&str>,
        html_text: &str,
        extra: Option<Value>,
        token_override: Option<&str>,
    ) -> AppResult<Value> {
        let target_chat_id = self.resolve_chat_id(chat_id)?;
        let mut payload = Map::new();
        payload.insert("chat_id".to_string(), json!(target_chat_id));
        payload.insert("text".to_string(), json!(html_text));
        payload.insert("parse_mode".to_string(), json!("HTML"));
        payload.insert("disable_web_page_preview".to_string(), json!(false));
        if let Some(Value::Object(extra_map)) = extra {
            for (k, v) in extra_map {
                payload.insert(k, v);
            }
        }

        self.call_api(
            "sendMessage",
            Value::Object(payload),
            token_override,
            DEFAULT_API_TIMEOUT_MS,
            DEFAULT_MAX_RETRIES,
        )
        .await
    }

    /// Sends a photo to Telegram with SSRF validation and an SSRF-safe 10MB/15s binary
    /// download + multipart upload fallback (FB-H1, FB-H4).
    pub async fn send_photo(
        &self,
        chat_id: Option<&str>,
        photo_url: &str,
        caption_html: &str,
        extra: Option<Value>,
        token_override: Option<&str>,
    ) -> AppResult<Value> {
        let target_chat_id = self.resolve_chat_id(chat_id)?;
        let _ = self.resolve_token(token_override)?;

        let safe_photo_url = sanitize_http_url(photo_url);
        if safe_photo_url.is_empty() {
            return Err(AppError::BadRequest(
                "URL hình ảnh không hợp lệ (chỉ hỗ trợ http/https)".to_string(),
            ));
        }

        // Synchronous SSRF check blocks private IP literals & internal hostnames immediately.
        let validated_url = validate_public_http_url_sync(&safe_photo_url)?;
        if let Some(ref resolver) = self.dns_resolver {
            assert_public_http_url(&validated_url, Some(resolver.as_ref())).await?;
        }

        let mut payload = Map::new();
        payload.insert("chat_id".to_string(), json!(target_chat_id));
        payload.insert("photo".to_string(), json!(validated_url));
        payload.insert("caption".to_string(), json!(caption_html));
        payload.insert("parse_mode".to_string(), json!("HTML"));
        if let Some(Value::Object(extra_map)) = extra {
            for (k, v) in extra_map {
                payload.insert(k, v);
            }
        }

        match self
            .call_api(
                "sendPhoto",
                Value::Object(payload),
                token_override,
                DEFAULT_API_TIMEOUT_MS,
                DEFAULT_MAX_RETRIES,
            )
            .await
        {
            Ok(val) => Ok(val),
            Err(_) => {
                // Fallback: download image via SSRF-safe fetcher (DNS pinning, 10MB cap, 15s timeout)
                // and upload as multipart/form-data.
                let fetch_opts = SafeFetchOptions {
                    timeout_ms: PHOTO_FETCH_TIMEOUT_MS,
                    max_bytes: MAX_PHOTO_BYTES,
                    max_redirects: 5,
                    headers: vec![("User-Agent".to_string(), BROWSER_USER_AGENT.to_string())],
                    resolver: self.dns_resolver.clone(),
                };
                let fetched = match self.photo_http_client {
                    Some(ref client) => {
                        safe_fetch_bytes_with_client(&validated_url, fetch_opts, client.as_ref())
                            .await?
                    }
                    None => safe_fetch_bytes(&validated_url, fetch_opts).await?,
                };
                let content_type = if fetched.content_type.trim().is_empty() {
                    "image/jpeg"
                } else {
                    fetched.content_type.trim()
                };
                self.call_api_multipart_photo(MultipartPhotoParams {
                    chat_id: &target_chat_id,
                    caption_html,
                    photo_bytes: &fetched.bytes,
                    content_type,
                    token_override,
                    timeout_ms: DEFAULT_MULTIPART_TIMEOUT_MS,
                    max_retries: DEFAULT_MAX_RETRIES,
                })
                .await
            }
        }
    }

    async fn send_post_to_single_chat(
        &self,
        chat_id: &str,
        page: &PageConfig,
        post: &ScrapedPost,
    ) -> AppResult<Value> {
        let settings = self.store.get_settings();
        if settings.send_photo {
            if let Some(ref image_url) = post.image_url {
                if !image_url.trim().is_empty() {
                    let caption = self.format_post_html(page, post, 1000);
                    match self
                        .send_photo(Some(chat_id), image_url, &caption, None, None)
                        .await
                    {
                        Ok(val) => return Ok(val),
                        Err(err) => {
                            tracing::warn!(
                                "Gửi ảnh tới {chat_id} thất bại, chuyển sang văn bản: {}",
                                redact_bot_token(&err.to_string())
                            );
                        }
                    }
                }
            }
        }

        let html = self.format_post_html(page, post, 3800);
        self.send_message(Some(chat_id), &html, None, None).await
    }

    /// Sends a new post notification to all active eligible recipients (or a single `target_chat_id`).
    /// Auto-disables subscribers that return 403 / blocked / chat not found.
    pub async fn send_post_notification(
        &self,
        page: &PageConfig,
        post: &ScrapedPost,
        target_chat_id: Option<&str>,
    ) -> AppResult<NotifyDeliverySummary> {
        let recipients: Vec<String> = match target_chat_id
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(cid) => vec![cid.to_string()],
            None => self.store.get_active_recipient_chat_ids(),
        };

        if recipients.is_empty() {
            return Err(AppError::BadRequest(
                "Chưa có tài khoản Telegram nào bật nhận thông báo".to_string(),
            ));
        }

        let mut delivered = 0usize;
        let mut last_error: Option<AppError> = None;

        for chat_id in &recipients {
            match self.send_post_to_single_chat(chat_id, page, post).await {
                Ok(_) => {
                    delivered += 1;
                }
                Err(err) => {
                    let is_blocked_403 = matches!(
                        &err,
                        AppError::TelegramApi {
                            error_code: Some(403),
                            ..
                        }
                    ) || {
                        let lower = err.to_string().to_ascii_lowercase();
                        lower.contains("blocked by the user") || lower.contains("chat not found")
                    };

                    if is_blocked_403 && self.store.get_subscriber(chat_id).is_some() {
                        let _ = self.store.update_subscriber(
                            chat_id,
                            SubscriberPatch {
                                enabled: Some(false),
                                ..Default::default()
                            },
                        );
                        let _ = self.store.add_log(
                            LogLevel::Warn,
                            format!(
                                "Tài khoản Telegram {chat_id} đã chặn bot — tự động tắt nhận thông báo."
                            ),
                        );
                    }
                    last_error = Some(err);
                }
            }
        }

        if delivered == 0 {
            if let Some(err) = last_error {
                return Err(err);
            }
        }

        Ok(NotifyDeliverySummary {
            delivered,
            total: recipients.len(),
        })
    }

    /// Broadcasts a post notification to all active eligible recipients.
    pub async fn broadcast_post_notification(
        &self,
        page: &PageConfig,
        post: &ScrapedPost,
    ) -> AppResult<NotifyDeliverySummary> {
        self.send_post_notification(page, post, None).await
    }

    pub async fn send_test_message(
        &self,
        token_override: Option<&str>,
        chat_id_override: Option<&str>,
    ) -> AppResult<TelegramBotInfo> {
        let bot = self.get_me(token_override).await?;
        let pages = self.store.get_pages();
        let enabled_count = pages.iter().filter(|p| p.enabled).count();
        let recipient_count = self.store.get_active_recipient_chat_ids().len().max(1);
        let now_str = format_local_now();

        let html = [
            "✅ <b>Kết nối Telegram Bot thành công!</b>".to_string(),
            format!("🤖 Bot: @{}", escape_html(&bot.username)),
            format!(
                "📄 Trang đang bật thông báo: <b>{enabled_count}/{}</b>",
                pages.len()
            ),
            format!("👥 Số tài khoản nhận tin: <b>{recipient_count}</b>"),
            format!("🕒 Thời gian: {}", escape_html(&now_str)),
        ]
        .join("\n");

        self.send_message(chat_id_override, &html, None, token_override)
            .await?;
        Ok(bot)
    }

    pub async fn detect_recent_chats(
        &self,
        token_override: Option<&str>,
    ) -> AppResult<Vec<DetectedChat>> {
        let was_polling = self.polling.load(Ordering::SeqCst);
        if was_polling {
            self.stop_polling();
        }
        let _resume_guard = PollingResumeGuard {
            should_resume: was_polling,
            service: self.self_weak.clone(),
        };

        let updates_val = self
            .call_api(
                "getUpdates",
                json!({ "limit": 20, "timeout": 0 }),
                token_override,
                12_000,
                DEFAULT_MAX_RETRIES,
            )
            .await?;

        let mut chats: Vec<DetectedChat> = Vec::new();
        let mut index_by_id: HashMap<String, usize> = HashMap::new();

        if let Some(updates) = updates_val.as_array() {
            for u in updates {
                let msg = u
                    .get("message")
                    .or_else(|| u.get("channel_post"))
                    .or_else(|| u.get("my_chat_member"));
                let chat_opt = msg
                    .and_then(|m| m.get("chat"))
                    .and_then(TelegramChat::from_json);
                if let Some(chat) = chat_opt {
                    let id_str = chat.id.to_string();
                    let detected = DetectedChat {
                        id: id_str.clone(),
                        chat_type: chat.chat_type.clone(),
                        title: chat.display_title(),
                        username: chat.username.unwrap_or_default(),
                    };
                    if let Some(&idx) = index_by_id.get(&id_str) {
                        chats[idx] = detected;
                    } else {
                        index_by_id.insert(id_str, chats.len());
                        chats.push(detected);
                    }
                }
            }
        }

        Ok(chats)
    }

    // ===== Polling lifecycle (FB-M1, FB-REG2) =====

    pub fn current_poll_gen(&self) -> u64 {
        self.poll_gen.load(Ordering::SeqCst)
    }

    pub fn start_polling(self: &Arc<Self>) {
        let settings = self.store.get_settings();
        if !settings.enable_bot_commands || settings.telegram_bot_token.trim().is_empty() {
            self.stop_polling();
            return;
        }

        let (gen, cancel_rx, should_register) = {
            let _guard = self
                .poll_state_lock
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if self.polling.load(Ordering::SeqCst) {
                return;
            }
            self.polling.store(true, Ordering::SeqCst);
            let gen = self.poll_gen.fetch_add(1, Ordering::SeqCst) + 1;
            self.poll_error_count.store(0, Ordering::SeqCst);
            self.poll_cancel_tx.send_replace(gen);
            let cancel_rx = self.poll_cancel_tx.subscribe();
            let should_register = !self.commands_registered.load(Ordering::SeqCst);
            (gen, cancel_rx, should_register)
        };

        let Ok(handle) = tokio::runtime::Handle::try_current() else {
            tracing::warn!("start_polling called outside an active Tokio runtime");
            self.stop_polling();
            return;
        };

        if should_register {
            let svc = Arc::clone(self);
            handle.spawn(async move {
                svc.register_bot_commands().await;
            });
        }

        let svc = Arc::clone(self);
        handle.spawn(async move {
            svc.polling_loop(gen, cancel_rx).await;
        });
    }

    pub fn stop_polling(&self) {
        let _guard = self
            .poll_state_lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        self.polling.store(false, Ordering::SeqCst);
        let next_gen = self.poll_gen.fetch_add(1, Ordering::SeqCst) + 1;
        self.poll_cancel_tx.send_replace(next_gen);
    }

    pub fn restart_polling(self: &Arc<Self>) {
        self.commands_registered.store(false, Ordering::SeqCst);
        self.stop_polling();
        self.start_polling();
    }

    async fn polling_loop(self: Arc<Self>, gen: u64, mut cancel_rx: watch::Receiver<u64>) {
        tokio::select! {
            biased;
            _ = wait_cancelled(&mut cancel_rx, gen) => return,
            _ = (self.sleep_fn)(POLL_INITIAL_DELAY_MS) => {}
        }

        loop {
            if !self.is_poll_gen_active(gen) {
                return;
            }

            let settings = self.store.get_settings();
            if !settings.enable_bot_commands || settings.telegram_bot_token.trim().is_empty() {
                self.stop_polling();
                return;
            }

            let offset = self.offset.load(Ordering::SeqCst);
            let result = self
                .call_api_inner(
                    "getUpdates",
                    json!({
                        "offset": offset,
                        "timeout": POLL_GET_UPDATES_LONG_POLL_SECS,
                        "allowed_updates": ["message", "callback_query"]
                    }),
                    None,
                    POLL_GET_UPDATES_TIMEOUT_MS,
                    DEFAULT_MAX_RETRIES,
                    Some((gen, &mut cancel_rx)),
                )
                .await;

            // External stopPolling()/restartPolling() aborts silently and NEVER reschedules (FB-M1, FB-REG2).
            if !self.is_poll_gen_active(gen) {
                return;
            }

            let next_delay_ms = match result {
                Ok(updates_val) => {
                    self.poll_error_count.store(0, Ordering::SeqCst);
                    if let Some(updates) = updates_val.as_array() {
                        for update in updates {
                            if !self.is_poll_gen_active(gen) {
                                return;
                            }
                            if let Some(uid) = update.get("update_id").and_then(Value::as_i64) {
                                self.offset.fetch_max(uid.saturating_add(1), Ordering::SeqCst);
                            }
                            if let Err(err) = self.handle_update(update).await {
                                tracing::error!(
                                    "Lỗi xử lý lệnh Telegram: {}",
                                    redact_bot_token(&err.to_string())
                                );
                            }
                        }
                    }
                    POLL_SUCCESS_DELAY_MS
                }
                Err(err) => {
                    // Re-check active generation in case stop_polling() raced with error return.
                    if !self.is_poll_gen_active(gen) {
                        return;
                    }

                    let err_count = self.poll_error_count.fetch_add(1, Ordering::SeqCst) + 1;
                    let is_timeout = err.is_timeout();
                    let is_conflict_409 = matches!(
                        &err,
                        AppError::TelegramApi {
                            error_code: Some(409),
                            ..
                        }
                    );

                    // Internal 28s getUpdates timeout MUST reschedule with backoff (FB-REG2).
                    let backoff_ms = if is_timeout {
                        let exp = err_count.saturating_sub(1).min(3);
                        (1500u64.saturating_mul(1u64 << exp)).min(15_000)
                    } else if is_conflict_409 {
                        let exp = err_count.saturating_sub(1).min(4);
                        (5000u64.saturating_mul(1u64 << exp)).min(60_000)
                    } else {
                        let exp = err_count.saturating_sub(1).min(4);
                        (3000u64.saturating_mul(1u64 << exp)).min(60_000)
                    };

                    let safe_err = if is_timeout {
                        "Timeout chờ getUpdates từ Telegram".to_string()
                    } else if is_conflict_409 {
                        redact_bot_token(&format!(
                            "409 Conflict (có tiến trình khác đang polling bot): {}",
                            err
                        ))
                    } else {
                        redact_bot_token(&err.to_string())
                    };
                    let backoff_sec = ((backoff_ms as f64) / 1000.0).round() as u64;

                    tracing::warn!(
                        "[Telegram Polling] Lỗi lần {err_count} (thử lại sau {backoff_sec}s): {safe_err}"
                    );
                    if err_count == 1 || err_count % 5 == 0 {
                        let _ = self.store.add_log(
                            LogLevel::Warn,
                            format!(
                                "[Telegram Polling] Lỗi nhận lệnh ({safe_err}) — tự thử lại sau {backoff_sec} giây."
                            ),
                        );
                    }
                    backoff_ms
                }
            };

            if !self.is_poll_gen_active(gen) {
                return;
            }

            tokio::select! {
                biased;
                _ = wait_cancelled(&mut cancel_rx, gen) => return,
                _ = (self.sleep_fn)(next_delay_ms) => {}
            }
        }
    }

    // ===== RBAC & PIN Auth (FB-C2) =====

    /// Enforces Admin vs Subscriber RBAC, fail-closed private mode (`allowPublicBotAccess=false`),
    /// PIN version/digest validation on rotation, constant-time PIN comparison, and per-chat
    /// brute-force lockout (5 failures -> 15 min) (FB-C2).
    pub fn ensure_authorized(&self, chat: &TelegramChat, raw_text: &str) -> AuthDecision {
        let settings = self.store.get_settings();
        let chat_id = chat.id.to_string();
        let main_chat_id = settings.telegram_chat_id.trim();
        let is_admin = !main_chat_id.is_empty() && chat_id == main_chat_id;
        let title = chat.display_title();
        let username = chat.username.clone().unwrap_or_default();
        let chat_type = if chat.chat_type.is_empty() {
            "private".to_string()
        } else {
            chat.chat_type.clone()
        };
        let existing = self.store.get_subscriber(&chat_id);

        // 1. Primary account (Admin) always has full permissions.
        if is_admin {
            let _ = self.store.upsert_subscriber(UpsertSubscriberInput {
                chat_id,
                title: Some(title),
                username: Some(username),
                chat_type: Some(chat_type),
                enabled: Some(existing.as_ref().map(|s| s.enabled).unwrap_or(true)),
                authorized: Some(true),
                pin_version: Some(self.store.get_pin_version()),
                pin_digest: Some(self.store.get_pin_digest()),
            });
            return AuthDecision {
                allowed: true,
                is_admin: true,
                locked: false,
                just_unlocked: false,
                is_new_subscriber: false,
                reason: None,
            };
        }

        // 2. Private mode check BEFORE `existing.authorized` (prevents auth bypass when disabling public access).
        if !settings.allow_public_bot_access {
            return AuthDecision {
                allowed: false,
                is_admin: false,
                locked: false,
                just_unlocked: false,
                is_new_subscriber: false,
                reason: Some(format!(
                    "⛔ Bot hiện đang bật chế độ riêng tư (chỉ tài khoản quản trị mới dùng được).\n🆔 Chat ID của bạn: <code>{}</code>",
                    escape_html(&chat_id)
                )),
            };
        }

        // 3. PIN + pinVersion/pinDigest verification BEFORE `existing.authorized`.
        let pin = settings.bot_access_pin.trim();
        let current_pin_version = self.store.get_pin_version();
        let current_pin_digest = self.store.get_pin_digest();

        if !pin.is_empty() {
            if let Some(ref sub) = existing {
                if sub.authorized
                    && sub.pin_version == current_pin_version
                    && sub.pin_digest == current_pin_digest
                {
                    let _ = self.store.upsert_subscriber(UpsertSubscriberInput {
                        chat_id,
                        title: Some(title),
                        username: Some(username),
                        chat_type: Some(chat_type),
                        enabled: None,
                        authorized: Some(true),
                        pin_version: Some(current_pin_version),
                        pin_digest: Some(current_pin_digest),
                    });
                    return AuthDecision {
                        allowed: true,
                        is_admin: false,
                        locked: false,
                        just_unlocked: false,
                        is_new_subscriber: false,
                        reason: None,
                    };
                }
            }

            let now = (self.now_fn)();
            let prior_attempt = {
                let map = self
                    .pin_attempts
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                map.get(&chat_id).copied()
            };

            if let Some(attempt) = prior_attempt {
                if attempt.locked_until > 0 && now < attempt.locked_until {
                    let remain_min = (((attempt.locked_until - now) as f64) / 60_000.0)
                        .ceil()
                        .max(1.0) as i64;
                    return AuthDecision {
                        allowed: false,
                        is_admin: false,
                        locked: true,
                        just_unlocked: false,
                        is_new_subscriber: false,
                        reason: Some(format!(
                            "⛔ Tài khoản tạm bị khóa do nhập sai mã PIN quá nhiều lần. Vui lòng thử lại sau {remain_min} phút."
                        )),
                    };
                }
            }

            let trimmed_raw = raw_text.trim();
            if let Some(caps) = unlock_command_regex().captures(trimmed_raw) {
                let candidate = caps.get(1).map(|m| m.as_str().trim()).unwrap_or("");
                if verify_pin_constant_time(candidate, pin) {
                    {
                        let mut map = self
                            .pin_attempts
                            .lock()
                            .unwrap_or_else(|poisoned| poisoned.into_inner());
                        map.remove(&chat_id);
                    }
                    let upsert_res = self.store.upsert_subscriber(UpsertSubscriberInput {
                        chat_id: chat_id.clone(),
                        title: Some(title.clone()),
                        username: Some(username),
                        chat_type: Some(chat_type),
                        enabled: Some(existing.as_ref().map(|s| s.enabled).unwrap_or(true)),
                        authorized: Some(true),
                        pin_version: Some(current_pin_version),
                        pin_digest: Some(current_pin_digest),
                    });
                    if upsert_res.as_ref().is_ok_and(|r| r.is_new) {
                        let _ = self.store.add_log(
                            LogLevel::Info,
                            format!(
                                "[Telegram] Tài khoản mới \"{title}\" ({chat_id}) đã mở khóa bot bằng PIN."
                            ),
                        );
                    }
                    return AuthDecision {
                        allowed: true,
                        is_admin: false,
                        locked: false,
                        just_unlocked: true,
                        is_new_subscriber: false,
                        reason: None,
                    };
                }

                let prev_failures = match prior_attempt {
                    Some(a) if a.locked_until == 0 || now >= a.locked_until => a.failures,
                    _ => 0,
                };
                let failures = prev_failures.saturating_add(1);
                let locked_until = if failures >= self.max_pin_attempts {
                    now.saturating_add(self.pin_lockout_ms)
                } else {
                    0
                };
                {
                    let mut map = self
                        .pin_attempts
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner());
                    if map.len() > MAX_PIN_ATTEMPT_ENTRIES {
                        let window_ms = self.pin_lockout_ms;
                        map.retain(|_, entry| {
                            if entry.locked_until > 0 {
                                now < entry.locked_until
                            } else {
                                entry.failures > 0
                                    && now.saturating_sub(entry.last_attempt_at) < window_ms
                            }
                        });
                    }
                    map.insert(
                        chat_id.clone(),
                        PinAttemptState {
                            failures,
                            locked_until,
                            last_attempt_at: now,
                        },
                    );
                }

                if locked_until > 0 {
                    let _ = self.store.add_log(
                        LogLevel::Warn,
                        format!(
                            "[Telegram] Tài khoản \"{title}\" ({chat_id}) bị khóa tạm thời do nhập sai mã PIN {failures} lần."
                        ),
                    );
                    return AuthDecision {
                        allowed: false,
                        is_admin: false,
                        locked: true,
                        just_unlocked: false,
                        is_new_subscriber: false,
                        reason: Some(format!(
                            "⛔ Nhập sai mã PIN quá {} lần. Tài khoản đã bị khóa tạm thời.",
                            self.max_pin_attempts
                        )),
                    };
                }

                return AuthDecision {
                    allowed: false,
                    is_admin: false,
                    locked: false,
                    just_unlocked: false,
                    is_new_subscriber: false,
                    reason: Some(format!(
                        "❌ Mã PIN không đúng ({failures}/{}). Hãy gửi: <code>/unlock MÃ_PIN</code>",
                        self.max_pin_attempts
                    )),
                };
            }

            return AuthDecision {
                allowed: false,
                is_admin: false,
                locked: false,
                just_unlocked: false,
                is_new_subscriber: false,
                reason: Some(
                    "🔐 Bot đang bảo vệ bằng mã PIN.\nHãy gửi lệnh: <code>/unlock MÃ_PIN</code> để mở khóa và sử dụng bot.".to_string(),
                ),
            };
        }

        // 4. Public mode without PIN (only active when Admin explicitly enables allowPublicBotAccess=true).
        if let Some(ref sub) = existing {
            if sub.authorized {
                let _ = self.store.upsert_subscriber(UpsertSubscriberInput {
                    chat_id,
                    title: Some(title),
                    username: Some(username),
                    chat_type: Some(chat_type),
                    enabled: None,
                    authorized: Some(true),
                    pin_version: Some(current_pin_version),
                    pin_digest: Some(String::new()),
                });
                return AuthDecision {
                    allowed: true,
                    is_admin: false,
                    locked: false,
                    just_unlocked: false,
                    is_new_subscriber: false,
                    reason: None,
                };
            }
        }

        let is_new = self
            .store
            .upsert_subscriber(UpsertSubscriberInput {
                chat_id: chat_id.clone(),
                title: Some(title.clone()),
                username: Some(username),
                chat_type: Some(chat_type),
                enabled: Some(true),
                authorized: Some(true),
                pin_version: Some(current_pin_version),
                pin_digest: Some(String::new()),
            })
            .map(|r| r.is_new)
            .unwrap_or(false);

        if is_new {
            let _ = self.store.add_log(
                LogLevel::Info,
                format!(
                    "[Telegram] Tài khoản mới \"{title}\" ({chat_id}) đã kết nối và bật nhận thông báo."
                ),
            );
        }

        AuthDecision {
            allowed: true,
            is_admin: false,
            locked: false,
            just_unlocked: false,
            is_new_subscriber: is_new,
            reason: None,
        }
    }

    // ===== UI Payloads & Commands =====

    fn build_main_menu_payload(&self, chat_id: &str, is_admin: bool) -> MenuPayload {
        let pages = self.store.get_pages();
        let enabled_pages = pages.iter().filter(|p| p.enabled).count();
        let receiving = self
            .store
            .get_subscriber(chat_id)
            .map(|s| s.enabled)
            .unwrap_or(true);

        let text = [
            "👋 <b>Facebook → Telegram Notifier</b>".to_string(),
            String::new(),
            format!("• Trang đang theo dõi: <b>{enabled_pages}/{}</b>", pages.len()),
            format!(
                "• Thông báo trên máy này: <b>{}</b>",
                if receiving {
                    "🔔 Đang BẬT"
                } else {
                    "🔕 Đang TẮT"
                }
            ),
            String::new(),
            "<i>Chọn nhanh thao tác bằng các nút bên dưới:</i>".to_string(),
        ]
        .join("\n");

        let mut rows: Vec<Value> = Vec::new();
        if is_admin {
            rows.push(json!([
                { "text": "📋 Chọn trang theo dõi", "callback_data": "menu:list" },
                { "text": "🔎 Quét ngay", "callback_data": "menu:check" }
            ]));
        } else {
            rows.push(json!([
                { "text": "📋 Danh sách trang theo dõi", "callback_data": "menu:list" }
            ]));
        }

        rows.push(json!([
            { "text": "📰 Xem bài mới nhất", "callback_data": "menu:latest" },
            { "text": "📊 Trạng thái", "callback_data": "menu:status" }
        ]));

        rows.push(json!([
            {
                "text": if receiving {
                    "🔕 Tắt thông báo trên máy này"
                } else {
                    "🔔 Bật thông báo trên máy này"
                },
                "callback_data": "menu:notify"
            }
        ]));

        if is_admin {
            rows.push(json!([
                { "text": "➕ Hướng dẫn thêm trang FB", "callback_data": "menu:addhelp" }
            ]));
        }

        MenuPayload {
            text,
            reply_markup: json!({ "inline_keyboard": rows }),
        }
    }

    fn build_pages_list_payload(&self, is_admin: bool) -> MenuPayload {
        let pages = self.store.get_pages();
        if pages.is_empty() {
            let text = if is_admin {
                "📭 Chưa có trang Facebook nào. Dùng <code>/add https://www.facebook.com/quocanhld90</code> để thêm."
            } else {
                "📭 Chưa có trang Facebook nào đang được theo dõi."
            };
            return MenuPayload {
                text: text.to_string(),
                reply_markup: json!({
                    "inline_keyboard": [[{ "text": "🏠 Menu chính", "callback_data": "menu:home" }]]
                }),
            };
        }

        let mut lines = vec![
            format!("📋 <b>Danh sách trang Facebook ({})</b>", pages.len()),
            if is_admin {
                "<i>Bấm vào nút bên dưới để bật/tắt thông báo từng trang:</i>".to_string()
            } else {
                "<i>Danh sách các trang hiện đang theo dõi:</i>".to_string()
            },
            String::new(),
        ];
        let mut inline_keyboard: Vec<Value> = Vec::new();

        for p in &pages {
            let icon = if p.enabled { "🔔" } else { "🔕" };
            lines.push(format!(
                "{icon} <b>{}</b> (<code>{}</code>)",
                escape_html(&p.name),
                escape_html(&p.slug)
            ));
            if is_admin {
                inline_keyboard.push(json!([
                    {
                        "text": format!(
                            "{} · {}",
                            if p.enabled { "✅ Đang bật" } else { "⬜ Đang tắt" },
                            p.name
                        ),
                        "callback_data": format!("toggle:{}", p.id)
                    }
                ]));
            }
        }

        if is_admin {
            inline_keyboard.push(json!([
                { "text": "🔎 Quét ngay", "callback_data": "menu:check" },
                { "text": "🏠 Menu chính", "callback_data": "menu:home" }
            ]));
        } else {
            inline_keyboard.push(json!([
                { "text": "🏠 Menu chính", "callback_data": "menu:home" }
            ]));
        }

        MenuPayload {
            text: lines.join("\n"),
            reply_markup: json!({ "inline_keyboard": inline_keyboard }),
        }
    }

    async fn send_pages_list(&self, chat_id: &str, is_admin: bool) -> AppResult<()> {
        let payload = self.build_pages_list_payload(is_admin);
        self.send_message(
            Some(chat_id),
            &payload.text,
            Some(json!({ "reply_markup": payload.reply_markup })),
            None,
        )
        .await?;
        Ok(())
    }

    async fn run_check_from_telegram(&self, chat_id: &str) -> AppResult<()> {
        let Some(monitor) = self.get_monitor() else {
            self.send_message(Some(chat_id), "⚠️ Bộ kiểm tra chưa sẵn sàng.", None, None)
                .await?;
            return Ok(());
        };

        self.send_message(
            Some(chat_id),
            "🔎 Đang kiểm tra bài đăng mới cho các trang đã chọn...",
            None,
            None,
        )
        .await?;

        let summary = monitor.check_all_enabled_pages(false).await;
        if summary.skipped == Some(true) {
            let reason = summary
                .reason
                .as_deref()
                .unwrap_or("Hệ thống đang bận.");
            self.send_message(
                Some(chat_id),
                &format!("⏳ {}", escape_html(reason)),
                None,
                None,
            )
            .await?;
            return Ok(());
        }

        self.send_message(
            Some(chat_id),
            &format!(
                "✅ Kiểm tra xong!\n• Số trang đã quét: <b>{}</b>\n• Bài mới phát hiện: <b>{}</b>\n• Lỗi: <b>{}</b>",
                summary.checked, summary.notified, summary.errors
            ),
            Some(json!({
                "reply_markup": {
                    "inline_keyboard": [[{ "text": "🏠 Menu chính", "callback_data": "menu:home" }]]
                }
            })),
            None,
        )
        .await?;
        Ok(())
    }

    async fn send_latest_posts(&self, chat_id: &str, is_admin: bool) -> AppResult<()> {
        let pages: Vec<PageConfig> = self
            .store
            .get_pages()
            .into_iter()
            .filter(|p| p.enabled)
            .collect();

        if pages.is_empty() {
            self.send_message(
                Some(chat_id),
                "📭 Chưa có trang nào đang bật theo dõi.",
                None,
                None,
            )
            .await?;
            return Ok(());
        }

        let mut lines = vec![
            "📰 <b>Bài mới nhất của các trang đang theo dõi</b>".to_string(),
            String::new(),
        ];

        for p in &pages {
            let link = p
                .last_post_url
                .as_deref()
                .map(sanitize_http_url)
                .filter(|u| !u.is_empty())
                .or_else(|| {
                    let u = sanitize_http_url(&p.url);
                    (!u.is_empty()).then_some(u)
                })
                .unwrap_or_else(|| "https://www.facebook.com".to_string());

            let checked = p
                .last_checked_at
                .as_deref()
                .map(format_iso_to_local)
                .unwrap_or_else(|| "Chưa quét".to_string());

            lines.push(format!(
                "• <b>{}</b>\n  🕒 Quét lúc: <i>{}</i>\n  🔗 <a href=\"{}\">Mở bài mới nhất</a>",
                escape_html(&p.name),
                escape_html(&checked),
                escape_html(&link)
            ));
        }

        let mut keyboard: Vec<Value> = Vec::new();
        if is_admin {
            keyboard.push(json!([
                { "text": "🔎 Quét bài mới ngay", "callback_data": "menu:check" }
            ]));
        }
        keyboard.push(json!([
            { "text": "🏠 Menu chính", "callback_data": "menu:home" }
        ]));

        self.send_message(
            Some(chat_id),
            &lines.join("\n"),
            Some(json!({ "reply_markup": { "inline_keyboard": keyboard } })),
            None,
        )
        .await?;
        Ok(())
    }

    async fn send_status(&self, chat_id: &str) -> AppResult<()> {
        let s = self.store.get_settings();
        let pages = self.store.get_pages();
        let enabled = pages.iter().filter(|p| p.enabled).count();
        let recipients = self.store.get_active_recipient_chat_ids().len();
        let receiving = self
            .store
            .get_subscriber(chat_id)
            .map(|sub| sub.enabled)
            .unwrap_or(true);

        let monitor = self.get_monitor();
        let within_active_hours = monitor
            .as_ref()
            .map(|m| m.get_status().within_active_hours)
            .unwrap_or(false);
        let is_checking = monitor.as_ref().map(|m| m.is_checking()).unwrap_or(false);

        let hour_window_text = if s.active_hours_enabled {
            format!(
                "{} – {} ({})",
                s.active_start_time,
                s.active_end_time,
                if within_active_hours {
                    "🟢 Đang trong giờ"
                } else {
                    "🌙 Ngoài giờ"
                }
            )
        } else {
            "24/24 (Không giới hạn)".to_string()
        };

        let max_age_text = if s.max_post_age_minutes == 0 {
            "Không giới hạn (0 phút)".to_string()
        } else {
            format!("{} phút", s.max_post_age_minutes)
        };

        let lines = [
            "📊 <b>Trạng thái hệ thống</b>".to_string(),
            format!(
                "• Tự động kiểm tra: <b>{}</b>",
                if s.auto_check_enabled {
                    "Đang bật"
                } else {
                    "Đang tạm dừng"
                }
            ),
            format!(
                "• Chu kỳ quét: <b>ngẫu nhiên {}–{} giây/lần</b>",
                s.check_interval_min_seconds, s.check_interval_max_seconds
            ),
            format!("• Khung giờ chạy: <b>{}</b>", escape_html(&hour_window_text)),
            format!(
                "• Chỉ báo bài mới trong vòng: <b>{}</b>",
                escape_html(&max_age_text)
            ),
            format!(
                "• Trang đang chọn thông báo: <b>{enabled}/{}</b>",
                pages.len()
            ),
            format!("• Tài khoản đang nhận tin: <b>{recipients}</b>"),
            format!(
                "• Máy hiện tại: <b>{}</b>",
                if receiving {
                    "🔔 Đang nhận tin"
                } else {
                    "🔕 Đang tắt tin"
                }
            ),
            format!(
                "• Trạng thái quét: <b>{}</b>",
                if is_checking {
                    "Đang quét..."
                } else {
                    "Sẵn sàng"
                }
            ),
        ];

        self.send_message(
            Some(chat_id),
            &lines.join("\n"),
            Some(json!({
                "reply_markup": {
                    "inline_keyboard": [[{ "text": "🏠 Menu chính", "callback_data": "menu:home" }]]
                }
            })),
            None,
        )
        .await?;
        Ok(())
    }

    async fn answer_callback_query(
        &self,
        callback_query_id: &str,
        text: Option<&str>,
        show_alert: bool,
    ) {
        let mut payload = Map::new();
        payload.insert("callback_query_id".to_string(), json!(callback_query_id));
        if let Some(t) = text {
            payload.insert("text".to_string(), json!(t));
        }
        if show_alert {
            payload.insert("show_alert".to_string(), json!(true));
        }
        let _ = self
            .call_api(
                "answerCallbackQuery",
                Value::Object(payload),
                None,
                DEFAULT_API_TIMEOUT_MS,
                DEFAULT_MAX_RETRIES,
            )
            .await;
    }

    async fn edit_message_text(
        &self,
        chat_id: &str,
        message_id: Option<i64>,
        text: &str,
        reply_markup: &Value,
    ) -> AppResult<Value> {
        let Some(mid) = message_id else {
            return Err(AppError::BadRequest("Thiếu message_id".to_string()));
        };
        self.call_api(
            "editMessageText",
            json!({
                "chat_id": chat_id,
                "message_id": mid,
                "text": text,
                "parse_mode": "HTML",
                "reply_markup": reply_markup
            }),
            None,
            DEFAULT_API_TIMEOUT_MS,
            DEFAULT_MAX_RETRIES,
        )
        .await
    }

    async fn handle_callback_query(&self, cb: &Value) -> AppResult<()> {
        let cb_id = cb.get("id").and_then(Value::as_str).unwrap_or("");
        let data = cb.get("data").and_then(Value::as_str).unwrap_or("");
        let msg = cb.get("message");
        let Some(chat) = msg
            .and_then(|m| m.get("chat"))
            .and_then(TelegramChat::from_json)
        else {
            return Ok(());
        };
        let message_id = msg
            .and_then(|m| m.get("message_id"))
            .and_then(Value::as_i64);
        let chat_id = chat.id.to_string();

        let access = self.ensure_authorized(&chat, "");
        if !access.allowed {
            self.answer_callback_query(cb_id, Some("Bạn chưa có quyền dùng bot này."), true)
                .await;
            return Ok(());
        }

        if let Some(page_id) = data.strip_prefix("toggle:") {
            if !access.is_admin {
                self.answer_callback_query(
                    cb_id,
                    Some("⛔ Chỉ Admin mới được phép bật/tắt trang."),
                    true,
                )
                .await;
                return Ok(());
            }

            let Some(page) = self.store.get_page(page_id) else {
                self.answer_callback_query(cb_id, Some("Trang không còn tồn tại"), false)
                    .await;
                return Ok(());
            };

            let updated = self.store.update_page(
                &page.id,
                InternalPagePatch {
                    enabled: Some(!page.enabled),
                    ..Default::default()
                },
            )?;

            let toast = format!(
                "{} thông báo cho {}",
                if updated.enabled { "Đã BẬT" } else { "Đã TẮT" },
                updated.name
            );
            self.answer_callback_query(cb_id, Some(&toast), false).await;

            let payload = self.build_pages_list_payload(true);
            let _ = self
                .edit_message_text(&chat_id, message_id, &payload.text, &payload.reply_markup)
                .await;
            return Ok(());
        }

        match data {
            "menu:home" => {
                self.answer_callback_query(cb_id, None, false).await;
                let menu = self.build_main_menu_payload(&chat_id, access.is_admin);
                if self
                    .edit_message_text(&chat_id, message_id, &menu.text, &menu.reply_markup)
                    .await
                    .is_err()
                {
                    self.send_message(
                        Some(&chat_id),
                        &menu.text,
                        Some(json!({ "reply_markup": menu.reply_markup })),
                        None,
                    )
                    .await?;
                }
            }
            "menu:list" => {
                self.answer_callback_query(cb_id, None, false).await;
                let payload = self.build_pages_list_payload(access.is_admin);
                if self
                    .edit_message_text(&chat_id, message_id, &payload.text, &payload.reply_markup)
                    .await
                    .is_err()
                {
                    self.send_message(
                        Some(&chat_id),
                        &payload.text,
                        Some(json!({ "reply_markup": payload.reply_markup })),
                        None,
                    )
                    .await?;
                }
            }
            "menu:notify" => {
                let next_enabled = self
                    .store
                    .get_subscriber(&chat_id)
                    .map(|s| !s.enabled)
                    .unwrap_or(false);
                if self
                    .store
                    .update_subscriber(
                        &chat_id,
                        SubscriberPatch {
                            enabled: Some(next_enabled),
                            ..Default::default()
                        },
                    )
                    .is_err()
                {
                    let _ = self.store.upsert_subscriber(UpsertSubscriberInput {
                        chat_id: chat_id.clone(),
                        title: Some(chat.display_title()),
                        username: chat.username.clone(),
                        chat_type: Some(chat.chat_type.clone()),
                        enabled: Some(next_enabled),
                        authorized: Some(true),
                        pin_version: Some(self.store.get_pin_version()),
                        pin_digest: Some(self.store.get_pin_digest()),
                    });
                }

                let toast = if next_enabled {
                    "🔔 Đã BẬT thông báo trên máy này"
                } else {
                    "🔕 Đã TẮT thông báo trên máy này"
                };
                self.answer_callback_query(cb_id, Some(toast), false).await;

                let menu = self.build_main_menu_payload(&chat_id, access.is_admin);
                let _ = self
                    .edit_message_text(&chat_id, message_id, &menu.text, &menu.reply_markup)
                    .await;
            }
            "menu:check" => {
                if !access.is_admin {
                    self.answer_callback_query(
                        cb_id,
                        Some("⛔ Chỉ Admin mới được phép quét thủ công."),
                        true,
                    )
                    .await;
                    return Ok(());
                }
                self.answer_callback_query(cb_id, Some("Đang quét bài viết mới..."), false)
                    .await;
                self.run_check_from_telegram(&chat_id).await?;
            }
            "menu:latest" => {
                self.answer_callback_query(cb_id, None, false).await;
                self.send_latest_posts(&chat_id, access.is_admin).await?;
            }
            "menu:status" => {
                self.answer_callback_query(cb_id, None, false).await;
                self.send_status(&chat_id).await?;
            }
            "menu:addhelp" => {
                if !access.is_admin {
                    self.answer_callback_query(
                        cb_id,
                        Some("⛔ Chỉ Admin mới được phép thêm trang."),
                        true,
                    )
                    .await;
                    return Ok(());
                }
                self.answer_callback_query(cb_id, None, false).await;
                let help_text = [
                    "➕ <b>Cách thêm trang Facebook mới từ điện thoại</b>",
                    "",
                    "Gửi tin nhắn theo cú pháp:",
                    "<code>/add https://www.facebook.com/ten_trang Tên hiển thị</code>",
                    "",
                    "Ví dụ:",
                    "<code>/add https://www.facebook.com/quocanhld90 Quốc Anh</code>",
                    "<code>/add quocanhld</code>",
                ]
                .join("\n");
                self.send_message(
                    Some(&chat_id),
                    &help_text,
                    Some(json!({
                        "reply_markup": {
                            "inline_keyboard": [[{ "text": "🏠 Menu chính", "callback_data": "menu:home" }]]
                        }
                    })),
                    None,
                )
                .await?;
            }
            _ => {}
        }

        Ok(())
    }

    /// Processes a single Telegram `Update` object (message command or inline `callback_query`).
    pub async fn handle_update(&self, update: &Value) -> AppResult<()> {
        if let Some(cb) = update.get("callback_query") {
            if !cb.is_null() {
                return self.handle_callback_query(cb).await;
            }
        }

        let Some(msg) = update.get("message") else {
            return Ok(());
        };
        let Some(raw_text) = msg.get("text").and_then(Value::as_str) else {
            return Ok(());
        };
        let Some(chat) = msg.get("chat").and_then(TelegramChat::from_json) else {
            return Ok(());
        };

        let chat_id = chat.id.to_string();
        let text = raw_text.trim();
        if text.is_empty() {
            return Ok(());
        }

        // `/id` works pre-auth for everyone.
        let lower_text = text.to_ascii_lowercase();
        if lower_text == "/id" || lower_text.starts_with("/id@") {
            self.send_message(
                Some(&chat_id),
                &format!(
                    "🆔 Chat ID của bạn là: <code>{}</code>",
                    escape_html(&chat_id)
                ),
                None,
                None,
            )
            .await?;
            return Ok(());
        }

        let access = self.ensure_authorized(&chat, text);
        if !access.allowed {
            let reason = access
                .reason
                .unwrap_or_else(|| "⛔ Bạn chưa có quyền dùng bot này.".to_string());
            self.send_message(Some(&chat_id), &reason, None, None)
                .await?;
            return Ok(());
        }

        if access.just_unlocked {
            let menu = self.build_main_menu_payload(&chat_id, access.is_admin);
            self.send_message(
                Some(&chat_id),
                &format!("🔓 <b>Mở khóa thành công!</b>\n\n{}", menu.text),
                Some(json!({ "reply_markup": menu.reply_markup })),
                None,
            )
            .await?;
            return Ok(());
        }

        let mut parts = text.split_whitespace();
        let Some(raw_cmd) = parts.next() else {
            return Ok(());
        };
        let args: Vec<&str> = parts.collect();
        let cmd = raw_cmd
            .split('@')
            .next()
            .unwrap_or(raw_cmd)
            .to_ascii_lowercase();

        match cmd.as_str() {
            "/start" => {
                let menu = self.build_main_menu_payload(&chat_id, access.is_admin);
                let welcome = if access.is_new_subscriber {
                    "✅ <b>Đã tự động đăng ký nhận thông báo cho tài khoản của bạn!</b>\n\n"
                } else {
                    ""
                };
                self.send_message(
                    Some(&chat_id),
                    &format!("{welcome}{}", menu.text),
                    Some(json!({ "reply_markup": menu.reply_markup })),
                    None,
                )
                .await?;
            }
            "/help" => {
                let mut help_lines = vec![
                    "📖 <b>Hướng dẫn sử dụng Bot</b>",
                    "",
                    "• /start — Mở bảng nút bấm điều khiển nhanh",
                    "• /list — Xem danh sách các trang Facebook",
                    "• /latest — Xem bài mới nhất gần đây",
                    "• /notify — Bật/tắt nhận thông báo trên riêng máy này",
                    "• /status — Xem trạng thái hệ thống",
                    "• /id — Xem Chat ID hiện tại",
                ];
                if access.is_admin {
                    help_lines.extend([
                        "",
                        "<b>Lệnh dành riêng cho Quản trị (Admin):</b>",
                        "• /add &lt;link_hoặc_username&gt; [Tên] — Thêm trang Facebook mới",
                        "• /toggle &lt;slug&gt; — Bật/tắt thông báo 1 trang",
                        "• /remove &lt;slug&gt; — Xóa trang khỏi danh sách",
                        "• /check — Kiểm tra bài đăng mới ngay lập tức",
                    ]);
                }
                self.send_message(Some(&chat_id), &help_lines.join("\n"), None, None)
                    .await?;
            }
            "/notify" => {
                let next_enabled = self
                    .store
                    .get_subscriber(&chat_id)
                    .map(|s| !s.enabled)
                    .unwrap_or(false);
                let _ = self.store.upsert_subscriber(UpsertSubscriberInput {
                    chat_id: chat_id.clone(),
                    title: Some(chat.display_title()),
                    username: Some(chat.username.clone().unwrap_or_default()),
                    chat_type: Some(chat.chat_type.clone()),
                    enabled: Some(next_enabled),
                    authorized: Some(true),
                    pin_version: Some(self.store.get_pin_version()),
                    pin_digest: Some(self.store.get_pin_digest()),
                });
                let _ = self.store.update_subscriber(
                    &chat_id,
                    SubscriberPatch {
                        enabled: Some(next_enabled),
                        ..Default::default()
                    },
                );
                let reply = if next_enabled {
                    "🔔 Đã <b>BẬT</b> nhận thông báo bài đăng mới trên tài khoản này."
                } else {
                    "🔕 Đã <b>TẮT</b> nhận thông báo trên tài khoản này. Gửi /notify lại bất kỳ lúc nào để bật."
                };
                self.send_message(Some(&chat_id), reply, None, None).await?;
            }
            "/list" => {
                self.send_pages_list(&chat_id, access.is_admin).await?;
            }
            "/add" | "/toggle" | "/remove" | "/check" => {
                if !access.is_admin {
                    self.send_message(
                        Some(&chat_id),
                        "⛔ Lệnh này chỉ dành cho tài khoản Quản trị (Admin). Bạn có thể dùng /list, /latest, /status hoặc /notify.",
                        None,
                        None,
                    )
                    .await?;
                    return Ok(());
                }

                match cmd.as_str() {
                    "/add" => {
                        if args.is_empty() {
                            self.send_message(
                                Some(&chat_id),
                                "⚠️ Cú pháp: <code>/add https://www.facebook.com/quocanhld90 Quốc Anh</code>",
                                None,
                                None,
                            )
                            .await?;
                            return Ok(());
                        }
                        let url = args[0].to_string();
                        let joined_name = args[1..].join(" ");
                        let name = (!joined_name.trim().is_empty()).then_some(joined_name);
                        match self.store.add_page(AddPageRequest {
                            url,
                            name,
                            mode: None,
                            rss_url: None,
                            enabled: Some(true),
                        }) {
                            Ok(page) => {
                                let _ = self.store.add_log(
                                    LogLevel::Info,
                                    format!(
                                        "[Telegram] Đã thêm trang {} ({})",
                                        page.name, page.url
                                    ),
                                );
                                self.send_message(
                                    Some(&chat_id),
                                    &format!(
                                        "✅ Đã thêm trang <b>{}</b>\n🔗 {}\nTrạng thái: <b>Đang bật thông báo</b>",
                                        escape_html(&page.name),
                                        escape_html(&page.url)
                                    ),
                                    Some(json!({
                                        "reply_markup": {
                                            "inline_keyboard": [[{
                                                "text": "📋 Xem danh sách trang",
                                                "callback_data": "menu:list"
                                            }]]
                                        }
                                    })),
                                    None,
                                )
                                .await?;
                            }
                            Err(err) => {
                                self.send_message(
                                    Some(&chat_id),
                                    &format!("❌ {}", escape_html(&err.to_string())),
                                    None,
                                    None,
                                )
                                .await?;
                            }
                        }
                    }
                    "/toggle" => {
                        if args.is_empty() {
                            self.send_pages_list(&chat_id, true).await?;
                            return Ok(());
                        }
                        let Some(page) = self.store.get_page(args[0]) else {
                            self.send_message(
                                Some(&chat_id),
                                &format!(
                                    "❌ Không tìm thấy trang \"{}\"",
                                    escape_html(args[0])
                                ),
                                None,
                                None,
                            )
                            .await?;
                            return Ok(());
                        };
                        match self.store.update_page(
                            &page.id,
                            InternalPagePatch {
                                enabled: Some(!page.enabled),
                                ..Default::default()
                            },
                        ) {
                            Ok(updated) => {
                                self.send_message(
                                    Some(&chat_id),
                                    &format!(
                                        "{} thông báo cho <b>{}</b>",
                                        if updated.enabled {
                                            "🔔 Đã BẬT"
                                        } else {
                                            "🔕 Đã TẮT"
                                        },
                                        escape_html(&updated.name)
                                    ),
                                    None,
                                    None,
                                )
                                .await?;
                            }
                            Err(err) => {
                                self.send_message(
                                    Some(&chat_id),
                                    &format!("❌ {}", escape_html(&err.to_string())),
                                    None,
                                    None,
                                )
                                .await?;
                            }
                        }
                    }
                    "/remove" => {
                        if args.is_empty() {
                            self.send_message(
                                Some(&chat_id),
                                "⚠️ Cú pháp: <code>/remove quocanhld90</code>",
                                None,
                                None,
                            )
                            .await?;
                            return Ok(());
                        }
                        match self.store.remove_page(args[0]) {
                            Ok(removed) => {
                                let _ = self.store.add_log(
                                    LogLevel::Info,
                                    format!("[Telegram] Đã xóa trang {}", removed.name),
                                );
                                self.send_message(
                                    Some(&chat_id),
                                    &format!(
                                        "🗑 Đã xóa trang <b>{}</b>",
                                        escape_html(&removed.name)
                                    ),
                                    None,
                                    None,
                                )
                                .await?;
                            }
                            Err(err) => {
                                self.send_message(
                                    Some(&chat_id),
                                    &format!("❌ {}", escape_html(&err.to_string())),
                                    None,
                                    None,
                                )
                                .await?;
                            }
                        }
                    }
                    "/check" => {
                        self.run_check_from_telegram(&chat_id).await?;
                    }
                    _ => {}
                }
            }
            "/latest" => {
                self.send_latest_posts(&chat_id, access.is_admin).await?;
            }
            "/status" => {
                self.send_status(&chat_id).await?;
            }
            _ => {}
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::net::{IpAddr, Ipv4Addr};
    use std::sync::atomic::AtomicUsize;

    use tempfile::TempDir;
    use tokio::sync::Notify;

    use crate::config::MockEnv;
    use crate::models::{PageMode, SettingsPatch};
    use crate::utils::network_safety::RawHttpResponse;

    fn make_store() -> (TempDir, Arc<Store>) {
        let dir = TempDir::new().expect("create temp dir");
        let env = Arc::new(MockEnv::new());
        let store = Arc::new(Store::with_env(dir.path(), env).expect("create store"));
        (dir, store)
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

    fn make_page(name: &str, url: &str) -> PageConfig {
        PageConfig {
            id: "page_test".to_string(),
            name: name.to_string(),
            url: url.to_string(),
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
        }
    }

    fn make_post(url: &str, text: &str, image_url: Option<&str>, ts: &str) -> ScrapedPost {
        ScrapedPost {
            post_id: "fb_1".to_string(),
            url: url.to_string(),
            text: text.to_string(),
            image_url: image_url.map(ToString::to_string),
            timestamp_text: ts.to_string(),
            creation_time: None,
            is_pinned: false,
        }
    }

    #[derive(Debug, Clone)]
    struct RecordedCall {
        method: String,
        url: String,
        payload: Value,
    }

    #[derive(Debug, Clone)]
    struct RecordedMultipart {
        url: String,
        chat_id: String,
        caption: String,
        byte_len: usize,
        content_type: String,
    }

    type JsonResponder = Arc<
        dyn Fn(&str, &Value, u64) -> BoxFuture<'static, AppResult<(u16, Value)>> + Send + Sync,
    >;

    struct MockTransport {
        calls: Mutex<Vec<RecordedCall>>,
        multiparts: Mutex<Vec<RecordedMultipart>>,
        responder: Option<JsonResponder>,
    }

    impl MockTransport {
        fn ok() -> Arc<Self> {
            Arc::new(Self {
                calls: Mutex::new(Vec::new()),
                multiparts: Mutex::new(Vec::new()),
                responder: None,
            })
        }

        fn with_responder(responder: JsonResponder) -> Arc<Self> {
            Arc::new(Self {
                calls: Mutex::new(Vec::new()),
                multiparts: Mutex::new(Vec::new()),
                responder: Some(responder),
            })
        }

        fn calls(&self) -> Vec<RecordedCall> {
            self.calls.lock().expect("calls lock").clone()
        }

        fn multiparts(&self) -> Vec<RecordedMultipart> {
            self.multiparts.lock().expect("multiparts lock").clone()
        }
    }

    #[async_trait]
    impl TelegramTransport for MockTransport {
        async fn post_json(
            &self,
            url: &str,
            payload: &Value,
            timeout_ms: u64,
        ) -> AppResult<(u16, Value)> {
            let method = url.rsplit('/').next().unwrap_or("").to_string();
            self.calls.lock().expect("calls lock").push(RecordedCall {
                method,
                url: url.to_string(),
                payload: payload.clone(),
            });
            if let Some(ref responder) = self.responder {
                responder(url, payload, timeout_ms).await
            } else {
                Ok((200, json!({ "ok": true, "result": { "message_id": 1 } })))
            }
        }

        async fn post_multipart_photo(
            &self,
            url: &str,
            chat_id: &str,
            caption: &str,
            photo_bytes: Vec<u8>,
            content_type: &str,
            _timeout_ms: u64,
        ) -> AppResult<(u16, Value)> {
            self.multiparts
                .lock()
                .expect("multiparts lock")
                .push(RecordedMultipart {
                    url: url.to_string(),
                    chat_id: chat_id.to_string(),
                    caption: caption.to_string(),
                    byte_len: photo_bytes.len(),
                    content_type: content_type.to_string(),
                });
            Ok((200, json!({ "ok": true, "result": { "message_id": 99 } })))
        }
    }

    struct MockMonitor {
        within_active_hours: bool,
        checking: AtomicBool,
        check_calls: AtomicUsize,
    }

    impl MockMonitor {
        fn new(within_active_hours: bool) -> Arc<Self> {
            Arc::new(Self {
                within_active_hours,
                checking: AtomicBool::new(false),
                check_calls: AtomicUsize::new(0),
            })
        }

        fn check_calls(&self) -> usize {
            self.check_calls.load(Ordering::SeqCst)
        }
    }

    #[async_trait]
    impl MonitorControl for MockMonitor {
        fn get_status(&self) -> MonitorStatus {
            MonitorStatus {
                is_checking: self.checking.load(Ordering::SeqCst),
                auto_check_enabled: true,
                check_interval_min_seconds: 13,
                check_interval_max_seconds: 15,
                active_hours_enabled: true,
                active_start_time: "16:00".to_string(),
                active_end_time: "22:00".to_string(),
                within_active_hours: self.within_active_hours,
                last_delay_seconds: None,
                next_run_at: None,
            }
        }

        fn is_checking(&self) -> bool {
            self.checking.load(Ordering::SeqCst)
        }

        async fn check_all_enabled_pages(&self, _silent_no_change: bool) -> CheckAllSummary {
            self.check_calls.fetch_add(1, Ordering::SeqCst);
            CheckAllSummary {
                checked: 2,
                notified: 1,
                errors: 0,
                skipped: None,
                reason: None,
                results: Vec::new(),
            }
        }
    }

    struct StaticDnsResolver {
        ips: Vec<IpAddr>,
    }

    #[async_trait]
    impl DnsResolver for StaticDnsResolver {
        async fn resolve(&self, _host: &str) -> Result<Vec<IpAddr>, String> {
            Ok(self.ips.clone())
        }
    }

    struct MockPhotoHttpClient {
        called: AtomicBool,
        response: RawHttpResponse,
    }

    #[async_trait]
    impl RawHttpClient for MockPhotoHttpClient {
        async fn get_once(
            &self,
            _url: &str,
            _resolved_ips: &[IpAddr],
            _headers: &[(String, String)],
            _timeout_ms: u64,
            max_bytes: usize,
        ) -> AppResult<RawHttpResponse> {
            self.called.store(true, Ordering::SeqCst);
            if self.response.bytes.len() > max_bytes {
                let mb = ((max_bytes as f64) / (1024.0 * 1024.0)).round() as u64;
                return Err(AppError::BadRequest(format!(
                    "Dung lượng phản hồi vượt quá giới hạn {mb}MB"
                )));
            }
            Ok(self.response.clone())
        }
    }

    #[test]
    fn escape_html_and_redact_bot_token_and_constant_time_pin() {
        assert_eq!(
            escape_html(r#"a "b" 'c' <d> & e"#),
            "a &quot;b&quot; &#39;c&#39; &lt;d&gt; &amp; e"
        );

        assert_eq!(
            redact_bot_token(
                "Error at https://api.telegram.org/bot123456:AA_Secret-Token_99/getUpdates"
            ),
            "Error at https://api.telegram.org/bot<REDACTED>/getUpdates"
        );
        assert_eq!(redact_bot_token(""), "");

        assert!(timing_safe_string_equal("secret-pin", "secret-pin"));
        assert!(!timing_safe_string_equal("secret-pin", "secret-pi"));
        assert!(!timing_safe_string_equal("secret-pin", "secret-pim"));
        assert!(verify_pin_constant_time("8492", "8492"));
        assert!(!verify_pin_constant_time("8492", "84920"));
        assert!(!verify_pin_constant_time("", "8492"));
    }

    #[test]
    fn format_post_html_sanitizes_xss_urls_and_truncates_utf8_safely() {
        let (_dir, store) = make_store();
        let telegram = TelegramService::new(store);

        // Long Vietnamese + emoji + raw HTML payload must never panic on UTF-8 slicing
        // and must keep anchor tag intact within Telegram caption limit (<= 1024).
        let long_text = "Tiếng Việt có dấu 🔥 A & B <script>alert(\"x\")</script> ".repeat(120);
        let page = make_page("Test <Page>", "https://www.facebook.com/test");
        let post = make_post(
            "javascript:alert(1)",
            &long_text,
            None,
            "1 giờ trước",
        );

        let html = telegram.format_post_html(&page, &post, 1000);
        assert!(
            html.encode_utf16().count() <= 1024,
            "Caption UTF-16 length {} exceeds 1024",
            html.encode_utf16().count()
        );
        assert!(html.ends_with("Xem bài viết trên Facebook</a>"));
        assert!(!html.contains("<script>"));
        assert!(!html.contains("javascript:"));
        assert!(html.contains("href=\"https://www.facebook.com/test\""));
        assert!(html.contains("Test &lt;Page&gt;"));

        // If both post.url and page.url are malicious, fallback cleanly to facebook.com
        let bad_page = make_page("Bad", "data:text/html,<script>");
        let bad_post = make_post("vbscript:msgbox(1)", "Safe body", None, "");
        let safe_html = format_post_message(&bad_page, &bad_post, 3800);
        assert!(safe_html.contains("href=\"https://www.facebook.com\""));
        assert!(!safe_html.contains("vbscript:"));
        assert!(!safe_html.contains("data:text/html"));
    }

    #[test]
    fn rbac_private_default_pin_lockout_rotation_and_revocation() {
        let (_dir, store) = make_store();
        assert!(
            !store.get_settings().allow_public_bot_access,
            "FB-C2 fail-closed default"
        );

        store
            .update_settings(SettingsPatch {
                telegram_bot_token: Some("123456:TEST_TOKEN".to_string()),
                telegram_chat_id: Some("1000".to_string()),
                ..Default::default()
            })
            .expect("update settings");

        let clock = Arc::new(AtomicI64::new(1_700_000_000_000));
        let clock_clone = Arc::clone(&clock);
        let telegram = TelegramService::with_options(
            Arc::clone(&store),
            TelegramOptions {
                max_pin_attempts: 5,
                pin_lockout_ms: 15 * 60 * 1000,
                now_fn: Arc::new(move || clock_clone.load(Ordering::SeqCst)),
                transport: Some(MockTransport::ok()),
                ..Default::default()
            },
        );

        // 1. Private mode (default): non-admin denied and NOT subscribed.
        let stranger = make_chat(2000, "Stranger");
        let denied = telegram.ensure_authorized(&stranger, "/start");
        assert!(!denied.allowed);
        assert!(!denied.is_admin);
        assert!(store.get_subscriber("2000").is_none());

        // Admin always allowed even in private mode.
        let admin = make_chat(1000, "Admin");
        let admin_auth = telegram.ensure_authorized(&admin, "/start");
        assert!(admin_auth.allowed);
        assert!(admin_auth.is_admin);

        // 2. Enable public mode with PIN "1111" -> stranger unlocks.
        store
            .update_settings(SettingsPatch {
                allow_public_bot_access: Some(true),
                bot_access_pin: Some("1111".to_string()),
                ..Default::default()
            })
            .expect("enable public + pin");

        let need_pin = telegram.ensure_authorized(&stranger, "/start");
        assert!(!need_pin.allowed);

        let unlocked = telegram.ensure_authorized(&stranger, "/unlock 1111");
        assert!(unlocked.allowed);
        assert!(!unlocked.is_admin);
        assert!(unlocked.just_unlocked);
        assert!(store.get_active_recipient_chat_ids().contains(&"2000".to_string()));

        // 3. Disabling public mode immediately revokes already-authorized subscriber.
        store
            .update_settings(SettingsPatch {
                allow_public_bot_access: Some(false),
                ..Default::default()
            })
            .expect("disable public");
        let revoked_priv = telegram.ensure_authorized(&stranger, "/status");
        assert!(!revoked_priv.allowed);
        assert_eq!(store.get_active_recipient_chat_ids(), vec!["1000"]);

        // 4. Re-enable public mode + rotate PIN to "2222" -> old subscriber invalidated!
        store
            .update_settings(SettingsPatch {
                allow_public_bot_access: Some(true),
                bot_access_pin: Some("2222".to_string()),
                ..Default::default()
            })
            .expect("rotate pin");
        let revoked_pin = telegram.ensure_authorized(&stranger, "/status");
        assert!(!revoked_pin.allowed);
        assert!(!store.get_active_recipient_chat_ids().contains(&"2000".to_string()));

        // 5. Brute-force lockout: 5 wrong PINs lock chat 3000 for 15 minutes;
        // even the valid PIN MUST be rejected during the lockout window!
        let brute = make_chat(3000, "Brute");
        for attempt in 1..=4 {
            let res = telegram.ensure_authorized(&brute, "/unlock 0000");
            assert!(!res.allowed);
            assert!(!res.locked, "attempt {attempt} should not lock yet");
        }
        let fifth = telegram.ensure_authorized(&brute, "/unlock 0000");
        assert!(!fifth.allowed);
        assert!(fifth.locked);

        let valid_while_locked = telegram.ensure_authorized(&brute, "/unlock 2222");
        assert!(!valid_while_locked.allowed);
        assert!(valid_while_locked.locked);

        // Advance past lockout window -> valid PIN succeeds and resets attempts.
        clock.fetch_add(15 * 60 * 1000 + 1000, Ordering::SeqCst);
        let after_lockout = telegram.ensure_authorized(&brute, "/unlock 2222");
        assert!(after_lockout.allowed);
        assert!(after_lockout.just_unlocked);
    }

    #[tokio::test]
    async fn rbac_admin_only_commands_and_callbacks_reject_unlocked_non_admin() {
        let (_dir, store) = make_store();
        store
            .update_settings(SettingsPatch {
                telegram_bot_token: Some("123456:TEST_TOKEN".to_string()),
                telegram_chat_id: Some("1000".to_string()),
                allow_public_bot_access: Some(true),
                bot_access_pin: Some("4321".to_string()),
                max_post_age_minutes: Some(json!(0)),
                ..Default::default()
            })
            .expect("configure settings");

        let transport = MockTransport::ok();
        let telegram = TelegramService::with_options(
            Arc::clone(&store),
            TelegramOptions {
                transport: Some(transport.clone()),
                ..Default::default()
            },
        );
        let monitor = MockMonitor::new(true);
        telegram.attach_monitor(monitor.clone());

        // Pre-auth `/id` works for anyone without unlocking.
        telegram
            .handle_update(&json!({
                "message": { "chat": { "id": 9999, "type": "private" }, "text": "/id" }
            }))
            .await
            .expect("handle /id");
        let id_call = transport.calls().last().expect("call").clone();
        assert!(id_call.url.ends_with("/sendMessage"));
        assert!(id_call.payload["text"]
            .as_str()
            .unwrap_or("")
            .contains("9999"));

        // Non-admin unlocks with valid PIN.
        telegram
            .handle_update(&json!({
                "message": {
                    "chat": { "id": 2000, "first_name": "Guest", "type": "private" },
                    "text": "/unlock 4321"
                }
            }))
            .await
            .expect("unlock");
        assert!(store.get_subscriber("2000").expect("sub").authorized);

        // Unlocked non-admin tries ALL admin-only commands and callbacks -> ALL rejected!
        let pages_before = store.get_pages().len();
        for cmd in [
            "/add https://www.facebook.com/vtv24 VTV24",
            "/toggle quocanhld",
            "/remove quocanhld",
            "/check",
        ] {
            telegram
                .handle_update(&json!({
                    "message": {
                        "chat": { "id": 2000, "first_name": "Guest", "type": "private" },
                        "text": cmd
                    }
                }))
                .await
                .expect("handle admin cmd as non-admin");
        }

        for cb_data in ["toggle:page_quocanhld", "menu:check", "menu:addhelp"] {
            telegram
                .handle_update(&json!({
                    "callback_query": {
                        "id": "cb_non_admin",
                        "data": cb_data,
                        "message": {
                            "chat": { "id": 2000, "first_name": "Guest", "type": "private" },
                            "message_id": 10
                        }
                    }
                }))
                .await
                .expect("handle admin cb as non-admin");
        }

        assert_eq!(store.get_pages().len(), pages_before);
        assert!(store.get_page("page_quocanhld").expect("default page").enabled);
        assert_eq!(monitor.check_calls(), 0);

        let cb_alerts: Vec<String> = transport
            .calls()
            .into_iter()
            .filter(|c| c.method == "answerCallbackQuery")
            .filter_map(|c| c.payload.get("text").and_then(Value::as_str).map(ToString::to_string))
            .collect();
        assert!(cb_alerts.iter().any(|t| t.contains("Chỉ Admin mới được phép bật/tắt trang")));
        assert!(cb_alerts.iter().any(|t| t.contains("Chỉ Admin mới được phép quét thủ công")));
        assert!(cb_alerts.iter().any(|t| t.contains("Chỉ Admin mới được phép thêm trang")));

        // Unlocked non-admin CAN use /start, /help, /list, /latest, /status (maxPostAgeMinutes=0 -> unlimited - FB-M5 #4), /notify & menu callbacks.
        for user_cmd in ["/start", "/help", "/list", "/latest"] {
            telegram
                .handle_update(&json!({
                    "message": { "chat": { "id": 2000, "type": "private" }, "text": user_cmd }
                }))
                .await
                .expect("user cmd");
        }
        for user_cb in ["menu:home", "menu:list", "menu:latest", "menu:status", "menu:notify"] {
            telegram
                .handle_update(&json!({
                    "callback_query": {
                        "id": "cb_user",
                        "data": user_cb,
                        "message": { "chat": { "id": 2000, "type": "private" }, "message_id": 11 }
                    }
                }))
                .await
                .expect("user cb");
        }
        // menu:notify toggled subscriber 2000 off; /notify toggles it back on.
        assert!(!store.get_subscriber("2000").expect("sub").enabled);

        telegram
            .handle_update(&json!({
                "message": { "chat": { "id": 2000, "type": "private" }, "text": "/status" }
            }))
            .await
            .expect("status");
        let status_text = transport
            .calls()
            .last()
            .expect("status call")
            .payload["text"]
            .as_str()
            .unwrap_or("")
            .to_string();
        assert!(status_text.contains("Không giới hạn (0 phút)"));
        assert!(!status_text.contains("60 phút"));

        telegram
            .handle_update(&json!({
                "message": { "chat": { "id": 2000, "type": "private" }, "text": "/notify" }
            }))
            .await
            .expect("notify toggle");
        assert!(store.get_subscriber("2000").expect("sub").enabled);

        // Admin CAN execute /add, /toggle, toggle:<id> callback, /check, and /remove.
        telegram
            .handle_update(&json!({
                "message": { "chat": { "id": 1000, "type": "private" }, "text": "/add https://www.facebook.com/vtv24 VTV24" }
            }))
            .await
            .expect("admin add");
        let added_vtv = store.get_page("vtv24").expect("vtv24 added");

        telegram
            .handle_update(&json!({
                "message": { "chat": { "id": 1000, "type": "private" }, "text": "/toggle vtv24" }
            }))
            .await
            .expect("admin toggle");
        assert!(!store.get_page("vtv24").expect("vtv24").enabled);

        telegram
            .handle_update(&json!({
                "callback_query": {
                    "id": "cb_admin_toggle",
                    "data": format!("toggle:{}", added_vtv.id),
                    "message": { "chat": { "id": 1000, "type": "private" }, "message_id": 12 }
                }
            }))
            .await
            .expect("admin toggle callback");
        assert!(store.get_page("vtv24").expect("vtv24 re-enabled").enabled);

        telegram
            .handle_update(&json!({
                "message": { "chat": { "id": 1000, "type": "private" }, "text": "/check" }
            }))
            .await
            .expect("admin check");
        assert_eq!(monitor.check_calls(), 1);

        telegram
            .handle_update(&json!({
                "message": { "chat": { "id": 1000, "type": "private" }, "text": "/remove vtv24" }
            }))
            .await
            .expect("admin remove");
        assert!(store.get_page("vtv24").is_none());
    }

    #[tokio::test]
    async fn broadcast_auto_disables_403_blocked_subscriber() {
        let (_dir, store) = make_store();
        store
            .update_settings(SettingsPatch {
                telegram_bot_token: Some("123456:TEST_TOKEN".to_string()),
                telegram_chat_id: Some("1000".to_string()),
                allow_public_bot_access: Some(true),
                send_photo: Some(false),
                ..Default::default()
            })
            .expect("settings");

        let transport = MockTransport::with_responder(Arc::new(|_url, payload, _timeout| {
            let chat_id = payload
                .get("chat_id")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            Box::pin(async move {
                if chat_id == "3000" {
                    Ok((
                        403,
                        json!({
                            "ok": false,
                            "error_code": 403,
                            "description": "Forbidden: bot was blocked by the user"
                        }),
                    ))
                } else {
                    Ok((200, json!({ "ok": true, "result": { "message_id": 10 } })))
                }
            })
        }));

        let telegram = TelegramService::with_options(
            Arc::clone(&store),
            TelegramOptions {
                transport: Some(transport),
                ..Default::default()
            },
        );

        let a2 = telegram.ensure_authorized(&make_chat(2000, "Phone 2"), "/start");
        assert!(a2.allowed && a2.is_new_subscriber);
        let a3 = telegram.ensure_authorized(&make_chat(3000, "Blocked"), "/start");
        assert!(a3.allowed);

        let page = make_page("Test", "https://www.facebook.com/test");
        let post = make_post("https://www.facebook.com/test/posts/1", "New post!", None, "");

        let summary = telegram
            .broadcast_post_notification(&page, &post)
            .await
            .expect("broadcast succeeds for remaining recipients");
        assert_eq!(summary.delivered, 2);
        assert_eq!(summary.total, 3);
        assert!(!store.get_subscriber("3000").expect("sub 3000").enabled);
    }

    #[tokio::test]
    async fn send_photo_enforces_ssrf_and_10mb_fallback_cap_and_multipart_upload() {
        let (_dir, store) = make_store();
        store
            .update_settings(SettingsPatch {
                telegram_bot_token: Some("123456:TEST_TOKEN".to_string()),
                telegram_chat_id: Some("100".to_string()),
                ..Default::default()
            })
            .expect("settings");

        // Transport always fails URL-based sendPhoto to exercise fallback download + multipart upload.
        let transport = MockTransport::with_responder(Arc::new(|_url, _payload, _timeout| {
            Box::pin(async {
                Ok((
                    400,
                    json!({
                        "ok": false,
                        "error_code": 400,
                        "description": "Bad Request: failed to get HTTP URL content"
                    }),
                ))
            })
        }));

        let public_dns = Arc::new(StaticDnsResolver {
            ips: vec![IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))],
        });

        // 1. Private IP literal blocked before touching photo HTTP client.
        let private_http = Arc::new(MockPhotoHttpClient {
            called: AtomicBool::new(false),
            response: RawHttpResponse {
                status: 200,
                location: None,
                content_type: "image/png".to_string(),
                bytes: vec![1, 2, 3],
            },
        });
        let telegram_priv = TelegramService::with_options(
            Arc::clone(&store),
            TelegramOptions {
                transport: Some(transport.clone()),
                photo_http_client: Some(private_http.clone()),
                dns_resolver: Some(public_dns.clone()),
                ..Default::default()
            },
        );
        let err = telegram_priv
            .send_photo(Some("100"), "http://127.0.0.1:8000/secret.png", "cap", None, None)
            .await
            .expect_err("loopback photo URL must fail");
        assert!(err.to_string().contains("nội bộ") || err.to_string().contains("loopback"));
        assert!(!private_http.called.load(Ordering::SeqCst));

        // 2. Oversized (> 10MB) image rejected on fallback.
        let huge_http = Arc::new(MockPhotoHttpClient {
            called: AtomicBool::new(false),
            response: RawHttpResponse {
                status: 200,
                location: None,
                content_type: "image/jpeg".to_string(),
                bytes: vec![0u8; MAX_PHOTO_BYTES + 1],
            },
        });
        let telegram_huge = TelegramService::with_options(
            Arc::clone(&store),
            TelegramOptions {
                transport: Some(transport.clone()),
                photo_http_client: Some(huge_http),
                dns_resolver: Some(public_dns.clone()),
                ..Default::default()
            },
        );
        let err = telegram_huge
            .send_photo(Some("100"), "https://cdn.example.com/huge.jpg", "cap", None, None)
            .await
            .expect_err("oversized photo must fail");
        assert!(err.to_string().contains("vượt quá giới hạn"));

        // 3. Valid public image falls back cleanly to multipart upload.
        let ok_http = Arc::new(MockPhotoHttpClient {
            called: AtomicBool::new(false),
            response: RawHttpResponse {
                status: 200,
                location: None,
                content_type: "image/jpeg".to_string(),
                bytes: vec![0xFF, 0xD8, 0xFF, 0xD9],
            },
        });
        let telegram_ok = TelegramService::with_options(
            Arc::clone(&store),
            TelegramOptions {
                transport: Some(transport.clone()),
                photo_http_client: Some(ok_http),
                dns_resolver: Some(public_dns),
                ..Default::default()
            },
        );
        let uploaded = telegram_ok
            .send_photo(Some("100"), "https://cdn.example.com/ok.jpg", "<b>Hi</b>", None, None)
            .await
            .expect("multipart fallback succeeds");
        assert_eq!(uploaded["message_id"], json!(99));
        let multiparts = transport.multiparts();
        assert_eq!(multiparts.len(), 1);
        assert!(multiparts[0].url.ends_with("/sendPhoto"));
        assert_eq!(multiparts[0].chat_id, "100");
        assert_eq!(multiparts[0].caption, "<b>Hi</b>");
        assert_eq!(multiparts[0].content_type, "image/jpeg");
        assert_eq!(multiparts[0].byte_len, 4);
    }

    #[tokio::test]
    async fn call_api_retries_http_429_respecting_retry_after() {
        let (_dir, store) = make_store();
        store
            .update_settings(SettingsPatch {
                telegram_bot_token: Some("999999:AAFakeRateLimitToken123456".to_string()),
                telegram_chat_id: Some("1001".to_string()),
                ..Default::default()
            })
            .expect("settings");

        let sleeps = Arc::new(Mutex::new(Vec::<u64>::new()));
        let sleeps_clone = Arc::clone(&sleeps);
        let call_count = Arc::new(AtomicUsize::new(0));
        let call_count_clone = Arc::clone(&call_count);

        let transport = MockTransport::with_responder(Arc::new(move |_url, _payload, _timeout| {
            let n = call_count_clone.fetch_add(1, Ordering::SeqCst) + 1;
            Box::pin(async move {
                if n == 1 {
                    Ok((
                        429,
                        json!({
                            "ok": false,
                            "error_code": 429,
                            "description": "Too Many Requests: retry after 3",
                            "parameters": { "retry_after": 3 }
                        }),
                    ))
                } else {
                    Ok((200, json!({ "ok": true, "result": { "message_id": 42 } })))
                }
            })
        }));

        let telegram = TelegramService::with_options(
            Arc::clone(&store),
            TelegramOptions {
                sleep_fn: Arc::new(move |ms| {
                    sleeps_clone.lock().expect("sleeps").push(ms);
                    Box::pin(async {})
                }),
                transport: Some(transport),
                ..Default::default()
            },
        );

        let res = telegram
            .send_message(Some("1001"), "<b>Hello</b>", None, None)
            .await
            .expect("should succeed after 429 retry");
        assert_eq!(res["message_id"], json!(42));
        assert_eq!(call_count.load(Ordering::SeqCst), 2);
        assert_eq!(*sleeps.lock().expect("sleeps"), vec![3500]);
    }

    #[tokio::test]
    async fn polling_poll_gen_prevents_overlap_and_redacts_error_tokens() {
        let (_dir, store) = make_store();
        store
            .update_settings(SettingsPatch {
                telegram_bot_token: Some("123456:SECRET_TOK_ABC".to_string()),
                telegram_chat_id: Some("1001".to_string()),
                enable_bot_commands: Some(true),
                ..Default::default()
            })
            .expect("settings");

        let sleeps = Arc::new(Mutex::new(Vec::<u64>::new()));
        let sleeps_clone = Arc::clone(&sleeps);
        let first_in_flight = Arc::new(Notify::new());
        let first_in_flight_tx = Arc::clone(&first_in_flight);
        let done_notify = Arc::new(Notify::new());
        let done_notify_tx = Arc::clone(&done_notify);
        let poll_calls = Arc::new(AtomicUsize::new(0));
        let poll_calls_clone = Arc::clone(&poll_calls);

        let transport = MockTransport::with_responder(Arc::new(move |url, _payload, _timeout| {
            let method = url.rsplit('/').next().unwrap_or("").to_string();
            let first_in_flight_tx = Arc::clone(&first_in_flight_tx);
            let done_notify_tx = Arc::clone(&done_notify_tx);
            let poll_calls_clone = Arc::clone(&poll_calls_clone);
            Box::pin(async move {
                if method == "setMyCommands" {
                    return Ok((200, json!({ "ok": true, "result": true })));
                }
                let n = poll_calls_clone.fetch_add(1, Ordering::SeqCst) + 1;
                if n == 1 {
                    first_in_flight_tx.notify_one();
                    // Park until cancelled by restart_polling().
                    std::future::pending::<()>().await;
                }
                if n == 2 || n == 3 {
                    return Err(AppError::TelegramApi {
                        message: "Request failed: https://api.telegram.org/bot123456:SECRET_TOK_ABC/getUpdates"
                            .to_string(),
                        error_code: None,
                        retry_after: None,
                        is_timeout: false,
                    });
                }
                if n == 4 {
                    // Also verify 409 Conflict is handled gracefully without crashing.
                    return Ok((
                        409,
                        json!({
                            "ok": false,
                            "error_code": 409,
                            "description": "Conflict: terminated by other getUpdates request"
                        }),
                    ));
                }
                done_notify_tx.notify_one();
                std::future::pending::<AppResult<(u16, Value)>>().await
            })
        }));

        let telegram = TelegramService::with_options(
            Arc::clone(&store),
            TelegramOptions {
                sleep_fn: Arc::new(move |ms| {
                    sleeps_clone.lock().expect("sleeps").push(ms);
                    Box::pin(tokio::task::yield_now())
                }),
                transport: Some(transport),
                ..Default::default()
            },
        );

        telegram.start_polling();
        let gen1 = telegram.current_poll_gen();
        assert_eq!(gen1, 1);

        // Wait until first poll is in-flight, then restart_polling() to invalidate gen1.
        tokio::time::timeout(Duration::from_secs(2), first_in_flight.notified())
            .await
            .expect("first poll should enter transport");
        telegram.restart_polling();
        let gen2 = telegram.current_poll_gen();
        assert!(gen2 > gen1, "restart_polling must advance poll_gen");

        // Wait until gen2 completes error retries + 409 conflict and enters next cycle.
        tokio::time::timeout(Duration::from_secs(2), done_notify.notified())
            .await
            .expect("second gen should complete error + 409 retries");
        telegram.stop_polling();

        let recorded_sleeps = sleeps.lock().expect("sleeps").clone();
        assert!(
            recorded_sleeps.contains(&3000) && recorded_sleeps.contains(&6000),
            "Expected exponential error backoff 3000ms and 6000ms, got {:?}",
            recorded_sleeps
        );

        let warn_logs: Vec<_> = store
            .get_logs(20)
            .into_iter()
            .filter(|l| l.level == LogLevel::Warn)
            .collect();
        assert!(!warn_logs.is_empty(), "Polling error must be logged");
        for log in &warn_logs {
            assert!(
                !log.message.contains("SECRET_TOK_ABC"),
                "Bot token leaked into store log: {}",
                log.message
            );
        }
    }

    #[tokio::test]
    async fn polling_internal_timeout_reschedules_while_external_stop_exits() {
        let (_dir, store) = make_store();
        store
            .update_settings(SettingsPatch {
                telegram_bot_token: Some("999999:AAFakeTimeoutToken123456789".to_string()),
                telegram_chat_id: Some("1001".to_string()),
                enable_bot_commands: Some(true),
                ..Default::default()
            })
            .expect("settings");

        // Case 1: Internal timeout MUST reschedule polling with timeout backoff (1500ms).
        let sleeps = Arc::new(Mutex::new(Vec::<u64>::new()));
        let sleeps_clone = Arc::clone(&sleeps);
        let calls = Arc::new(AtomicUsize::new(0));
        let calls_clone = Arc::clone(&calls);
        let second_call_notify = Arc::new(Notify::new());
        let second_call_tx = Arc::clone(&second_call_notify);

        let timeout_transport =
            MockTransport::with_responder(Arc::new(move |url, _payload, _timeout| {
                let method = url.rsplit('/').next().unwrap_or("").to_string();
                let calls_clone = Arc::clone(&calls_clone);
                let second_call_tx = Arc::clone(&second_call_tx);
                Box::pin(async move {
                    if method == "setMyCommands" {
                        return Ok((200, json!({ "ok": true, "result": true })));
                    }
                    let n = calls_clone.fetch_add(1, Ordering::SeqCst) + 1;
                    if n == 1 {
                        return Err(AppError::TelegramApi {
                            message: "Timeout chờ phản hồi Telegram API".to_string(),
                            error_code: None,
                            retry_after: None,
                            is_timeout: true,
                        });
                    }
                    second_call_tx.notify_one();
                    std::future::pending::<AppResult<(u16, Value)>>().await
                })
            }));

        let telegram = TelegramService::with_options(
            Arc::clone(&store),
            TelegramOptions {
                sleep_fn: Arc::new(move |ms| {
                    sleeps_clone.lock().expect("sleeps").push(ms);
                    Box::pin(tokio::task::yield_now())
                }),
                transport: Some(timeout_transport),
                ..Default::default()
            },
        );

        telegram.start_polling();
        tokio::time::timeout(Duration::from_secs(2), second_call_notify.notified())
            .await
            .expect("internal timeout must reschedule next poll");
        telegram.stop_polling();

        let recorded = sleeps.lock().expect("sleeps").clone();
        assert!(
            recorded.iter().any(|&ms| (1000..=15_000).contains(&ms)),
            "Expected timeout backoff in [1000, 15000]ms, got {:?}",
            recorded
        );

        // Case 2: External stop_polling() exits immediately without scheduling retry backoff.
        let ext_sleeps = Arc::new(Mutex::new(Vec::<u64>::new()));
        let ext_sleeps_clone = Arc::clone(&ext_sleeps);
        let entered = Arc::new(Notify::new());
        let entered_tx = Arc::clone(&entered);

        let cancel_transport =
            MockTransport::with_responder(Arc::new(move |url, _payload, _timeout| {
                let method = url.rsplit('/').next().unwrap_or("").to_string();
                let entered_tx = Arc::clone(&entered_tx);
                Box::pin(async move {
                    if method == "setMyCommands" {
                        return Ok((200, json!({ "ok": true, "result": true })));
                    }
                    entered_tx.notify_one();
                    std::future::pending::<AppResult<(u16, Value)>>().await
                })
            }));

        let ext_telegram = TelegramService::with_options(
            Arc::clone(&store),
            TelegramOptions {
                sleep_fn: Arc::new(move |ms| {
                    ext_sleeps_clone.lock().expect("ext sleeps").push(ms);
                    Box::pin(tokio::task::yield_now())
                }),
                transport: Some(cancel_transport),
                ..Default::default()
            },
        );

        ext_telegram.start_polling();
        tokio::time::timeout(Duration::from_secs(2), entered.notified())
            .await
            .expect("poll entered");
        ext_telegram.stop_polling();
        tokio::time::sleep(Duration::from_millis(30)).await;

        let ext_recorded = ext_sleeps.lock().expect("ext sleeps").clone();
        assert_eq!(
            ext_recorded,
            vec![POLL_INITIAL_DELAY_MS],
            "External stop_polling() must NOT schedule retry backoff"
        );
    }

    #[tokio::test]
    async fn send_test_message_and_detect_recent_chats_resume_polling() {
        let (_dir, store) = make_store();
        store
            .update_settings(SettingsPatch {
                telegram_bot_token: Some("123456:TEST_TOKEN".to_string()),
                telegram_chat_id: Some("1000".to_string()),
                enable_bot_commands: Some(true),
                ..Default::default()
            })
            .expect("settings");

        let transport = MockTransport::with_responder(Arc::new(|url, payload, _timeout| {
            let method = url.rsplit('/').next().unwrap_or("").to_string();
            let timeout = payload.get("timeout").and_then(Value::as_u64).unwrap_or(0);
            Box::pin(async move {
                match method.as_str() {
                    "getMe" => Ok((
                        200,
                        json!({
                            "ok": true,
                            "result": {
                                "id": 777,
                                "is_bot": true,
                                "first_name": "FB Notifier",
                                "username": "fb_notifier_bot"
                            }
                        }),
                    )),
                    "getUpdates" if timeout == 0 => Ok((
                        200,
                        json!({
                            "ok": true,
                            "result": [
                                {
                                    "update_id": 1,
                                    "message": {
                                        "chat": {
                                            "id": 1000,
                                            "type": "private",
                                            "first_name": "Nguyen",
                                            "last_name": "An",
                                            "username": "nguyenan"
                                        }
                                    }
                                },
                                {
                                    "update_id": 2,
                                    "channel_post": {
                                        "chat": {
                                            "id": -100555,
                                            "type": "channel",
                                            "title": "Deals Channel"
                                        }
                                    }
                                }
                            ]
                        }),
                    )),
                    "getUpdates" => std::future::pending().await,
                    _ => Ok((200, json!({ "ok": true, "result": { "message_id": 1 } }))),
                }
            })
        }));

        let telegram = TelegramService::with_options(
            Arc::clone(&store),
            TelegramOptions {
                transport: Some(transport),
                ..Default::default()
            },
        );

        let bot = telegram
            .send_test_message(None, None)
            .await
            .expect("send_test_message");
        assert_eq!(bot.username, "fb_notifier_bot");

        telegram.start_polling();
        let gen_before = telegram.current_poll_gen();
        let chats = telegram
            .detect_recent_chats(None)
            .await
            .expect("detect_recent_chats");
        assert_eq!(chats.len(), 2);
        assert_eq!(chats[0].id, "1000");
        assert_eq!(chats[0].title, "Nguyen An");
        assert_eq!(chats[1].id, "-100555");
        assert_eq!(chats[1].title, "Deals Channel");
        assert!(
            telegram.current_poll_gen() > gen_before,
            "detect_recent_chats should stop and cleanly restart polling"
        );
        telegram.stop_polling();
    }

    #[test]
    fn pin_attempts_prunes_expired_entries_above_1000() {
        let (_dir, store) = make_store();
        store
            .update_settings(SettingsPatch {
                telegram_bot_token: Some("123456:TEST_TOKEN".to_string()),
                telegram_chat_id: Some("1000".to_string()),
                allow_public_bot_access: Some(true),
                bot_access_pin: Some("9999".to_string()),
                ..Default::default()
            })
            .expect("settings");

        let clock = Arc::new(AtomicI64::new(1_700_000_000_000));
        let clock_clone = Arc::clone(&clock);
        let telegram = TelegramService::with_options(
            Arc::clone(&store),
            TelegramOptions {
                max_pin_attempts: 2,
                pin_lockout_ms: 60_000,
                now_fn: Arc::new(move || clock_clone.load(Ordering::SeqCst)),
                transport: Some(MockTransport::ok()),
                ..Default::default()
            },
        );

        // Seed 1,001 expired entries (some expired lockouts, some stale partial failures).
        {
            let mut map = telegram.pin_attempts.lock().expect("pin_attempts lock");
            for i in 0..1001i64 {
                map.insert(
                    format!("old_{i}"),
                    PinAttemptState {
                        failures: 1,
                        locked_until: if i % 2 == 0 {
                            1_700_000_030_000
                        } else {
                            0
                        },
                        last_attempt_at: 1_700_000_000_000,
                    },
                );
            }
            // Add one active unexpired lockout that must survive pruning.
            map.insert(
                "active_locked".to_string(),
                PinAttemptState {
                    failures: 2,
                    locked_until: 1_700_000_200_000,
                    last_attempt_at: 1_700_000_140_000,
                },
            );
        }

        // Advance clock past expiry of the 1,001 seeded entries, then trigger a failed PIN attempt.
        clock.store(1_700_000_100_000, Ordering::SeqCst);
        let res = telegram.ensure_authorized(&make_chat(5000, "NewGuest"), "/unlock 0000");
        assert!(!res.allowed);

        let map = telegram.pin_attempts.lock().expect("pin_attempts lock");
        assert_eq!(map.len(), 2, "all 1001 expired entries must be pruned");
        assert!(map.contains_key("active_locked"));
        assert!(map.contains_key("5000"));
    }
}
