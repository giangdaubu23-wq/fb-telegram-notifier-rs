# FB → Telegram Notifier (Rust Rewrite) — Technical Architecture & Specification

> **Status**: Wave 0 Authoritative Specification  
> **Target Project Root**: `C:\Users\Admin\.gemini\antigravity\scratch\fb-telegram-notifier-rs`  
> **Legacy Reference (READ-ONLY — NEVER MODIFY)**: `C:\Users\Admin\.gemini\antigravity\scratch\fb-telegram-notifier`  
> **Target Toolchain**: Rust Edition `2021`, `x86_64-pc-windows-gnu` (zero MSVC, zero OpenSSL, zero C build scripts)

This document is the **single source of truth** for all 12 parallel Rust specialist engineers. Every crate version, module path, public struct/enum/trait/function signature, JSON `serde` field name, REST API contract, CDP browser protocol flow, Telegram RBAC rule, monitor dedup invariant, and security checklist item (`FB-C1`..`FB-L2`, `FB-REG1`..`FB-REG3`) defined below MUST be implemented verbatim so all modules compile together cleanly on first integration with 100% functional and security parity.

---

## 1. Cargo.toml Manifest & Dependency Strategy

### 1.1 Windows-GNU Zero-C-Dependency Guarantee
- **NO OpenSSL** and **NO MSVC** (`cl.exe`).
- `reqwest` MUST disable default features and enable `native-tls` (on Windows this binds directly to built-in Windows **Schannel** via pure-Rust `schannel` crate, avoiding `aws-lc-rs`/`ring` C/ASM toolchains).
- `tokio-tungstenite` MUST disable TLS features (local Chromium CDP connects strictly to `ws://127.0.0.1:<port>/...`).
- `unicode-normalization` is included so Vietnamese NFD diacritic stripping in `post_age.rs` produces byte-for-byte identical post fingerprints (`fp_<16-hex>`) to the legacy Node.js implementation.
- `rand` is pinned to `0.8` to avoid `0.9` API renames across parallel modules.
- **UTF-8 Safety Rule (MANDATORY across all modules)**: Never slice `&str` by byte index (e.g., `&s[..1500]` will panic on Vietnamese diacritics or emoji). Always truncate by Unicode scalar count: `s.chars().take(max_chars).collect::<String>()` or `char_indices()`.

### 1.2 Exact `Cargo.toml`

```toml
[package]
name = "fb-telegram-notifier"
version = "1.0.0"
edition = "2021"
rust-version = "1.78"
description = "Theo dõi bài đăng mới nhất từ các trang Facebook cụ thể và gửi thông báo qua Telegram Bot (Rust)"

[lib]
name = "fb_telegram_notifier"
path = "src/lib.rs"

[[bin]]
name = "fb-telegram-notifier"
path = "src/main.rs"

[[bin]]
name = "fb-login"
path = "src/bin/fb_login.rs"

[dependencies]
anyhow = "1"
async-trait = "0.1"
axum = { version = "0.7", features = ["macros"] }
bytes = "1"
chrono = { version = "0.4", features = ["serde", "clock"] }
dotenvy = "0.15"
futures-util = "0.3"
hex = "0.4"
html-escape = "0.2"
http = "1"
http-body-util = "0.1"
percent-encoding = "2"
quick-xml = "0.37"
rand = "0.8"
regex = "1"
reqwest = { version = "0.12", default-features = false, features = ["native-tls", "json", "multipart", "stream", "gzip", "charset", "http2"] }
scraper = "0.22"
serde = { version = "1", features = ["derive"] }
serde_json = "1"
sha2 = "0.10"
subtle = "2"
thiserror = "2"
tokio = { version = "1", features = ["full"] }
tokio-tungstenite = { version = "0.24", default-features = false, features = ["connect", "handshake"] }
tower = { version = "0.5", features = ["util"] }
tower-http = { version = "0.6", features = ["fs", "limit", "trace"] }
tracing = "0.1"
tracing-subscriber = { version = "0.3", features = ["env-filter"] }
unicode-normalization = "0.1"
url = "2"
uuid = { version = "1", features = ["v4"] }

[dev-dependencies]
tempfile = "3"
```

---

## 2. Exact Project & Module Layout

```text
fb-telegram-notifier-rs/
├── Cargo.toml
├── .env.example
├── .gitignore
├── README.md
├── start.bat                         # Escapes -^>, waits for /api/health, launches browser, runs fb-telegram-notifier.exe
├── login-facebook.bat                # Runs fb-login.exe
├── docs/
│   └── ARCHITECTURE.md               # This specification
├── public/                           # 100% compatible static Web Dashboard (copied verbatim from legacy public/)
│   ├── index.html
│   ├── styles.css
│   └── app.js
├── src/
│   ├── lib.rs                        # Public module exports
│   ├── main.rs                       # Main binary: dotenvy, tracing, bind check, Axum server + scheduler + polling + Ctrl-C shutdown
│   ├── bin/
│   │   └── fb_login.rs               # Interactive Facebook login binary via visible Chromium + CDP cookie polling
│   ├── config.rs                     # EnvProvider trait, SystemEnv, MockEnv, ServerConfig, bind validation
│   ├── error.rs                      # AppError (thiserror) + ScraperError + HTTP status mapping
│   ├── models.rs                     # ALL shared data structures + camelCase Serde contracts
│   ├── utils/
│   │   ├── mod.rs
│   │   ├── network_safety.rs         # sanitize_http_url, IP checks, DNS/redirect SSRF protection, safe_fetch_bytes
│   │   ├── facebook_url.rs           # normalize_facebook_page_url, clean_facebook_post_url, extract_stable_post_id
│   │   ├── post_age.rs               # parse_facebook_timestamp_age_minutes, build_post_fingerprint, strip_vietnamese_diacritics
│   │   ├── browser_finder.rs         # validate_browser_executable_path, find_browser_executable, get_browser_display_name
│   │   └── schedule.rs               # parse_time_to_minutes, normalize_time_string, is_within_active_hours, pick_random_interval_ms
│   ├── services/
│   │   ├── mod.rs
│   │   ├── store.rs                  # Atomic JSON store, corrupt .bak recovery, env precedence, secret masking, cookies, session status
│   │   ├── rss_fetcher.rs            # Single-pass XML entity decoder, RSS 2.0 & Atom parser, 2MB/15s SSRF-safe fetcher
│   │   ├── facebook_scraper.rs       # CDP client, SharedBrowserPool mutex, Relay/GraphQL JSON extractor, DOM fallback, pinned/actor checks
│   │   ├── telegram.rs               # Telegram Bot API client, 429 retry, polling w/ poll_gen, RBAC Admin/PIN/lockout, commands & callbacks
│   │   └── monitor.rs                # Sequential queue, active-hours scheduler w/ gen counter, dedup, pinned posts, mark-seen-after-send
│   └── server.rs                     # Axum Router, ApiSecurity middleware (Host/Token/CSRF), all REST endpoints, login child manager
└── tests/
    ├── core_tests.rs                 # Core functional parity tests (mirrors legacy tests/core.test.js)
    └── security_regression_tests.rs  # Security & regression parity tests (FB-C1..FB-L2, FB-REG1..FB-REG3)
```

### `src/lib.rs` Exports

```rust
pub mod config;
pub mod error;
pub mod models;
pub mod server;
pub mod services;
pub mod utils;
```

---

## 3. Core Types, Errors & Config Contracts

### 3.1 `src/error.rs`

```rust
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use serde_json::json;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum AppError {
    #[error("{0}")]
    BadRequest(String),

    #[error("{0}")]
    Unauthorized(String),

    #[error("{0}")]
    Forbidden(String),

    #[error("{0}")]
    NotFound(String),

    #[error("{0}")]
    Conflict(String),

    #[error("{message}")]
    Scraper {
        message: String,
        auth_required: bool,
    },

    #[error("{message}")]
    TelegramApi {
        message: String,
        error_code: Option<u16>,
        retry_after: Option<u64>,
        is_timeout: bool,
    },

    #[error("HTTP {status}: {message}")]
    HttpUpstream {
        status: u16,
        message: String,
    },

    #[error("{0}")]
    Io(#[from] std::io::Error),

    #[error("{0}")]
    Internal(String),
}

impl AppError {
    pub fn scraper(message: impl Into<String>, auth_required: bool) -> Self {
        Self::Scraper {
            message: message.into(),
            auth_required,
        }
    }

    pub fn auth_required(&self) -> bool {
        matches!(self, Self::Scraper { auth_required: true, .. })
    }

    pub fn status_code(&self) -> StatusCode {
        match self {
            Self::BadRequest(_) => StatusCode::BAD_REQUEST,
            Self::Unauthorized(_) => StatusCode::UNAUTHORIZED,
            Self::Forbidden(_) => StatusCode::FORBIDDEN,
            Self::NotFound(_) => StatusCode::NOT_FOUND,
            Self::Conflict(_) => StatusCode::CONFLICT,
            Self::Scraper { .. } | Self::TelegramApi { .. } | Self::HttpUpstream { .. } => {
                StatusCode::BAD_REQUEST
            }
            Self::Io(_) | Self::Internal(_) => StatusCode::INTERNAL_SERVER_ERROR,
        }
    }
}

impl IntoResponse for AppError {
    fn into_response(self) -> Response {
        let status = self.status_code();
        let body = json!({
            "ok": false,
            "error": self.to_string(),
        });
        (status, axum::Json(body)).into_response()
    }
}

pub type AppResult<T> = Result<T, AppError>;
```

### 3.2 `src/config.rs`

To allow parallel unit tests (especially `FB-H5`) without mutating process-global `std::env`, environment reads go through the `EnvProvider` trait:

```rust
use std::collections::HashMap;
use std::sync::Arc;
use crate::error::{AppError, AppResult};

pub trait EnvProvider: Send + Sync {
    fn get_var(&self, key: &str) -> Option<String>;

    fn get_trimmed(&self, key: &str) -> String {
        self.get_var(key).map(|v| v.trim().to_string()).unwrap_or_default()
    }
}

/// Production provider reading live process environment variables.
#[derive(Debug, Default, Clone)]
pub struct SystemEnv;

impl EnvProvider for SystemEnv {
    fn get_var(&self, key: &str) -> Option<String> {
        std::env::var(key).ok()
    }
}

/// Deterministic in-memory provider for isolated unit tests.
#[derive(Debug, Default, Clone)]
pub struct MockEnv {
    vars: HashMap<String, String>,
}

impl MockEnv {
    pub fn new() -> Self { Self::default() }
    pub fn from_pairs<I, K, V>(pairs: I) -> Self
    where
        I: IntoIterator<Item = (K, V)>,
        K: Into<String>,
        V: Into<String>,
    {
        Self {
            vars: pairs.into_iter().map(|(k, v)| (k.into(), v.into())).collect(),
        }
    }
}

impl EnvProvider for MockEnv {
    fn get_var(&self, key: &str) -> Option<String> {
        self.vars.get(key).cloned()
    }
}

pub fn default_env() -> Arc<dyn EnvProvider> {
    Arc::new(SystemEnv)
}

pub fn is_loopback_host(host: &str) -> bool {
    matches!(
        host.trim().to_ascii_lowercase().as_str(),
        "127.0.0.1" | "localhost" | "::1" | "[::1]"
    )
}

/// Fail-closed bind guard (FB-C1):
/// - Defaults empty host to "127.0.0.1"
/// - Refuses non-loopback bind unless `api_token` is non-empty OR `allow_unauthenticated_lan == true`
pub fn validate_bind_config(
    host: &str,
    api_token: &str,
    allow_unauthenticated_lan: bool,
) -> AppResult<String> {
    let trimmed = host.trim();
    let effective_host = if trimmed.is_empty() { "127.0.0.1" } else { trimmed };
    let has_token = !api_token.trim().is_empty();
    if !is_loopback_host(effective_host) && !has_token && !allow_unauthenticated_lan {
        return Err(AppError::BadRequest(format!(
            "Từ chối lắng nghe trên địa chỉ không phải loopback (\"{}\") khi chưa cấu hình FB_API_TOKEN. Hãy dùng HOST=127.0.0.1 hoặc thiết lập FB_API_TOKEN trong .env.",
            effective_host
        )));
    }
    Ok(effective_host.to_string())
}

#[derive(Debug, Clone)]
pub struct ServerBindConfig {
    pub host: String,
    pub port: u16,
    pub api_token: String,
}

impl ServerBindConfig {
    pub fn from_env(env: &dyn EnvProvider) -> AppResult<Self> {
        let raw_host = env.get_trimmed("HOST");
        let api_token = env.get_trimmed("FB_API_TOKEN");
        let allow_lan = env.get_trimmed("FB_ALLOW_UNAUTHENTICATED_LAN") == "true";
        let host = validate_bind_config(&raw_host, &api_token, allow_lan)?;
        let port = env
            .get_trimmed("PORT")
            .parse::<u16>()
            .ok()
            .filter(|&p| p > 0)
            .unwrap_or(3456);
        Ok(Self { host, port, api_token })
    }
}
```

### 3.3 `src/models.rs` — Exact Data Schemas & `serde` Field Names

ALL JSON structs use `#[serde(rename_all = "camelCase")]` to match `data/store.json` and `public/app.js` 100%.

```rust
use serde::{Deserialize, Deserializer, Serialize};

/// Distinguishes JSON missing key (`None`) from explicit `null` (`Some(None)`) or value (`Some(Some(v))`).
pub fn deserialize_present<'de, D, T>(deserializer: D) -> Result<Option<Option<T>>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    Ok(Some(Option::deserialize(deserializer)?))
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "lowercase")]
pub enum PageMode {
    #[default]
    Browser,
    Rss,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum LogLevel {
    Info,
    Success,
    Warn,
    Error,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", default)]
pub struct Settings {
    pub telegram_bot_token: String,
    pub telegram_chat_id: String,
    pub check_interval_min_seconds: u32,
    pub check_interval_max_seconds: u32,
    pub active_hours_enabled: bool,
    pub active_start_time: String,
    pub active_end_time: String,
    pub auto_check_enabled: bool,
    pub headless: bool,
    pub chrome_path: String,
    pub send_photo: bool,
    pub first_run_notify_latest: bool,
    pub enable_bot_commands: bool,
    pub allow_public_bot_access: bool,
    pub bot_access_pin: String,
    pub pin_version: u64,
    pub max_posts_per_check: u32,
    pub max_post_age_minutes: u32,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            telegram_bot_token: String::new(),
            telegram_chat_id: String::new(),
            check_interval_min_seconds: 13,
            check_interval_max_seconds: 15,
            active_hours_enabled: true,
            active_start_time: "16:00".to_string(),
            active_end_time: "22:00".to_string(),
            auto_check_enabled: true,
            headless: true,
            chrome_path: String::new(),
            send_photo: true,
            first_run_notify_latest: false,
            enable_bot_commands: true,
            allow_public_bot_access: false, // FAIL-CLOSED (FB-C2)
            bot_access_pin: String::new(),
            pin_version: 1,
            max_posts_per_check: 5,
            max_post_age_minutes: 60,
        }
    }
}

/// Sanitized settings for HTTP responses (GET /api/state, PUT /api/settings).
/// NEVER exposes plaintext `telegramBotToken`, `botAccessPin`, `chromePath`, or internal `pinVersion`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct MaskedSettings {
    pub telegram_bot_token: String,       // Always ""
    pub has_telegram_bot_token: bool,
    pub telegram_bot_token_hint: String,  // "" | "****" | "abcd...wxyz"
    pub telegram_chat_id: String,
    pub check_interval_min_seconds: u32,
    pub check_interval_max_seconds: u32,
    pub active_hours_enabled: bool,
    pub active_start_time: String,
    pub active_end_time: String,
    pub auto_check_enabled: bool,
    pub headless: bool,
    pub chrome_path: String,              // Always ""
    pub send_photo: bool,
    pub first_run_notify_latest: bool,
    pub enable_bot_commands: bool,
    pub allow_public_bot_access: bool,
    pub bot_access_pin: String,           // Always ""
    pub has_bot_access_pin: bool,
    pub max_posts_per_check: u32,
    pub max_post_age_minutes: u32,
}

/// Request body for PUT /api/settings (also usable directly with Store::update_settings).
/// Uses flexible `serde_json::Value` for numeric fields so "", "   ", null, "0", 0, "not-a-number"
/// behave identically to JS (FB-M6).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct SettingsPatch {
    pub telegram_bot_token: Option<String>,
    pub clear_telegram_bot_token: Option<bool>,
    pub telegram_chat_id: Option<String>,
    pub check_interval_min_seconds: Option<serde_json::Value>,
    pub check_interval_max_seconds: Option<serde_json::Value>,
    pub active_hours_enabled: Option<bool>,
    pub active_start_time: Option<String>,
    pub active_end_time: Option<String>,
    pub auto_check_enabled: Option<bool>,
    pub headless: Option<bool>,
    /// Present if key "chromePath" appears in JSON at all (even as null or "") -> MUST reject with 400!
    #[serde(default, deserialize_with = "deserialize_present")]
    pub chrome_path: Option<Option<serde_json::Value>>,
    pub send_photo: Option<bool>,
    pub first_run_notify_latest: Option<bool>,
    pub enable_bot_commands: Option<bool>,
    pub allow_public_bot_access: Option<bool>,
    pub bot_access_pin: Option<String>,
    pub clear_bot_access_pin: Option<bool>,
    pub max_posts_per_check: Option<serde_json::Value>,
    pub max_post_age_minutes: Option<serde_json::Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct PageConfig {
    pub id: String,
    pub name: String,
    pub url: String,
    pub slug: String,
    #[serde(default)]
    pub mode: PageMode,
    #[serde(default)]
    pub rss_url: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub seen_post_ids: Vec<String>,
    #[serde(default)]
    pub seen_fingerprints: Vec<String>,
    #[serde(default)]
    pub last_post_id: Option<String>,
    #[serde(default)]
    pub last_post_url: Option<String>,
    #[serde(default)]
    pub last_checked_at: Option<String>,
    #[serde(default)]
    pub last_success_at: Option<String>,
    #[serde(default)]
    pub last_error: Option<String>,
    #[serde(default)]
    pub auth_required: bool,
    #[serde(default)]
    pub consecutive_errors: u32,
    #[serde(default)]
    pub created_at: String,
}

fn default_true() -> bool { true }

/// POST /api/pages request body
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct AddPageRequest {
    pub url: String,
    pub name: Option<String>,
    pub mode: Option<String>,
    pub rss_url: Option<String>,
    pub enabled: Option<bool>,
}

/// Strict HTTP allowlist for PATCH /api/pages/:id (FB-M6).
/// Unknown/internal fields (`seenPostIds`, `lastPostId`, `authRequired`, etc.) are silently ignored.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct HttpPagePatch {
    pub name: Option<String>,
    pub url: Option<String>,
    pub mode: Option<String>,
    pub rss_url: Option<String>,
    pub enabled: Option<bool>,
}

/// Internal patch used by MonitorService / TelegramService / Store.
#[derive(Debug, Clone, Default)]
pub struct InternalPagePatch {
    pub name: Option<String>,
    pub url: Option<String>,
    pub mode: Option<String>,
    pub rss_url: Option<String>,
    pub enabled: Option<bool>,
    pub seen_post_ids: Option<Vec<String>>,
    pub seen_fingerprints: Option<Vec<String>>,
    pub last_post_id: Option<Option<String>>,
    pub last_post_url: Option<Option<String>>,
    pub last_checked_at: Option<Option<String>>,
    pub last_success_at: Option<Option<String>>,
    pub last_error: Option<Option<String>>,
    pub auth_required: Option<bool>,
    pub consecutive_errors: Option<u32>,
}

impl From<HttpPagePatch> for InternalPagePatch {
    fn from(p: HttpPagePatch) -> Self {
        Self {
            name: p.name,
            url: p.url,
            mode: p.mode,
            rss_url: p.rss_url,
            enabled: p.enabled,
            ..Default::default()
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct Subscriber {
    pub chat_id: String,
    pub title: String,
    #[serde(default)]
    pub username: String,
    #[serde(rename = "type", default = "default_private")]
    pub chat_type: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_true")]
    pub authorized: bool,
    #[serde(default = "default_one")]
    pub pin_version: u64,
    #[serde(default)]
    pub pin_digest: String,
    #[serde(default)]
    pub joined_at: String,
    #[serde(default)]
    pub last_active_at: String,
}

fn default_private() -> String { "private".to_string() }
fn default_one() -> u64 { 1 }

#[derive(Debug, Clone, Default)]
pub struct UpsertSubscriberInput {
    pub chat_id: String,
    pub title: Option<String>,
    pub username: Option<String>,
    pub chat_type: Option<String>,
    pub enabled: Option<bool>,
    pub authorized: Option<bool>,
    pub pin_version: Option<u64>,
    pub pin_digest: Option<String>,
}

#[derive(Debug, Clone)]
pub struct UpsertSubscriberResult {
    pub subscriber: Subscriber,
    pub is_new: bool,
}

/// Strict HTTP allowlist for PATCH /api/subscribers/:chatId
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct HttpSubscriberPatch {
    pub enabled: Option<bool>,
    pub authorized: Option<bool>,
    pub title: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub struct SubscriberPatch {
    pub enabled: Option<bool>,
    pub authorized: Option<bool>,
    pub title: Option<String>,
    pub pin_version: Option<u64>,
    pub pin_digest: Option<String>,
}

impl From<HttpSubscriberPatch> for SubscriberPatch {
    fn from(p: HttpSubscriberPatch) -> Self {
        Self {
            enabled: p.enabled,
            authorized: p.authorized,
            title: p.title,
            ..Default::default()
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct PostRecord {
    pub id: String,
    pub page_id: String,
    pub page_name: String,
    pub post_id: String,
    pub url: String,
    pub text: String,
    #[serde(default)]
    pub image_url: Option<String>,
    #[serde(default)]
    pub timestamp_text: String,
    pub notified: bool,
    #[serde(default)]
    pub notify_error: Option<String>,
    pub detected_at: String,
}

#[derive(Debug, Clone)]
pub struct NewPostRecord {
    pub page_id: String,
    pub page_name: String,
    pub post_id: String,
    pub url: String,
    pub text: String,
    pub image_url: Option<String>,
    pub timestamp_text: String,
    pub notified: bool,
    pub notify_error: Option<String>,
    pub detected_at: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct LogEntry {
    pub id: String,
    pub level: LogLevel,
    pub message: String,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StoreData {
    #[serde(default)]
    pub settings: Settings,
    #[serde(default)]
    pub pages: Vec<PageConfig>,
    #[serde(default)]
    pub subscribers: Vec<Subscriber>,
    #[serde(default)]
    pub posts: Vec<PostRecord>,
    #[serde(default)]
    pub logs: Vec<LogEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct StoredCookie {
    pub name: String,
    pub value: String,
    #[serde(default = "default_fb_domain")]
    pub domain: String,
    #[serde(default = "default_root_path")]
    pub path: String,
    #[serde(default)]
    pub http_only: bool,
    #[serde(default = "default_true")]
    pub secure: bool,
    #[serde(default = "default_lax")]
    pub same_site: String,
    #[serde(default = "default_neg_one")]
    pub expires: i64,
}

fn default_fb_domain() -> String { ".facebook.com".to_string() }
fn default_root_path() -> String { "/".to_string() }
fn default_lax() -> String { "Lax".to_string() }
fn default_neg_one() -> i64 { -1 }

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct SessionStatus {
    pub logged_in: bool,
    pub updated_at: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct ScrapedPost {
    pub post_id: String,
    pub url: String,
    pub text: String,
    pub image_url: Option<String>,
    pub timestamp_text: String,
    #[serde(default)]
    pub creation_time: Option<i64>,
    #[serde(default)]
    pub is_pinned: bool,
}

#[derive(Debug, Clone, Default)]
pub struct ScrapeResult {
    pub page_title: Option<String>,
    pub posts: Vec<ScrapedPost>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MonitorStatus {
    pub is_checking: bool,
    pub auto_check_enabled: bool,
    pub check_interval_min_seconds: u32,
    pub check_interval_max_seconds: u32,
    pub active_hours_enabled: bool,
    pub active_start_time: String,
    pub active_end_time: String,
    pub within_active_hours: bool,
    pub last_delay_seconds: Option<f64>,
    pub next_run_at: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuthStatus {
    pub has_cookies: bool,
    pub has_auth_cookies: bool,
    pub has_browser_profile: bool,
    pub fb_logged_in: bool,
    pub session_updated_at: Option<String>,
    pub is_login_window_open: bool,
    pub detected_browser_path: Option<String>,
    pub detected_browser_name: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AppStateResponse {
    pub settings: MaskedSettings,
    pub pages: Vec<PageConfig>,
    pub subscribers: Vec<Subscriber>,
    pub posts: Vec<PostRecord>,
    pub logs: Vec<LogEntry>,
    pub monitor: MonitorStatus,
    pub auth: AuthStatus,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PageCheckResult {
    pub page_id: String,
    pub page_name: String,
    pub found: usize,
    pub notified_count: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub failed_notify_count: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub skipped_old_count: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub is_first_run: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub latest_post: Option<ScrapedPost>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub auth_required: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct CheckAllSummary {
    pub checked: usize,
    pub notified: usize,
    pub errors: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub skipped: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(default)]
    pub results: Vec<PageCheckResult>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DetectedChat {
    pub id: String,
    #[serde(rename = "type")]
    pub chat_type: String,
    pub title: String,
    pub username: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TelegramBotInfo {
    pub id: i64,
    pub is_bot: bool,
    pub first_name: String,
    #[serde(default)]
    pub username: String,
}
```

---

## 4. Utility Modules (`src/utils/`)

### 4.1 `src/utils/network_safety.rs` (FB-H1, FB-H4)

#### Public Signatures
```rust
use std::net::IpAddr;
use std::sync::Arc;
use async_trait::async_trait;
use crate::error::AppResult;

#[async_trait]
pub trait DnsResolver: Send + Sync {
    async fn resolve(&self, host: &str) -> Result<Vec<IpAddr>, String>;
}

pub struct SystemDnsResolver; // Uses tokio::net::lookup_host((host, 80))

#[derive(Debug, Clone)]
pub struct SafeFetchOptions {
    pub timeout_ms: u64,          // default: 15_000
    pub max_bytes: usize,         // default: 2 * 1024 * 1024
    pub max_redirects: usize,     // default: 5
    pub headers: Vec<(String, String)>,
    pub resolver: Option<Arc<dyn DnsResolver>>,
}

impl Default for SafeFetchOptions { ... }

#[derive(Debug, Clone)]
pub struct SafeFetchResponse {
    pub bytes: Vec<u8>,
    pub content_type: String,
    pub final_url: String,
    pub status: u16,
}

/// Optional transport abstraction for unit testing redirect/size/timeout SSRF paths offline.
#[async_trait]
pub trait RawHttpClient: Send + Sync {
    async fn get_once(
        &self,
        url: &str,
        resolved_ips: &[IpAddr],
        headers: &[(String, String)],
        timeout_ms: u64,
        max_bytes: usize,
    ) -> AppResult<RawHttpResponse>;
}

#[derive(Debug, Clone)]
pub struct RawHttpResponse {
    pub status: u16,
    pub location: Option<String>,
    pub content_type: String,
    pub bytes: Vec<u8>,
}

pub fn sanitize_http_url(raw_url: &str) -> String;
pub fn is_private_or_reserved_ip(raw_ip: &str) -> bool;
pub fn validate_public_http_url_sync(raw_url: &str) -> AppResult<String>;
pub async fn assert_public_http_url(
    raw_url: &str,
    resolver: Option<&dyn DnsResolver>,
) -> AppResult<(String, Vec<IpAddr>)>;
pub async fn safe_fetch_bytes(
    raw_url: &str,
    options: SafeFetchOptions,
) -> AppResult<SafeFetchResponse>;
pub async fn safe_fetch_bytes_with_client(
    raw_url: &str,
    options: SafeFetchOptions,
    client: &dyn RawHttpClient,
) -> AppResult<SafeFetchResponse>;
```

#### Behavioral Rules
1. `sanitize_http_url`:
   - Reject ANY ASCII control char (`b <= 0x1F || b == 0x7F`) in `raw_url` BEFORE trimming.
   - Trim; return `""` if empty.
   - Parse with `url::Url::parse`. Scheme MUST be `"http"` or `"https"`. Must have non-empty `host_str()`. Return normalized `parsed.as_str().to_string()`.
2. `is_private_or_reserved_ip`:
   - Strip `[` `]` and IPv6 `%zone`. Parse as `IpAddr`; unparseable returns `true` (fail-closed).
   - **IPv4 blocked ranges**: `0.0.0.0/8`, `10.0.0.0/8`, `100.64.0.0/10`, `127.0.0.0/8`, `169.254.0.0/16`, `172.16.0.0/12`, `192.0.0.0/24`, `192.0.2.0/24`, `192.168.0.0/16`, `198.18.0.0/15`, `198.51.100.0/24`, `203.0.113.0/24`, `224.0.0.0/4`, `240.0.0.0/4` (`a >= 224`).
   - **IPv6 blocked ranges**: `::`, `::1`, IPv4-mapped `::ffff:0:0/96` (delegates to IPv4 check), IPv4-compatible `::/96` (delegates to IPv4 check), NAT64 `64:ff9b::/96` (delegates to IPv4 check), `fc00::/7`, `fe80::/10`, `fec0::/10`, `ff00::/8`, `100::/64`, `2001:db8::/32`.
3. `validate_public_http_url_sync`:
   - Calls `sanitize_http_url`; if empty -> `Err(BadRequest("URL không hợp lệ (chỉ chấp nhận http:// hoặc https://)"))`.
   - Blocks hostnames in `{"localhost", "localhost.localdomain", "ip6-localhost", "ip6-loopback", "metadata", "metadata.google.internal", "metadata.goog", "instance-data"}` OR ending with `.localhost`, `.local`, `.internal`, `.home.arpa` -> `Err(BadRequest("URL không được phép trỏ tới địa chỉ nội bộ (localhost/local)"))`.
   - If host is an IP literal and `is_private_or_reserved_ip` -> `Err(BadRequest("URL không được phép trỏ tới địa chỉ IP nội bộ hoặc loopback"))`.
4. `assert_public_http_url`:
   - Calls `validate_public_http_url_sync`. If IP literal, returns `(href, vec![ip])`.
   - Otherwise resolves all DNS records; if empty or ANY record is private/reserved -> `Err(BadRequest(format!("URL đích ({host}) phân giải tới địa chỉ nội bộ/riêng tư bị chặn")))`.
5. `safe_fetch_bytes`:
   - Uses `reqwest::ClientBuilder::new().redirect(reqwest::redirect::Policy::none())` and pins the validated `resolved_ips` via `.resolve_to_addrs(host, &socket_addrs)` to defeat DNS rebinding (TOCTOU)!
   - Applies overall `tokio::time::timeout(Duration::from_millis(timeout_ms), ...)`.
   - Manually follows up to `max_redirects` (5) `3xx` hops, re-running `assert_public_http_url` on each `Location` resolved against `current_url`.
   - Checks `Content-Length` before reading body AND streams `res.chunk().await` aborting immediately if `total > max_bytes`, returning error `"Dung lượng phản hồi vượt quá giới hạn {}MB"`.

---

### 4.2 `src/utils/facebook_url.rs` (FB-M5 #3)

#### Public Signatures
```rust
use crate::error::AppResult;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NormalizedFbPage {
    pub url: String,
    pub slug: String,
}

pub fn normalize_facebook_page_url(input: &str) -> AppResult<NormalizedFbPage>;
pub fn clean_facebook_post_url(href: &str) -> String;
pub fn extract_stable_post_id(url: &str, text: &str, image_url: Option<&str>) -> String;
```

#### Behavioral Rules
1. `normalize_facebook_page_url`:
   - Empty/whitespace -> `Err("URL trang Facebook không được để trống")`.
   - Explicit scheme matching `^[a-zA-Z][a-zA-Z0-9+.-]*:` that is NOT `http:` or `https:` -> `Err("URL trang Facebook không hợp lệ (chỉ hỗ trợ http/https)")`.
   - If not starting with `http://` or `https://`: strip leading `@`. If matches `(?i)^(www\.|m\.|mbasic\.|web\.)?(facebook|fb)\.com/`, prepend `"https://"`; else prepend `"https://www.facebook.com/"` + strip leading `/`.
   - Parse with `url::Url::parse`. Scheme MUST be `http` or `https`.
   - **Strict hostname check**: `host == "facebook.com" || host.ends_with(".facebook.com") || host == "fb.com" || host.ends_with(".fb.com")`. Otherwise -> `Err("URL phải thuộc tên miền facebook.com hoặc fb.com")`. (Blocks `evilfacebook.com`, `evilfb.com`!)
   - Strip trailing `/` from pathname.
   - If `clean_path == "/profile.php"`: extract `id` query param; if missing -> `Err("URL profile.php phải có tham số ?id=...")`; return `{ url: format!("https://www.facebook.com/profile.php?id={}", percent_encode(id)), slug: id }`.
   - Split non-empty path segments. If empty -> `Err("Thiếu tên trang (username/ID) trong URL Facebook")`.
   - If `segments.len() >= 2` and last segment lowercase is in `{"posts", "about", "photos", "videos", "reels", "mentions", "reviews", "followers", "following"}`: pop it.
   - Return `{ url: format!("https://www.facebook.com/{}", segments.join("/")), slug: segments.last().unwrap().to_string() }`.
2. `clean_facebook_post_url`:
   - Rejects empty or non-http(s) explicit scheme (`""`).
   - Resolves against base `https://www.facebook.com`. Checks scheme is `http`/`https`.
   - Retains ONLY query params in `{"story_fbid", "id", "fbid", "set", "v", "multi_permalinks"}` (preserving order of first appearance, overwriting value if repeated, matching `URLSearchParams.set`).
   - Strips trailing `/` from pathname. Returns `https://www.facebook.com{pathname}[?{qs}]`.
3. `extract_stable_post_id`:
   - If `url` parses cleanly:
     1. Query `story_fbid` -> `format!("story_{v}")`
     2. Query `fbid` -> `format!("fbid_{v}")`
     3. Query `v` -> `format!("video_{v}")`
     4. Path regex `(?i)/(?:posts|permalink|videos|reel|reels|photos/[^/]+)/([A-Za-z0-9._-]+)` -> `format!("fb_{cap1}")`
   - Fallback: `basis = format!("{}|{}", text.trim().chars().take(300).collect::<String>(), image_url.unwrap_or("").split('?').next().unwrap_or(""))`; `hash = hex::encode(sha256(basis))[..16]`; return `format!("hash_{hash}")`.

---

### 4.3 `src/utils/post_age.rs` (FB-M5 #1)

#### Public Signatures
```rust
#[derive(Debug, Clone)]
pub enum TimestampInput<'a> {
    Unix(i64),       // Unix seconds (< 1e12) or milliseconds (>= 1e12)
    Text(&'a str),
}

pub fn strip_vietnamese_diacritics(s: &str) -> String;
pub fn parse_facebook_timestamp_age_minutes(
    input: TimestampInput<'_>,
    now_ms: i64,
) -> Option<f64>;
pub fn build_post_fingerprint(text: &str, image_url: Option<&str>) -> Option<String>;
```

#### Behavioral Rules
1. `strip_vietnamese_diacritics(s)`:
   - Uses `unicode_normalization::UnicodeNormalization::nfd(s)`, removes combining diacritics `'\u{0300}'..='\u{036f}'`, replaces `'đ' | 'Đ'` with `'d'`.
2. `parse_facebook_timestamp_age_minutes`:
   - `TimestampInput::Unix(ts)`: `ts_ms = if ts < 1_000_000_000_000 { ts * 1000 } else { ts }`; `Some(((now_ms - ts_ms) as f64 / 60_000.0).max(0.0))`.
   - `TimestampInput::Text(raw)`: trim; empty -> `None`.
   - ISO 8601 (`^\d{4}-\d{2}-\d{2}[T\s]\d{2}:\d{2}`) or RFC 2822 (`^[A-Za-z]{3},\s+\d{1,2}\s+[A-Za-z]{3}\s+\d{4}\s+\d{2}:\d{2}`): parse via `chrono::DateTime::parse_from_rfc3339` / `parse_from_rfc2822` (plus naive ISO local fallback).
   - Diacritic-stripped lowercase normalized whitespace (`lower`):
     - `vua xong | just now | now | moi day` -> `Some(0.0)`
     - Seconds `^(\d+)\s*(?:giay|s|sec|secs|second|seconds)\b` -> `Some((n / 60.0).max(0.0))`
     - Minutes `^(\d+)\s*(?:phut|p|m|min|mins|minute|minutes)\b` -> `Some(n)`
     - Hours `^(\d+)\s*(?:gio|g|h|hr|hrs|hour|hours)\b` -> `Some(n * 60.0)`
     - Today `^(?:hom nay|today)\b` -> if `(\d{1,2}):(\d{2})(?:\s*(am|pm))?` present, compute local date on `now_ms`'s calendar day at `hours:mins:00`, return `max(0.0, (now_ms - d_ms) / 60_000.0)`; else `Some(0.0)`.
     - Yesterday `^(?:hom qua|yesterday)\b` -> same on previous local calendar day; if no time, `Some(1440.0)`.
     - Days `^(\d+)\s*(?:ngay|d|day|days)\b` -> `Some(n * 1440.0)`
     - Weeks `^(\d+)\s*(?:tuan|w|wk|wks|week|weeks)\b` -> `Some(n * 7.0 * 1440.0)`
     - Relative months `^(\d+)\s*(?:thang|mo|mos|month|months)(?:\s+truoc|\s+ago)?$` -> `Some(n * 30.0 * 1440.0)` (anchors at `$` so `"17 thang 10"` does NOT match!)
     - Years `^(\d+)\s*(?:nam|y|yr|yrs|year|years)\b` -> `Some(n * 365.0 * 1440.0)`
     - Vietnamese date: `(\d{1,2})\s*thang\s*(\d{1,2})(?:[,\s]+(?:nam\s*)?(\d{4}))?(?:\s*luc\s*(\d{1,2}):(\d{2}))?` (default hour=12, min=0; if year omitted and candidate > `now_ms + 2 days`, subtract 1 year!).
     - English Day Month: `(?:^|\b)(\d{1,2})\s+([a-z]+)(?:[,\s]+(\d{4}))?(?:\s+at\s+(\d{1,2}):(\d{2})(?:\s*(am|pm))?)?(?:\b|$)` where month is in `jan..dec` / `january..december` (including `sept`). Same year-rollover rule!
     - English Month Day: `(?:^|\b)([a-z]+)\s+(\d{1,2})(?!\d)...` (using Rust regex without lookahead: ensure char after day is not ASCII digit). Same year-rollover rule!
     - Fallback when 4-digit year `\b\d{4}\b` is present: parse RFC2822 / RFC3339 / common `YYYY-MM-DD` dates. Never invent year 2001!
3. `build_post_fingerprint`:
   - `norm_text`: `strip_vietnamese_diacritics(text).to_lowercase()`, remove `\b(?:xem them|an bot|see more|see less)\b`, collapse whitespace to single space, trim, take first 260 chars.
   - `image_stable_key`: if `image_url` is `Some(u)` and non-empty, parse URL and take last non-empty path segment (fallback: `u.split('?').next()`).
   - If both empty -> `None`.
   - Else `Some(format!("fp_{}", &hex::encode(sha256(format!("{norm_text}|{image_stable_key}")))[..16]))`.

---

### 4.4 `src/utils/browser_finder.rs` (FB-C1)

#### Public Signatures
```rust
use crate::config::EnvProvider;

pub const ALLOWED_BROWSER_BASENAMES: &[&str] = &[
    // Windows
    "browser.exe", "chrome.exe", "msedge.exe", "brave.exe", "chromium.exe",
    // macOS
    "coccoc", "google chrome", "microsoft edge", "chromium", "brave browser",
    // Linux
    "google-chrome", "google-chrome-stable", "chromium-browser",
    "microsoft-edge", "microsoft-edge-stable", "brave-browser", "coccoc-browser",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BrowserPathValidation {
    pub valid: bool,
    pub path: Option<String>,
    pub reason: Option<String>,
}

pub fn validate_browser_executable_path(
    custom_path: &str,
    check_exists: bool,
) -> BrowserPathValidation;

pub fn find_browser_executable(
    custom_path: Option<&str>,
    env: &dyn EnvProvider,
) -> Option<String>;

pub fn get_browser_display_name(executable_path: Option<&str>) -> &'static str;

/// Windows CreateProcess argument quoting helper (FB-REG1, exported in lib for both `fb-login` and integration tests).
pub fn quote_windows_arg(arg: &str) -> String;

/// Builds validated Chromium CLI args for interactive Facebook login (zero shell/PowerShell interpolation).
pub fn build_login_browser_args(
    executable_path: &str,
    profile_dir: &str,
    debug_port: u16,
) -> crate::error::AppResult<(String, Vec<String>)>;

/// Preserves previous logged-in status if login window closes in < 1500ms or before completing a cookie check (FB-M4).
pub fn should_preserve_session_on_close(
    elapsed_ms: u64,
    completed_cookie_check: bool,
    previously_logged_in: bool,
) -> bool;
```

#### Behavioral Rules
1. `validate_browser_executable_path`:
   - Trim; empty -> invalid.
   - Control chars (`b <= 0x1F || b == 0x7F`) -> invalid.
   - UNC paths: starts with `\\`, `//`, or case-insensitive `\\?\unc\` -> invalid (`"Không cho phép đường dẫn mạng UNC cho CHROME_PATH"`).
   - Extract basename splitting on BOTH `\` and `/` (take last non-empty segment) -> lowercase -> MUST be in `ALLOWED_BROWSER_BASENAMES`.
   - If `check_exists`: verify `Path::new(trimmed).is_file()`.
2. `find_browser_executable`:
   - Resolves `effective_custom` from `custom_path` (if `Some`) or `env.get_trimmed("CHROME_PATH")`.
   - If non-empty, validates with `check_exists = true`; returns it if valid, else `tracing::warn!` and falls back to auto-discovery.
   - Windows auto-discovery order:
     1. `{PROGRAMFILES}\CocCoc\Browser\Application\browser.exe`
     2. `{PROGRAMFILES(X86)}\CocCoc\Browser\Application\browser.exe`
     3. `{LOCALAPPDATA}\CocCoc\Browser\Application\browser.exe`
     4. `{PROGRAMFILES}\Google\Chrome\Application\chrome.exe`
     5. `{PROGRAMFILES(X86)}\Google\Chrome\Application\chrome.exe`
     6. `{LOCALAPPDATA}\Google\Chrome\Application\chrome.exe`
     7. `{PROGRAMFILES(X86)}\Microsoft\Edge\Application\msedge.exe`
     8. `{PROGRAMFILES}\Microsoft\Edge\Application\msedge.exe`
     9. `{LOCALAPPDATA}\BraveSoftware\Brave-Browser\Application\brave.exe`
3. `get_browser_display_name`:
   - `None` -> `"Trình duyệt"`; contains `"coccoc"` -> `"Cốc Cốc"`; `"chrome"` -> `"Chrome"`; `"msedge"` or `"edge"` -> `"Edge"`; `"brave"` -> `"Brave"`; else `"Trình duyệt"`.

---

### 4.5 `src/utils/schedule.rs`

#### Public Signatures
```rust
use chrono::{DateTime, Local};

pub fn parse_time_to_minutes(time_str: &str) -> Option<u32>;
pub fn normalize_time_string(time_str: &str, fallback: &str) -> String;
pub fn is_within_active_hours(
    now: DateTime<Local>,
    start_time: &str,
    end_time: &str,
) -> bool;
pub fn is_within_active_hours_hm(
    hour: u32,
    minute: u32,
    start_time: &str,
    end_time: &str,
) -> bool;
pub fn pick_random_interval_ms(min_seconds: u32, max_seconds: u32) -> u64;
pub fn pick_random_interval_ms_with(
    min_seconds: u32,
    max_seconds: u32,
    rand_unit: f64, // in [0.0, 1.0)
) -> u64;
```

#### Behavioral Rules
- `parse_time_to_minutes`: matches `^(\d{1,2}):(\d{2})$`, `h <= 23`, `min <= 59`, returns `h * 60 + min`.
- `is_within_active_hours_hm`: `[start, end)` half-open interval! If `start == end` or either unparseable -> `true`. If `start < end`: `cur >= start && cur < end`. Overnight (`start > end`): `cur >= start || cur < end`.
- `pick_random_interval_ms_with`: `min_s = min_seconds.max(3)`, `max_s = max_seconds.max(min_s)`, `min_ms = min_s as u64 * 1000`, `max_ms = max_s as u64 * 1000`, returns `min_ms + (rand_unit.clamp(0.0, 0.999999999) * ((max_ms - min_ms + 1) as f64)).floor() as u64`.

---

## 5. Services Layer (`src/services/`)

### 5.1 `src/services/store.rs` (FB-C1, FB-C2, FB-H2, FB-H4, FB-H5, FB-L2, FB-M6)

#### Public Signatures
```rust
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};
use crate::config::EnvProvider;
use crate::error::AppResult;
use crate::models::*;

pub fn make_secret_hint(secret: &str) -> String;
pub fn compute_pin_digest(pin: &str) -> String;
pub fn atomic_write_file_sync(target_path: &Path, content: &str) -> std::io::Result<()>;

pub struct Store {
    data_dir: PathBuf,
    store_path: PathBuf,
    cookies_path: PathBuf,
    profile_dir: PathBuf,
    session_status_path: PathBuf,
    env: Arc<dyn EnvProvider>,
    data: RwLock<StoreData>,
    #[cfg(test)]
    save_counter: std::sync::atomic::AtomicUsize,
}

impl Store {
    pub fn new(data_dir: impl Into<PathBuf>) -> AppResult<Self>;
    pub fn with_env(data_dir: impl Into<PathBuf>, env: Arc<dyn EnvProvider>) -> AppResult<Self>;

    pub fn data_dir(&self) -> &Path;
    pub fn store_path(&self) -> &Path;
    pub fn cookies_path(&self) -> &Path;
    pub fn profile_dir(&self) -> &Path;
    pub fn session_status_path(&self) -> &Path;
    pub fn env(&self) -> &dyn EnvProvider;

    // Settings
    pub fn get_settings(&self) -> Settings;
    pub fn get_masked_settings(&self) -> MaskedSettings;
    pub fn get_pin_version(&self) -> u64;
    pub fn get_pin_digest(&self) -> String;
    pub fn update_settings(&self, patch: SettingsPatch) -> AppResult<Settings>;

    // Pages
    pub fn get_pages(&self) -> Vec<PageConfig>;
    pub fn get_page(&self, id_or_slug: &str) -> Option<PageConfig>;
    pub fn add_page(&self, req: AddPageRequest) -> AppResult<PageConfig>;
    pub fn update_page(&self, id: &str, patch: InternalPagePatch) -> AppResult<PageConfig>;
    pub fn bulk_toggle_pages(&self, enabled: bool) -> AppResult<Vec<PageConfig>>;
    pub fn remove_page(&self, id_or_slug: &str) -> AppResult<PageConfig>;

    // Subscribers
    pub fn get_subscribers(&self) -> Vec<Subscriber>;
    pub fn get_subscriber(&self, chat_id: &str) -> Option<Subscriber>;
    pub fn upsert_subscriber(&self, input: UpsertSubscriberInput) -> AppResult<UpsertSubscriberResult>;
    pub fn update_subscriber(&self, chat_id: &str, patch: SubscriberPatch) -> AppResult<Subscriber>;
    pub fn remove_subscriber(&self, chat_id: &str) -> AppResult<Subscriber>;
    pub fn get_active_recipient_chat_ids(&self) -> Vec<String>;

    // Posts & Logs
    pub fn add_post_record(&self, record: NewPostRecord) -> AppResult<PostRecord>;
    pub fn get_posts(&self, limit: usize) -> Vec<PostRecord>;
    pub fn add_log(&self, level: LogLevel, message: impl Into<String>) -> AppResult<LogEntry>;
    pub fn get_logs(&self, limit: usize) -> Vec<LogEntry>;

    // Cookies & Browser Session
    pub fn has_cookies_file(&self) -> bool;
    pub fn has_browser_profile(&self) -> bool;
    pub fn get_session_status(&self) -> SessionStatus;
    pub fn save_session_status(&self, logged_in: bool) -> AppResult<()>;
    pub fn clear_browser_profile(&self) -> AppResult<()>;
    pub fn save_cookies_json(&self, raw_input: &str) -> AppResult<usize>;
    pub fn save_cookies_list(&self, cookies: &[StoredCookie]) -> AppResult<usize>;
    pub fn load_cookies(&self) -> Vec<StoredCookie>;
    pub fn has_auth_cookies(&self) -> bool;
    pub fn delete_cookies(&self) -> AppResult<()>;
}
```

#### Critical Persistence Invariants
1. **Default seed data**: Contains default page `id: "page_quocanhld"`, `name: "Quốc Anh (quocanhld)"`, `url: "https://www.facebook.com/quocanhld"`, `slug: "quocanhld"`, `mode: PageMode::Browser`, `enabled: true`, and 1 initial `info` log entry. NEVER seeds `TELEGRAM_BOT_TOKEN`, `TELEGRAM_CHAT_ID`, `BOT_ACCESS_PIN`, or `CHROME_PATH` from env into persisted `store.json`!
2. **Corrupt JSON vs Transient I/O (FB-H2)**:
   - `read_file_with_retry` retries 4 times (`25 * attempt` ms) on retryable Windows lock errors (`PermissionDenied` or raw OS codes 5, 32, 33).
   - If file not found (`NotFound`): initialize default store and save.
   - If `serde_json::from_str::<serde_json::Value>` fails OR root is not a JSON object: rename (or copy fallback) to `store.json.corrupt.<unix_ms>.bak`, log warning, create default store and save.
   - If non-syntax I/O error (e.g., locked file): return `Err(AppError::Io(e))` — **NEVER overwrite `store.json`**!
3. **Runtime `.env` Precedence (FB-H5)**:
   - `get_settings()` overlays non-empty `TELEGRAM_BOT_TOKEN`, `TELEGRAM_CHAT_ID`, `BOT_ACCESS_PIN` from `self.env`, and ALWAYS sets `chrome_path = self.env.get_trimmed("CHROME_PATH")`.
   - `prepare_data_for_disk()` ALWAYS sets `chrome_path = ""` and scrubs any `telegram_bot_token` / `telegram_chat_id` / `bot_access_pin` equal to the env var value before writing to disk.
4. **Settings Patch Validation**:
   - If `patch.chrome_path.is_some()` -> `Err(AppError::BadRequest("chromePath chỉ có thể cấu hình qua biến môi trường CHROME_PATH."))`.
   - Empty `telegram_bot_token` or `bot_access_pin` preserves existing stored value; explicit `clear_telegram_bot_token: Some(true)` or `clear_bot_access_pin: Some(true)` clears it.
   - Changing or clearing a non-empty `bot_access_pin` increments `pin_version += 1` (immediately invalidating prior subscriber PIN sessions!).
   - `max_post_age_minutes`: empty string `""`, whitespace `"   "`, `null`, or non-numeric string preserves existing value; `0` or `"0"` sets `0`; numeric clamped to `0..=43200`.
   - `check_interval_min_seconds` & `check_interval_max_seconds` clamped `3..=86400`, then `max = max.max(min)`.
   - `max_posts_per_check` clamped `1..=15`.
5. **RSS URL Validation in `add_page` and `update_page` (FB-H4)**:
   - If effective `mode == PageMode::Rss`: `rss_url` must be non-empty AND pass `validate_public_http_url_sync`.
   - If `mode == PageMode::Browser` and `rss_url` is non-empty: must also pass `validate_public_http_url_sync`.
6. **Single atomic save for `bulk_toggle_pages`** (FB-H2).
7. **Caps**: `seen_post_ids` max `300`, `seen_fingerprints` max `300`, `posts` max `100`, `logs` max `120`.
8. **Auth cookies (`has_auth_cookies`, FB-L2)**: requires BOTH `c_user` (non-empty trimmed) AND `xs` (non-empty trimmed).

---

### 5.2 `src/services/rss_fetcher.rs` (FB-H1, FB-H4, FB-M5 #2)

#### Public Signatures
```rust
use crate::error::AppResult;
use crate::models::{ScrapeResult, ScrapedPost};
use crate::utils::network_safety::{RawHttpClient, SafeFetchOptions};

pub const MAX_RSS_BYTES: usize = 2 * 1024 * 1024; // 2MB
pub const RSS_TIMEOUT_MS: u64 = 15_000;            // 15s

pub fn decode_xml_entities(input: &str) -> String;
pub fn strip_html(html: &str) -> String;
pub fn parse_rss_xml(xml: &str, max_posts: usize) -> Vec<ScrapedPost>;
pub async fn fetch_rss_posts(
    rss_url: &str,
    max_posts: usize,
    options: Option<SafeFetchOptions>,
) -> AppResult<ScrapeResult>;
pub async fn fetch_rss_posts_with_client(
    rss_url: &str,
    max_posts: usize,
    options: Option<SafeFetchOptions>,
    client: &dyn RawHttpClient,
) -> AppResult<ScrapeResult>;
```

#### Behavioral Rules
1. `decode_xml_entities`:
   - Strip `<![CDATA[...]]>` wrappers (non-greedy across newlines).
   - Single-pass regex replacing `&(?:#x([0-9a-fA-F]+)|#(\d+)|(lt|gt|quot|apos|amp));` (case-insensitive):
     - Numeric hex/dec parsed to `u32` and converted via `char::from_u32(code)` (preserves emoji `> 0xFFFF` like `&#128293;` -> `🔥`, `&#x1F680;` -> `🚀`).
     - Named entities decoded in the SAME single pass so `&amp;lt;` -> `&lt;` and NEVER double-unescapes to `<`!
2. `strip_html`:
   - `decode_xml_entities` -> replace `(?i)<br\s*/?>` and `(?i)</p>` with `"\n"` -> remove `<[^>]+>` -> collapse `\n{3,}` to `"\n\n"` -> trim.
3. `parse_rss_xml`:
   - Extracts RSS 2.0 `<item[\s>]([\s\S]*?)</item>` (up to `max_posts`):
     - `title`, `description` (preferring `<content:encoded>` over `<description>`), `link`, `guid`, `pubDate`, image from `<enclosure url=...>`, `<media:content|thumbnail url=...>`, or `<img src=...>`.
     - Sanitizes ALL links and image URLs through `sanitize_http_url` (strips `javascript:`, `data:`, `vbscript:`!).
     - `post_url = non_empty(sanitize(raw_link)).or(non_empty(sanitize(raw_guid))).unwrap_or("")`.
     - `post_id = resolve_rss_post_id(post_url, raw_guid, text, image_url)`:
       1. If `post_url` yields non-`hash_` ID from `extract_stable_post_id`, use it.
       2. Else if `guid` is non-empty: if `extract_stable_post_id(guid, ...)` is non-`hash_`, use it; else `format!("guid_{}", &hex::encode(sha256(guid))[..16])`.
       3. Else `extract_stable_post_id(post_url, text, image_url)`.
     - Text truncated to 1500 chars; fallback `"(Bài viết không có nội dung chữ)"`.
   - If no `<item>` found, parses Atom `<entry[\s>]([\s\S]*?)</entry>` identically (`content`/`summary`, `<link href="...">`, `<id>`, `<published>`/`<updated>`).
4. `fetch_rss_posts`:
   - Rejects empty `rss_url` (`"Chưa cấu hình RSS URL cho trang này"`).
   - Calls `safe_fetch_bytes` with `MAX_RSS_BYTES` (2MB), `RSS_TIMEOUT_MS` (15s), `User-Agent: fb-telegram-notifier/1.0`, `Accept: application/rss+xml, application/atom+xml, application/xml, text/xml`.

---

### 5.3 `src/services/facebook_scraper.rs` (CDP Browser Pool + Relay/GraphQL + DOM, FB-H3, FB-M2)

#### Architecture Overview (Replaces `playwright-core` with Native Rust CDP)
1. **Local Chromium Process + CDP WebSocket**:
   - Finds browser via `find_browser_executable(&settings.chrome_path, store.env())`.
   - Validates path with `validate_browser_executable_path(&exe, true)`.
   - Allocates free loopback port via `std::net::TcpListener::bind("127.0.0.1:0")`.
   - Spawns Chromium directly via `tokio::process::Command::new(&exe)` (ZERO shell/PowerShell!) with `build_launch_args`:
     - `--remote-debugging-port={port}`
     - `--remote-debugging-address=127.0.0.1`
     - `--user-data-dir={profile_dir}` (persistent `store.profile_dir()` when logged in, else a fresh `tempfile::TempDir` owned by the browser handle)
     - `--disable-blink-features=AutomationControlled`
     - `--disable-notifications`
     - `--lang=vi-VN`
     - `--no-first-run`
     - `--no-default-browser-check`
     - `--window-size=1366,900`
     - `--headless=new` (when `headless == true`)
     - **NEVER `--no-sandbox` on Windows!** (FB-M2; only added on `#[cfg(not(windows))]` when `CHROMIUM_NO_SANDBOX == "true"`).
   - Polls `http://127.0.0.1:{port}/json/version` (every 300ms up to 20s) to obtain `webSocketDebuggerUrl`, connects via `tokio_tungstenite::connect_async`.
2. **`SharedBrowserPool` (Protected by `tokio::sync::Mutex`, FB-H3)**:
   - Serializes `get_or_create_browser()` and `close_shared_browser()` via a single `tokio::sync::Mutex<Option<SharedBrowserEntry>>`.
   - Cache signature: `(executable_path, headless, use_persistent_profile, persistent_profile_dir, cookies_sig)` where `cookies_sig` is the `fb-cookies.json` mtime (or `"none"`).
   - Detects crashes/disconnects via `entry.is_alive()` (checks WebSocket closed flag + `child.try_wait()`), recreating cleanly when dead.
3. **Per-Page Scrape Flow via CDP**:
   - Create isolated tab: `Target.createTarget { "url": "about:blank" }` -> `targetId`.
   - Connect tab WebSocket to `ws://127.0.0.1:{port}/devtools/page/{targetId}`.
   - Always close tab on exit (`Target.closeTarget { "targetId": targetId }`), even on error!
   - Enable `Page.enable`, `Network.enable`, `Runtime.enable`.
   - Set viewport `Emulation.setDeviceMetricsOverride { width: 1366, height: 900, deviceScaleFactor: 1, mobile: false }`.
   - If `!use_persistent_profile`: `Network.setUserAgentOverride` (`Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/134.0.0.0 Safari/537.36`, `acceptLanguage: "vi-VN,vi;q=0.9,en;q=0.8"`).
   - If `!cookies.is_empty()`: call `Network.setCookies` mapping each `StoredCookie` (`expires` omitted if `< 0`).
   - Background CDP event dispatcher records `requestId` for every `Network.responseReceived` whose `response.url` contains `"/api/graphql"`; upon `Network.loadingFinished`, calls `Network.getResponseBody { "requestId": id }` (handles `base64Encoded` if ever true, parses NDJSON lines containing `"post_id"` via `extract_stories_from_json_value`).
   - Navigate: `Page.navigate { "url": page_config.url }`, await `Page.domContentEventFired` (30s timeout).
   - Sleep `2200ms`, call `dismiss_facebook_popups` (clicks visible close buttons via `Runtime.evaluate` + sends `Escape` via `Input.dispatchKeyEvent`).
   - Call `inspect_page_state`:
     - URL matches `(?i)/login\.php|/login/|/checkpoint/` -> `is_login_redirect = true`.
     - Body text checks for Vietnamese/English `is_content_unavailable` and `is_transient_error`.
   - If `initial_diag.is_transient_error && relay_collector.is_empty()`: `Page.reload`, sleep `2200ms`, dismiss popups.
   - Scroll: `Runtime.evaluate("window.scrollBy(0, 1200)")`, sleep `1600ms`, dismiss popups.
   - Drain pending GraphQL `getResponseBody` tasks (timeout 3000ms).
   - Re-check `inspect_page_state`: if `is_login_redirect` -> `Err(AppError::scraper(..., true))`.
   - Extract `pageTitle` (strip trailing `| Facebook` and leading `(\d+) `) and SSR `<script type="application/json">` texts containing `"post_id"` via `Runtime.evaluate(returnByValue: true)`.
   - Run `extract_stories_from_json_value` on every SSR payload.
   - Sort collected Relay stories by `creation_time` descending, take `max_posts`.
   - If Relay returned 0 posts: execute the exact DOM fallback JS script (same selectors, `uiNoise`, `postLinkPatterns`, `isOwnNode`, `article` filtering, image `>= 150px` check) via `Runtime.evaluate(returnByValue: true)`.
   - Normalize URLs via `clean_facebook_post_url`, compute `post_id` (`fb_{explicit}` or `extract_stable_post_id`), dedup within batch.
   - If still 0 posts: return exact diagnostic `AppError::scraper(...)` with `auth_required` matching legacy lines 593–616.

#### Exact Relay/GraphQL JSON Paths & DOM Fallback Details
- **Story Text Priority** (`get_story_text`):
  1. `comet_sections.content.story.message.text`
  2. `comet_sections.content.story.comet_sections.message.story.message.text`
  3. `comet_sections.content.story.comet_sections.message_container.story.message.text`
  4. `message.text`
  5. `comet_sections.content.story.attached_story.message.text`
  6. `comet_sections.content.story.attached_story.comet_sections.message.story.message.text`
  7. `attached_story.message.text`
- **Story Image Priority** (`get_story_image`): inspect attachment arrays `[attachments, comet_sections.content.story.attachments, comet_sections.content.story.attached_story.attachments, attached_story.attachments]`; for each attachment check `styles.attachment.media`, `styles.attachment.all_subattachments.nodes[0].media`, `media`; take first non-empty URI from `photo_image.uri`, `image.uri`, `preferred_thumbnail.image.uri`, `thumbnailImage.uri`.
- **Story Meta** (`get_story_meta`): `url = wwwURL || url`, `creation_time = story.creation_time`, fallback loop over `comet_sections.context_layout.story.comet_sections.metadata[]` for `m.story.creation_time` & `m.story.url`.
- **Pinned Detection** (`detect_pinned_from_story`): check `story.is_pinned == true`, then walk `comet_sections.header` & `comet_sections.context_layout.story.comet_sections.title` up to depth 12 for `is_pinned == true`, `isPinned == true`, or `text`/`label`/`accessibility_label` matching `(?i)(?:bài viết đã ghim|đã ghim|pinned post|^\s*pinned\s*$)`. NEVER stringify JSON!
- **DOM Fallback Selectors**: top-level `[role="article"]` (skipping `aria-label` matching `^(?:bình luận|phản hồi|comment|reply)` and nested articles); skip `"những người bạn có thể biết"` / `"people you may know"`; detect pinned via `"bài viết đã ghim"` / `"pinned post"`; find own-article `a[href]` matching post link patterns (excluding `comment_id=`); extract text from `[data-ad-preview="message"], [data-ad-comet-preview="message"], [data-ad-rendering-role="story_message"]` with fallback to `div[dir="auto"]` skipping UI noise; extract first non-data/non-emoji `img[src]` with `width >= 150 || height >= 150`.
- **Popup Dismissal**: click first visible element among `div[aria-label="Close"]`, `div[aria-label="Đóng"]`, `button[aria-label="Close"]`, `button[aria-label="Đóng"]`, `[role="dialog"] [aria-label="Close"]`, `[role="dialog"] [aria-label="Đóng"]`, then send `Escape`.

#### Public Signatures
```rust
use std::collections::HashMap;
use std::sync::Arc;
use async_trait::async_trait;
use serde_json::Value;
use crate::error::AppResult;
use crate::models::{PageConfig, ScrapeResult};
use crate::services::store::Store;

#[derive(Debug, Clone, Default)]
pub struct RelayStory {
    pub explicit_post_id: String,
    pub raw_url: String,
    pub creation_time: Option<i64>,
    pub text: String,
    pub image_url: Option<String>,
    pub is_pinned: bool,
}

/// Platform-aware Chromium launch args (FB-M2: NEVER includes --no-sandbox on Windows).
pub fn build_launch_args_for_platform(
    is_windows: bool,
    chromium_no_sandbox_env: bool,
    headless: bool,
    debug_port: u16,
    user_data_dir: &str,
) -> Vec<String>;

/// Structured pinned-post detection (FB-M2: NEVER uses JSON substring matching!).
pub fn detect_pinned_from_story(story: &Value) -> bool;

/// Verifies story actors/URL belong to `target_slug` (FB-M2).
pub fn does_story_match_tracked_page(
    story: &Value,
    target_slug: Option<&str>,
    raw_url: Option<&str>,
) -> bool;

/// Extracts real timeline stories from Facebook Relay/GraphQL JSON,
/// skipping `comments`, `feedback`, `comment_list_renderer`, and nested `attached_story`.
pub fn extract_stories_from_json_value(
    root: &Value,
    collector: &mut HashMap<String, RelayStory>,
    target_slug: Option<&str>,
);

/// Minimal reusable CDP client exported so `src/bin/fb_login.rs` shares the exact same CDP transport!
pub struct CdpConnection { /* WebSocket + JSON-RPC id router + event broadcast */ }

impl CdpConnection {
    pub async fn wait_for_version(port: u16, timeout_ms: u64) -> AppResult<Value>;
    pub async fn connect(ws_url: &str) -> AppResult<Self>;
    pub async fn send_command(&self, method: &str, params: Value) -> AppResult<Value>;
    pub fn subscribe_events(&self) -> tokio::sync::broadcast::Receiver<CdpEvent>;
    pub fn is_connected(&self) -> bool;
    pub async fn close(&self);
}

#[derive(Debug, Clone)]
pub struct CdpEvent {
    pub method: String,
    pub params: Value,
}

/// Trait for injectable browser backend (enables FB-H3 mutex & crash tests without spawning Chrome).
#[async_trait]
pub trait BrowserInstance: Send + Sync {
    fn id(&self) -> u64;
    fn is_alive(&self) -> bool;
    async fn close(&self);
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BrowserLaunchConfig {
    pub executable_path: String,
    pub headless: bool,
    pub use_persistent_profile: bool,
    pub profile_dir: String,
    pub cookies_sig: String,
}

#[async_trait]
pub trait BrowserLauncher: Send + Sync {
    async fn launch(&self, config: &BrowserLaunchConfig) -> AppResult<Arc<dyn BrowserInstance>>;
}

/// Mutex-serialized shared browser pool (FB-H3).
pub struct SharedBrowserPool { /* tokio::sync::Mutex<...> */ }

impl SharedBrowserPool {
    pub fn new() -> Self;
    pub fn with_launcher(launcher: Arc<dyn BrowserLauncher>) -> Self;
    pub async fn get_or_create(&self, config: &BrowserLaunchConfig) -> AppResult<Arc<dyn BrowserInstance>>;
    pub async fn is_alive(&self) -> bool;
    pub async fn close(&self);
}

/// High-level scraper facade used by MonitorService.
pub struct FacebookScraper {
    pool: Arc<SharedBrowserPool>,
}

impl FacebookScraper {
    pub fn new() -> Self;
    pub async fn scrape_page(&self, page_config: &PageConfig, store: &Store) -> AppResult<ScrapeResult>;
    pub async fn close_shared_browser(&self);
}
```

---

### 5.4 `src/services/telegram.rs` (FB-C2, FB-H4, FB-M1, FB-M5 #4, FB-REG2, FB-REG3)

#### Public Signatures
```rust
use std::sync::Arc;
use async_trait::async_trait;
use serde_json::Value;
use crate::error::AppResult;
use crate::models::{DetectedChat, MonitorStatus, PageConfig, ScrapedPost, TelegramBotInfo, CheckAllSummary};
use crate::services::store::Store;
use crate::utils::network_safety::{DnsResolver, RawHttpClient};

pub const MAX_PHOTO_BYTES: usize = 10 * 1024 * 1024; // 10MB
pub const PHOTO_FETCH_TIMEOUT_MS: u64 = 15_000;       // 15s
pub const DEFAULT_MAX_PIN_ATTEMPTS: u32 = 5;
pub const DEFAULT_PIN_LOCKOUT_MS: i64 = 15 * 60 * 1000; // 15 minutes

pub fn escape_html(text: &str) -> String;
pub fn redact_bot_token(text: &str) -> String;
pub fn timing_safe_string_equal(a: &str, b: &str) -> bool;

#[derive(Debug, Clone)]
pub struct TelegramChat {
    pub id: i64,
    pub chat_type: String,
    pub title: Option<String>,
    pub first_name: Option<String>,
    pub last_name: Option<String>,
    pub username: Option<String>,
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

#[derive(Debug, Clone)]
pub struct NotifyDeliverySummary {
    pub delivered: usize,
    pub total: usize,
}

/// Callback trait allowing TelegramService to invoke MonitorService without circular ownership.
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

pub struct TelegramOptions {
    pub max_pin_attempts: u32,
    pub pin_lockout_ms: i64,
    pub now_fn: Arc<dyn Fn() -> i64 + Send + Sync>,
    pub sleep_fn: Arc<dyn Fn(u64) -> futures_util::future::BoxFuture<'static, ()> + Send + Sync>,
    pub transport: Option<Arc<dyn TelegramTransport>>,
    pub photo_http_client: Option<Arc<dyn RawHttpClient>>,
    pub dns_resolver: Option<Arc<dyn DnsResolver>>,
}

impl Default for TelegramOptions { ... }

pub struct TelegramService { /* Arc<Store>, RwLock<Option<Weak<dyn MonitorControl>>>, poll_gen, pin_attempts, ... */ }

impl TelegramService {
    pub fn new(store: Arc<Store>) -> Arc<Self>;
    pub fn with_options(store: Arc<Store>, options: TelegramOptions) -> Arc<Self>;
    pub fn attach_monitor(&self, monitor: Arc<dyn MonitorControl>);

    pub fn format_post_html(
        &self,
        page: &PageConfig,
        post: &ScrapedPost,
        max_total_length: usize,
    ) -> String;

    pub fn ensure_authorized(&self, chat: &TelegramChat, raw_text: &str) -> AuthDecision;

    pub async fn get_me(&self, token_override: Option<&str>) -> AppResult<TelegramBotInfo>;
    pub async fn register_bot_commands(&self);
    pub async fn send_message(
        &self,
        chat_id: Option<&str>,
        html_text: &str,
        extra: Option<Value>,
        token_override: Option<&str>,
    ) -> AppResult<Value>;
    pub async fn send_photo(
        &self,
        chat_id: Option<&str>,
        photo_url: &str,
        caption_html: &str,
        extra: Option<Value>,
        token_override: Option<&str>,
    ) -> AppResult<Value>;
    pub async fn send_post_notification(
        &self,
        page: &PageConfig,
        post: &ScrapedPost,
        target_chat_id: Option<&str>,
    ) -> AppResult<NotifyDeliverySummary>;
    pub async fn send_test_message(
        &self,
        token_override: Option<&str>,
        chat_id_override: Option<&str>,
    ) -> AppResult<TelegramBotInfo>;
    pub async fn detect_recent_chats(
        &self,
        token_override: Option<&str>,
    ) -> AppResult<Vec<DetectedChat>>;

    // Polling lifecycle (FB-M1, FB-REG2)
    pub fn start_polling(self: &Arc<Self>);
    pub fn stop_polling(&self);
    pub fn restart_polling(self: &Arc<Self>);
    pub fn current_poll_gen(&self) -> u64;

    // Exposed for direct unit testing
    pub async fn handle_update(&self, update: &Value) -> AppResult<()>;
    pub async fn call_api(
        &self,
        method: &str,
        payload: Value,
        token_override: Option<&str>,
        timeout_ms: u64,
        max_retries: u32,
    ) -> AppResult<Value>;
}
```

#### Exact Telegram Commands & Callback Data Matrix

| Trigger | Permission | Exact Behavior |
| --- | :---: | --- |
| `/id` | Everyone (pre-auth) | Replies `🆔 Chat ID của bạn là: <code>{chat_id}</code>` |
| `/unlock <PIN>` | Non-admin when `allowPublicBotAccess=true` & PIN set | Timing-safe compare; lockout after `max_pin_attempts` (5) for `15m`; on success stores `pin_version` + `pin_digest`, sends `🔓 Mở khóa thành công!` + Main Menu |
| `/start` | Authorized | Shows Main Menu with inline keyboard (Admin sees `📋 Chọn trang theo dõi`, `🔎 Quét ngay`, `➕ Hướng dẫn thêm trang FB`; non-admin sees read-only list + notify toggle) |
| `/help` | Authorized | Shows commands; appends Admin command section ONLY if `is_admin` |
| `/list` | Authorized | Shows pages list; Admin gets per-page toggle buttons `toggle:{page.id}` + `🔎 Quét ngay`; non-admin gets read-only list |
| `/latest` | Authorized | Lists enabled pages with `sanitize_http_url(lastPostUrl \| url)` and last checked time |
| `/notify` | Authorized | Toggles `enabled` for the caller's own subscriber record |
| `/status` | Authorized | Shows auto-check, interval, active hours, `maxPostAgeMinutes` (`0` -> `"Không giới hạn (0 phút)"`), enabled pages count, recipients count, caller notify status, checking state |
| `/add <url> [Name]` | **Admin ONLY** | Adds page via `store.add_page`; non-admin receives `⛔ Lệnh này chỉ dành cho tài khoản Quản trị (Admin)...` |
| `/toggle [slug]` | **Admin ONLY** | Toggles page by id/slug (or sends `/list` if no arg); non-admin rejected |
| `/remove <slug>` | **Admin ONLY** | Removes page; non-admin rejected |
| `/check` | **Admin ONLY** | Runs `monitor.check_all_enabled_pages(false)` and reports checked/notified/errors |
| `cb: menu:home` | Authorized | Edits message to Main Menu (fallback `sendMessage`) |
| `cb: menu:list` | Authorized | Edits message to Pages List |
| `cb: menu:notify` | Authorized | Toggles caller's notifications and refreshes Main Menu |
| `cb: menu:latest` | Authorized | Sends latest posts summary |
| `cb: menu:status` | Authorized | Sends system status |
| `cb: toggle:<page_id>` | **Admin ONLY** | Toggles page and edits list; non-admin gets `answerCallbackQuery` alert `⛔ Chỉ Admin mới được phép bật/tắt trang.` |
| `cb: menu:check` | **Admin ONLY** | Triggers manual check; non-admin gets `answerCallbackQuery` alert `⛔ Chỉ Admin mới được phép quét thủ công.` |
| `cb: menu:addhelp` | **Admin ONLY** | Sends `/add` instructions; non-admin gets alert `⛔ Chỉ Admin mới được phép thêm trang.` |

---

### 5.5 `src/services/monitor.rs` (FB-H3, FB-M3)

#### Public Signatures
```rust
use std::sync::Arc;
use async_trait::async_trait;
use crate::error::AppResult;
use crate::models::{CheckAllSummary, MonitorStatus, PageCheckResult, PageConfig, ScrapeResult, ScrapedPost};
use crate::services::store::Store;
use crate::services::telegram::{MonitorControl, NotifyDeliverySummary};

#[async_trait]
pub trait PageScraperPort: Send + Sync {
    async fn scrape_page(&self, page: &PageConfig, store: &Store) -> AppResult<ScrapeResult>;
    async fn close_browser(&self);
}

#[async_trait]
pub trait RssFetcherPort: Send + Sync {
    async fn fetch_rss(&self, rss_url: &str, max_posts: usize) -> AppResult<ScrapeResult>;
}

#[async_trait]
pub trait PostNotifierPort: Send + Sync {
    async fn notify_post(
        &self,
        page: &PageConfig,
        post: &ScrapedPost,
    ) -> AppResult<NotifyDeliverySummary>;
}

pub struct MonitorDeps {
    pub scraper: Arc<dyn PageScraperPort>,
    pub rss_fetcher: Arc<dyn RssFetcherPort>,
    pub notifier: Arc<dyn PostNotifierPort>,
    pub is_login_window_open: Arc<dyn Fn() -> bool + Send + Sync>,
    pub now_ms_fn: Arc<dyn Fn() -> i64 + Send + Sync>,
}

pub struct MonitorService { /* store, deps, queue_lock: tokio::sync::Mutex<()>, is_checking: AtomicBool, scheduler_gen: AtomicU64, ... */ }

impl MonitorService {
    pub fn new(store: Arc<Store>, deps: MonitorDeps) -> Arc<Self>;

    pub fn is_checking(&self) -> bool;
    pub fn get_status(&self) -> MonitorStatus;

    /// Queued browser close via `queue_lock` — NEVER kills a browser mid-scrape (FB-H3).
    pub async fn close_browser_safely(&self);

    pub fn start_scheduler(self: &Arc<Self>);
    pub async fn stop_scheduler(&self, close_browser: bool);
    pub fn restart_scheduler(self: &Arc<Self>);

    pub async fn check_all_enabled_pages(&self, silent_no_change: bool) -> CheckAllSummary;
    pub async fn check_page(
        &self,
        page_id: &str,
        force_notify_latest: bool,
        silent_no_change: bool,
    ) -> AppResult<PageCheckResult>;
}

#[async_trait]
impl MonitorControl for MonitorService { ... }
```

#### Core Monitor Invariants
1. **Sequential Queue (`queue_lock: tokio::sync::Mutex<()>`)**: All `check_page`, `check_all_enabled_pages`, and `close_browser_safely` calls serialize through `queue_lock` with an RAII guard toggling `is_checking` (`true` -> `false` on drop).
2. **Resilient Scheduler (`scheduler_gen: AtomicU64`)**:
   - `start_scheduler()` stops prior timer (`close_browser = false`), increments `scheduler_gen`, spawns a dedicated Tokio loop tied to `gen`.
   - Every tick executes inside an inner block whose errors are caught and logged — the loop ALWAYS reschedules the next tick as long as `scheduler_active && gen == current_gen` (FB-H3).
   - Outside active hours: logs once, calls `close_browser_safely()`, sleeps `20s` (cancellable via `Notify`/`watch`), sets `last_delay_seconds = None`.
   - Inside active hours: logs entry when transitioning from idle, runs `check_all_enabled_pages(true)` (if `!is_login_window_open() && !is_checking()`), then sleeps `pick_random_interval_ms(min, max)`.
3. **Dedup, Pinned Posts, Max Age & Mark-Seen-Only-After-Send (FB-M3)**:
   - First-run (`seen_post_ids.is_empty()`): seeds baseline without notifying unless `first_run_notify_latest == true` (and not too old). Adds baseline `PostRecord` with `notified: false`, `notify_error: Some("Bài mốc ban đầu (chưa gửi thông báo)")`.
   - Subsequent runs: iterate scraped posts top-to-bottom:
     - If already seen (by `post_id` OR `fingerprint`): if `!post.is_pinned` -> **`break`** (blocks older scrolled posts); if `post.is_pinned` -> **`continue`** (pinned post never hides new posts below it!).
     - Deduplicate duplicate fingerprints within the same batch.
     - Skip posts older than `max_post_age_minutes` (when `max_post_age_minutes > 0`).
     - Reverse fresh candidates to notify oldest-to-newest.
   - Delivery failure: if sending post `i` fails (or Telegram unconfigured), add `posts_to_notify[i..]` IDs and fingerprints to `failed_post_ids`/`failed_post_fps`, record failure (deduped against recent 5 records), and **`break`**.
   - **ONLY posts NOT in `failed_post_ids`** are prepended to `seen_post_ids` (cap 300) and `seen_fingerprints` (cap 300)!
   - Identical consecutive scrape errors only log on occurrence `1, 6, 12, ...`.

---

## 6. REST API & Security Middleware Specification (`src/server.rs`)

### 6.1 Public Signatures
```rust
use std::path::PathBuf;
use std::sync::Arc;
use axum::Router;
use crate::error::AppResult;
use crate::models::AppStateResponse;
use crate::services::monitor::MonitorService;
use crate::services::store::Store;
use crate::services::telegram::TelegramService;

pub type SpawnLoginFn = Arc<dyn Fn(&PathBuf) -> AppResult<LoginProcessHandle> + Send + Sync>;

pub struct LoginProcessHandle {
    pub pid: Option<u32>,
    pub wait_rx: tokio::sync::oneshot::Receiver<Result<(), String>>,
    pub kill_fn: Box<dyn FnOnce() + Send>,
}

pub struct AppConfig {
    pub data_dir: PathBuf,
    pub public_dir: PathBuf,
    pub host: String,
    pub api_token: String,
    pub env: Arc<dyn crate::config::EnvProvider>,
    pub monitor_deps: Option<crate::services::monitor::MonitorDeps>,
    pub spawn_login_fn: Option<SpawnLoginFn>,
}

pub struct AppContext {
    pub router: Router,
    pub store: Arc<Store>,
    pub telegram: Arc<TelegramService>,
    pub monitor: Arc<MonitorService>,
}

pub fn create_app(config: AppConfig) -> AppResult<AppContext>;
pub fn parse_host_header(host_header: &str) -> Option<(String, String)>;
pub fn is_same_origin_header(origin_or_referer: &str, req_host_header: &str) -> bool;
```

### 6.2 Security Middleware on ALL `/api/*` Routes (FB-C1)

Applied via Axum `middleware::from_fn_with_state` exclusively to the `/api` nested/merged router (static `public/` assets remain accessible without `X-API-Token` so the browser can load the dashboard and prompt via the API Token modal!):

1. **Host Header Allowlist (ALL `/api/*`, INCLUDING `GET /api/health`)**:
   - Allowed hostnames: `{"127.0.0.1", "localhost", "::1"}` plus configured `host` (if not empty, `"0.0.0.0"`, or `"::"`, stripped of `[` `]`).
   - Missing or non-allowlisted `Host` -> **`403`** `{ "ok": false, "error": "Forbidden host" }`.
2. **Optional `FB_API_TOKEN` Authentication (ALL `/api/*` EXCEPT `GET /api/health`)**:
   - When `api_token` is non-empty and NOT `(method == GET && (path == "/health" || path == "/api/health"))` (check both nested and full paths so Axum `nest("/api", ...)` works reliably!):
     - Extract `X-API-Token` (trimmed) OR `Authorization: Bearer <token>` (case-insensitive prefix `Bearer `).
     - Missing/empty -> **`401`** `{ "ok": false, "error": "Unauthorized: missing API token" }`.
     - Compare with `timing_safe_string_equal(&provided, &api_token)` -> mismatch returns **`403`** `{ "ok": false, "error": "Forbidden: invalid API token" }`.
3. **CSRF Protection (ALL `POST`, `PUT`, `PATCH`, `DELETE` on `/api/*`)**:
   - `Sec-Fetch-Site` == `"cross-site"` (case-insensitive) -> **`403`** `{ "ok": false, "error": "CSRF check failed: cross-site request blocked" }`.
   - If `Origin` header present: must satisfy `is_same_origin_header(origin, host)` (rejects `"null"`, non-http(s), port mismatch, foreign host; treats any two loopback hosts on the same port as same-origin) -> else **`403`** `{ "ok": false, "error": "CSRF check failed: forbidden Origin" }`.
   - Else if `Referer` header present: must satisfy `is_same_origin_header(referer, host)` -> else **`403`** `{ "ok": false, "error": "CSRF check failed: forbidden Referer" }`.
   - `X-Requested-With` header (case-insensitive trimmed) MUST be `"fetch"` or `"xmlhttprequest"` -> else **`403`** `{ "ok": false, "error": "CSRF check failed: missing X-Requested-With header" }`.
4. **JSON Body Limit**: `DefaultBodyLimit::max(2 * 1024 * 1024)` (2MB).

### 6.3 Exact REST Endpoints Table

| Method | Route | Request Body | Success Status & JSON Shape | Error Codes |
| --- | --- | --- | --- | --- |
| `GET` | `/api/health` | — | `200 { ok: true, time }` | `403` bad Host |
| `GET` | `/api/state` | — | `200 AppStateResponse` (secrets masked!) | `401`/`403` |
| `PUT` | `/api/settings` | `SettingsPatch` | `200 { ok: true, settings: MaskedSettings, state }` (restarts scheduler & polling) | `400` (`chromePath` present or invalid) |
| `POST` | `/api/telegram/test` | `{ telegramBotToken?, telegramChatId? }` | `200 { ok: true, bot }` | `400` |
| `POST` | `/api/telegram/detect-chats` | `{ telegramBotToken? }` | `200 { ok: true, chats }` | `400` |
| `GET` | `/api/pages` | — | `200 { ok: true, pages }` | `401`/`403` |
| `POST` | `/api/pages` | `AddPageRequest` | `201 { ok: true, page, state }` | `400` |
| `POST` | `/api/pages/bulk-toggle` | `{ enabled: bool }` | `200 { ok: true, state }` (single atomic save!) | `400` |
| `PATCH` | `/api/pages/:id` | `HttpPagePatch` (ONLY 5 fields!) | `200 { ok: true, page, state }` | `400`/`404` |
| `DELETE` | `/api/pages/:id` | — | `200 { ok: true, removed, state }` | `404` |
| `POST` | `/api/pages/:id/check` | `{ forceNotifyLatest?: bool }` | `200 { ok: result.error.is_none(), result, state }` | `400` |
| `POST` | `/api/check-all` | — | `200 { ok: true, summary, state }` | `500` |
| `GET` | `/api/subscribers` | — | `200 { ok: true, subscribers }` | `401`/`403` |
| `PATCH` | `/api/subscribers/:chatId` | `HttpSubscriberPatch` | `200 { ok: true, subscriber, state }` | `404` |
| `DELETE` | `/api/subscribers/:chatId` | — | `200 { ok: true, removed, state }` | `404` |
| `POST` | `/api/cookies` | `{ cookiesJson: String }` | `200 { ok: true, count, hasAuthCookies, state }` | `400` |
| `DELETE` | `/api/cookies` | — | `200 { ok: true, state }` | `401`/`403` |
| `POST` | `/api/browser/login` | — | `200 { ok: true, message, state }` (if already open returns 200; else awaits `close_browser_safely` BEFORE spawning `fb-login` with `FB_LOGIN_MANAGED_BY_SERVER=1`; on child exit if logged in / has auth cookies, auto-rescans enabled `authRequired` pages or all enabled pages) | `409` if checking, `500` |
| `POST` | `/api/browser/login/cancel` | — | `200 { ok: true, state }` (kills `fb-login.pid` tree + child) | `401`/`403` |
| `DELETE` | `/api/browser/session` | — | `200 { ok: true, state }` (awaits `close_browser_safely` BEFORE clearing profile!) | `409` if login open or checking, `500` |
| `GET` | `/*` | — | Static files from `public/` (`ServeDir`) | `404` |

---

## 7. Interactive Facebook Login Binary (`src/bin/fb_login.rs`)

Replaces `src/scripts/fbLogin.js` with pure Rust + direct OS process launch + CDP:

1. Loads `.env` via `dotenvy::dotenv()`, instantiates `Store::new("data")`.
2. Finds & validates browser executable via `find_browser_executable` + `validate_browser_executable_path(..., true)`.
3. Builds browser CLI args:
   ```rust
   vec![
       format!("--remote-debugging-port={debug_port}"),
       "--remote-debugging-address=127.0.0.1".to_string(),
       format!("--user-data-dir={}", profile_dir.display()),
       "--no-first-run".to_string(),
       "--no-default-browser-check".to_string(),
       "--new-window".to_string(),
       "--disable-blink-features=AutomationControlled".to_string(),
       "https://www.facebook.com/login".to_string(),
   ]
   ```
   - **Zero shell / zero PowerShell interpolation!** Uses `tokio::process::Command::new(&executable_path).args(&browser_args)` directly (`CreateProcessW` on Windows).
   - Also exports `quote_windows_arg` and `should_preserve_session_on_close(elapsed_ms, completed_cookie_check, previously_logged_in)` (via `utils` or library helper if tested in integration tests).
4. Writes spawned browser PID to `data/fb-login.pid`, removes stale PID file beforehand, and removes it in all cleanup/Ctrl-C paths.
5. Connects to `http://127.0.0.1:{port}/json/version` -> browser WebSocket (`CdpConnection`).
6. Polls cookies immediately and then every `1500ms` via `Storage.getCookies` (or page target `Network.getCookies { "urls": ["https://www.facebook.com"] }`), checking:
   - `c_user`: non-empty all-ASCII-digits (`^\d+$`)
   - `xs`: non-empty
7. When BOTH `c_user` and `xs` are detected:
   - Calls `store.save_session_status(true)`.
   - Converts CDP cookies to `Vec<StoredCookie>` and saves via `store.save_cookies_list(&cookies)`.
   - Finds active `facebook.com` page target via `http://127.0.0.1:{port}/json/list`, connects briefly and injects the green confirmation banner via `Runtime.evaluate`.
   - Waits 3 seconds, sends `Browser.close`, terminates browser PID tree (`taskkill /PID <pid> /T /F` on Windows with `CREATE_NO_WINDOW`).
8. Waits for browser disconnect/exit OR `tokio::signal::ctrl_c()`.
9. Post-exit session handling (FB-M4):
   - If `detected_login`: ensures `save_session_status(true)`. If `FB_LOGIN_MANAGED_BY_SERVER != "1"`, calls `POST http://{target_host}:{port}/api/check-all` with `X-Requested-With: fetch` (and `X-API-Token` if set).
   - Else if `should_preserve_session_on_close(elapsed_ms, completed_cookie_check, previously_logged_in)` (i.e., `elapsed_ms < 1500 || (!completed_cookie_check && previously_logged_in)`): preserves previous session status!
   - Else: `store.save_session_status(false)`.

---

## 8. Main Server Binary (`src/main.rs`) & Launcher Scripts

### `src/main.rs`
1. `dotenvy::dotenv().ok();`
2. Initialize `tracing_subscriber` (`RUST_LOG`, default `"info"`).
3. Parse `ServerBindConfig::from_env(&SystemEnv)` — exits non-zero immediately if non-loopback without `FB_API_TOKEN` (FB-C1).
4. Resolve `data_dir` (`./data`) and `public_dir` (`./public`), call `create_app(...)`.
5. Bind `tokio::net::TcpListener::bind((host.as_str(), port)).await`.
6. Start `monitor.start_scheduler()` and `telegram.start_polling()`.
7. Serve Axum app with `with_graceful_shutdown(shutdown_signal)` (handles `Ctrl+C` / `SIGTERM`).
8. On shutdown: `telegram.stop_polling()`, `monitor.stop_scheduler(true).await`, exit cleanly within 5s timeout.

### `start.bat` & `login-facebook.bat` (FB-L1)
- `start.bat`:
  - Escapes `->` as `-^>` in `echo` (`echo   FB -^> Telegram Notifier`), NEVER creates a stray `Telegram` file!
  - Background PowerShell polls `http://127.0.0.1:%APP_PORT%/api/health` (up to 60 × 500ms) before opening browser.
  - Launches `target\release\fb-telegram-notifier.exe` (falling back to `target\debug\fb-telegram-notifier.exe` or `cargo run --release --bin fb-telegram-notifier`).
- `login-facebook.bat`:
  - Launches `target\release\fb-login.exe` (falling back to `target\debug\fb-login.exe` or `cargo run --release --bin fb-login`).

---

## 9. Complete Security & Regression Parity Checklist (`FB-C1`..`FB-L2`, `FB-REG1`..`FB-REG3`)

Every single item below MUST have an automated test in `tests/security_regression_tests.rs` and `tests/core_tests.rs`:

| ID | Security / Reliability Invariant | Module(s) |
| --- | --- | --- |
| **FB-C1** | Default bind `127.0.0.1`; fail-closed refusal of non-loopback bind without `FB_API_TOKEN` | `config.rs`, `main.rs` |
| **FB-C1** | Host header allowlist on ALL `/api/*` (including `/api/health`) blocking DNS rebinding | `server.rs` |
| **FB-C1** | Optional `FB_API_TOKEN` auth on ALL `/api/*` except `GET /api/health` (`X-API-Token` & `Authorization: Bearer`), timing-safe (`subtle`), `401` missing / `403` wrong | `server.rs`, `telegram.rs` |
| **FB-C1** | CSRF checks on ALL `POST`/`PUT`/`PATCH`/`DELETE` `/api/*`: `Sec-Fetch-Site: cross-site` blocked, foreign/`null` `Origin` blocked, foreign `Referer` blocked, `X-Requested-With: fetch\|xmlhttprequest` required | `server.rs` |
| **FB-C1** | `GET /api/state` and `PUT /api/settings` NEVER return plaintext `telegramBotToken`, `botAccessPin`, `chromePath`, or `pinVersion`; empty token/PIN in `PUT /api/settings` preserves existing secrets | `store.rs`, `server.rs` |
| **FB-C1** | `chromePath` strictly env-only: `PUT /api/settings` containing `chromePath` (even `null`) returns `400`; `browser_finder` blocks UNC paths (`\\`, `//`, `\\?\UNC\`), control chars, and non-Chromium basenames | `store.rs`, `server.rs`, `browser_finder.rs` |
| **FB-C1** | Zero shell / PowerShell command injection when launching browser (`Command::new` direct `CreateProcessW`, zero interpolation) | `facebook_scraper.rs`, `bin/fb_login.rs` |
| **FB-C2** | `allowPublicBotAccess` defaults `false` (fail-closed) | `models.rs`, `store.rs` |
| **FB-C2** | Strict Admin (`TELEGRAM_CHAT_ID`) vs Subscriber RBAC: `/add`, `/toggle`, `/remove`, `/check`, `toggle:*`, `menu:check`, `menu:addhelp` are Admin-only | `telegram.rs` |
| **FB-C2** | Auth bypass prevention: setting `allowPublicBotAccess=false` immediately revokes previously authorized subscribers from both commands AND `get_active_recipient_chat_ids()` | `store.rs`, `telegram.rs` |
| **FB-C2** | PIN rotation invalidates prior subscriber sessions via `pinVersion` + `pinDigest` | `store.rs`, `telegram.rs` |
| **FB-C2** | Timing-safe PIN comparison (`subtle`) + per-chat brute-force lockout (`5` failures -> `15 min` lockout, even rejecting valid PIN during lockout window) | `telegram.rs` |
| **FB-H1** | `sanitize_http_url` blocks `javascript:`, `data:`, `vbscript:`, `file:`, `ftp:`, control chars, protocol-relative/relative URLs; applied in RSS parser, Telegram HTML links/photos, and frontend `public/app.js` (zero inline `onclick=`/`onerror=`) | `network_safety.rs`, `rss_fetcher.rs`, `telegram.rs`, `public/app.js` |
| **FB-H2** | Atomic `tmp` + `rename` writes with Windows retry; corrupt `store.json` backed up to `store.json.corrupt.<ts>.bak`; transient I/O errors NEVER wipe `store.json`; `bulk_toggle_pages` performs a single atomic save | `store.rs` |
| **FB-H3** | Monitor scheduler ALWAYS reschedules after tick error and ignores stale `scheduler_gen`; `stop_scheduler(close_browser=true)` and `POST /api/browser/login` and `DELETE /api/browser/session` queue behind active scrapes via `close_browser_safely()` | `monitor.rs`, `server.rs` |
| **FB-H3** | `SharedBrowserPool` serializes launches via `tokio::sync::Mutex` and detects browser disconnect/crash to recreate cleanly | `facebook_scraper.rs` |
| **FB-H4** | SSRF protection blocks private/loopback/link-local/metadata/CGNAT/ULA IPv4 & IPv6 literals, `.local`/`.internal`/`localhost`, DNS rebinding, and cross-hop redirects; enforces 2MB/15s cap on RSS and 10MB/15s cap on Telegram `sendPhoto` fallback; validates `rssUrl` in both `add_page` and `update_page` | `network_safety.rs`, `rss_fetcher.rs`, `telegram.rs`, `store.rs` |
| **FB-H5** | Runtime `.env` overrides `store.json` for `TELEGRAM_BOT_TOKEN`, `TELEGRAM_CHAT_ID`, `BOT_ACCESS_PIN`, `CHROME_PATH`, and NEVER writes env secrets or `chromePath` back to `store.json` | `store.rs` |
| **FB-M1** | Telegram `poll_gen` prevents overlapping `getUpdates` loops on `restart_polling()`; polling errors log with bot token redacted (`/bot<REDACTED>`) and exponential backoff | `telegram.rs` |
| **FB-M2** | Scraper omits `--no-sandbox` on Windows; `detect_pinned_from_story` inspects structured fields (never triggers on `{"is_pinned": false}`); `does_story_match_tracked_page` filters foreign actors | `facebook_scraper.rs` |
| **FB-M3** | Monitor marks `seenPostIds`/`seenFingerprints` ONLY after Telegram delivery succeeds; failed posts retry on next check | `monitor.rs` |
| **FB-M4** | `fb_login` preserves previous logged-in status if window closes in `< 1500ms` or before first cookie check completes; `POST /api/browser/login` handles spawn errors gracefully without crashing | `bin/fb_login.rs`, `server.rs` |
| **FB-M5** | (1) `post_age` parses `"17 October"`, `"17 Oct 2025"`, `"Hôm nay lúc 13:30"`, `"Today at 1:15 PM"` accurately; (2) `rss_fetcher` single-pass entity decode (no `&amp;lt;` double-unescape, emoji `> 0xFFFF`, `<guid>` IDs); (3) `facebook_url` rejects `evilfacebook.com`/`evilfb.com`; (4) `telegram` `escape_html` escapes quotes & `/status` displays `maxPostAgeMinutes=0` as unlimited | `post_age.rs`, `rss_fetcher.rs`, `facebook_url.rs`, `telegram.rs` |
| **FB-M6** | `PATCH /api/pages/:id` ignores internal fields (`seenPostIds`, `lastPostId`, `authRequired`, `consecutiveErrors`); `PUT /api/settings` preserves `maxPostAgeMinutes` on `""`/`"   "`/`null`/`"not-a-number"` and accepts explicit `0`/`"0"`; frontend guards in-flight buttons during 5s polling | `server.rs`, `store.rs`, `public/app.js` |
| **FB-L1** | `start.bat` escapes `->` as `-^>` and waits for `/api/health`; zero stray `Telegram` file | `start.bat` |
| **FB-L2** | `has_auth_cookies()` requires BOTH `c_user` AND `xs`; UI labels accurate & DOM IDs intact | `store.rs`, `public/index.html`, `public/app.js` |
| **FB-REG1** | Safe Windows CLI argument quoting / zero PowerShell `ConvertFrom-Json` array bug | `bin/fb_login.rs` |
| **FB-REG2** | Internal 28s `getUpdates` timeout reschedules polling with backoff while external `stop_polling()` stops cleanly | `telegram.rs` |
| **FB-REG3** | Telegram `call_api` retries HTTP `429` respecting `parameters.retry_after` (`(retry_after + 0.5) * 1000` ms) | `telegram.rs` |

---

## 10. Parallel Engineer Module Assignment Guide (Waves 1–3)

To maximize parallelism with zero merge conflicts:
- **Wave 1 (Foundation — zero internal dependencies)**:
  - Engineer 1: `Cargo.toml`, `.env.example`, `.gitignore`, `src/lib.rs`, `src/config.rs`, `src/error.rs`, `src/models.rs`
  - Engineer 2: `src/utils/network_safety.rs`
  - Engineer 3: `src/utils/facebook_url.rs` + `src/utils/schedule.rs`
  - Engineer 4: `src/utils/post_age.rs` + `src/utils/browser_finder.rs` + `src/utils/mod.rs`
  - Engineer 5: `public/` (copy verbatim from legacy) + `start.bat` + `login-facebook.bat` + `README.md`
- **Wave 2 (Services — depend only on Wave 1 contracts)**:
  - Engineer 6: `src/services/store.rs`
  - Engineer 7: `src/services/rss_fetcher.rs`
  - Engineer 8: `src/services/facebook_scraper.rs` (CDP client + `SharedBrowserPool` + Relay/GraphQL + DOM)
  - Engineer 9: `src/services/telegram.rs`
  - Engineer 10: `src/services/monitor.rs` + `src/services/mod.rs`
- **Wave 3 (Server, Binaries & Full Verification Suite)**:
  - Engineer 11: `src/server.rs`, `src/main.rs`, `src/bin/fb_login.rs`
  - Engineer 12: `tests/core_tests.rs`, `tests/security_regression_tests.rs`, full `cargo test` + `cargo clippy` verification
