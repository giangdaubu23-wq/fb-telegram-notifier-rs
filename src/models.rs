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

impl PageMode {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Browser => "browser",
            Self::Rss => "rss",
        }
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum LogLevel {
    Info,
    Success,
    Warn,
    Error,
}

impl LogLevel {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Success => "success",
            Self::Warn => "warn",
            Self::Error => "error",
        }
    }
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

/// Sanitized settings for HTTP responses (`GET /api/state`, `PUT /api/settings`).
/// NEVER exposes plaintext `telegramBotToken`, `botAccessPin`, `chromePath`, or internal `pinVersion`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct MaskedSettings {
    pub telegram_bot_token: String,      // Always ""
    pub has_telegram_bot_token: bool,
    pub telegram_bot_token_hint: String, // "" | "****" | "abcd...wxyz"
    pub telegram_chat_id: String,
    pub check_interval_min_seconds: u32,
    pub check_interval_max_seconds: u32,
    pub active_hours_enabled: bool,
    pub active_start_time: String,
    pub active_end_time: String,
    pub auto_check_enabled: bool,
    pub headless: bool,
    pub chrome_path: String,             // Always ""
    pub send_photo: bool,
    pub first_run_notify_latest: bool,
    pub enable_bot_commands: bool,
    pub allow_public_bot_access: bool,
    pub bot_access_pin: String,          // Always ""
    pub has_bot_access_pin: bool,
    pub max_posts_per_check: u32,
    pub max_post_age_minutes: u32,
}

/// Request body for `PUT /api/settings` (also usable directly with `Store::update_settings`).
/// Uses flexible `serde_json::Value` for numeric fields so `""`, `"   "`, `null`, `"0"`, `0`,
/// `"not-a-number"` behave identically to JS (FB-M6).
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase", default)]
pub struct SettingsPatch {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub telegram_bot_token: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub clear_telegram_bot_token: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub telegram_chat_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub check_interval_min_seconds: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub check_interval_max_seconds: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub active_hours_enabled: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub active_start_time: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub active_end_time: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub auto_check_enabled: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub headless: Option<bool>,
    /// Present if key `"chromePath"` appears in JSON at all (even as `null` or `""`) -> MUST reject with 400!
    #[serde(
        default,
        deserialize_with = "deserialize_present",
        skip_serializing_if = "Option::is_none"
    )]
    pub chrome_path: Option<Option<serde_json::Value>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub send_photo: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub first_run_notify_latest: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub enable_bot_commands: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub allow_public_bot_access: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bot_access_pin: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub clear_bot_access_pin: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_posts_per_check: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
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

fn default_true() -> bool {
    true
}

/// `POST /api/pages` request body
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", default)]
pub struct AddPageRequest {
    pub url: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mode: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rss_url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub enabled: Option<bool>,
}

/// Strict HTTP allowlist for `PATCH /api/pages/:id` (FB-M6).
/// Unknown/internal fields (`seenPostIds`, `lastPostId`, `authRequired`, etc.) are silently ignored.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", default)]
pub struct HttpPagePatch {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mode: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rss_url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub enabled: Option<bool>,
}

/// Internal patch used by `MonitorService` / `TelegramService` / `Store`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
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

fn default_private() -> String {
    "private".to_string()
}

fn default_one() -> u64 {
    1
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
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

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpsertSubscriberResult {
    pub subscriber: Subscriber,
    pub is_new: bool,
}

/// Strict HTTP allowlist for `PATCH /api/subscribers/:chatId`
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", default)]
pub struct HttpSubscriberPatch {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub enabled: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub authorized: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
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

#[derive(Debug, Clone, PartialEq, Eq)]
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

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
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

fn default_fb_domain() -> String {
    ".facebook.com".to_string()
}

fn default_root_path() -> String {
    "/".to_string()
}

fn default_lax() -> String {
    "Lax".to_string()
}

fn default_neg_one() -> i64 {
    -1
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct SessionStatus {
    pub logged_in: bool,
    pub updated_at: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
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

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ScrapeResult {
    pub page_title: Option<String>,
    pub posts: Vec<ScrapedPost>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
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

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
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

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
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

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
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

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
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

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct DetectedChat {
    pub id: String,
    #[serde(rename = "type")]
    pub chat_type: String,
    pub title: String,
    pub username: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TelegramBotInfo {
    pub id: i64,
    pub is_bot: bool,
    pub first_name: String,
    #[serde(default)]
    pub username: String,
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{json, Value};

    #[test]
    fn settings_defaults_are_fail_closed_and_match_legacy() {
        let s = Settings::default();
        assert!(!s.allow_public_bot_access, "FB-C2 fail-closed default");
        assert_eq!(s.check_interval_min_seconds, 13);
        assert_eq!(s.check_interval_max_seconds, 15);
        assert!(s.active_hours_enabled);
        assert_eq!(s.active_start_time, "16:00");
        assert_eq!(s.active_end_time, "22:00");
        assert!(s.auto_check_enabled);
        assert!(s.headless);
        assert!(s.send_photo);
        assert!(!s.first_run_notify_latest);
        assert!(s.enable_bot_commands);
        assert_eq!(s.pin_version, 1);
        assert_eq!(s.max_posts_per_check, 5);
        assert_eq!(s.max_post_age_minutes, 60);
        assert_eq!(s.telegram_bot_token, "");
        assert_eq!(s.bot_access_pin, "");
        assert_eq!(s.chrome_path, "");
    }

    #[test]
    fn settings_camel_case_and_partial_deserialization() {
        let s = Settings::default();
        let val = serde_json::to_value(&s).expect("serialize settings");
        let obj = val.as_object().expect("settings JSON object");

        for expected_key in [
            "telegramBotToken",
            "telegramChatId",
            "checkIntervalMinSeconds",
            "checkIntervalMaxSeconds",
            "activeHoursEnabled",
            "activeStartTime",
            "activeEndTime",
            "autoCheckEnabled",
            "headless",
            "chromePath",
            "sendPhoto",
            "firstRunNotifyLatest",
            "enableBotCommands",
            "allowPublicBotAccess",
            "botAccessPin",
            "pinVersion",
            "maxPostsPerCheck",
            "maxPostAgeMinutes",
        ] {
            assert!(obj.contains_key(expected_key), "missing key {expected_key}");
        }

        // Partial legacy JSON missing newer fields must default safely (allowPublicBotAccess = false).
        let partial: Settings = serde_json::from_value(json!({
            "telegramChatId": "123456",
            "maxPostAgeMinutes": 0
        }))
        .expect("deserialize partial settings");
        assert_eq!(partial.telegram_chat_id, "123456");
        assert_eq!(partial.max_post_age_minutes, 0);
        assert!(!partial.allow_public_bot_access);
        assert_eq!(partial.pin_version, 1);
    }

    #[test]
    fn masked_settings_omits_pin_version_and_uses_camel_case() {
        let masked = MaskedSettings {
            telegram_bot_token: String::new(),
            has_telegram_bot_token: true,
            telegram_bot_token_hint: "1234...wxyz".to_string(),
            telegram_chat_id: "999".to_string(),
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
            allow_public_bot_access: false,
            bot_access_pin: String::new(),
            has_bot_access_pin: true,
            max_posts_per_check: 5,
            max_post_age_minutes: 60,
        };
        let val = serde_json::to_value(&masked).expect("serialize masked settings");
        let obj = val.as_object().expect("masked settings object");

        assert!(!obj.contains_key("pinVersion"));
        assert_eq!(obj.get("telegramBotToken"), Some(&json!("")));
        assert_eq!(obj.get("hasTelegramBotToken"), Some(&json!(true)));
        assert_eq!(obj.get("telegramBotTokenHint"), Some(&json!("1234...wxyz")));
        assert_eq!(obj.get("botAccessPin"), Some(&json!("")));
        assert_eq!(obj.get("hasBotAccessPin"), Some(&json!(true)));
        assert_eq!(obj.get("chromePath"), Some(&json!("")));
    }

    #[test]
    fn settings_patch_detects_chrome_path_presence_even_when_null_or_empty() {
        // Missing key -> None
        let absent: SettingsPatch =
            serde_json::from_str(r#"{"telegramChatId":"123"}"#).expect("parse absent");
        assert!(absent.chrome_path.is_none());

        // Explicit null -> Some(None) (MUST be detected as present -> 400!)
        let explicit_null: SettingsPatch =
            serde_json::from_str(r#"{"chromePath":null}"#).expect("parse null");
        assert_eq!(explicit_null.chrome_path, Some(None));
        assert!(explicit_null.chrome_path.is_some());

        // Explicit empty string -> Some(Some(Value::String("")))
        let explicit_empty: SettingsPatch =
            serde_json::from_str(r#"{"chromePath":""}"#).expect("parse empty");
        assert_eq!(explicit_empty.chrome_path, Some(Some(json!(""))));
        assert!(explicit_empty.chrome_path.is_some());

        // Explicit path -> Some(Some(Value::String(...)))
        let explicit_val: SettingsPatch =
            serde_json::from_str(r#"{"chromePath":"C:\\chrome.exe"}"#).expect("parse value");
        assert_eq!(explicit_val.chrome_path, Some(Some(json!("C:\\chrome.exe"))));

        // Round-trip safety: default patch serialized to JSON MUST NOT include "chromePath".
        let serialized_default = serde_json::to_value(SettingsPatch {
            telegram_chat_id: Some("123".to_string()),
            ..Default::default()
        })
        .expect("serialize patch");
        assert!(
            !serialized_default
                .as_object()
                .expect("object")
                .contains_key("chromePath"),
            "None chrome_path must be omitted on serialize"
        );
        let roundtrip: SettingsPatch =
            serde_json::from_value(serialized_default).expect("roundtrip absent");
        assert!(roundtrip.chrome_path.is_none());

        // Explicit Some(None) serializes as "chromePath": null and round-trips to Some(None).
        let serialized_null = serde_json::to_value(SettingsPatch {
            chrome_path: Some(None),
            ..Default::default()
        })
        .expect("serialize explicit null");
        assert_eq!(serialized_null.get("chromePath"), Some(&Value::Null));
        let roundtrip_null: SettingsPatch =
            serde_json::from_value(serialized_null).expect("roundtrip null");
        assert_eq!(roundtrip_null.chrome_path, Some(None));
    }

    #[test]
    fn settings_patch_flexible_numeric_fields() {
        let zero_num: SettingsPatch =
            serde_json::from_str(r#"{"maxPostAgeMinutes":0}"#).expect("zero number");
        assert_eq!(zero_num.max_post_age_minutes, Some(json!(0)));

        let zero_str: SettingsPatch =
            serde_json::from_str(r#"{"maxPostAgeMinutes":"0"}"#).expect("zero string");
        assert_eq!(zero_str.max_post_age_minutes, Some(json!("0")));

        let blank_str: SettingsPatch =
            serde_json::from_str(r#"{"maxPostAgeMinutes":"   "}"#).expect("blank string");
        assert_eq!(blank_str.max_post_age_minutes, Some(json!("   ")));

        let nan_str: SettingsPatch =
            serde_json::from_str(r#"{"maxPostAgeMinutes":"not-a-number"}"#).expect("nan string");
        assert_eq!(nan_str.max_post_age_minutes, Some(json!("not-a-number")));

        let null_val: SettingsPatch =
            serde_json::from_str(r#"{"maxPostAgeMinutes":null}"#).expect("null value");
        assert_eq!(null_val.max_post_age_minutes, None);
    }

    #[test]
    fn http_page_patch_enforces_strict_allowlist_and_ignores_internal_fields() {
        let raw = json!({
            "name": "Updated Name",
            "enabled": false,
            "seenPostIds": ["injected_1"],
            "seenFingerprints": ["fp_injected"],
            "lastPostId": "injected_last",
            "lastPostUrl": "https://evil.example",
            "lastCheckedAt": "2026-01-01T00:00:00Z",
            "lastSuccessAt": "2026-01-01T00:00:00Z",
            "lastError": "forged",
            "authRequired": true,
            "consecutiveErrors": 99
        });

        let http_patch: HttpPagePatch =
            serde_json::from_value(raw).expect("unknown internal fields must be ignored");
        assert_eq!(http_patch.name.as_deref(), Some("Updated Name"));
        assert_eq!(http_patch.enabled, Some(false));
        assert_eq!(http_patch.url, None);
        assert_eq!(http_patch.mode, None);
        assert_eq!(http_patch.rss_url, None);

        let internal: InternalPagePatch = http_patch.into();
        assert_eq!(internal.name.as_deref(), Some("Updated Name"));
        assert_eq!(internal.enabled, Some(false));
        assert!(internal.seen_post_ids.is_none());
        assert!(internal.seen_fingerprints.is_none());
        assert!(internal.last_post_id.is_none());
        assert!(internal.last_post_url.is_none());
        assert!(internal.last_checked_at.is_none());
        assert!(internal.last_success_at.is_none());
        assert!(internal.last_error.is_none());
        assert!(internal.auth_required.is_none());
        assert!(internal.consecutive_errors.is_none());
    }

    #[test]
    fn http_subscriber_patch_ignores_pin_fields() {
        let raw = json!({
            "enabled": true,
            "authorized": false,
            "title": "Alice",
            "pinVersion": 999,
            "pinDigest": "forged_digest"
        });
        let http_patch: HttpSubscriberPatch =
            serde_json::from_value(raw).expect("parse subscriber patch");
        let internal: SubscriberPatch = http_patch.into();
        assert_eq!(internal.enabled, Some(true));
        assert_eq!(internal.authorized, Some(false));
        assert_eq!(internal.title.as_deref(), Some("Alice"));
        assert_eq!(internal.pin_version, None);
        assert_eq!(internal.pin_digest, None);
    }

    #[test]
    fn subscriber_uses_type_json_key_and_defaults() {
        let sub: Subscriber = serde_json::from_value(json!({
            "chatId": "12345",
            "title": "User A",
            "type": "supergroup"
        }))
        .expect("deserialize subscriber");
        assert_eq!(sub.chat_id, "12345");
        assert_eq!(sub.chat_type, "supergroup");
        assert!(sub.enabled);
        assert!(sub.authorized);
        assert_eq!(sub.pin_version, 1);

        let val = serde_json::to_value(&sub).expect("serialize subscriber");
        assert_eq!(val["type"], json!("supergroup"));
        assert!(val.get("chatType").is_none());
        assert_eq!(val["chatId"], json!("12345"));
        assert_eq!(val["pinVersion"], json!(1));
    }

    #[test]
    fn page_config_and_enums_serialize_correctly() {
        assert_eq!(
            serde_json::to_value(PageMode::Browser).expect("browser"),
            json!("browser")
        );
        assert_eq!(
            serde_json::to_value(PageMode::Rss).expect("rss"),
            json!("rss")
        );
        assert_eq!(PageMode::default(), PageMode::Browser);

        assert_eq!(
            serde_json::to_value(LogLevel::Success).expect("success"),
            json!("success")
        );

        let page: PageConfig = serde_json::from_value(json!({
            "id": "page_1",
            "name": "Test Page",
            "url": "https://www.facebook.com/testpage",
            "slug": "testpage"
        }))
        .expect("deserialize minimal page");
        assert_eq!(page.mode, PageMode::Browser);
        assert!(page.enabled);
        assert!(!page.auth_required);
        assert_eq!(page.consecutive_errors, 0);
        assert!(page.seen_post_ids.is_empty());
        assert!(page.seen_fingerprints.is_empty());
    }

    #[test]
    fn stored_cookie_defaults_match_facebook_cookie_spec() {
        let cookie: StoredCookie = serde_json::from_value(json!({
            "name": "c_user",
            "value": "1000123456"
        }))
        .expect("deserialize minimal cookie");
        assert_eq!(cookie.domain, ".facebook.com");
        assert_eq!(cookie.path, "/");
        assert!(!cookie.http_only);
        assert!(cookie.secure);
        assert_eq!(cookie.same_site, "Lax");
        assert_eq!(cookie.expires, -1);

        let val = serde_json::to_value(&cookie).expect("serialize cookie");
        assert_eq!(val["httpOnly"], json!(false));
        assert_eq!(val["sameSite"], json!("Lax"));
    }

    #[test]
    fn page_check_result_and_check_all_summary_skip_none_fields() {
        let res = PageCheckResult {
            page_id: "p1".to_string(),
            page_name: "Page 1".to_string(),
            found: 3,
            notified_count: 1,
            failed_notify_count: None,
            skipped_old_count: Some(2),
            is_first_run: None,
            latest_post: None,
            error: None,
            auth_required: None,
        };
        let val = serde_json::to_value(&res).expect("serialize PageCheckResult");
        let obj = val.as_object().expect("object");
        assert_eq!(obj.get("pageId"), Some(&json!("p1")));
        assert_eq!(obj.get("notifiedCount"), Some(&json!(1)));
        assert_eq!(obj.get("skippedOldCount"), Some(&json!(2)));
        assert!(!obj.contains_key("error"));
        assert!(!obj.contains_key("authRequired"));
        assert!(!obj.contains_key("failedNotifyCount"));

        let summary = CheckAllSummary::default();
        let sval = serde_json::to_value(&summary).expect("serialize CheckAllSummary");
        let sobj = sval.as_object().expect("object");
        assert_eq!(sobj.get("checked"), Some(&json!(0)));
        assert!(!sobj.contains_key("skipped"));
        assert!(!sobj.contains_key("reason"));
    }

    #[test]
    fn detected_chat_and_telegram_bot_info_wire_formats() {
        let chat = DetectedChat {
            id: "-100123456".to_string(),
            chat_type: "channel".to_string(),
            title: "My Channel".to_string(),
            username: "mychannel".to_string(),
        };
        let cval = serde_json::to_value(&chat).expect("serialize DetectedChat");
        assert_eq!(cval["type"], json!("channel"));
        assert!(cval.get("chatType").is_none());

        let bot: TelegramBotInfo = serde_json::from_value(json!({
            "id": 42,
            "is_bot": true,
            "first_name": "FB Notifier",
            "username": "fb_notifier_bot"
        }))
        .expect("deserialize TelegramBotInfo");
        assert_eq!(bot.id, 42);
        assert!(bot.is_bot);
        assert_eq!(bot.first_name, "FB Notifier");
        assert_eq!(bot.username, "fb_notifier_bot");
    }

    #[test]
    fn store_data_defaults_empty_object_cleanly() {
        let data: StoreData = serde_json::from_str("{}").expect("empty JSON object");
        assert!(!data.settings.allow_public_bot_access);
        assert!(data.pages.is_empty());
        assert!(data.subscribers.is_empty());
        assert!(data.posts.is_empty());
        assert!(data.logs.is_empty());
    }
}
