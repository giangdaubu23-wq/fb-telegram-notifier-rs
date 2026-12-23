use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, UNIX_EPOCH};

use async_trait::async_trait;
use chrono::{Local, TimeZone, Utc};
use futures_util::{SinkExt, StreamExt};
use regex::Regex;
use serde_json::{json, Value};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::{broadcast, mpsc, oneshot, watch, Mutex};
use tokio::task::{JoinHandle, JoinSet};
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::{connect_async, WebSocketStream};
use url::Url;
use uuid::Uuid;

use crate::config::is_loopback_host;
use crate::error::{AppError, AppResult};
use crate::models::{PageConfig, ScrapeResult, ScrapedPost, StoredCookie};
use crate::services::store::Store;
use crate::utils::browser_finder::{
    find_browser_executable, get_browser_display_name, validate_browser_executable_path,
};
use crate::utils::facebook_url::{clean_facebook_post_url, extract_stable_post_id};
use crate::utils::network_safety::sanitize_http_url;

const DEFAULT_USER_AGENT: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/134.0.0.0 Safari/537.36";
const DEFAULT_CDP_COMMAND_TIMEOUT_MS: u64 = 25_000;
const DEFAULT_NAVIGATION_TIMEOUT_MS: u64 = 30_000;
const RELOAD_NAVIGATION_TIMEOUT_MS: u64 = 25_000;
const GRAPHQL_DRAIN_TIMEOUT_MS: u64 = 3_000;
const MAX_POST_TEXT_CHARS: usize = 1_500;
const MAX_JSON_WALK_DEPTH: usize = 45;
const MAX_PINNED_WALK_DEPTH: usize = 12;

#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

static NEXT_BROWSER_ID: AtomicU64 = AtomicU64::new(1);

const NON_PAGE_FB_SEGMENTS: &[&str] = &[
    "posts",
    "permalink.php",
    "permalink",
    "photo",
    "photo.php",
    "photos",
    "videos",
    "watch",
    "reel",
    "reels",
    "story.php",
    "groups",
    "events",
    "share",
    "profile.php",
];

fn pinned_text_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)(?:bài viết đã ghim|đã ghim|pinned post|^\s*pinned\s*$)")
            .expect("valid static pinned text regex")
    })
}

fn login_redirect_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)/login\.php|/login/|/checkpoint/")
            .expect("valid static login redirect regex")
    })
}

fn truncate_chars(input: &str, max_chars: usize) -> String {
    input.chars().take(max_chars).collect()
}

fn is_all_ascii_digits(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit())
}

fn non_empty_str(val: Option<&Value>) -> Option<&str> {
    val.and_then(Value::as_str).filter(|s| !s.is_empty())
}

fn value_as_id_string(val: Option<&Value>) -> Option<String> {
    match val? {
        Value::String(s) => {
            let trimmed = s.trim();
            if trimmed.is_empty() {
                None
            } else {
                Some(trimmed.to_string())
            }
        }
        Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                if i != 0 {
                    Some(i.to_string())
                } else {
                    None
                }
            } else if let Some(u) = n.as_u64() {
                if u != 0 {
                    Some(u.to_string())
                } else {
                    None
                }
            } else {
                n.as_f64()
                    .filter(|f| f.is_finite() && *f != 0.0)
                    .map(|f| format!("{}", f as i64))
            }
        }
        _ => None,
    }
}

fn value_as_positive_unix_ts(val: Option<&Value>) -> Option<i64> {
    let n = val?.as_number()?;
    if let Some(i) = n.as_i64() {
        return (i > 0).then_some(i);
    }
    if let Some(u) = n.as_u64() {
        return i64::try_from(u).ok().filter(|&i| i > 0);
    }
    n.as_f64()
        .filter(|f| f.is_finite() && *f > 0.0)
        .map(|f| f as i64)
}

fn is_truthy_json(val: Option<&Value>) -> bool {
    match val {
        None | Some(Value::Null) => false,
        Some(Value::Bool(b)) => *b,
        Some(Value::String(s)) => !s.is_empty(),
        Some(Value::Number(n)) => n.as_f64().is_some_and(|f| f != 0.0 && f.is_finite()),
        Some(Value::Array(_)) | Some(Value::Object(_)) => true,
    }
}

/// Pure-Rust base64 decoder for CDP `Network.getResponseBody` payloads with `base64Encoded: true`.
fn decode_base64(input: &str) -> Option<Vec<u8>> {
    fn val(b: u8) -> Option<u8> {
        match b {
            b'A'..=b'Z' => Some(b - b'A'),
            b'a'..=b'z' => Some(b - b'a' + 26),
            b'0'..=b'9' => Some(b - b'0' + 52),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    }

    let cleaned: Vec<u8> = input
        .bytes()
        .filter(|b| !b.is_ascii_whitespace())
        .collect();
    if cleaned.is_empty() {
        return Some(Vec::new());
    }
    if cleaned.len() % 4 != 0 {
        return None;
    }

    let mut out = Vec::with_capacity((cleaned.len() / 4) * 3);
    for (idx, chunk) in cleaned.chunks_exact(4).enumerate() {
        let is_last = idx + 1 == cleaned.len() / 4;
        let a = val(chunk[0])?;
        let b = val(chunk[1])?;
        out.push((a << 2) | (b >> 4));

        if chunk[2] == b'=' {
            if !is_last || chunk[3] != b'=' {
                return None;
            }
            break;
        }
        let c = val(chunk[2])?;
        out.push((b << 4) | (c >> 2));

        if chunk[3] == b'=' {
            if !is_last {
                return None;
            }
            break;
        }
        let d = val(chunk[3])?;
        out.push((c << 6) | d);
    }

    Some(out)
}

fn format_unix_timestamp_vi(unix_seconds: i64) -> String {
    if let Some(dt) = Local.timestamp_opt(unix_seconds, 0).single() {
        return dt.format("%H:%M:%S %d/%m/%Y").to_string();
    }
    if let Some(dt) = Utc.timestamp_opt(unix_seconds, 0).single() {
        return dt.format("%H:%M:%S %d/%m/%Y").to_string();
    }
    String::new()
}

fn allocate_loopback_port() -> AppResult<u16> {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").map_err(|e| {
        AppError::scraper(format!("Không thể cấp phát cổng debug cục bộ: {e}"), false)
    })?;
    let port = listener
        .local_addr()
        .map_err(|e| AppError::scraper(format!("Không đọc được cổng debug cục bộ: {e}"), false))?
        .port();
    drop(listener);
    Ok(port)
}

fn build_loopback_http_client(timeout_ms: u64) -> AppResult<reqwest::Client> {
    reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_millis(timeout_ms.max(200)))
        .build()
        .map_err(|e| AppError::Internal(format!("Không thể khởi tạo loopback HTTP client: {e}")))
}

fn is_browser_disconnect_error(err: &AppError) -> bool {
    let lower = err.to_string().to_ascii_lowercase();
    lower.contains("browser has disconnected")
        || lower.contains("target page, context or browser has been closed")
        || lower.contains("cdp websocket")
        || lower.contains("connection closed")
        || lower.contains("connection reset")
}

/// Best-effort termination of an OS process tree by PID (zero shell interpolation).
pub fn kill_pid_tree(pid: u32) {
    #[cfg(windows)]
    {
        let mut cmd = std::process::Command::new("taskkill");
        cmd.args(["/PID", &pid.to_string(), "/T", "/F"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(CREATE_NO_WINDOW);
        let _ = cmd.spawn().and_then(|mut c| c.wait());
    }
    #[cfg(not(windows))]
    {
        let _ = std::process::Command::new("kill")
            .args(["-TERM", &pid.to_string()])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
}

/// Owned temporary `--user-data-dir` for non-persistent browser sessions.
/// Automatically cleaned up when closed or dropped.
struct EphemeralProfileDir {
    path: PathBuf,
}

impl EphemeralProfileDir {
    fn new() -> AppResult<Self> {
        let dir = std::env::temp_dir().join(format!(
            "fb-tg-profile-{}-{}",
            std::process::id(),
            Uuid::new_v4()
        ));
        std::fs::create_dir_all(&dir).map_err(|e| {
            AppError::scraper(
                format!("Không thể tạo thư mục profile tạm thời cho trình duyệt: {e}"),
                false,
            )
        })?;
        Ok(Self { path: dir })
    }

    fn path(&self) -> &PathBuf {
        &self.path
    }
}

impl Drop for EphemeralProfileDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

// =========================================================================
// Public Data Types & Pure Relay / GraphQL / DOM Extraction Helpers
// =========================================================================

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RelayStory {
    pub explicit_post_id: String,
    pub raw_url: String,
    pub creation_time: Option<i64>,
    pub text: String,
    pub image_url: Option<String>,
    pub is_pinned: bool,
}

/// Platform-aware Chromium launch args (FB-M2: NEVER includes `--no-sandbox` on Windows).
pub fn build_launch_args_for_platform(
    is_windows: bool,
    chromium_no_sandbox_env: bool,
    headless: bool,
    debug_port: u16,
    user_data_dir: &str,
) -> Vec<String> {
    let mut args = vec![
        format!("--remote-debugging-port={debug_port}"),
        "--remote-debugging-address=127.0.0.1".to_string(),
        format!("--user-data-dir={user_data_dir}"),
        "--disable-blink-features=AutomationControlled".to_string(),
        "--disable-notifications".to_string(),
        "--lang=vi-VN".to_string(),
        "--no-first-run".to_string(),
        "--no-default-browser-check".to_string(),
        "--window-size=1366,900".to_string(),
    ];

    if headless {
        args.push("--headless=new".to_string());
    }

    // Never disable Chromium sandbox on Windows; allow opt-in only on non-Windows containers via env.
    if !is_windows && chromium_no_sandbox_env {
        args.push("--no-sandbox".to_string());
    }

    args
}

/// Structured pinned-post detection (FB-M2: NEVER uses JSON substring matching!).
/// Ensures `{"is_pinned": false}` is never misclassified as pinned.
pub fn detect_pinned_from_story(story: &Value) -> bool {
    let Some(obj) = story.as_object() else {
        return false;
    };
    if obj.get("is_pinned").and_then(Value::as_bool) == Some(true) {
        return true;
    }

    let roots = [
        story.pointer("/comet_sections/header"),
        story.pointer("/comet_sections/context_layout/story/comet_sections/title"),
    ];

    fn walk_header(node: &Value, depth: usize) -> bool {
        if depth > MAX_PINNED_WALK_DEPTH {
            return false;
        }
        match node {
            Value::Array(items) => items.iter().any(|item| walk_header(item, depth + 1)),
            Value::Object(map) => {
                if map.get("is_pinned").and_then(Value::as_bool) == Some(true)
                    || map.get("isPinned").and_then(Value::as_bool) == Some(true)
                {
                    return true;
                }

                let re = pinned_text_regex();
                for text_key in ["text", "label", "accessibility_label"] {
                    if let Some(s) = map.get(text_key).and_then(Value::as_str) {
                        if re.is_match(s.trim()) {
                            return true;
                        }
                    }
                }

                for val in map.values() {
                    if matches!(val, Value::Object(_) | Value::Array(_))
                        && walk_header(val, depth + 1)
                    {
                        return true;
                    }
                }
                false
            }
            _ => false,
        }
    }

    roots
        .into_iter()
        .flatten()
        .any(|root| walk_header(root, 0))
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct FbUrlIdentity {
    slug: Option<String>,
    numeric_id: Option<String>,
}

fn extract_slug_or_id_from_fb_url(raw_url: &str) -> FbUrlIdentity {
    let trimmed = raw_url.trim();
    if trimmed.is_empty() {
        return FbUrlIdentity::default();
    }

    let Ok(base) = Url::parse("https://www.facebook.com") else {
        return FbUrlIdentity::default();
    };
    let Ok(parsed) = base.join(trimmed) else {
        return FbUrlIdentity::default();
    };

    let id_param = parsed
        .query_pairs()
        .find(|(k, _)| k == "id")
        .map(|(_, v)| v.trim().to_string())
        .filter(|v| !v.is_empty());

    let segments: Vec<&str> = parsed
        .path()
        .split('/')
        .filter(|s| !s.is_empty())
        .collect();

    if let Some(first) = segments.first() {
        if first.eq_ignore_ascii_case("profile.php") {
            if let Some(id) = id_param {
                return FbUrlIdentity {
                    slug: None,
                    numeric_id: Some(id),
                };
            }
        }
        if segments.len() >= 2 && first.eq_ignore_ascii_case("pages") {
            if let Some(last) = segments.last() {
                let last_lower = last.to_lowercase();
                let numeric_id = is_all_ascii_digits(last).then(|| (*last).to_string());
                return FbUrlIdentity {
                    slug: Some(last_lower),
                    numeric_id,
                };
            }
        }

        let first_lower = first.to_lowercase();
        if !NON_PAGE_FB_SEGMENTS.contains(&first_lower.as_str()) {
            let numeric_id = if is_all_ascii_digits(&first_lower) {
                Some(first_lower.clone())
            } else {
                id_param
            };
            return FbUrlIdentity {
                slug: Some(first_lower),
                numeric_id,
            };
        }
    }

    if let Some(id) = id_param.filter(|v| is_all_ascii_digits(v)) {
        return FbUrlIdentity {
            slug: None,
            numeric_id: Some(id),
        };
    }

    FbUrlIdentity::default()
}

/// Verifies story actors/URL belong to `target_slug` (FB-M2).
/// Filters out suggested posts, sidebar feeds, or unrelated actors embedded in Relay payloads.
pub fn does_story_match_tracked_page(
    story: &Value,
    target_slug: Option<&str>,
    raw_url: Option<&str>,
) -> bool {
    let Some(raw_target) = target_slug else {
        return true;
    };
    let normalized_target = raw_target.trim().to_lowercase();
    if normalized_target.is_empty() {
        return true;
    }
    let target_is_numeric = is_all_ascii_digits(&normalized_target);

    let actor_arrays = [
        story.get("actors").and_then(Value::as_array),
        story
            .pointer("/comet_sections/context_layout/story/comet_sections/actor_photo/story/actors")
            .and_then(Value::as_array),
        story
            .pointer("/comet_sections/content/story/actors")
            .and_then(Value::as_array),
    ];

    let mut saw_conflicting_actor = false;
    let mut saw_matching_actor = false;

    for arr in actor_arrays.into_iter().flatten() {
        for actor in arr {
            let Some(actor_obj) = actor.as_object() else {
                continue;
            };
            let actor_id = value_as_id_string(actor_obj.get("id")).unwrap_or_default();
            let actor_vanity = actor_obj
                .get("vanity")
                .and_then(Value::as_str)
                .map(|s| s.trim().to_lowercase())
                .unwrap_or_default();
            let actor_url = non_empty_str(actor_obj.get("url"))
                .or_else(|| non_empty_str(actor_obj.get("profile_url")))
                .unwrap_or("");
            let actor_url_info = extract_slug_or_id_from_fb_url(actor_url);

            if target_is_numeric {
                if actor_id == normalized_target
                    || actor_url_info.numeric_id.as_deref() == Some(normalized_target.as_str())
                    || actor_url_info.slug.as_deref() == Some(normalized_target.as_str())
                {
                    saw_matching_actor = true;
                } else if !actor_id.is_empty()
                    || actor_url_info.numeric_id.is_some()
                    || actor_url_info.slug.is_some()
                {
                    saw_conflicting_actor = true;
                }
            } else if actor_vanity == normalized_target
                || actor_url_info.slug.as_deref() == Some(normalized_target.as_str())
                || actor_id == normalized_target
            {
                saw_matching_actor = true;
            } else if !actor_vanity.is_empty() || actor_url_info.slug.is_some() {
                saw_conflicting_actor = true;
            }
        }
    }

    if saw_matching_actor {
        return true;
    }

    let effective_url = raw_url
        .filter(|s| !s.is_empty())
        .or_else(|| non_empty_str(story.get("wwwURL")))
        .or_else(|| non_empty_str(story.get("url")))
        .unwrap_or("");
    let url_info = extract_slug_or_id_from_fb_url(effective_url);

    if target_is_numeric {
        if url_info.numeric_id.as_deref() == Some(normalized_target.as_str())
            || url_info.slug.as_deref() == Some(normalized_target.as_str())
        {
            return true;
        }
        if saw_conflicting_actor {
            return false;
        }
        if url_info
            .numeric_id
            .as_deref()
            .is_some_and(|id| id != normalized_target)
        {
            return false;
        }
        if url_info
            .slug
            .as_deref()
            .is_some_and(|slug| slug != normalized_target)
        {
            return false;
        }
        return true;
    }

    if url_info.slug.as_deref() == Some(normalized_target.as_str()) {
        return true;
    }
    if saw_conflicting_actor {
        return false;
    }
    if url_info
        .slug
        .as_deref()
        .is_some_and(|slug| slug != normalized_target)
    {
        return false;
    }
    true
}

fn get_story_text(story: &Value) -> String {
    const TEXT_PATHS: &[&str] = &[
        "/comet_sections/content/story/message/text",
        "/comet_sections/content/story/comet_sections/message/story/message/text",
        "/comet_sections/content/story/comet_sections/message_container/story/message/text",
        "/message/text",
        "/comet_sections/content/story/attached_story/message/text",
        "/comet_sections/content/story/attached_story/comet_sections/message/story/message/text",
        "/attached_story/message/text",
    ];

    for ptr in TEXT_PATHS {
        if let Some(text) = non_empty_str(story.pointer(ptr)) {
            return text.to_string();
        }
    }
    String::new()
}

fn get_story_image(story: &Value) -> Option<String> {
    const ATTACHMENT_PATHS: &[&str] = &[
        "/attachments",
        "/comet_sections/content/story/attachments",
        "/comet_sections/content/story/attached_story/attachments",
        "/attached_story/attachments",
    ];

    const URI_PATHS: &[&str] = &[
        "/photo_image/uri",
        "/image/uri",
        "/preferred_thumbnail/image/uri",
        "/thumbnailImage/uri",
    ];

    for att_ptr in ATTACHMENT_PATHS {
        let Some(atts) = story.pointer(att_ptr).and_then(Value::as_array) else {
            continue;
        };
        for att in atts {
            let media = att
                .pointer("/styles/attachment/media")
                .or_else(|| att.pointer("/styles/attachment/all_subattachments/nodes/0/media"))
                .or_else(|| att.get("media"));
            let Some(media_val) = media else {
                continue;
            };
            for uri_ptr in URI_PATHS {
                if let Some(uri) = non_empty_str(media_val.pointer(uri_ptr)) {
                    return Some(uri.to_string());
                }
            }
        }
    }
    None
}

fn get_story_meta(story: &Value) -> (String, Option<i64>, bool) {
    let mut url = non_empty_str(story.get("wwwURL"))
        .or_else(|| non_empty_str(story.get("url")))
        .unwrap_or("")
        .to_string();
    let mut creation_time = value_as_positive_unix_ts(story.get("creation_time"));

    if let Some(meta_arr) = story
        .pointer("/comet_sections/context_layout/story/comet_sections/metadata")
        .and_then(Value::as_array)
    {
        for m in meta_arr {
            if creation_time.is_none() {
                creation_time = value_as_positive_unix_ts(m.pointer("/story/creation_time"));
            }
            if url.is_empty() {
                if let Some(m_url) = non_empty_str(m.pointer("/story/url")) {
                    url = m_url.to_string();
                }
            }
        }
    }

    let is_pinned = detect_pinned_from_story(story);
    (url, creation_time, is_pinned)
}

/// Extracts real timeline stories from Facebook Relay/GraphQL JSON,
/// skipping `comments`, `feedback`, `comment_list_renderer`, and nested `attached_story`.
pub fn extract_stories_from_json_value(
    root: &Value,
    collector: &mut HashMap<String, RelayStory>,
    target_slug: Option<&str>,
) {
    fn walk(
        node: &Value,
        depth: usize,
        inside_attached_story: bool,
        collector: &mut HashMap<String, RelayStory>,
        target_slug: Option<&str>,
    ) {
        if depth > MAX_JSON_WALK_DEPTH {
            return;
        }
        match node {
            Value::Array(items) => {
                for item in items {
                    walk(item, depth + 1, inside_attached_story, collector, target_slug);
                }
            }
            Value::Object(map) => {
                if !inside_attached_story && is_truthy_json(map.get("comet_sections")) {
                    if let Some(pid) = value_as_id_string(map.get("post_id")) {
                        let (url, creation_time, is_pinned) = get_story_meta(node);
                        let raw_url_opt = (!url.is_empty()).then_some(url.as_str());
                        if (creation_time.is_some() || !url.is_empty())
                            && does_story_match_tracked_page(node, target_slug, raw_url_opt)
                        {
                            let text = get_story_text(node);
                            let image_url = get_story_image(node);
                            let prev = collector.get(&pid).cloned().unwrap_or_default();

                            let merged_raw_url = if !url.is_empty() { url } else { prev.raw_url };
                            let merged_time = creation_time.or(prev.creation_time);
                            let merged_text_src = if !text.is_empty() { text } else { prev.text };
                            let merged_text =
                                truncate_chars(merged_text_src.trim(), MAX_POST_TEXT_CHARS);
                            let merged_img = image_url.or(prev.image_url);
                            let merged_pinned = is_pinned || prev.is_pinned;

                            collector.insert(
                                pid.clone(),
                                RelayStory {
                                    explicit_post_id: pid,
                                    raw_url: merged_raw_url,
                                    creation_time: merged_time,
                                    text: merged_text,
                                    image_url: merged_img,
                                    is_pinned: merged_pinned,
                                },
                            );
                        }
                    }
                }

                for (key, val) in map {
                    if key == "comments" || key == "feedback" || key == "comment_list_renderer" {
                        continue;
                    }
                    walk(
                        val,
                        depth + 1,
                        inside_attached_story || key == "attached_story",
                        collector,
                        target_slug,
                    );
                }
            }
            _ => {}
        }
    }

    walk(root, 0, false, collector, target_slug);
}

/// Parses Facebook `/api/graphql` NDJSON payloads (multi-line JSON objects, optionally with
/// `for (;;);` XSSI prefix) into the Relay story collector.
pub fn extract_stories_from_ndjson_payload(
    payload: &str,
    collector: &mut HashMap<String, RelayStory>,
    target_slug: Option<&str>,
) {
    if !payload.contains("\"post_id\"") {
        return;
    }
    for line in payload.lines() {
        let trimmed = line.trim();
        let cleaned = trimmed.strip_prefix("for (;;);").unwrap_or(trimmed).trim();
        if !cleaned.starts_with('{') {
            continue;
        }
        if let Ok(parsed) = serde_json::from_str::<Value>(cleaned) {
            extract_stories_from_json_value(&parsed, collector, target_slug);
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct RawExtractedPost {
    explicit_post_id: String,
    raw_url: String,
    text: String,
    image_url: Option<String>,
    timestamp_text: String,
    creation_time: Option<i64>,
    is_pinned: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct PageDiagnostics {
    current_url: String,
    is_login_redirect: bool,
    article_count: usize,
    is_content_unavailable: bool,
    is_transient_error: bool,
}

fn classify_page_diagnostics(
    current_url: &str,
    body_text: &str,
    article_count: usize,
) -> PageDiagnostics {
    let is_login_redirect = login_redirect_regex().is_match(current_url);
    let lower = truncate_chars(body_text, 2_500).to_lowercase();

    let is_content_unavailable = lower.contains("bạn hiện không xem được nội dung này")
        || lower.contains("this content isn't available")
        || lower.contains("nội dung này hiện không khả dụng")
        || lower.contains("trang này hiện không khả dụng");

    let is_transient_error = lower.contains("trang này hiện không hiển thị")
        || lower.contains("this page isn't available right now")
        || lower.contains("nguyên nhân có thể là lỗi kỹ thuật")
        || lower.contains("technical error");

    PageDiagnostics {
        current_url: current_url.to_string(),
        is_login_redirect,
        article_count,
        is_content_unavailable,
        is_transient_error,
    }
}

fn parse_dom_extracted_posts(val: &Value) -> Vec<RawExtractedPost> {
    let Some(arr) = val.get("rawPosts").and_then(Value::as_array) else {
        return Vec::new();
    };

    arr.iter()
        .filter_map(|item| {
            let obj = item.as_object()?;
            let raw_url = obj
                .get("rawUrl")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            let text = obj
                .get("text")
                .and_then(Value::as_str)
                .map(|s| truncate_chars(s.trim(), MAX_POST_TEXT_CHARS))
                .unwrap_or_default();
            let image_url = obj
                .get("imageUrl")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .map(ToString::to_string);
            let timestamp_text = obj
                .get("timestampText")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            let creation_time = value_as_positive_unix_ts(obj.get("creationTime"));
            let is_pinned = obj
                .get("isPinned")
                .and_then(Value::as_bool)
                .unwrap_or(false);

            Some(RawExtractedPost {
                explicit_post_id: String::new(),
                raw_url,
                text,
                image_url,
                timestamp_text,
                creation_time,
                is_pinned,
            })
        })
        .collect()
}

fn finalize_scraped_posts(raw_posts: Vec<RawExtractedPost>, page_url: &str) -> Vec<ScrapedPost> {
    let mut posts = Vec::new();
    let mut seen_in_batch = HashSet::new();

    for raw in raw_posts {
        let cleaned_url = if !raw.raw_url.is_empty() {
            let cleaned = clean_facebook_post_url(&raw.raw_url);
            if cleaned.is_empty() {
                page_url.to_string()
            } else {
                cleaned
            }
        } else {
            page_url.to_string()
        };

        let sanitized_image_url = raw
            .image_url
            .as_deref()
            .map(sanitize_http_url)
            .filter(|s| !s.is_empty());

        let post_id = if !raw.explicit_post_id.is_empty() {
            format!("fb_{}", raw.explicit_post_id)
        } else {
            let url_for_id = if !raw.raw_url.is_empty() {
                cleaned_url.as_str()
            } else {
                ""
            };
            extract_stable_post_id(url_for_id, &raw.text, sanitized_image_url.as_deref())
        };

        if !seen_in_batch.insert(post_id.clone()) {
            continue;
        }

        let trimmed = raw.text.trim();
        let text = if trimmed.is_empty() {
            "(Bài viết hình ảnh / video không có mô tả chữ)".to_string()
        } else {
            truncate_chars(trimmed, MAX_POST_TEXT_CHARS)
        };

        posts.push(ScrapedPost {
            post_id,
            url: cleaned_url,
            text,
            image_url: sanitized_image_url,
            timestamp_text: raw.timestamp_text,
            creation_time: raw.creation_time,
            is_pinned: raw.is_pinned,
        });
    }

    posts
}

fn build_cdp_cookies_payload(cookies: &[StoredCookie]) -> Vec<Value> {
    cookies
        .iter()
        .filter(|c| !c.name.trim().is_empty())
        .map(|c| {
            let domain = if c.domain.trim().is_empty() {
                ".facebook.com"
            } else {
                c.domain.trim()
            };
            let path = if c.path.trim().is_empty() {
                "/"
            } else {
                c.path.trim()
            };
            let same_site = match c.same_site.trim().to_ascii_lowercase().as_str() {
                "strict" => "Strict",
                "none" | "no_restriction" if c.secure => "None",
                _ => "Lax",
            };

            let mut obj = serde_json::Map::new();
            obj.insert("name".to_string(), Value::String(c.name.clone()));
            obj.insert("value".to_string(), Value::String(c.value.clone()));
            obj.insert("domain".to_string(), Value::String(domain.to_string()));
            obj.insert("path".to_string(), Value::String(path.to_string()));
            obj.insert("httpOnly".to_string(), Value::Bool(c.http_only));
            obj.insert("secure".to_string(), Value::Bool(c.secure));
            obj.insert("sameSite".to_string(), Value::String(same_site.to_string()));
            if c.expires >= 0 {
                obj.insert("expires".to_string(), json!(c.expires));
            }
            Value::Object(obj)
        })
        .collect()
}

// =========================================================================
// Native Rust Chrome DevTools Protocol Client (`CdpConnection`)
// =========================================================================

#[derive(Debug, Clone)]
pub struct CdpEvent {
    pub method: String,
    pub params: Value,
}

type PendingCommandMap = std::sync::Mutex<HashMap<u64, oneshot::Sender<Result<Value, String>>>>;

/// Minimal reusable Chrome DevTools Protocol client over loopback `ws://127.0.0.1:<port>/...`.
/// Exported so `src/bin/fb_login.rs` shares the exact same CDP transport!
pub struct CdpConnection {
    next_id: AtomicU64,
    outbound_tx: mpsc::UnboundedSender<Message>,
    pending: Arc<PendingCommandMap>,
    events_tx: broadcast::Sender<CdpEvent>,
    connected: Arc<AtomicBool>,
    closed_tx: watch::Sender<bool>,
    reader_task: std::sync::Mutex<Option<JoinHandle<()>>>,
    writer_task: std::sync::Mutex<Option<JoinHandle<()>>>,
}

impl std::fmt::Debug for CdpConnection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CdpConnection")
            .field("connected", &self.is_connected())
            .finish()
    }
}

impl CdpConnection {
    /// Polls `http://127.0.0.1:{port}/json/version` until ready or `timeout_ms` elapses.
    pub async fn wait_for_version(port: u16, timeout_ms: u64) -> AppResult<Value> {
        let client = build_loopback_http_client(2_000)?;
        let url = format!("http://127.0.0.1:{port}/json/version");
        let deadline = tokio::time::Instant::now() + Duration::from_millis(timeout_ms);

        loop {
            if let Ok(res) = client.get(&url).send().await {
                if res.status().is_success() {
                    if let Ok(val) = res.json::<Value>().await {
                        return Ok(val);
                    }
                }
            }

            if tokio::time::Instant::now() >= deadline {
                let secs = timeout_ms.div_ceil(1_000);
                return Err(AppError::scraper(
                    format!("Không kết nối được tới cửa sổ trình duyệt sau {secs} giây"),
                    false,
                ));
            }
            tokio::time::sleep(Duration::from_millis(300)).await;
        }
    }

    /// Queries `http://127.0.0.1:{port}/json/list` for currently open DevTools targets.
    pub async fn list_targets(port: u16, timeout_ms: u64) -> AppResult<Vec<Value>> {
        let client = build_loopback_http_client(timeout_ms)?;
        let url = format!("http://127.0.0.1:{port}/json/list");
        let res = client.get(&url).send().await.map_err(|e| {
            AppError::scraper(format!("Không thể lấy danh sách tab CDP: {e}"), false)
        })?;
        if !res.status().is_success() {
            return Err(AppError::scraper(
                format!("CDP /json/list trả về HTTP {}", res.status().as_u16()),
                false,
            ));
        }
        let targets = res.json::<Vec<Value>>().await.map_err(|e| {
            AppError::scraper(format!("Phản hồi CDP /json/list không hợp lệ: {e}"), false)
        })?;
        Ok(targets)
    }

    /// Connects to a local loopback CDP WebSocket endpoint (`ws://127.0.0.1:<port>/...`).
    pub async fn connect(ws_url: &str) -> AppResult<Self> {
        let parsed = Url::parse(ws_url)
            .map_err(|e| AppError::scraper(format!("CDP WebSocket URL không hợp lệ: {e}"), false))?;
        if parsed.scheme() != "ws" {
            return Err(AppError::scraper(
                "CDP chỉ cho phép kết nối WebSocket cục bộ (ws://)",
                false,
            ));
        }
        let host = parsed.host_str().unwrap_or("");
        if !is_loopback_host(host) {
            return Err(AppError::scraper(
                "CDP chỉ cho phép kết nối tới địa chỉ loopback (127.0.0.1/localhost/::1)",
                false,
            ));
        }

        let (ws_stream, _response) =
            tokio::time::timeout(Duration::from_secs(15), connect_async(ws_url))
                .await
                .map_err(|_| {
                    AppError::scraper("Hết thời gian chờ kết nối WebSocket CDP", false)
                })?
                .map_err(|e| AppError::scraper(format!("Lỗi kết nối WebSocket CDP: {e}"), false))?;

        Ok(Self::from_ws_stream(ws_stream))
    }

    /// Constructs a `CdpConnection` over any established `WebSocketStream`
    /// (used both by `connect()` over loopback TCP and by in-memory `tokio::io::duplex` tests).
    pub(crate) fn from_ws_stream<S>(ws_stream: WebSocketStream<S>) -> Self
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let (mut ws_sink, mut ws_read) = ws_stream.split();
        let (outbound_tx, mut outbound_rx) = mpsc::unbounded_channel::<Message>();
        let (events_tx, _) = broadcast::channel::<CdpEvent>(512);
        let pending: Arc<PendingCommandMap> = Arc::new(std::sync::Mutex::new(HashMap::new()));
        let connected = Arc::new(AtomicBool::new(true));
        let (closed_tx, _closed_rx) = watch::channel(false);

        let writer_connected = Arc::clone(&connected);
        let writer_closed = closed_tx.clone();
        let writer_pending = Arc::clone(&pending);
        let writer_task = tokio::spawn(async move {
            while let Some(msg) = outbound_rx.recv().await {
                if ws_sink.send(msg).await.is_err() {
                    break;
                }
            }
            let _ = ws_sink.close().await;
            writer_connected.store(false, Ordering::SeqCst);
            drain_pending_with_disconnect(&writer_pending);
            writer_closed.send_replace(true);
        });

        let reader_connected = Arc::clone(&connected);
        let reader_closed = closed_tx.clone();
        let reader_pending = Arc::clone(&pending);
        let reader_events = events_tx.clone();
        let reader_outbound = outbound_tx.clone();
        let reader_task = tokio::spawn(async move {
            while let Some(frame) = ws_read.next().await {
                match frame {
                    Ok(Message::Text(text)) => {
                        if let Ok(msg) = serde_json::from_str::<Value>(&text) {
                            if let Some(id) = msg.get("id").and_then(Value::as_u64) {
                                let waiter = {
                                    let mut map = reader_pending
                                        .lock()
                                        .unwrap_or_else(|p| p.into_inner());
                                    map.remove(&id)
                                };
                                if let Some(tx) = waiter {
                                    if let Some(err_obj) = msg.get("error") {
                                        let err_msg = err_obj
                                            .get("message")
                                            .and_then(Value::as_str)
                                            .unwrap_or("Unknown CDP error");
                                        let _ = tx.send(Err(err_msg.to_string()));
                                    } else {
                                        let result = msg
                                            .get("result")
                                            .cloned()
                                            .unwrap_or_else(|| json!({}));
                                        let _ = tx.send(Ok(result));
                                    }
                                }
                            } else if let Some(method) = msg.get("method").and_then(Value::as_str) {
                                let params = msg
                                    .get("params")
                                    .cloned()
                                    .unwrap_or_else(|| json!({}));
                                let _ = reader_events.send(CdpEvent {
                                    method: method.to_string(),
                                    params,
                                });
                            }
                        }
                    }
                    Ok(Message::Ping(payload)) => {
                        let _ = reader_outbound.send(Message::Pong(payload));
                    }
                    Ok(Message::Pong(_)) | Ok(Message::Binary(_)) | Ok(Message::Frame(_)) => {}
                    Ok(Message::Close(_)) | Err(_) => break,
                }
            }
            reader_connected.store(false, Ordering::SeqCst);
            drain_pending_with_disconnect(&reader_pending);
            reader_closed.send_replace(true);
        });

        Self {
            next_id: AtomicU64::new(1),
            outbound_tx,
            pending,
            events_tx,
            connected,
            closed_tx,
            reader_task: std::sync::Mutex::new(Some(reader_task)),
            writer_task: std::sync::Mutex::new(Some(writer_task)),
        }
    }

    /// Sends a JSON-RPC CDP command with the default 25-second timeout.
    pub async fn send_command(&self, method: &str, params: Value) -> AppResult<Value> {
        self.send_command_with_timeout(method, params, DEFAULT_CDP_COMMAND_TIMEOUT_MS)
            .await
    }

    /// Sends a JSON-RPC CDP command with an explicit timeout in milliseconds.
    pub async fn send_command_with_timeout(
        &self,
        method: &str,
        params: Value,
        timeout_ms: u64,
    ) -> AppResult<Value> {
        if !self.is_connected() {
            return Err(AppError::scraper("CDP browser has disconnected", false));
        }

        let id = self.next_id.fetch_add(1, Ordering::SeqCst);
        let payload = json!({
            "id": id,
            "method": method,
            "params": params,
        });
        let text = serde_json::to_string(&payload).map_err(|e| {
            AppError::Internal(format!("Lỗi tuần tự hóa lệnh CDP {method}: {e}"))
        })?;

        let (tx, rx) = oneshot::channel();
        {
            let mut map = self.pending.lock().unwrap_or_else(|p| p.into_inner());
            map.insert(id, tx);
        }

        if self.outbound_tx.send(Message::Text(text)).is_err() {
            let mut map = self.pending.lock().unwrap_or_else(|p| p.into_inner());
            map.remove(&id);
            self.connected.store(false, Ordering::SeqCst);
            self.closed_tx.send_replace(true);
            return Err(AppError::scraper("CDP browser has disconnected", false));
        }

        match tokio::time::timeout(Duration::from_millis(timeout_ms), rx).await {
            Ok(Ok(Ok(val))) => Ok(val),
            Ok(Ok(Err(cdp_err))) => Err(AppError::scraper(
                format!("Lệnh CDP {method} thất bại: {cdp_err}"),
                false,
            )),
            Ok(Err(_)) => Err(AppError::scraper("CDP browser has disconnected", false)),
            Err(_) => {
                let mut map = self.pending.lock().unwrap_or_else(|p| p.into_inner());
                map.remove(&id);
                Err(AppError::scraper(
                    format!("Lệnh CDP {method} quá thời gian chờ ({timeout_ms}ms)"),
                    false,
                ))
            }
        }
    }

    pub fn subscribe_events(&self) -> broadcast::Receiver<CdpEvent> {
        self.events_tx.subscribe()
    }

    pub fn is_connected(&self) -> bool {
        self.connected.load(Ordering::SeqCst)
    }

    /// Resolves as soon as this CDP WebSocket connection disconnects or closes (race-free & cancel-safe).
    pub async fn wait_closed(&self) {
        let mut rx = self.closed_tx.subscribe();
        let _ = rx.wait_for(|&closed| closed).await;
    }

    pub async fn close(&self) {
        self.connected.store(false, Ordering::SeqCst);
        let _ = self.outbound_tx.send(Message::Close(None));
        if let Some(handle) = self
            .reader_task
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .take()
        {
            handle.abort();
        }
        if let Some(handle) = self
            .writer_task
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .take()
        {
            handle.abort();
        }
        drain_pending_with_disconnect(&self.pending);
        self.closed_tx.send_replace(true);
    }
}

impl Drop for CdpConnection {
    fn drop(&mut self) {
        self.connected.store(false, Ordering::SeqCst);
        if let Some(handle) = self
            .reader_task
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .take()
        {
            handle.abort();
        }
        if let Some(handle) = self
            .writer_task
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .take()
        {
            handle.abort();
        }
        drain_pending_with_disconnect(&self.pending);
        self.closed_tx.send_replace(true);
    }
}

fn drain_pending_with_disconnect(pending: &PendingCommandMap) {
    let mut map = pending.lock().unwrap_or_else(|p| p.into_inner());
    for (_, tx) in map.drain() {
        let _ = tx.send(Err("CDP browser has disconnected".to_string()));
    }
}

// =========================================================================
// BrowserLauncher Trait, DefaultBrowserLauncher & SharedBrowserPool (FB-H3)
// =========================================================================

/// Trait for injectable browser backend (enables FB-H3 mutex & crash tests without spawning Chrome).
#[async_trait]
pub trait BrowserInstance: Send + Sync {
    fn id(&self) -> u64;
    fn is_alive(&self) -> bool;
    async fn close(&self);

    /// Optional production CDP handle accessor (mock instances do not need to override).
    #[doc(hidden)]
    fn cdp_handle(&self) -> Option<(u16, Arc<CdpConnection>)> {
        None
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BrowserLaunchConfig {
    pub executable_path: String,
    pub headless: bool,
    pub use_persistent_profile: bool,
    pub profile_dir: String,
    pub cookies_sig: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct BrowserPoolKey {
    executable_path: String,
    headless: bool,
    use_persistent_profile: bool,
    profile_dir: String,
    cookies_sig: String,
}

impl BrowserLaunchConfig {
    fn cache_key(&self) -> BrowserPoolKey {
        BrowserPoolKey {
            executable_path: self.executable_path.clone(),
            headless: self.headless,
            use_persistent_profile: self.use_persistent_profile,
            profile_dir: if self.use_persistent_profile {
                self.profile_dir.clone()
            } else {
                String::new()
            },
            cookies_sig: self.cookies_sig.clone(),
        }
    }
}

#[async_trait]
pub trait BrowserLauncher: Send + Sync {
    async fn launch(&self, config: &BrowserLaunchConfig) -> AppResult<Arc<dyn BrowserInstance>>;
}

struct ChromiumBrowserInstance {
    id: u64,
    debug_port: u16,
    cdp: Arc<CdpConnection>,
    child: Mutex<Option<tokio::process::Child>>,
    child_pid: Option<u32>,
    exited: AtomicBool,
    ephemeral_dir: std::sync::Mutex<Option<EphemeralProfileDir>>,
}

#[async_trait]
impl BrowserInstance for ChromiumBrowserInstance {
    fn id(&self) -> u64 {
        self.id
    }

    fn is_alive(&self) -> bool {
        if self.exited.load(Ordering::SeqCst) || !self.cdp.is_connected() {
            return false;
        }
        if let Ok(mut guard) = self.child.try_lock() {
            match guard.as_mut() {
                Some(child) => match child.try_wait() {
                    Ok(Some(_)) | Err(_) => {
                        self.exited.store(true, Ordering::SeqCst);
                        return false;
                    }
                    Ok(None) => {}
                },
                None => return false,
            }
        }
        true
    }

    async fn close(&self) {
        self.exited.store(true, Ordering::SeqCst);
        let _ = tokio::time::timeout(
            Duration::from_secs(2),
            self.cdp.send_command_with_timeout("Browser.close", json!({}), 2_000),
        )
        .await;
        self.cdp.close().await;

        let mut guard = self.child.lock().await;
        if let Some(mut child) = guard.take() {
            let exited_gracefully =
                tokio::time::timeout(Duration::from_secs(2), child.wait())
                    .await
                    .is_ok();
            if !exited_gracefully {
                if let Some(pid) = self.child_pid {
                    kill_pid_tree(pid);
                }
                let _ = child.start_kill();
                let _ = tokio::time::timeout(Duration::from_secs(2), child.wait()).await;
            }
        }
        drop(guard);

        // Drop ephemeral profile directory AFTER the Chromium process has exited so file locks clear.
        let _ = self
            .ephemeral_dir
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .take();
    }

    fn cdp_handle(&self) -> Option<(u16, Arc<CdpConnection>)> {
        Some((self.debug_port, Arc::clone(&self.cdp)))
    }
}

/// Production `BrowserLauncher` spawning local Chromium directly via `tokio::process::Command`
/// (zero shell/PowerShell interpolation, loopback ephemeral CDP debugging port).
#[derive(Debug, Default, Clone, Copy)]
pub struct DefaultBrowserLauncher;

#[async_trait]
impl BrowserLauncher for DefaultBrowserLauncher {
    async fn launch(&self, config: &BrowserLaunchConfig) -> AppResult<Arc<dyn BrowserInstance>> {
        let validation = validate_browser_executable_path(&config.executable_path, true);
        let validated_exe = match (validation.valid, validation.path) {
            (true, Some(path)) => path,
            _ => {
                return Err(AppError::scraper(
                    format!(
                        "Đường dẫn trình duyệt không hợp lệ: {}",
                        validation
                            .reason
                            .unwrap_or_else(|| "không tìm thấy file thực thi".to_string())
                    ),
                    false,
                ));
            }
        };

        let debug_port = allocate_loopback_port()?;

        let (ephemeral_dir, effective_profile_dir) =
            if config.use_persistent_profile && !config.profile_dir.trim().is_empty() {
                let _ = std::fs::create_dir_all(&config.profile_dir);
                (None, config.profile_dir.clone())
            } else {
                let dir = EphemeralProfileDir::new()?;
                let path_str = dir.path().to_string_lossy().into_owned();
                (Some(dir), path_str)
            };

        let chromium_no_sandbox_env = std::env::var("CHROMIUM_NO_SANDBOX")
            .ok()
            .is_some_and(|v| v.trim() == "true");
        let launch_args = build_launch_args_for_platform(
            cfg!(windows),
            chromium_no_sandbox_env,
            config.headless,
            debug_port,
            &effective_profile_dir,
        );

        let mut cmd = tokio::process::Command::new(&validated_exe);
        cmd.args(&launch_args)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());

        #[cfg(windows)]
        if config.headless {
            cmd.creation_flags(CREATE_NO_WINDOW);
        }

        let mut child = cmd.spawn().map_err(|e| {
            AppError::scraper(format!("Không thể khởi chạy trình duyệt: {e}"), false)
        })?;
        let child_pid = child.id();

        let connect_result: AppResult<CdpConnection> = async {
            let version = CdpConnection::wait_for_version(debug_port, 20_000).await?;
            let ws_url = version
                .get("webSocketDebuggerUrl")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    AppError::scraper(
                        "Trình duyệt không trả về webSocketDebuggerUrl từ CDP /json/version",
                        false,
                    )
                })?;
            CdpConnection::connect(ws_url).await
        }
        .await;

        let cdp = match connect_result {
            Ok(conn) => conn,
            Err(err) => {
                if let Some(pid) = child_pid {
                    kill_pid_tree(pid);
                }
                let _ = child.start_kill();
                let _ = tokio::time::timeout(Duration::from_secs(2), child.wait()).await;
                drop(ephemeral_dir);
                return Err(err);
            }
        };

        let id = NEXT_BROWSER_ID.fetch_add(1, Ordering::SeqCst);
        Ok(Arc::new(ChromiumBrowserInstance {
            id,
            debug_port,
            cdp: Arc::new(cdp),
            child: Mutex::new(Some(child)),
            child_pid,
            exited: AtomicBool::new(false),
            ephemeral_dir: std::sync::Mutex::new(ephemeral_dir),
        }))
    }
}

struct SharedBrowserEntry {
    key: BrowserPoolKey,
    instance: Arc<dyn BrowserInstance>,
}

/// Mutex-serialized shared browser pool (FB-H3).
/// Serializes `get_or_create` and `close` behind a single `tokio::sync::Mutex`,
/// caches by `(exe, headless, persistent, profile_dir, cookies_sig)`,
/// and detects browser crashes/disconnects to recreate cleanly.
pub struct SharedBrowserPool {
    launcher: Arc<dyn BrowserLauncher>,
    state: Mutex<Option<SharedBrowserEntry>>,
}

impl Default for SharedBrowserPool {
    fn default() -> Self {
        Self::new()
    }
}

impl SharedBrowserPool {
    pub fn new() -> Self {
        Self::with_launcher(Arc::new(DefaultBrowserLauncher))
    }

    pub fn with_launcher(launcher: Arc<dyn BrowserLauncher>) -> Self {
        Self {
            launcher,
            state: Mutex::new(None),
        }
    }

    pub async fn get_or_create(
        &self,
        config: &BrowserLaunchConfig,
    ) -> AppResult<Arc<dyn BrowserInstance>> {
        let mut guard = self.state.lock().await;
        let wanted_key = config.cache_key();

        if let Some(ref entry) = *guard {
            if entry.key == wanted_key && entry.instance.is_alive() {
                return Ok(Arc::clone(&entry.instance));
            }
        }

        if let Some(old) = guard.take() {
            old.instance.close().await;
        }

        let instance = self.launcher.launch(config).await?;
        *guard = Some(SharedBrowserEntry {
            key: wanted_key,
            instance: Arc::clone(&instance),
        });
        Ok(instance)
    }

    pub async fn is_alive(&self) -> bool {
        let guard = self.state.lock().await;
        guard.as_ref().is_some_and(|entry| entry.instance.is_alive())
    }

    pub async fn close(&self) {
        let mut guard = self.state.lock().await;
        if let Some(entry) = guard.take() {
            entry.instance.close().await;
        }
    }
}

// =========================================================================
// High-Level Facebook Scraper (`FacebookScraper`)
// =========================================================================

/// High-level scraper facade used by MonitorService and Server.
pub struct FacebookScraper {
    pool: Arc<SharedBrowserPool>,
}

impl Default for FacebookScraper {
    fn default() -> Self {
        Self::new()
    }
}

impl FacebookScraper {
    pub fn new() -> Self {
        Self {
            pool: Arc::new(SharedBrowserPool::new()),
        }
    }

    pub fn with_pool(pool: Arc<SharedBrowserPool>) -> Self {
        Self { pool }
    }

    pub fn pool(&self) -> &Arc<SharedBrowserPool> {
        &self.pool
    }

    pub async fn scrape_page(
        &self,
        page_config: &PageConfig,
        store: &Store,
    ) -> AppResult<ScrapeResult> {
        let settings = store.get_settings();
        let custom_chrome = (!settings.chrome_path.trim().is_empty())
            .then_some(settings.chrome_path.as_str());
        let executable_path = find_browser_executable(custom_chrome, store.env()).ok_or_else(
            || {
                AppError::scraper(
                    "Không tìm thấy Cốc Cốc, Chrome hoặc Microsoft Edge trên máy. Vui lòng cài đặt trình duyệt hoặc cấu hình biến môi trường CHROME_PATH.",
                    false,
                )
            },
        )?;

        let browser_name = get_browser_display_name(Some(&executable_path));
        let session_status = store.get_session_status();
        let use_persistent_profile = store.has_browser_profile() && session_status.logged_in;
        let cookies = store.load_cookies();
        let has_login_auth = use_persistent_profile || store.has_auth_cookies();
        let max_posts = if settings.max_posts_per_check > 0 {
            settings.max_posts_per_check as usize
        } else {
            5
        };
        let headless = settings.headless;

        let cookies_sig = if store.has_cookies_file() {
            std::fs::metadata(store.cookies_path())
                .ok()
                .and_then(|m| m.modified().ok())
                .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                .map(|d| d.as_millis().to_string())
                .unwrap_or_else(|| "none".to_string())
        } else {
            "none".to_string()
        };

        let launch_config = BrowserLaunchConfig {
            executable_path,
            headless,
            use_persistent_profile,
            profile_dir: store.profile_dir().to_string_lossy().into_owned(),
            cookies_sig,
        };

        let browser = self.pool.get_or_create(&launch_config).await?;
        let Some((debug_port, browser_cdp)) = browser.cdp_handle() else {
            return Err(AppError::scraper(
                "Phiên trình duyệt không hỗ trợ giao thức CDP",
                false,
            ));
        };

        // Create isolated tab
        let created = match browser_cdp
            .send_command("Target.createTarget", json!({ "url": "about:blank" }))
            .await
        {
            Ok(val) => val,
            Err(err) => {
                if is_browser_disconnect_error(&err) {
                    self.pool.close().await;
                }
                return Err(err);
            }
        };

        let target_id = created
            .get("targetId")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                AppError::scraper("CDP Target.createTarget không trả về targetId", false)
            })?
            .to_string();

        let scrape_result = self
            .scrape_in_isolated_tab(
                debug_port,
                &target_id,
                page_config,
                browser_name,
                use_persistent_profile,
                &cookies,
                has_login_auth,
                max_posts,
            )
            .await;

        // Always close isolated tab even on error
        let _ = tokio::time::timeout(
            Duration::from_secs(3),
            browser_cdp.send_command_with_timeout(
                "Target.closeTarget",
                json!({ "targetId": target_id }),
                3_000,
            ),
        )
        .await;

        if let Err(ref err) = scrape_result {
            if is_browser_disconnect_error(err) {
                self.pool.close().await;
            }
        }

        scrape_result
    }

    /// Ergonomic alias for [`FacebookScraper::scrape_page`].
    pub async fn scrape_facebook_posts(
        &self,
        page_config: &PageConfig,
        store: &Store,
    ) -> AppResult<ScrapeResult> {
        self.scrape_page(page_config, store).await
    }

    pub async fn close_shared_browser(&self) {
        self.pool.close().await;
    }

    #[allow(clippy::too_many_arguments)]
    async fn scrape_in_isolated_tab(
        &self,
        debug_port: u16,
        target_id: &str,
        page_config: &PageConfig,
        browser_name: &str,
        use_persistent_profile: bool,
        cookies: &[StoredCookie],
        has_login_auth: bool,
        max_posts: usize,
    ) -> AppResult<ScrapeResult> {
        let tab_ws_url = resolve_target_ws_url(debug_port, target_id).await;
        let tab_cdp = Arc::new(CdpConnection::connect(&tab_ws_url).await?);

        let result = run_tab_scrape(
            Arc::clone(&tab_cdp),
            page_config,
            browser_name,
            use_persistent_profile,
            cookies,
            has_login_auth,
            max_posts,
        )
        .await;

        tab_cdp.close().await;
        result
    }
}

async fn resolve_target_ws_url(debug_port: u16, target_id: &str) -> String {
    if let Ok(targets) = CdpConnection::list_targets(debug_port, 3_000).await {
        for target in targets {
            if target.get("id").and_then(Value::as_str) == Some(target_id) {
                if let Some(ws) = target
                    .get("webSocketDebuggerUrl")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                {
                    return ws.to_string();
                }
            }
        }
    }
    format!("ws://127.0.0.1:{debug_port}/devtools/page/{target_id}")
}

struct GraphqlInterceptorHandle {
    stop_tx: watch::Sender<bool>,
    task: JoinHandle<()>,
    drained: bool,
}

impl GraphqlInterceptorHandle {
    fn start(
        tab_cdp: Arc<CdpConnection>,
        collector: Arc<Mutex<HashMap<String, RelayStory>>>,
        target_slug: Option<String>,
    ) -> Self {
        let mut event_rx = tab_cdp.subscribe_events();
        let (stop_tx, mut stop_rx) = watch::channel(false);

        let task = tokio::spawn(async move {
            let mut graphql_req_ids: HashSet<String> = HashSet::new();
            let mut body_tasks: JoinSet<()> = JoinSet::new();

            loop {
                tokio::select! {
                    changed = stop_rx.changed() => {
                        if changed.is_err() || *stop_rx.borrow() {
                            break;
                        }
                    }
                    Some(_) = body_tasks.join_next(), if !body_tasks.is_empty() => {}
                    event = event_rx.recv() => {
                        match event {
                            Ok(CdpEvent { method, params }) => {
                                if method == "Network.responseReceived" {
                                    let is_graphql = params
                                        .pointer("/response/url")
                                        .and_then(Value::as_str)
                                        .is_some_and(|u| u.contains("/api/graphql"));
                                    if is_graphql {
                                        if let Some(req_id) = params.get("requestId").and_then(Value::as_str) {
                                            graphql_req_ids.insert(req_id.to_string());
                                        }
                                    }
                                } else if method == "Network.loadingFinished" {
                                    if let Some(req_id) = params.get("requestId").and_then(Value::as_str) {
                                        if graphql_req_ids.remove(req_id) {
                                            let cdp = Arc::clone(&tab_cdp);
                                            let coll = Arc::clone(&collector);
                                            let slug = target_slug.clone();
                                            let req_id_owned = req_id.to_string();
                                            body_tasks.spawn(async move {
                                                let Ok(body_res) = cdp
                                                    .send_command_with_timeout(
                                                        "Network.getResponseBody",
                                                        json!({ "requestId": req_id_owned }),
                                                        5_000,
                                                    )
                                                    .await
                                                else {
                                                    return;
                                                };
                                                let Some(raw_body) = body_res.get("body").and_then(Value::as_str) else {
                                                    return;
                                                };
                                                let is_b64 = body_res
                                                    .get("base64Encoded")
                                                    .and_then(Value::as_bool)
                                                    .unwrap_or(false);
                                                let decoded_owned;
                                                let text: &str = if is_b64 {
                                                    match decode_base64(raw_body) {
                                                        Some(bytes) => {
                                                            decoded_owned = String::from_utf8_lossy(&bytes).into_owned();
                                                            &decoded_owned
                                                        }
                                                        None => return,
                                                    }
                                                } else {
                                                    raw_body
                                                };
                                                if !text.contains("\"post_id\"") {
                                                    return;
                                                }
                                                let mut guard = coll.lock().await;
                                                extract_stories_from_ndjson_payload(
                                                    text,
                                                    &mut guard,
                                                    slug.as_deref(),
                                                );
                                            });
                                        }
                                    }
                                } else if method == "Network.loadingFailed" {
                                    if let Some(req_id) = params.get("requestId").and_then(Value::as_str) {
                                        graphql_req_ids.remove(req_id);
                                    }
                                }
                            }
                            Err(broadcast::error::RecvError::Lagged(_)) => continue,
                            Err(broadcast::error::RecvError::Closed) => break,
                        }
                    }
                }
            }

            // Await all in-flight getResponseBody tasks (bounded externally by caller's 3s drain timeout;
            // if aborted on timeout, JoinSet::drop automatically aborts remaining child tasks)
            while body_tasks.join_next().await.is_some() {}
        });

        Self {
            stop_tx,
            task,
            drained: false,
        }
    }

    async fn drain(&mut self, timeout_ms: u64) {
        if self.drained {
            return;
        }
        self.drained = true;
        let _ = self.stop_tx.send(true);
        let wait = tokio::time::timeout(Duration::from_millis(timeout_ms), &mut self.task).await;
        if wait.is_err() {
            self.task.abort();
        }
    }
}

impl Drop for GraphqlInterceptorHandle {
    fn drop(&mut self) {
        let _ = self.stop_tx.send(true);
        self.task.abort();
    }
}

async fn run_tab_scrape(
    tab_cdp: Arc<CdpConnection>,
    page_config: &PageConfig,
    browser_name: &str,
    use_persistent_profile: bool,
    cookies: &[StoredCookie],
    has_login_auth: bool,
    max_posts: usize,
) -> AppResult<ScrapeResult> {
    tab_cdp.send_command("Page.enable", json!({})).await?;
    tab_cdp.send_command("Network.enable", json!({})).await?;
    tab_cdp.send_command("Runtime.enable", json!({})).await?;
    tab_cdp
        .send_command(
            "Emulation.setDeviceMetricsOverride",
            json!({
                "width": 1366,
                "height": 900,
                "deviceScaleFactor": 1,
                "mobile": false,
            }),
        )
        .await?;

    if !use_persistent_profile {
        let ua_params = json!({
            "userAgent": DEFAULT_USER_AGENT,
            "acceptLanguage": "vi-VN,vi;q=0.9,en;q=0.8",
        });
        if tab_cdp
            .send_command("Network.setUserAgentOverride", ua_params.clone())
            .await
            .is_err()
        {
            let _ = tab_cdp
                .send_command("Emulation.setUserAgentOverride", ua_params)
                .await;
        }
    }

    if !cookies.is_empty() {
        let cdp_cookies = build_cdp_cookies_payload(cookies);
        if !cdp_cookies.is_empty() {
            if let Err(err) = tab_cdp
                .send_command("Network.setCookies", json!({ "cookies": cdp_cookies }))
                .await
            {
                tracing::warn!(error = %err, "Không thể nạp một số cookie vào phiên CDP");
            }
        }
    }

    let relay_collector = Arc::new(Mutex::new(HashMap::<String, RelayStory>::new()));
    let target_slug = (!page_config.slug.trim().is_empty()).then(|| page_config.slug.clone());
    let mut interceptor = GraphqlInterceptorHandle::start(
        Arc::clone(&tab_cdp),
        Arc::clone(&relay_collector),
        target_slug.clone(),
    );

    // Navigate and wait for DOMContentLoaded (30s timeout)
    let mut nav_events = tab_cdp.subscribe_events();
    let nav_res = tab_cdp
        .send_command_with_timeout(
            "Page.navigate",
            json!({ "url": page_config.url }),
            DEFAULT_NAVIGATION_TIMEOUT_MS,
        )
        .await?;
    if let Some(err_text) = non_empty_str(nav_res.get("errorText")) {
        interceptor.drain(500).await;
        return Err(AppError::scraper(
            format!("Không thể tải trang Facebook ({err_text})"),
            false,
        ));
    }
    wait_for_dom_content_loaded(&mut nav_events, DEFAULT_NAVIGATION_TIMEOUT_MS).await;

    tokio::time::sleep(Duration::from_millis(2_200)).await;
    dismiss_facebook_popups(&tab_cdp).await;

    let initial_diag = inspect_page_state(&tab_cdp).await;
    if initial_diag.is_transient_error && relay_collector.lock().await.is_empty() {
        let mut reload_events = tab_cdp.subscribe_events();
        if tab_cdp
            .send_command_with_timeout(
                "Page.reload",
                json!({ "ignoreCache": false }),
                RELOAD_NAVIGATION_TIMEOUT_MS,
            )
            .await
            .is_ok()
        {
            wait_for_dom_content_loaded(&mut reload_events, RELOAD_NAVIGATION_TIMEOUT_MS).await;
        }
        tokio::time::sleep(Duration::from_millis(2_200)).await;
        dismiss_facebook_popups(&tab_cdp).await;
    }

    // Gentle scroll to trigger GraphQL feed queries at the top of the timeline
    let _ = evaluate_js_value(&tab_cdp, "window.scrollBy(0, 1200)", 10_000).await;
    tokio::time::sleep(Duration::from_millis(1_600)).await;
    dismiss_facebook_popups(&tab_cdp).await;

    // Drain all pending GraphQL Network.getResponseBody tasks
    interceptor.drain(GRAPHQL_DRAIN_TIMEOUT_MS).await;

    let state_diag = inspect_page_state(&tab_cdp).await;
    tracing::debug!(
        current_url = %state_diag.current_url,
        article_count = state_diag.article_count,
        is_login_redirect = state_diag.is_login_redirect,
        is_content_unavailable = state_diag.is_content_unavailable,
        "Inspected Facebook page state via CDP"
    );
    if state_diag.is_login_redirect {
        return Err(AppError::scraper(
            format!(
                "Facebook chuyển hướng sang trang đăng nhập/xác minh. Hãy bấm \"🌐 Mở {browser_name} đăng nhập FB\" hoặc dán Cookies Facebook."
            ),
            true,
        ));
    }

    // 1. Read pageTitle + embedded SSR Relay JSON payloads
    let ssr_expr = r#"(() => {
        const title = document.title
            ? document.title.replace(/\s*\|\s*Facebook\s*$/i, '').replace(/^\(\d+\)\s*/, '').trim()
            : null;
        const payloads = Array.from(document.querySelectorAll('script[type="application/json"]'))
            .map((s) => s.textContent || '')
            .filter((t) => t.includes('"post_id"'));
        return { pageTitle: title || null, ssrPayloads: payloads };
    })()"#;

    let ssr_val = evaluate_js_value(&tab_cdp, ssr_expr, DEFAULT_CDP_COMMAND_TIMEOUT_MS)
        .await
        .unwrap_or_else(|_| json!({}));

    let page_title = ssr_val
        .get("pageTitle")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string);

    if let Some(ssr_payloads) = ssr_val.get("ssrPayloads").and_then(Value::as_array) {
        let mut guard = relay_collector.lock().await;
        for raw_val in ssr_payloads {
            if let Some(raw_str) = raw_val.as_str() {
                if let Ok(parsed) = serde_json::from_str::<Value>(raw_str) {
                    extract_stories_from_json_value(&parsed, &mut guard, target_slug.as_deref());
                }
            }
        }
    }

    // Sort Relay stories newest-first by creation_time, keeping is_pinned flag intact
    let relay_posts: Vec<RawExtractedPost> = {
        let guard = relay_collector.lock().await;
        let mut items: Vec<&RelayStory> = guard
            .values()
            .filter(|p| p.creation_time.is_some() || !p.raw_url.is_empty())
            .collect();
        items.sort_by_key(|a| std::cmp::Reverse(a.creation_time.unwrap_or(0)));
        items
            .into_iter()
            .take(max_posts)
            .map(|p| RawExtractedPost {
                explicit_post_id: p.explicit_post_id.clone(),
                raw_url: p.raw_url.clone(),
                text: p.text.clone(),
                image_url: p.image_url.clone(),
                timestamp_text: p
                    .creation_time
                    .map(format_unix_timestamp_vi)
                    .unwrap_or_default(),
                creation_time: p.creation_time,
                is_pinned: p.is_pinned,
            })
            .collect()
    };

    // 2. DOM fallback ONLY when Relay/GraphQL returned 0 posts
    let combined_raw = if relay_posts.is_empty() {
        extract_posts_from_dom(&tab_cdp, max_posts).await
    } else {
        relay_posts
    };

    let posts = finalize_scraped_posts(combined_raw, &page_config.url);

    if posts.is_empty() {
        if state_diag.is_content_unavailable {
            if !has_login_auth {
                return Err(AppError::scraper(
                    format!(
                        "Facebook ẩn nội dung trang cá nhân này khi chưa đăng nhập (\"Bạn hiện không xem được nội dung này\"). Hãy bấm \"🌐 Mở {browser_name} đăng nhập FB\" hoặc dán Cookies Facebook để theo dõi trang này."
                    ),
                    true,
                ));
            }
            return Err(AppError::scraper(
                "Tài khoản Facebook hiện tại không có quyền xem trang này (\"Bạn hiện không xem được nội dung này\") — có thể trang để chế độ Bạn bè hoặc đã đổi đường dẫn.",
                false,
            ));
        }

        if !has_login_auth {
            return Err(AppError::scraper(
                format!(
                    "Không đọc được bài viết công khai nào từ trang này. Hãy bấm \"🌐 Mở {browser_name} đăng nhập FB\" hoặc dán Cookies Facebook rồi thử lại."
                ),
                true,
            ));
        }

        return Err(AppError::scraper(
            "Không tìm thấy bài viết nào trên trang này (trang có thể chưa đăng bài nào hoặc phiên đăng nhập Facebook đã hết hạn).",
            false,
        ));
    }

    Ok(ScrapeResult { page_title, posts })
}

async fn wait_for_dom_content_loaded(
    events: &mut broadcast::Receiver<CdpEvent>,
    timeout_ms: u64,
) {
    let deadline = tokio::time::Instant::now() + Duration::from_millis(timeout_ms);
    loop {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            break;
        }
        match tokio::time::timeout(remaining, events.recv()).await {
            Ok(Ok(ev))
                if ev.method == "Page.domContentEventFired"
                    || ev.method == "Page.loadEventFired" =>
            {
                break;
            }
            Ok(Ok(_)) | Ok(Err(broadcast::error::RecvError::Lagged(_))) => continue,
            Ok(Err(broadcast::error::RecvError::Closed)) | Err(_) => break,
        }
    }
}

async fn evaluate_js_value(
    cdp: &CdpConnection,
    expression: &str,
    timeout_ms: u64,
) -> AppResult<Value> {
    let res = cdp
        .send_command_with_timeout(
            "Runtime.evaluate",
            json!({
                "expression": expression,
                "returnByValue": true,
                "awaitPromise": false,
            }),
            timeout_ms,
        )
        .await?;

    if let Some(exc) = res.get("exceptionDetails") {
        let desc = exc
            .pointer("/exception/description")
            .and_then(Value::as_str)
            .or_else(|| exc.get("text").and_then(Value::as_str))
            .unwrap_or("JS evaluation error");
        return Err(AppError::scraper(
            format!("Lỗi thực thi JS trên trang: {desc}"),
            false,
        ));
    }

    Ok(res.pointer("/result/value").cloned().unwrap_or(Value::Null))
}

async fn inspect_page_state(cdp: &CdpConnection) -> PageDiagnostics {
    let expr = r#"(() => {
        const currentUrl = (window.location && window.location.href) ? String(window.location.href) : '';
        const bodyText = ((document.body && document.body.innerText) || '').slice(0, 2500);
        const articleCount = document.querySelectorAll('[role="article"]').length;
        return { currentUrl, bodyText, articleCount };
    })()"#;

    match evaluate_js_value(cdp, expr, 10_000).await {
        Ok(val) => {
            let current_url = val
                .get("currentUrl")
                .and_then(Value::as_str)
                .unwrap_or("");
            let body_text = val.get("bodyText").and_then(Value::as_str).unwrap_or("");
            let article_count = val
                .get("articleCount")
                .and_then(Value::as_u64)
                .unwrap_or(0) as usize;
            classify_page_diagnostics(current_url, body_text, article_count)
        }
        Err(_) => PageDiagnostics::default(),
    }
}

async fn dismiss_facebook_popups(cdp: &CdpConnection) {
    let expr = r#"(() => {
        const selectors = [
            'div[aria-label="Close"]',
            'div[aria-label="Đóng"]',
            'button[aria-label="Close"]',
            'button[aria-label="Đóng"]',
            '[role="dialog"] [aria-label="Close"]',
            '[role="dialog"] [aria-label="Đóng"]',
        ];
        let clicked = 0;
        for (const selector of selectors) {
            try {
                const el = document.querySelector(selector);
                if (!el) continue;
                const rect = el.getBoundingClientRect();
                const style = window.getComputedStyle(el);
                if (rect.width > 0 && rect.height > 0 && style.visibility !== 'hidden' && style.display !== 'none') {
                    el.click();
                    clicked++;
                }
            } catch (_) {}
        }
        return clicked;
    })()"#;

    if let Ok(val) = evaluate_js_value(cdp, expr, 3_000).await {
        if val.as_u64().unwrap_or(0) > 0 {
            tokio::time::sleep(Duration::from_millis(300)).await;
        }
    }

    let _ = cdp
        .send_command_with_timeout(
            "Input.dispatchKeyEvent",
            json!({
                "type": "keyDown",
                "key": "Escape",
                "code": "Escape",
                "windowsVirtualKeyCode": 27,
                "nativeVirtualKeyCode": 27,
            }),
            2_000,
        )
        .await;
    let _ = cdp
        .send_command_with_timeout(
            "Input.dispatchKeyEvent",
            json!({
                "type": "keyUp",
                "key": "Escape",
                "code": "Escape",
                "windowsVirtualKeyCode": 27,
                "nativeVirtualKeyCode": 27,
            }),
            2_000,
        )
        .await;
}

fn build_dom_fallback_script(max_posts: usize) -> String {
    format!(
        r#"((limit) => {{
            const commentAriaPattern = /^(?:bình luận|phản hồi|comment|reply)/i;

            const allArticles = Array.from(document.querySelectorAll('[role="article"]'));
            const topArticles = allArticles.filter((el) => {{
                const aria = (el.getAttribute('aria-label') || '').trim();
                if (commentAriaPattern.test(aria)) return false;
                const parentArticle = el.parentElement ? el.parentElement.closest('[role="article"]') : null;
                return !parentArticle;
            }});

            const uiNoise = new Set([
                'thích',
                'bình luận',
                'chia sẻ',
                'like',
                'comment',
                'share',
                'gửi',
                'send',
                'xem thêm',
                'see more',
                'ẩn bớt',
                'see less',
                'theo dõi',
                'follow',
                'đang theo dõi',
                'following',
                'tất cả cảm xúc:',
                'all reactions:',
                'viết bình luận...',
                'write a comment...',
            ]);

            const postLinkPatterns = [
                /\/posts\//i,
                /\/permalink\//i,
                /\/videos\//i,
                /\/reel\//i,
                /\/reels\//i,
                /story_fbid=/i,
                /\/photo\//i,
                /\/photo\.php/i,
                /\/watch\/\?v=/i,
            ];

            const isOwnNode = (node, rootArticle) => {{
                const closestArticle = node.closest('[role="article"]');
                return !closestArticle || closestArticle === rootArticle;
            }};

            const cleanPostText = (raw) =>
                String(raw || '')
                    .replace(/(?:\s+|\n+)(?:ẩn bớt|xem thêm|see less|see more)\s*$/i, '')
                    .trim();

            const results = [];

            for (const article of topArticles) {{
                if (results.length >= limit) break;

                const articleTextPreview = (article.innerText || '').slice(0, 240).toLowerCase();
                if (
                    articleTextPreview.includes('những người bạn có thể biết') ||
                    articleTextPreview.includes('people you may know')
                ) {{
                    continue;
                }}

                const isPinned =
                    articleTextPreview.includes('bài viết đã ghim') ||
                    articleTextPreview.includes('pinned post');

                let postUrl = '';
                let timestampText = '';
                const links = Array.from(article.querySelectorAll('a[href]')).filter((a) =>
                    isOwnNode(a, article)
                );
                for (const a of links) {{
                    const href = a.getAttribute('href') || '';
                    if (href.includes('comment_id=')) continue;
                    if (postLinkPatterns.some((re) => re.test(href))) {{
                        postUrl = href;
                        const aria = (a.getAttribute('aria-label') || '').trim();
                        const txt = (a.innerText || '').trim();
                        if (aria && aria.length < 80) timestampText = aria;
                        else if (txt && txt.length < 40) timestampText = txt;
                        break;
                    }}
                }}

                if (!postUrl) continue;

                const textParts = [];
                const messageNodes = Array.from(
                    article.querySelectorAll(
                        '[data-ad-preview="message"], [data-ad-comet-preview="message"], [data-ad-rendering-role="story_message"]'
                    )
                ).filter((node) => isOwnNode(node, article));

                if (messageNodes.length > 0) {{
                    for (const node of messageNodes) {{
                        const t = cleanPostText(node.innerText);
                        if (t) textParts.push(t);
                    }}
                }}

                if (textParts.length === 0) {{
                    const dirNodes = Array.from(article.querySelectorAll('div[dir="auto"]')).filter((node) =>
                        isOwnNode(node, article)
                    );
                    for (const node of dirNodes) {{
                        if (node.closest('a') && (node.innerText || '').trim().length < 40) continue;
                        if (node.closest('form')) continue;
                        const t = cleanPostText(node.innerText);
                        if (!t || t.length < 3) continue;
                        if (uiNoise.has(t.toLowerCase())) continue;
                        if (!textParts.some((existing) => existing.includes(t))) {{
                            textParts.push(t);
                        }}
                        if (textParts.length >= 4) break;
                    }}
                }}

                const text = textParts.join('\n').trim();

                let imageUrl = null;
                const imgs = Array.from(article.querySelectorAll('img[src]')).filter((img) =>
                    isOwnNode(img, article)
                );
                for (const img of imgs) {{
                    const src = img.getAttribute('src') || '';
                    if (!src || src.startsWith('data:')) continue;
                    if (/emoji\.php|static\.xx\.fbcdn\.net\/images\/emoji/i.test(src)) continue;
                    const width = img.naturalWidth || img.width || 0;
                    const height = img.naturalHeight || img.height || 0;
                    if (width >= 150 || height >= 150) {{
                        imageUrl = src;
                        break;
                    }}
                }}

                results.push({{
                    rawUrl: postUrl,
                    text: text.slice(0, 1500),
                    imageUrl,
                    timestampText,
                    creationTime: null,
                    isPinned,
                }});
            }}

            return {{ rawPosts: results }};
        }})({max_posts})"#
    )
}

async fn extract_posts_from_dom(cdp: &CdpConnection, max_posts: usize) -> Vec<RawExtractedPost> {
    let script = build_dom_fallback_script(max_posts);
    match evaluate_js_value(cdp, &script, DEFAULT_CDP_COMMAND_TIMEOUT_MS).await {
        Ok(val) => parse_dom_extracted_posts(&val),
        Err(_) => Vec::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;

    // =========================================================================
    // FB-M2: Platform Launch Args (--no-sandbox forbidden on Windows)
    // =========================================================================

    #[test]
    fn launch_args_never_include_no_sandbox_on_windows() {
        let win_default =
            build_launch_args_for_platform(true, false, true, 9222, r"C:\data\profile");
        assert!(!win_default.iter().any(|a| a == "--no-sandbox"));
        assert!(win_default.iter().any(|a| a == "--headless=new"));
        assert!(win_default.iter().any(|a| a == "--remote-debugging-port=9222"));
        assert!(win_default
            .iter()
            .any(|a| a == "--remote-debugging-address=127.0.0.1"));
        assert!(win_default
            .iter()
            .any(|a| a == r"--user-data-dir=C:\data\profile"));
        assert!(win_default
            .iter()
            .any(|a| a == "--disable-blink-features=AutomationControlled"));
        assert!(win_default.iter().any(|a| a == "--lang=vi-VN"));

        // Even with CHROMIUM_NO_SANDBOX=true, Windows MUST omit --no-sandbox
        let win_env_true =
            build_launch_args_for_platform(true, true, false, 9333, r"C:\data\profile");
        assert!(!win_env_true.iter().any(|a| a == "--no-sandbox"));
        assert!(!win_env_true.iter().any(|a| a == "--headless=new"));

        // Non-Windows opts into --no-sandbox ONLY when CHROMIUM_NO_SANDBOX=true
        let linux_default =
            build_launch_args_for_platform(false, false, true, 9444, "/tmp/profile");
        assert!(!linux_default.iter().any(|a| a == "--no-sandbox"));

        let linux_opt_in =
            build_launch_args_for_platform(false, true, true, 9444, "/tmp/profile");
        assert!(linux_opt_in.iter().any(|a| a == "--no-sandbox"));
    }

    // =========================================================================
    // FB-M2: Structured Pinned-Post Detection (Never JSON Substring Matching)
    // =========================================================================

    #[test]
    fn detect_pinned_inspects_structured_fields_and_avoids_false_positives() {
        // Explicit false & badge_type containing "pinned" substring MUST NOT trigger!
        assert!(!detect_pinned_from_story(&json!({
            "is_pinned": false,
            "comet_sections": {
                "header": {
                    "is_pinned": false,
                    "isPinned": false,
                    "badge_type": "pinned_post_state_none",
                    "title": { "text": "Normal Post about pinned tabs" }
                }
            }
        })));

        // Non-object inputs
        assert!(!detect_pinned_from_story(&Value::Null));
        assert!(!detect_pinned_from_story(&json!("pinned")));

        // Positive cases: top-level flag, nested header flags, Vietnamese & English labels
        assert!(detect_pinned_from_story(&json!({ "is_pinned": true })));
        assert!(detect_pinned_from_story(&json!({
            "comet_sections": { "header": { "is_pinned": true } }
        })));
        assert!(detect_pinned_from_story(&json!({
            "comet_sections": { "header": { "nested": [{ "isPinned": true }] } }
        })));
        assert!(detect_pinned_from_story(&json!({
            "comet_sections": { "header": { "title": { "text": "Bài viết đã ghim" } } }
        })));
        assert!(detect_pinned_from_story(&json!({
            "comet_sections": {
                "context_layout": {
                    "story": {
                        "comet_sections": {
                            "title": { "accessibility_label": "  Pinned  " }
                        }
                    }
                }
            }
        })));
        assert!(detect_pinned_from_story(&json!({
            "comet_sections": { "header": { "badge": { "label": "Pinned Post" } } }
        })));

        // Body message text saying "Bài viết đã ghim" outside header/title must NOT trigger
        assert!(!detect_pinned_from_story(&json!({
            "comet_sections": {
                "content": { "story": { "message": { "text": "Bài viết đã ghim của ai đó" } } }
            }
        })));
    }

    // =========================================================================
    // FB-M2: Actor / Target Ownership Verification
    // =========================================================================

    #[test]
    fn does_story_match_tracked_page_filters_foreign_actors_and_handles_numeric_ids() {
        let tracked_story = json!({
            "wwwURL": "https://www.facebook.com/quocanhld/posts/111",
            "actors": [{ "id": "10001", "url": "https://www.facebook.com/quocanhld" }]
        });
        assert!(does_story_match_tracked_page(
            &tracked_story,
            Some("quocanhld"),
            None
        ));
        assert!(does_story_match_tracked_page(
            &tracked_story,
            Some("QUOCANHLD"),
            None
        ));
        assert!(does_story_match_tracked_page(&tracked_story, None, None));

        // Foreign actor filtered out
        let foreign_story = json!({
            "wwwURL": "https://www.facebook.com/randomotherpage/posts/222",
            "actors": [{ "id": "20002", "url": "https://www.facebook.com/randomotherpage" }]
        });
        assert!(!does_story_match_tracked_page(
            &foreign_story,
            Some("quocanhld"),
            None
        ));

        // Conflicting actor vanity with generic story URL filtered out
        let foreign_vanity = json!({
            "url": "https://www.facebook.com/permalink.php?story_fbid=999&id=20002",
            "actors": [{ "vanity": "otherbrand" }]
        });
        assert!(!does_story_match_tracked_page(
            &foreign_vanity,
            Some("quocanhld"),
            None
        ));

        // Numeric page ID matching actor.id and profile.php?id=...
        let numeric_story = json!({
            "url": "https://www.facebook.com/permalink.php?story_fbid=555&id=1000888999",
            "actors": [{ "id": "1000888999", "profile_url": "https://www.facebook.com/profile.php?id=1000888999" }]
        });
        assert!(does_story_match_tracked_page(
            &numeric_story,
            Some("1000888999"),
            None
        ));
        assert!(!does_story_match_tracked_page(
            &numeric_story,
            Some("1000111222"),
            None
        ));

        // Nested comet_sections actor_photo actors
        let nested_actor = json!({
            "comet_sections": {
                "context_layout": {
                    "story": {
                        "comet_sections": {
                            "actor_photo": {
                                "story": {
                                    "actors": [{ "vanity": "vtv24" }]
                                }
                            }
                        }
                    }
                }
            }
        });
        assert!(does_story_match_tracked_page(
            &nested_actor,
            Some("vtv24"),
            None
        ));
        assert!(!does_story_match_tracked_page(
            &nested_actor,
            Some("quocanhld"),
            None
        ));
    }

    // =========================================================================
    // Relay / GraphQL JSON & NDJSON Extraction
    // =========================================================================

    #[test]
    fn extract_stories_from_json_value_handles_actors_pinned_comments_attached_and_utf8() {
        let long_vn_text = "Khuyến mãi đặc biệt hôm nay 🔥🎉 ".repeat(100); // > 1500 chars multi-byte UTF-8
        let payload = json!({
            "stories": [
                {
                    "post_id": "111",
                    "creation_time": 1700000100,
                    "wwwURL": "https://www.facebook.com/quocanhld/posts/111?__cft__[0]=abc",
                    "actors": [{ "id": "1", "url": "https://www.facebook.com/quocanhld" }],
                    "comet_sections": {
                        "header": { "is_pinned": false },
                        "content": {
                            "story": {
                                "message": { "text": long_vn_text },
                                "attachments": [{
                                    "styles": {
                                        "attachment": {
                                            "media": {
                                                "photo_image": { "uri": "https://scontent.fbcdn.net/photo1.jpg" }
                                            }
                                        }
                                    }
                                }],
                                // Nested attached_story MUST NOT be extracted as its own top-level post
                                "attached_story": {
                                    "post_id": "999_nested",
                                    "creation_time": 1700000050,
                                    "wwwURL": "https://www.facebook.com/quocanhld/posts/999_nested",
                                    "comet_sections": { "content": {} }
                                }
                            }
                        }
                    },
                    // Comments / feedback MUST be skipped entirely
                    "comments": [{
                        "post_id": "888_comment",
                        "creation_time": 1700000150,
                        "wwwURL": "https://www.facebook.com/quocanhld/posts/888_comment",
                        "comet_sections": {}
                    }],
                    "feedback": {
                        "post_id": "777_feedback",
                        "creation_time": 1700000160,
                        "comet_sections": {}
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
                },
                {
                    "post_id": 333,
                    "actors": [{ "vanity": "quocanhld" }],
                    "comet_sections": {
                        "header": { "title": { "text": "Bài viết đã ghim" } },
                        "context_layout": {
                            "story": {
                                "comet_sections": {
                                    "metadata": [{
                                        "story": {
                                            "creation_time": 1700000300,
                                            "url": "https://www.facebook.com/quocanhld/posts/333"
                                        }
                                    }]
                                }
                            }
                        },
                        "content": {
                            "story": {
                                "comet_sections": {
                                    "message_container": {
                                        "story": {
                                            "message": { "text": "Thông báo ghim quan trọng" }
                                        }
                                    }
                                },
                                "attachments": [{
                                    "styles": {
                                        "attachment": {
                                            "all_subattachments": {
                                                "nodes": [{
                                                    "media": {
                                                        "image": { "uri": "https://scontent.fbcdn.net/sub0.jpg" }
                                                    }
                                                }]
                                            }
                                        }
                                    }
                                }]
                            }
                        }
                    }
                }
            ]
        });

        let mut collector = HashMap::new();
        extract_stories_from_json_value(&payload, &mut collector, Some("quocanhld"));

        assert!(collector.contains_key("111"));
        assert!(!collector.contains_key("222"), "Foreign actor must be filtered");
        assert!(!collector.contains_key("999_nested"), "attached_story must not be extracted as separate post");
        assert!(!collector.contains_key("888_comment"), "comments must be skipped");
        assert!(!collector.contains_key("777_feedback"), "feedback must be skipped");
        assert!(collector.contains_key("333"));

        let p111 = collector.get("111").expect("story 111");
        assert!(!p111.is_pinned);
        assert_eq!(p111.creation_time, Some(1700000100));
        assert_eq!(
            p111.image_url.as_deref(),
            Some("https://scontent.fbcdn.net/photo1.jpg")
        );
        assert_eq!(p111.text.chars().count(), 1500);

        let p333 = collector.get("333").expect("story 333");
        assert!(p333.is_pinned);
        assert_eq!(p333.creation_time, Some(1700000300));
        assert_eq!(p333.text, "Thông báo ghim quan trọng");
        assert_eq!(
            p333.image_url.as_deref(),
            Some("https://scontent.fbcdn.net/sub0.jpg")
        );
    }

    #[test]
    fn extract_stories_from_ndjson_merges_multiline_and_xssi_prefixed_chunks() {
        let ndjson = concat!(
            "for (;;);{\"data\":{\"node\":{\"post_id\":\"501\",\"creation_time\":1700000500,\"wwwURL\":\"https://www.facebook.com/quocanhld/posts/501\",\"actors\":[{\"vanity\":\"quocanhld\"}],\"comet_sections\":{\"header\":{\"is_pinned\":false}}}}}\n",
            "not json line\n",
            "{\"data\":{\"node\":{\"post_id\":\"501\",\"wwwURL\":\"https://www.facebook.com/quocanhld/posts/501\",\"actors\":[{\"vanity\":\"quocanhld\"}],\"comet_sections\":{\"header\":{\"is_pinned\":true},\"content\":{\"story\":{\"message\":{\"text\":\"Nội dung bổ sung từ chunk 2\"}}}}}}}\n"
        );

        let mut collector = HashMap::new();
        extract_stories_from_ndjson_payload(ndjson, &mut collector, Some("quocanhld"));

        assert_eq!(collector.len(), 1);
        let story = collector.get("501").expect("merged story 501");
        assert_eq!(story.creation_time, Some(1700000500));
        assert_eq!(story.text, "Nội dung bổ sung từ chunk 2");
        assert!(story.is_pinned);
    }

    #[test]
    fn dom_json_parsing_and_post_finalization_dedup_and_clean_urls() {
        let dom_val = json!({
            "rawPosts": [
                {
                    "rawUrl": "/quocanhld/posts/pfbid02ABC?__cft__[0]=TRACK&__tn__=R",
                    "text": "  Bài viết DOM đầu tiên  ",
                    "imageUrl": "https://scontent.fbcdn.net/pic.jpg",
                    "timestampText": "5 phút",
                    "creationTime": null,
                    "isPinned": true
                },
                {
                    // Duplicate URL (different tracking query) -> deduplicated
                    "rawUrl": "https://www.facebook.com/quocanhld/posts/pfbid02ABC?__cft__[0]=OTHER",
                    "text": "Duplicate",
                    "imageUrl": null,
                    "timestampText": "5 phút",
                    "creationTime": null,
                    "isPinned": false
                },
                {
                    // Image-only post without text -> default Vietnamese placeholder
                    "rawUrl": "https://www.facebook.com/permalink.php?story_fbid=999888&id=111&__tn__=E",
                    "text": "   ",
                    "imageUrl": "https://scontent.fbcdn.net/only_img.jpg",
                    "timestampText": "1 giờ",
                    "creationTime": null,
                    "isPinned": false
                }
            ]
        });

        let raw = parse_dom_extracted_posts(&dom_val);
        assert_eq!(raw.len(), 3);

        let finalized = finalize_scraped_posts(raw, "https://www.facebook.com/quocanhld");
        assert_eq!(finalized.len(), 2);

        assert_eq!(finalized[0].post_id, "fb_pfbid02ABC");
        assert_eq!(
            finalized[0].url,
            "https://www.facebook.com/quocanhld/posts/pfbid02ABC"
        );
        assert_eq!(finalized[0].text, "Bài viết DOM đầu tiên");
        assert!(finalized[0].is_pinned);

        assert_eq!(finalized[1].post_id, "story_999888");
        assert_eq!(
            finalized[1].url,
            "https://www.facebook.com/permalink.php?story_fbid=999888&id=111"
        );
        assert_eq!(
            finalized[1].text,
            "(Bài viết hình ảnh / video không có mô tả chữ)"
        );
        assert_eq!(
            finalized[1].image_url.as_deref(),
            Some("https://scontent.fbcdn.net/only_img.jpg")
        );

        // LOW-01 defense-in-depth: unsafe imageUrl schemes must be stripped to None
        let unsafe_img_posts = finalize_scraped_posts(
            vec![
                RawExtractedPost {
                    explicit_post_id: "xss1".to_string(),
                    raw_url: "https://www.facebook.com/quocanhld/posts/xss1".to_string(),
                    text: "Safe text".to_string(),
                    image_url: Some("javascript:alert(1)".to_string()),
                    ..Default::default()
                },
                RawExtractedPost {
                    explicit_post_id: "xss2".to_string(),
                    raw_url: "https://www.facebook.com/quocanhld/posts/xss2".to_string(),
                    text: "Safe text 2".to_string(),
                    image_url: Some("data:image/svg+xml,<svg onload=alert(1)>".to_string()),
                    ..Default::default()
                },
            ],
            "https://www.facebook.com/quocanhld",
        );
        assert_eq!(unsafe_img_posts[0].image_url, None);
        assert_eq!(unsafe_img_posts[1].image_url, None);

        let script = build_dom_fallback_script(5);
        assert!(script.ends_with(")(5)"));
        assert!(script.contains("rawPosts"));
        assert!(script.contains("những người bạn có thể biết"));
    }

    #[test]
    fn login_wall_and_diagnostics_detection() {
        let login_php = classify_page_diagnostics(
            "https://www.facebook.com/login.php?next=https%3A%2F%2Fwww.facebook.com%2Fquocanhld",
            "Log in to Facebook",
            0,
        );
        assert!(login_php.is_login_redirect);
        assert!(!login_php.is_content_unavailable);

        let checkpoint = classify_page_diagnostics(
            "https://www.facebook.com/checkpoint/?next=...",
            "Xác minh tài khoản",
            0,
        );
        assert!(checkpoint.is_login_redirect);

        let unavailable = classify_page_diagnostics(
            "https://www.facebook.com/privateprofile",
            "Bạn hiện không xem được nội dung này",
            0,
        );
        assert!(!unavailable.is_login_redirect);
        assert!(unavailable.is_content_unavailable);

        let transient = classify_page_diagnostics(
            "https://www.facebook.com/quocanhld",
            "This page isn't available right now due to a technical error",
            0,
        );
        assert!(transient.is_transient_error);

        let ok_page = classify_page_diagnostics(
            "https://www.facebook.com/quocanhld",
            "Quốc Anh - Bài viết mới nhất",
            4,
        );
        assert!(!ok_page.is_login_redirect);
        assert!(!ok_page.is_content_unavailable);
        assert!(!ok_page.is_transient_error);
        assert_eq!(ok_page.article_count, 4);
    }

    #[test]
    fn base64_decoder_handles_standard_utf8_and_rejects_malformed() {
        assert_eq!(decode_base64(""), Some(Vec::new()));
        assert_eq!(decode_base64("SGVsbG8="), Some(b"Hello".to_vec()));
        assert_eq!(decode_base64("SGVs\r\nbG8="), Some(b"Hello".to_vec()));
        // "Tiếng Việt 🔥" encoded as UTF-8 base64
        let encoded = "VGnhur9uZyBWaeG7h3Qg8J+UpQ==";
        let decoded = decode_base64(encoded).expect("valid utf8 base64");
        assert_eq!(String::from_utf8(decoded).expect("utf8"), "Tiếng Việt 🔥");
        // Invalid length / padding / characters
        assert_eq!(decode_base64("abc"), None);
        assert_eq!(decode_base64("SG=s"), None);
        assert_eq!(decode_base64("!!!="), None);
    }

    #[test]
    fn cdp_cookies_payload_omits_negative_expires_and_normalizes_same_site() {
        let cookies = vec![
            StoredCookie {
                name: "c_user".to_string(),
                value: "10001".to_string(),
                domain: ".facebook.com".to_string(),
                path: "/".to_string(),
                http_only: false,
                secure: true,
                same_site: "None".to_string(),
                expires: 1_800_000_000,
            },
            StoredCookie {
                name: "xs".to_string(),
                value: "secret".to_string(),
                domain: String::new(),
                path: String::new(),
                http_only: true,
                secure: false,
                same_site: "None".to_string(),
                expires: -1,
            },
        ];

        let payload = build_cdp_cookies_payload(&cookies);
        assert_eq!(payload.len(), 2);
        assert_eq!(payload[0]["sameSite"], json!("None"));
        assert_eq!(payload[0]["expires"], json!(1_800_000_000));
        // Insecure SameSite=None downgraded to Lax; negative expires omitted
        assert_eq!(payload[1]["domain"], json!(".facebook.com"));
        assert_eq!(payload[1]["path"], json!("/"));
        assert_eq!(payload[1]["sameSite"], json!("Lax"));
        assert!(payload[1].get("expires").is_none());
    }

    // =========================================================================
    // FB-H3: SharedBrowserPool Mutex Serialization, Crash Recovery & Cleanup
    // =========================================================================

    struct MockBrowser {
        id: u64,
        alive: AtomicBool,
        closed_calls: AtomicUsize,
    }

    impl MockBrowser {
        fn new(id: u64) -> Self {
            Self {
                id,
                alive: AtomicBool::new(true),
                closed_calls: AtomicUsize::new(0),
            }
        }

        fn simulate_crash(&self) {
            self.alive.store(false, Ordering::SeqCst);
        }
    }

    #[async_trait]
    impl BrowserInstance for MockBrowser {
        fn id(&self) -> u64 {
            self.id
        }

        fn is_alive(&self) -> bool {
            self.alive.load(Ordering::SeqCst)
        }

        async fn close(&self) {
            self.alive.store(false, Ordering::SeqCst);
            self.closed_calls.fetch_add(1, Ordering::SeqCst);
        }
    }

    struct MockLauncher {
        launch_count: AtomicUsize,
        in_flight: AtomicUsize,
        max_in_flight: AtomicUsize,
        fail_next: AtomicBool,
        instances: std::sync::Mutex<Vec<Arc<MockBrowser>>>,
    }

    impl MockLauncher {
        fn new() -> Self {
            Self {
                launch_count: AtomicUsize::new(0),
                in_flight: AtomicUsize::new(0),
                max_in_flight: AtomicUsize::new(0),
                fail_next: AtomicBool::new(false),
                instances: std::sync::Mutex::new(Vec::new()),
            }
        }
    }

    #[async_trait]
    impl BrowserLauncher for MockLauncher {
        async fn launch(&self, _config: &BrowserLaunchConfig) -> AppResult<Arc<dyn BrowserInstance>> {
            let cur = self.in_flight.fetch_add(1, Ordering::SeqCst) + 1;
            self.max_in_flight.fetch_max(cur, Ordering::SeqCst);
            tokio::time::sleep(Duration::from_millis(30)).await;
            self.in_flight.fetch_sub(1, Ordering::SeqCst);

            if self.fail_next.swap(false, Ordering::SeqCst) {
                return Err(AppError::scraper("Simulated Chromium launch crash", false));
            }

            let id = (self.launch_count.fetch_add(1, Ordering::SeqCst) + 1) as u64;
            let inst = Arc::new(MockBrowser::new(id));
            self.instances
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .push(Arc::clone(&inst));
            Ok(inst)
        }
    }

    #[tokio::test]
    async fn shared_browser_pool_serializes_concurrent_launches_and_recovers_from_crash() {
        let launcher = Arc::new(MockLauncher::new());
        let pool = Arc::new(SharedBrowserPool::with_launcher(
            Arc::clone(&launcher) as Arc<dyn BrowserLauncher>
        ));

        let cfg = BrowserLaunchConfig {
            executable_path: r"C:\fake\chrome.exe".to_string(),
            headless: true,
            use_persistent_profile: true,
            profile_dir: r"C:\fake\profile".to_string(),
            cookies_sig: "sig1".to_string(),
        };

        // 1. Concurrent get_or_create calls MUST serialize behind mutex and launch only ONCE
        let (r1, r2, r3) = tokio::join!(
            pool.get_or_create(&cfg),
            pool.get_or_create(&cfg),
            pool.get_or_create(&cfg),
        );
        let b1 = r1.expect("b1");
        let b2 = r2.expect("b2");
        let b3 = r3.expect("b3");

        assert_eq!(launcher.max_in_flight.load(Ordering::SeqCst), 1);
        assert_eq!(launcher.launch_count.load(Ordering::SeqCst), 1);
        assert_eq!(b1.id(), 1);
        assert_eq!(b2.id(), 1);
        assert_eq!(b3.id(), 1);
        assert!(pool.is_alive().await);

        // 2. Simulate crash/disconnect -> is_alive() becomes false, next call recreates fresh browser
        {
            let created = launcher.instances.lock().unwrap_or_else(|p| p.into_inner());
            created[0].simulate_crash();
        }
        assert!(!pool.is_alive().await);

        let b4 = pool.get_or_create(&cfg).await.expect("recreated after crash");
        assert_eq!(launcher.launch_count.load(Ordering::SeqCst), 2);
        assert_eq!(b4.id(), 2);
        assert!(pool.is_alive().await);

        // 3. Config change + launch failure cleans up old browser cleanly and allows retry
        launcher.fail_next.store(true, Ordering::SeqCst);
        let mut new_cfg = cfg.clone();
        new_cfg.cookies_sig = "sig2".to_string();
        assert!(pool.get_or_create(&new_cfg).await.is_err());
        assert!(!pool.is_alive().await);
        {
            let created = launcher.instances.lock().unwrap_or_else(|p| p.into_inner());
            assert_eq!(created[1].closed_calls.load(Ordering::SeqCst), 1);
        }

        // Subsequent launch succeeds cleanly
        let b5 = pool.get_or_create(&new_cfg).await.expect("recovery after failed launch");
        assert_eq!(b5.id(), 3);
        assert!(pool.is_alive().await);

        // 4. close() shuts down active instance
        pool.close().await;
        assert!(!pool.is_alive().await);
        {
            let created = launcher.instances.lock().unwrap_or_else(|p| p.into_inner());
            assert_eq!(created[2].closed_calls.load(Ordering::SeqCst), 1);
        }
    }

    // =========================================================================
    // Native Loopback CDP WebSocket Transport Unit Tests
    // =========================================================================

    #[tokio::test]
    async fn cdp_connection_rejects_non_loopback_and_non_ws_urls() {
        assert!(CdpConnection::connect("wss://127.0.0.1:9222/devtools/browser/1")
            .await
            .is_err());
        assert!(CdpConnection::connect("ws://evil.example.com:9222/devtools/browser/1")
            .await
            .is_err());
        assert!(CdpConnection::connect("http://127.0.0.1:9222/json/version")
            .await
            .is_err());
    }

    #[tokio::test]
    async fn cdp_connection_demultiplexes_commands_events_errors_and_disconnect() {
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);

        let server_task = tokio::spawn(async move {
            let mut ws = tokio_tungstenite::accept_async(server_io)
                .await
                .expect("ws server handshake over duplex");

            while let Some(Ok(Message::Text(txt))) = ws.next().await {
                let req: Value = serde_json::from_str(&txt).expect("valid json rpc");
                let id = req["id"].as_u64().expect("id");
                let method = req["method"].as_str().expect("method");

                match method {
                    "Page.enable" => {
                        // Emit an event BEFORE sending command response
                        let ev = json!({
                            "method": "Page.domContentEventFired",
                            "params": { "timestamp": 123.45 }
                        });
                        ws.send(Message::Text(ev.to_string())).await.expect("send ev");
                        let resp = json!({ "id": id, "result": { "enabled": true } });
                        ws.send(Message::Text(resp.to_string()))
                            .await
                            .expect("send resp");
                    }
                    "Fail.me" => {
                        let resp = json!({
                            "id": id,
                            "error": { "code": -32000, "message": "Boom" }
                        });
                        ws.send(Message::Text(resp.to_string()))
                            .await
                            .expect("send err");
                    }
                    "Slow.hang" => {
                        // Never respond; test client timeout
                    }
                    "Drop.now" => {
                        // Send Close frame and drop socket without answering -> pending caller must fail cleanly
                        let _ = ws.send(Message::Close(None)).await;
                        break;
                    }
                    _ => {
                        let resp = json!({ "id": id, "result": {} });
                        ws.send(Message::Text(resp.to_string())).await.expect("send");
                    }
                }
            }
        });

        let (client_ws, _resp) =
            tokio_tungstenite::client_async("ws://127.0.0.1/devtools/page/mock", client_io)
                .await
                .expect("ws client handshake over duplex");
        let cdp = CdpConnection::from_ws_stream(client_ws);
        assert!(cdp.is_connected());

        let mut events = cdp.subscribe_events();
        let res = cdp
            .send_command("Page.enable", json!({}))
            .await
            .expect("Page.enable ok");
        assert_eq!(res["enabled"], json!(true));

        let ev = tokio::time::timeout(Duration::from_secs(2), events.recv())
            .await
            .expect("recv event timeout")
            .expect("recv event ok");
        assert_eq!(ev.method, "Page.domContentEventFired");

        let err = cdp
            .send_command("Fail.me", json!({}))
            .await
            .expect_err("CDP error propagated");
        assert!(err.to_string().contains("Boom"));

        let timeout_err = cdp
            .send_command_with_timeout("Slow.hang", json!({}), 120)
            .await
            .expect_err("command timeout");
        assert!(timeout_err.to_string().contains("quá thời gian chờ"));

        let drop_err = cdp
            .send_command_with_timeout("Drop.now", json!({}), 2_000)
            .await
            .expect_err("disconnect wakes pending command");
        assert!(drop_err.to_string().contains("disconnected"));
        tokio::time::timeout(Duration::from_secs(2), cdp.wait_closed())
            .await
            .expect("wait_closed must resolve even when closed before subscribing");
        assert!(!cdp.is_connected());
        drop(cdp);

        let _ = server_task.await;
    }
}
