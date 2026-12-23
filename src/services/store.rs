use std::collections::HashSet;
use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, RwLock, RwLockReadGuard, RwLockWriteGuard};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use chrono::{SecondsFormat, Utc};
use serde_json::Value;
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::config::{default_env, EnvProvider};
use crate::error::{AppError, AppResult};
use crate::models::{
    AddPageRequest, InternalPagePatch, LogEntry, LogLevel, MaskedSettings, NewPostRecord,
    PageConfig, PageMode, PostRecord, SessionStatus, Settings, SettingsPatch, StoreData,
    StoredCookie, Subscriber, SubscriberPatch, UpsertSubscriberInput, UpsertSubscriberResult,
};
use crate::utils::facebook_url::normalize_facebook_page_url;
use crate::utils::network_safety::validate_public_http_url_sync;
use crate::utils::schedule::normalize_time_string;

const MAX_SEEN_ITEMS: usize = 300;
const MAX_POST_RECORDS: usize = 100;
const MAX_LOG_ENTRIES: usize = 120;

static TMP_FILE_COUNTER: AtomicU64 = AtomicU64::new(0);

fn now_iso() -> String {
    Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true)
}

fn is_retryable_fs_error(err: &std::io::Error) -> bool {
    if matches!(err.kind(), std::io::ErrorKind::PermissionDenied) {
        return true;
    }
    #[cfg(windows)]
    {
        // ERROR_ACCESS_DENIED (5), ERROR_SHARING_VIOLATION (32), ERROR_LOCK_VIOLATION (33)
        matches!(err.raw_os_error(), Some(5 | 32 | 33))
    }
    #[cfg(not(windows))]
    {
        // EPERM (1), EACCES (13), EBUSY (16)
        matches!(err.raw_os_error(), Some(1 | 13 | 16))
    }
}

/// Produces a safe masked preview hint for secrets (UTF-8 scalar safe).
pub fn make_secret_hint(secret: &str) -> String {
    let trimmed = secret.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    let chars: Vec<char> = trimmed.chars().collect();
    if chars.len() <= 8 {
        return "****".to_string();
    }
    let prefix: String = chars.iter().take(4).collect();
    let suffix: String = chars[chars.len() - 4..].iter().collect();
    format!("{prefix}...{suffix}")
}

/// Deterministic 16-hex-char SHA-256 digest of `"fb-pin:{trimmed}"` matching legacy `store.js`.
pub fn compute_pin_digest(pin: &str) -> String {
    let trimmed = pin.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    let mut hasher = Sha256::new();
    hasher.update(b"fb-pin:");
    hasher.update(trimmed.as_bytes());
    let digest_hex = hex::encode(hasher.finalize());
    digest_hex.chars().take(16).collect()
}

/// Atomically writes `content` to `target_path` using a sibling `.tmp` file, flush/sync,
/// and rename with transient Windows lock retries. Cleans up the `.tmp` file on any failure.
pub fn atomic_write_file_sync(target_path: &Path, content: &str) -> std::io::Result<()> {
    if let Some(dir) = target_path.parent() {
        if !dir.as_os_str().is_empty() {
            fs::create_dir_all(dir)?;
        }
    }

    let seq = TMP_FILE_COUNTER.fetch_add(1, Ordering::Relaxed);
    let rand_part: u32 = rand::random();
    let mut tmp_os = target_path.as_os_str().to_os_string();
    tmp_os.push(format!(".{}.{}.{rand_part:08x}.tmp", std::process::id(), seq));
    let tmp_path = PathBuf::from(tmp_os);

    let result = (|| -> std::io::Result<()> {
        {
            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&tmp_path)?;
            file.write_all(content.as_bytes())?;
            file.flush()?;
            if let Err(err) = file.sync_all() {
                if err.kind() != std::io::ErrorKind::Unsupported {
                    return Err(err);
                }
            }
        }

        const MAX_ATTEMPTS: u32 = 5;
        for attempt in 1..=MAX_ATTEMPTS {
            match fs::rename(&tmp_path, target_path) {
                Ok(()) => return Ok(()),
                Err(err) => {
                    if is_retryable_fs_error(&err) && attempt < MAX_ATTEMPTS {
                        thread::sleep(Duration::from_millis(20 * u64::from(attempt)));
                        continue;
                    }
                    return Err(err);
                }
            }
        }
        Ok(())
    })();

    if let Err(err) = result {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }

    Ok(())
}

fn read_file_with_retry(file_path: &Path) -> std::io::Result<String> {
    const MAX_ATTEMPTS: u32 = 4;
    for attempt in 1..=MAX_ATTEMPTS {
        match fs::read_to_string(file_path) {
            Ok(content) => return Ok(content),
            Err(err) => {
                if is_retryable_fs_error(&err) && attempt < MAX_ATTEMPTS {
                    thread::sleep(Duration::from_millis(25 * u64::from(attempt)));
                    continue;
                }
                return Err(err);
            }
        }
    }
    fs::read_to_string(file_path)
}

fn backup_corrupt_store(store_path: &Path) -> Option<PathBuf> {
    let ts_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0);
    let mut backup_os = store_path.as_os_str().to_os_string();
    backup_os.push(format!(".corrupt.{ts_ms}.bak"));
    let backup_path = PathBuf::from(backup_os);

    if fs::rename(store_path, &backup_path).is_ok() {
        return Some(backup_path);
    }
    if fs::copy(store_path, &backup_path).is_ok() {
        return Some(backup_path);
    }
    None
}

fn parse_env_interval(env: &dyn EnvProvider, key: &str, fallback: f64) -> f64 {
    let raw = env.get_trimmed(key);
    if raw.is_empty() {
        return fallback;
    }
    match raw.parse::<f64>() {
        Ok(v) if v.is_finite() && v != 0.0 => v,
        _ => fallback,
    }
}

fn parse_flexible_number(val: &Value) -> Option<f64> {
    match val {
        Value::Number(n) => n.as_f64().filter(|f| f.is_finite()),
        Value::String(s) => {
            let trimmed = s.trim();
            if trimmed.is_empty() {
                None
            } else {
                trimmed.parse::<f64>().ok().filter(|f| f.is_finite())
            }
        }
        _ => None,
    }
}

fn json_value_to_string_opt(val: &Value) -> Option<String> {
    match val {
        Value::String(s) => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        _ => None,
    }
}

fn parse_positive_u64_int(val: &Value) -> Option<u64> {
    match val {
        Value::Number(n) => {
            if let Some(u) = n.as_u64() {
                (u > 0).then_some(u)
            } else if let Some(f) = n.as_f64() {
                if f.is_finite() && f > 0.0 && f.fract() == 0.0 && f <= (u64::MAX as f64) {
                    Some(f as u64)
                } else {
                    None
                }
            } else {
                None
            }
        }
        Value::String(s) => s.trim().parse::<u64>().ok().filter(|&u| u > 0),
        _ => None,
    }
}

fn default_data(env: &dyn EnvProvider) -> StoreData {
    let now = now_iso();
    let min_sec = parse_env_interval(env, "CHECK_INTERVAL_MIN_SECONDS", 13.0)
        .clamp(3.0, 86400.0)
        .round() as u32;
    let max_sec = parse_env_interval(env, "CHECK_INTERVAL_MAX_SECONDS", 15.0)
        .clamp(f64::from(min_sec), 86400.0)
        .round() as u32;

    let active_start = normalize_time_string(&env.get_trimmed("ACTIVE_START_TIME"), "16:00");
    let active_end = normalize_time_string(&env.get_trimmed("ACTIVE_END_TIME"), "22:00");

    StoreData {
        settings: Settings {
            // Secrets and env-only settings are NEVER seeded from env into persisted store.json
            telegram_bot_token: String::new(),
            telegram_chat_id: String::new(),
            check_interval_min_seconds: min_sec,
            check_interval_max_seconds: max_sec,
            active_hours_enabled: env.get_trimmed("ACTIVE_HOURS_ENABLED") != "false",
            active_start_time: active_start,
            active_end_time: active_end,
            auto_check_enabled: true,
            headless: env.get_trimmed("HEADLESS") != "false",
            chrome_path: String::new(),
            send_photo: true,
            first_run_notify_latest: false,
            enable_bot_commands: true,
            allow_public_bot_access: env.get_trimmed("ALLOW_PUBLIC_BOT_ACCESS") == "true",
            bot_access_pin: String::new(),
            pin_version: 1,
            max_posts_per_check: 5,
            max_post_age_minutes: 60,
        },
        pages: vec![PageConfig {
            id: "page_quocanhld".to_string(),
            name: "Quốc Anh (quocanhld)".to_string(),
            url: "https://www.facebook.com/quocanhld".to_string(),
            slug: "quocanhld".to_string(),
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
            created_at: now.clone(),
        }],
        subscribers: Vec::new(),
        posts: Vec::new(),
        logs: vec![LogEntry {
            id: Uuid::new_v4().to_string(),
            level: LogLevel::Info,
            message: "Khởi tạo hệ thống thành công. Đã thêm trang mẫu https://www.facebook.com/quocanhld.".to_string(),
            created_at: now,
        }],
    }
}

fn merge_settings(defaults: Settings, parsed: Option<&Value>) -> Settings {
    let mut merged = defaults;
    if let Some(Value::Object(obj)) = parsed {
        if let Some(Value::String(s)) = obj.get("telegramBotToken") {
            merged.telegram_bot_token = s.clone();
        }
        if let Some(s) = obj.get("telegramChatId").and_then(json_value_to_string_opt) {
            merged.telegram_chat_id = s;
        }
        if let Some(n) = obj
            .get("checkIntervalMinSeconds")
            .and_then(parse_flexible_number)
        {
            merged.check_interval_min_seconds = n.round().clamp(3.0, 86400.0) as u32;
        }
        if let Some(n) = obj
            .get("checkIntervalMaxSeconds")
            .and_then(parse_flexible_number)
        {
            merged.check_interval_max_seconds = n.round().clamp(3.0, 86400.0) as u32;
        }
        if merged.check_interval_max_seconds < merged.check_interval_min_seconds {
            merged.check_interval_max_seconds = merged.check_interval_min_seconds;
        }
        if let Some(Value::Bool(b)) = obj.get("activeHoursEnabled") {
            merged.active_hours_enabled = *b;
        }
        if let Some(Value::String(s)) = obj.get("activeStartTime") {
            merged.active_start_time = s.clone();
        }
        if let Some(Value::String(s)) = obj.get("activeEndTime") {
            merged.active_end_time = s.clone();
        }
        if let Some(Value::Bool(b)) = obj.get("autoCheckEnabled") {
            merged.auto_check_enabled = *b;
        }
        if let Some(Value::Bool(b)) = obj.get("headless") {
            merged.headless = *b;
        }
        if let Some(Value::Bool(b)) = obj.get("sendPhoto") {
            merged.send_photo = *b;
        }
        if let Some(Value::Bool(b)) = obj.get("firstRunNotifyLatest") {
            merged.first_run_notify_latest = *b;
        }
        if let Some(Value::Bool(b)) = obj.get("enableBotCommands") {
            merged.enable_bot_commands = *b;
        }
        if let Some(Value::Bool(b)) = obj.get("allowPublicBotAccess") {
            merged.allow_public_bot_access = *b;
        }
        if let Some(s) = obj.get("botAccessPin").and_then(json_value_to_string_opt) {
            merged.bot_access_pin = s;
        }
        merged.pin_version = obj
            .get("pinVersion")
            .and_then(parse_positive_u64_int)
            .unwrap_or(1);
        if let Some(n) = obj
            .get("maxPostsPerCheck")
            .and_then(parse_flexible_number)
        {
            merged.max_posts_per_check = n.round().clamp(1.0, 15.0) as u32;
        }
        if let Some(n) = obj
            .get("maxPostAgeMinutes")
            .and_then(parse_flexible_number)
        {
            merged.max_post_age_minutes = n.round().clamp(0.0, 43200.0) as u32;
        }
    }
    // chromePath is strictly env-only; never trust persisted value
    merged.chrome_path = String::new();
    if merged.pin_version == 0 {
        merged.pin_version = 1;
    }
    merged
}

fn prepare_data_for_disk(data: &StoreData, env: &dyn EnvProvider) -> StoreData {
    let env_token = env.get_trimmed("TELEGRAM_BOT_TOKEN");
    let env_chat_id = env.get_trimmed("TELEGRAM_CHAT_ID");
    let env_pin = env.get_trimmed("BOT_ACCESS_PIN");

    let mut persisted = data.clone();
    persisted.settings.chrome_path = String::new();

    // Never persist runtime .env secrets back into store.json (FB-H5)
    if !env_token.is_empty() && persisted.settings.telegram_bot_token.trim() == env_token {
        persisted.settings.telegram_bot_token = String::new();
    }
    if !env_chat_id.is_empty() && persisted.settings.telegram_chat_id.trim() == env_chat_id {
        persisted.settings.telegram_chat_id = String::new();
    }
    if !env_pin.is_empty() && persisted.settings.bot_access_pin.trim() == env_pin {
        persisted.settings.bot_access_pin = String::new();
    }

    persisted
}

fn effective_settings(data: &StoreData, env: &dyn EnvProvider) -> Settings {
    let mut s = data.settings.clone();
    let env_token = env.get_trimmed("TELEGRAM_BOT_TOKEN");
    let env_chat_id = env.get_trimmed("TELEGRAM_CHAT_ID");
    let env_pin = env.get_trimmed("BOT_ACCESS_PIN");
    let env_chrome = env.get_trimmed("CHROME_PATH");

    if !env_token.is_empty() {
        s.telegram_bot_token = env_token;
    }
    if !env_chat_id.is_empty() {
        s.telegram_chat_id = env_chat_id;
    }
    if !env_pin.is_empty() {
        s.bot_access_pin = env_pin;
    }
    s.chrome_path = env_chrome;
    s
}

fn effective_pin_version(data: &StoreData) -> u64 {
    if data.settings.pin_version == 0 {
        1
    } else {
        data.settings.pin_version
    }
}

fn effective_pin_digest(data: &StoreData, env: &dyn EnvProvider) -> String {
    let env_pin = env.get_trimmed("BOT_ACCESS_PIN");
    if !env_pin.is_empty() {
        compute_pin_digest(&env_pin)
    } else {
        compute_pin_digest(&data.settings.bot_access_pin)
    }
}

fn normalize_same_site(raw: &str) -> String {
    match raw.trim().to_ascii_lowercase().as_str() {
        "no_restriction" | "none" => "None".to_string(),
        "strict" => "Strict".to_string(),
        _ => "Lax".to_string(),
    }
}

fn strip_cookie_header_prefix(s: &str) -> &str {
    if let Some(prefix) = s.get(..6) {
        if prefix.eq_ignore_ascii_case("cookie") {
            let after_ws = s[6..].trim_start();
            if let Some(after_colon) = after_ws.strip_prefix(':') {
                return after_colon.trim_start();
            }
        }
    }
    s
}

fn cookie_value_to_string(val: &Value) -> Option<String> {
    match val {
        Value::String(s) => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        Value::Bool(b) => Some(b.to_string()),
        _ => None,
    }
}

fn parse_cookie_object(item: &Value) -> Option<StoredCookie> {
    let obj = item.as_object()?;
    let name = obj.get("name").and_then(cookie_value_to_string)?;
    if name.is_empty() {
        return None;
    }
    let value = obj.get("value").and_then(cookie_value_to_string)?;
    let domain = obj
        .get("domain")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .unwrap_or(".facebook.com")
        .to_string();
    let path = obj
        .get("path")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .unwrap_or("/")
        .to_string();
    let http_only = obj
        .get("httpOnly")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let secure = obj.get("secure").and_then(Value::as_bool).unwrap_or(true);
    let same_site = obj
        .get("sameSite")
        .and_then(Value::as_str)
        .map(normalize_same_site)
        .unwrap_or_else(|| "Lax".to_string());
    let expires = obj
        .get("expirationDate")
        .and_then(Value::as_f64)
        .filter(|v| v.is_finite())
        .map(|v| v.floor() as i64)
        .or_else(|| {
            obj.get("expires")
                .and_then(Value::as_f64)
                .filter(|v| v.is_finite())
                .map(|v| v.floor() as i64)
        })
        .unwrap_or(-1);

    Some(StoredCookie {
        name,
        value,
        domain,
        path,
        http_only,
        secure,
        same_site,
        expires,
    })
}

pub struct Store {
    data_dir: PathBuf,
    store_path: PathBuf,
    cookies_path: PathBuf,
    profile_dir: PathBuf,
    session_status_path: PathBuf,
    env: Arc<dyn EnvProvider>,
    data: RwLock<StoreData>,
    save_counter: AtomicUsize,
}

impl fmt::Debug for Store {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Store")
            .field("data_dir", &self.data_dir)
            .field("store_path", &self.store_path)
            .field("save_count", &self.save_count())
            .finish()
    }
}

impl Store {
    pub fn new(data_dir: impl Into<PathBuf>) -> AppResult<Self> {
        Self::with_env(data_dir, default_env())
    }

    pub fn with_env(data_dir: impl Into<PathBuf>, env: Arc<dyn EnvProvider>) -> AppResult<Self> {
        let data_dir = data_dir.into();
        let store_path = data_dir.join("store.json");
        let cookies_path = data_dir.join("fb-cookies.json");
        let profile_dir = data_dir.join("browser-profile");
        let session_status_path = data_dir.join("fb-session-status.json");

        let save_counter = AtomicUsize::new(0);
        let initial_data = Self::load_from_disk(&data_dir, &store_path, env.as_ref(), &save_counter)?;

        Ok(Self {
            data_dir,
            store_path,
            cookies_path,
            profile_dir,
            session_status_path,
            env,
            data: RwLock::new(initial_data),
            save_counter,
        })
    }

    fn write_store_json(
        store_path: &Path,
        data: &StoreData,
        env: &dyn EnvProvider,
        save_counter: &AtomicUsize,
    ) -> AppResult<()> {
        let safe_data = prepare_data_for_disk(data, env);
        let json = serde_json::to_string_pretty(&safe_data)
            .map_err(|e| AppError::Internal(format!("Lỗi tuần tự hóa store.json: {e}")))?;
        atomic_write_file_sync(store_path, &json)?;
        save_counter.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }

    fn load_from_disk(
        data_dir: &Path,
        store_path: &Path,
        env: &dyn EnvProvider,
        save_counter: &AtomicUsize,
    ) -> AppResult<StoreData> {
        fs::create_dir_all(data_dir)?;

        // Read directly so transient I/O errors (EBUSY/EPERM/EACCES/sharing violation)
        // NEVER get misclassified as missing and NEVER wipe store.json (FB-H2).
        let raw = match read_file_with_retry(store_path) {
            Ok(content) => content,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                let initial = default_data(env);
                Self::write_store_json(store_path, &initial, env, save_counter)?;
                return Ok(initial);
            }
            Err(err) => return Err(AppError::Io(err)),
        };

        let parsed_root = match serde_json::from_str::<Value>(&raw) {
            Ok(val) if val.is_object() => val,
            Ok(_) => {
                let backup = backup_corrupt_store(store_path);
                tracing::error!(
                    backup = ?backup,
                    "Root JSON in store.json is not an object. Backed up corrupt file and recreated defaults."
                );
                let initial = default_data(env);
                Self::write_store_json(store_path, &initial, env, save_counter)?;
                return Ok(initial);
            }
            Err(err) => {
                let backup = backup_corrupt_store(store_path);
                tracing::error!(
                    error = %err,
                    backup = ?backup,
                    "Syntax error in store.json. Backed up corrupt file and recreated defaults."
                );
                let initial = default_data(env);
                Self::write_store_json(store_path, &initial, env, save_counter)?;
                return Ok(initial);
            }
        };

        let defaults = default_data(env);

        let pages = match parsed_root.get("pages").and_then(Value::as_array) {
            Some(arr) => arr
                .iter()
                .filter_map(|item| match serde_json::from_value::<PageConfig>(item.clone()) {
                    Ok(page) => Some(page),
                    Err(err) => {
                        tracing::warn!(error = %err, "Skipping malformed page entry in store.json");
                        None
                    }
                })
                .collect(),
            None => defaults.pages,
        };

        let merged_settings = merge_settings(defaults.settings, parsed_root.get("settings"));

        let subscribers = match parsed_root.get("subscribers").and_then(Value::as_array) {
            Some(arr) => arr
                .iter()
                .filter_map(|item| match serde_json::from_value::<Subscriber>(item.clone()) {
                    Ok(sub) => Some(sub),
                    Err(err) => {
                        tracing::warn!(error = %err, "Skipping malformed subscriber entry in store.json");
                        None
                    }
                })
                .collect(),
            None => Vec::new(),
        };

        let posts = match parsed_root.get("posts").and_then(Value::as_array) {
            Some(arr) => arr
                .iter()
                .filter_map(|item| match serde_json::from_value::<PostRecord>(item.clone()) {
                    Ok(post) => Some(post),
                    Err(err) => {
                        tracing::warn!(error = %err, "Skipping malformed post entry in store.json");
                        None
                    }
                })
                .collect(),
            None => Vec::new(),
        };

        let logs = match parsed_root.get("logs").and_then(Value::as_array) {
            Some(arr) => arr
                .iter()
                .filter_map(|item| match serde_json::from_value::<LogEntry>(item.clone()) {
                    Ok(log) => Some(log),
                    Err(err) => {
                        tracing::warn!(error = %err, "Skipping malformed log entry in store.json");
                        None
                    }
                })
                .collect(),
            None => Vec::new(),
        };

        Ok(StoreData {
            settings: merged_settings,
            pages,
            subscribers,
            posts,
            logs,
        })
    }

    fn read_data(&self) -> RwLockReadGuard<'_, StoreData> {
        self.data
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn write_data(&self) -> RwLockWriteGuard<'_, StoreData> {
        self.data
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn persist(&self, data: &StoreData) -> AppResult<()> {
        Self::write_store_json(&self.store_path, data, self.env.as_ref(), &self.save_counter)
    }

    pub fn save(&self) -> AppResult<()> {
        let guard = self.read_data();
        self.persist(&guard)
    }

    pub fn data_dir(&self) -> &Path {
        &self.data_dir
    }

    pub fn store_path(&self) -> &Path {
        &self.store_path
    }

    pub fn cookies_path(&self) -> &Path {
        &self.cookies_path
    }

    pub fn profile_dir(&self) -> &Path {
        &self.profile_dir
    }

    pub fn session_status_path(&self) -> &Path {
        &self.session_status_path
    }

    pub fn env(&self) -> &dyn EnvProvider {
        self.env.as_ref()
    }

    /// Number of completed atomic `store.json` writes performed by this `Store` instance
    /// (used by `FB-H2` tests to assert single atomic save on `bulk_toggle_pages`).
    pub fn save_count(&self) -> usize {
        self.save_counter.load(Ordering::SeqCst)
    }

    // ===== Settings =====

    /// Returns effective runtime settings with `.env` precedence over persisted `store.json` (FB-H5).
    pub fn get_settings(&self) -> Settings {
        let guard = self.read_data();
        effective_settings(&guard, self.env.as_ref())
    }

    /// Returns sanitized settings safe for HTTP responses (`GET /api/state`, `PUT /api/settings`).
    /// Never exposes plaintext `telegramBotToken`, `botAccessPin`, `chromePath`, or `pinVersion`.
    pub fn get_masked_settings(&self) -> MaskedSettings {
        let s = self.get_settings();
        let token = s.telegram_bot_token.trim();
        let pin = s.bot_access_pin.trim();
        MaskedSettings {
            telegram_bot_token: String::new(),
            has_telegram_bot_token: !token.is_empty(),
            telegram_bot_token_hint: make_secret_hint(token),
            telegram_chat_id: s.telegram_chat_id,
            check_interval_min_seconds: s.check_interval_min_seconds,
            check_interval_max_seconds: s.check_interval_max_seconds,
            active_hours_enabled: s.active_hours_enabled,
            active_start_time: s.active_start_time,
            active_end_time: s.active_end_time,
            auto_check_enabled: s.auto_check_enabled,
            headless: s.headless,
            chrome_path: String::new(),
            send_photo: s.send_photo,
            first_run_notify_latest: s.first_run_notify_latest,
            enable_bot_commands: s.enable_bot_commands,
            allow_public_bot_access: s.allow_public_bot_access,
            bot_access_pin: String::new(),
            has_bot_access_pin: !pin.is_empty(),
            max_posts_per_check: s.max_posts_per_check,
            max_post_age_minutes: s.max_post_age_minutes,
        }
    }

    pub fn get_pin_version(&self) -> u64 {
        let guard = self.read_data();
        effective_pin_version(&guard)
    }

    pub fn get_pin_digest(&self) -> String {
        let guard = self.read_data();
        effective_pin_digest(&guard, self.env.as_ref())
    }

    pub fn update_settings(&self, patch: SettingsPatch) -> AppResult<Settings> {
        if patch.chrome_path.is_some() {
            return Err(AppError::BadRequest(
                "chromePath chỉ có thể cấu hình qua biến môi trường CHROME_PATH.".to_string(),
            ));
        }

        let mut guard = self.write_data();
        let mut next = guard.clone();

        let clear_token = patch.clear_telegram_bot_token == Some(true);
        let clear_pin = patch.clear_bot_access_pin == Some(true);

        if clear_token {
            next.settings.telegram_bot_token = String::new();
        }

        if clear_pin {
            if !next.settings.bot_access_pin.trim().is_empty() {
                let cur = effective_pin_version(&next);
                next.settings.pin_version = cur.saturating_add(1);
            }
            next.settings.bot_access_pin = String::new();
        }

        if !clear_token {
            if let Some(raw_tok) = patch.telegram_bot_token {
                let trimmed = raw_tok.trim();
                if !trimmed.is_empty() {
                    next.settings.telegram_bot_token = trimmed.to_string();
                }
            }
        }

        if !clear_pin {
            if let Some(raw_pin) = patch.bot_access_pin {
                let trimmed = raw_pin.trim();
                if !trimmed.is_empty() {
                    let prev_pin = next.settings.bot_access_pin.trim();
                    if trimmed != prev_pin {
                        let cur = effective_pin_version(&next);
                        next.settings.pin_version = cur.saturating_add(1);
                    }
                    next.settings.bot_access_pin = trimmed.to_string();
                }
            }
        }

        if let Some(raw_chat_id) = patch.telegram_chat_id {
            next.settings.telegram_chat_id = raw_chat_id.trim().to_string();
        }

        if let Some(ref val) = patch.check_interval_min_seconds {
            if let Some(num) = parse_flexible_number(val) {
                next.settings.check_interval_min_seconds = num.round().clamp(3.0, 86400.0) as u32;
            }
        }

        if let Some(ref val) = patch.check_interval_max_seconds {
            if let Some(num) = parse_flexible_number(val) {
                next.settings.check_interval_max_seconds = num.round().clamp(3.0, 86400.0) as u32;
            }
        }

        if let Some(b) = patch.active_hours_enabled {
            next.settings.active_hours_enabled = b;
        }

        if let Some(ref start) = patch.active_start_time {
            let fallback = if next.settings.active_start_time.is_empty() {
                "16:00".to_string()
            } else {
                next.settings.active_start_time.clone()
            };
            next.settings.active_start_time = normalize_time_string(start, &fallback);
        }

        if let Some(ref end) = patch.active_end_time {
            let fallback = if next.settings.active_end_time.is_empty() {
                "22:00".to_string()
            } else {
                next.settings.active_end_time.clone()
            };
            next.settings.active_end_time = normalize_time_string(end, &fallback);
        }

        if let Some(b) = patch.auto_check_enabled {
            next.settings.auto_check_enabled = b;
        }
        if let Some(b) = patch.headless {
            next.settings.headless = b;
        }
        if let Some(b) = patch.send_photo {
            next.settings.send_photo = b;
        }
        if let Some(b) = patch.first_run_notify_latest {
            next.settings.first_run_notify_latest = b;
        }
        if let Some(b) = patch.enable_bot_commands {
            next.settings.enable_bot_commands = b;
        }
        if let Some(b) = patch.allow_public_bot_access {
            next.settings.allow_public_bot_access = b;
        }

        if let Some(ref val) = patch.max_posts_per_check {
            if let Some(num) = parse_flexible_number(val) {
                next.settings.max_posts_per_check = num.round().clamp(1.0, 15.0) as u32;
            }
        }

        if let Some(ref val) = patch.max_post_age_minutes {
            if let Some(num) = parse_flexible_number(val) {
                next.settings.max_post_age_minutes = num.round().clamp(0.0, 43200.0) as u32;
            }
        }

        // Ensure max >= min
        if next.settings.check_interval_max_seconds < next.settings.check_interval_min_seconds {
            next.settings.check_interval_max_seconds = next.settings.check_interval_min_seconds;
        }

        // Ensure chrome_path is never persisted
        next.settings.chrome_path = String::new();

        self.persist(&next)?;
        let effective = effective_settings(&next, self.env.as_ref());
        *guard = next;
        Ok(effective)
    }

    // ===== Pages =====

    pub fn get_pages(&self) -> Vec<PageConfig> {
        self.read_data().pages.clone()
    }

    pub fn get_page(&self, id_or_slug: &str) -> Option<PageConfig> {
        let lower = id_or_slug.to_lowercase();
        self.read_data()
            .pages
            .iter()
            .find(|p| p.id == id_or_slug || p.slug.to_lowercase() == lower)
            .cloned()
    }

    pub fn add_page(&self, req: AddPageRequest) -> AppResult<PageConfig> {
        let normalized = normalize_facebook_page_url(&req.url)?;

        let effective_mode = match req.mode.as_deref() {
            Some("rss") => PageMode::Rss,
            _ => PageMode::Browser,
        };

        let mut trimmed_rss = req.rss_url.as_deref().unwrap_or("").trim().to_string();
        if effective_mode == PageMode::Rss {
            if trimmed_rss.is_empty() {
                return Err(AppError::BadRequest(
                    "Chế độ RSS yêu cầu nhập URL RSS hợp lệ (http/https)".to_string(),
                ));
            }
            trimmed_rss = validate_public_http_url_sync(&trimmed_rss)?;
        } else if !trimmed_rss.is_empty() {
            trimmed_rss = validate_public_http_url_sync(&trimmed_rss)?;
        }

        let mut guard = self.write_data();
        let norm_url_lower = normalized.url.to_lowercase();
        if guard
            .pages
            .iter()
            .any(|p| p.url.to_lowercase() == norm_url_lower)
        {
            return Err(AppError::BadRequest(format!(
                "Trang {} đã tồn tại trong danh sách",
                normalized.url
            )));
        }

        let name = req
            .name
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string)
            .unwrap_or_else(|| normalized.slug.clone());

        let page = PageConfig {
            id: format!("page_{:08x}", rand::random::<u32>()),
            name,
            url: normalized.url,
            slug: normalized.slug,
            mode: effective_mode,
            rss_url: trimmed_rss,
            enabled: req.enabled.unwrap_or(true),
            seen_post_ids: Vec::new(),
            seen_fingerprints: Vec::new(),
            last_post_id: None,
            last_post_url: None,
            last_checked_at: None,
            last_success_at: None,
            last_error: None,
            auth_required: false,
            consecutive_errors: 0,
            created_at: now_iso(),
        };

        let mut next = guard.clone();
        next.pages.push(page.clone());
        self.persist(&next)?;
        *guard = next;
        Ok(page)
    }

    pub fn update_page(&self, id: &str, patch: InternalPagePatch) -> AppResult<PageConfig> {
        let mut guard = self.write_data();
        let idx = guard
            .pages
            .iter()
            .position(|p| p.id == id)
            .ok_or_else(|| AppError::NotFound("Không tìm thấy trang".to_string()))?;

        let existing = &guard.pages[idx];

        let next_normalized_url = match patch.url.as_deref() {
            Some(raw_url) if raw_url != existing.url => {
                Some(normalize_facebook_page_url(raw_url)?)
            }
            _ => None,
        };

        let next_mode = match patch.mode.as_deref() {
            Some("rss") => PageMode::Rss,
            Some(_) => PageMode::Browser,
            None => existing.mode,
        };

        let mut next_rss_url = match patch.rss_url.as_deref() {
            Some(r) => r.trim().to_string(),
            None => existing.rss_url.clone(),
        };

        if next_mode == PageMode::Rss {
            if next_rss_url.is_empty() {
                return Err(AppError::BadRequest(
                    "Chế độ RSS yêu cầu nhập URL RSS hợp lệ (http/https)".to_string(),
                ));
            }
            next_rss_url = validate_public_http_url_sync(&next_rss_url)?;
        } else if patch.rss_url.is_some() && !next_rss_url.is_empty() {
            next_rss_url = validate_public_http_url_sync(&next_rss_url)?;
        }

        let mut next = guard.clone();
        let page = &mut next.pages[idx];

        if let Some(norm) = next_normalized_url {
            page.url = norm.url;
            page.slug = norm.slug;
        }
        if let Some(raw_name) = patch.name {
            let trimmed = raw_name.trim();
            page.name = if trimmed.is_empty() {
                page.slug.clone()
            } else {
                trimmed.to_string()
            };
        }
        if patch.mode.is_some() {
            page.mode = next_mode;
        }
        if patch.rss_url.is_some() || next_mode == PageMode::Rss {
            page.rss_url = next_rss_url;
        }
        if let Some(enabled) = patch.enabled {
            page.enabled = enabled;
        }
        if let Some(mut seen_ids) = patch.seen_post_ids {
            seen_ids.truncate(MAX_SEEN_ITEMS);
            page.seen_post_ids = seen_ids;
        }
        if let Some(mut seen_fps) = patch.seen_fingerprints {
            seen_fps.truncate(MAX_SEEN_ITEMS);
            page.seen_fingerprints = seen_fps;
        }
        if let Some(v) = patch.last_post_id {
            page.last_post_id = v;
        }
        if let Some(v) = patch.last_post_url {
            page.last_post_url = v;
        }
        if let Some(v) = patch.last_checked_at {
            page.last_checked_at = v;
        }
        if let Some(v) = patch.last_success_at {
            page.last_success_at = v;
        }
        if let Some(v) = patch.last_error {
            page.last_error = v;
        }
        if let Some(v) = patch.auth_required {
            page.auth_required = v;
        }
        if let Some(v) = patch.consecutive_errors {
            page.consecutive_errors = v;
        }

        let updated = page.clone();
        self.persist(&next)?;
        *guard = next;
        Ok(updated)
    }

    /// Toggles `enabled` for all pages and performs a single atomic save (FB-H2).
    pub fn bulk_toggle_pages(&self, enabled: bool) -> AppResult<Vec<PageConfig>> {
        let mut guard = self.write_data();
        let mut next = guard.clone();
        for page in &mut next.pages {
            page.enabled = enabled;
        }
        let result = next.pages.clone();
        self.persist(&next)?;
        *guard = next;
        Ok(result)
    }

    pub fn remove_page(&self, id_or_slug: &str) -> AppResult<PageConfig> {
        let lower = id_or_slug.to_lowercase();
        let mut guard = self.write_data();
        let idx = guard
            .pages
            .iter()
            .position(|p| p.id == id_or_slug || p.slug.to_lowercase() == lower)
            .ok_or_else(|| AppError::NotFound("Không tìm thấy trang để xóa".to_string()))?;

        let mut next = guard.clone();
        let removed = next.pages.remove(idx);
        self.persist(&next)?;
        *guard = next;
        Ok(removed)
    }

    // ===== Subscribers =====

    pub fn get_subscribers(&self) -> Vec<Subscriber> {
        self.read_data().subscribers.clone()
    }

    pub fn get_subscriber(&self, chat_id: &str) -> Option<Subscriber> {
        self.read_data()
            .subscribers
            .iter()
            .find(|s| s.chat_id == chat_id)
            .cloned()
    }

    pub fn upsert_subscriber(
        &self,
        input: UpsertSubscriberInput,
    ) -> AppResult<UpsertSubscriberResult> {
        let now = now_iso();
        let mut guard = self.write_data();
        let mut next = guard.clone();

        if let Some(existing) = next
            .subscribers
            .iter_mut()
            .find(|s| s.chat_id == input.chat_id)
        {
            if let Some(title) = input.title.filter(|t| !t.is_empty()) {
                existing.title = title;
            }
            if let Some(username) = input.username {
                existing.username = username;
            }
            if let Some(chat_type) = input.chat_type.filter(|t| !t.is_empty()) {
                existing.chat_type = chat_type;
            }
            if input.authorized == Some(true) {
                existing.authorized = true;
            }
            if let Some(pin_version) = input.pin_version {
                existing.pin_version = pin_version;
            }
            if let Some(pin_digest) = input.pin_digest {
                existing.pin_digest = pin_digest;
            }
            existing.last_active_at = now;
            let subscriber = existing.clone();
            self.persist(&next)?;
            *guard = next;
            return Ok(UpsertSubscriberResult {
                subscriber,
                is_new: false,
            });
        }

        let default_pin_version = effective_pin_version(&next);
        let default_pin_digest = effective_pin_digest(&next, self.env.as_ref());

        let created = Subscriber {
            chat_id: input.chat_id.clone(),
            title: input
                .title
                .filter(|t| !t.is_empty())
                .unwrap_or_else(|| input.chat_id.clone()),
            username: input.username.unwrap_or_default(),
            chat_type: input
                .chat_type
                .filter(|t| !t.is_empty())
                .unwrap_or_else(|| "private".to_string()),
            enabled: input.enabled.unwrap_or(true),
            authorized: input.authorized.unwrap_or(true),
            pin_version: input.pin_version.unwrap_or(default_pin_version),
            pin_digest: input.pin_digest.unwrap_or(default_pin_digest),
            joined_at: now.clone(),
            last_active_at: now,
        };

        next.subscribers.push(created.clone());
        self.persist(&next)?;
        *guard = next;
        Ok(UpsertSubscriberResult {
            subscriber: created,
            is_new: true,
        })
    }

    pub fn update_subscriber(&self, chat_id: &str, patch: SubscriberPatch) -> AppResult<Subscriber> {
        let mut guard = self.write_data();
        let idx = guard
            .subscribers
            .iter()
            .position(|s| s.chat_id == chat_id)
            .ok_or_else(|| AppError::NotFound("Không tìm thấy tài khoản Telegram".to_string()))?;

        let mut next = guard.clone();
        let sub = &mut next.subscribers[idx];
        if let Some(enabled) = patch.enabled {
            sub.enabled = enabled;
        }
        if let Some(authorized) = patch.authorized {
            sub.authorized = authorized;
        }
        if let Some(title) = patch.title {
            sub.title = title;
        }
        if let Some(pin_version) = patch.pin_version {
            sub.pin_version = pin_version;
        }
        if let Some(pin_digest) = patch.pin_digest {
            sub.pin_digest = pin_digest;
        }
        sub.last_active_at = now_iso();

        let updated = sub.clone();
        self.persist(&next)?;
        *guard = next;
        Ok(updated)
    }

    pub fn remove_subscriber(&self, chat_id: &str) -> AppResult<Subscriber> {
        let mut guard = self.write_data();
        let idx = guard
            .subscribers
            .iter()
            .position(|s| s.chat_id == chat_id)
            .ok_or_else(|| {
                AppError::NotFound("Không tìm thấy tài khoản Telegram để xóa".to_string())
            })?;

        let mut next = guard.clone();
        let removed = next.subscribers.remove(idx);
        self.persist(&next)?;
        *guard = next;
        Ok(removed)
    }

    /// Returns all active Telegram chat IDs eligible for broadcast delivery (FB-C2).
    pub fn get_active_recipient_chat_ids(&self) -> Vec<String> {
        let guard = self.read_data();
        let settings = effective_settings(&guard, self.env.as_ref());

        let disabled_set: HashSet<&str> = guard
            .subscribers
            .iter()
            .filter(|s| !s.enabled)
            .map(|s| s.chat_id.as_str())
            .collect();

        let mut ids: Vec<String> = Vec::new();
        let mut seen: HashSet<String> = HashSet::new();

        let main_id = settings.telegram_chat_id.trim();
        if !main_id.is_empty() && !disabled_set.contains(main_id) {
            let owned = main_id.to_string();
            seen.insert(owned.clone());
            ids.push(owned);
        }

        if !settings.allow_public_bot_access {
            return ids;
        }

        let active_pin = settings.bot_access_pin.trim();
        let cur_pin_version = effective_pin_version(&guard);
        let cur_pin_digest = compute_pin_digest(active_pin);

        for sub in &guard.subscribers {
            if !sub.enabled || !sub.authorized {
                continue;
            }
            if sub.chat_id == main_id {
                if seen.insert(sub.chat_id.clone()) {
                    ids.push(sub.chat_id.clone());
                }
                continue;
            }
            if !active_pin.is_empty()
                && (sub.pin_version != cur_pin_version || sub.pin_digest != cur_pin_digest)
            {
                continue;
            }
            if seen.insert(sub.chat_id.clone()) {
                ids.push(sub.chat_id.clone());
            }
        }

        ids
    }

    // ===== Posts & Logs =====

    pub fn add_post_record(&self, record: NewPostRecord) -> AppResult<PostRecord> {
        let post_record = PostRecord {
            id: Uuid::new_v4().to_string(),
            page_id: record.page_id,
            page_name: record.page_name,
            post_id: record.post_id,
            url: record.url,
            text: record.text,
            image_url: record.image_url,
            timestamp_text: record.timestamp_text,
            notified: record.notified,
            notify_error: record.notify_error,
            detected_at: record
                .detected_at
                .filter(|s| !s.is_empty())
                .unwrap_or_else(now_iso),
        };

        let mut guard = self.write_data();
        let mut next = guard.clone();
        next.posts.insert(0, post_record.clone());
        if next.posts.len() > MAX_POST_RECORDS {
            next.posts.truncate(MAX_POST_RECORDS);
        }
        self.persist(&next)?;
        *guard = next;
        Ok(post_record)
    }

    pub fn get_posts(&self, limit: usize) -> Vec<PostRecord> {
        let guard = self.read_data();
        let end = limit.min(guard.posts.len());
        guard.posts[..end].to_vec()
    }

    pub fn add_log(&self, level: LogLevel, message: impl Into<String>) -> AppResult<LogEntry> {
        let entry = LogEntry {
            id: Uuid::new_v4().to_string(),
            level,
            message: message.into(),
            created_at: now_iso(),
        };

        let mut guard = self.write_data();
        let mut next = guard.clone();
        next.logs.insert(0, entry.clone());
        if next.logs.len() > MAX_LOG_ENTRIES {
            next.logs.truncate(MAX_LOG_ENTRIES);
        }
        self.persist(&next)?;
        *guard = next;
        Ok(entry)
    }

    pub fn get_logs(&self, limit: usize) -> Vec<LogEntry> {
        let guard = self.read_data();
        let end = limit.min(guard.logs.len());
        guard.logs[..end].to_vec()
    }

    // ===== Cookies & Browser Session =====

    pub fn has_cookies_file(&self) -> bool {
        self.cookies_path.is_file()
    }

    pub fn has_browser_profile(&self) -> bool {
        match fs::read_dir(&self.profile_dir) {
            Ok(mut entries) => entries.next().is_some(),
            Err(_) => false,
        }
    }

    pub fn get_session_status(&self) -> SessionStatus {
        let raw = match read_file_with_retry(&self.session_status_path) {
            Ok(s) => s,
            Err(_) => {
                return SessionStatus {
                    logged_in: false,
                    updated_at: None,
                };
            }
        };
        let parsed: Value = match serde_json::from_str(&raw) {
            Ok(v) => v,
            Err(_) => {
                return SessionStatus {
                    logged_in: false,
                    updated_at: None,
                };
            }
        };
        let logged_in = parsed
            .get("loggedIn")
            .and_then(Value::as_bool)
            .unwrap_or(false)
            && self.has_browser_profile();
        let updated_at = parsed
            .get("updatedAt")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string);
        SessionStatus {
            logged_in,
            updated_at,
        }
    }

    pub fn save_session_status(&self, logged_in: bool) -> AppResult<()> {
        let status = SessionStatus {
            logged_in,
            updated_at: Some(now_iso()),
        };
        let json = serde_json::to_string_pretty(&status)
            .map_err(|e| AppError::Internal(format!("Lỗi tuần tự hóa session status: {e}")))?;
        atomic_write_file_sync(&self.session_status_path, &json)?;
        Ok(())
    }

    pub fn clear_browser_profile(&self) -> AppResult<()> {
        const MAX_ATTEMPTS: u32 = 3;
        for attempt in 1..=MAX_ATTEMPTS {
            match fs::remove_dir_all(&self.profile_dir) {
                Ok(()) => break,
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => break,
                Err(err) if is_retryable_fs_error(&err) && attempt < MAX_ATTEMPTS => {
                    thread::sleep(Duration::from_millis(50 * u64::from(attempt)));
                }
                Err(err) => return Err(AppError::Io(err)),
            }
        }
        if let Err(err) = fs::remove_file(&self.session_status_path) {
            if err.kind() != std::io::ErrorKind::NotFound {
                return Err(AppError::Io(err));
            }
        }
        Ok(())
    }

    /// Supports 3 cookie input formats:
    /// 1. Cookie-Editor JSON array: `[{"name":"c_user","value":"..."}, ...]`
    /// 2. Object with `cookies` array: `{"cookies": [...]}`
    /// 3. Raw `Cookie:` header string: `"c_user=123; xs=abc; fr=xyz;"`
    pub fn save_cookies_json(&self, raw_input: &str) -> AppResult<usize> {
        let trimmed = raw_input.trim();
        if trimmed.is_empty() {
            return Err(AppError::BadRequest(
                "Nội dung cookies không được để trống".to_string(),
            ));
        }

        let normalized: Vec<StoredCookie> = if trimmed.starts_with('[') || trimmed.starts_with('{') {
            let parsed: Value = serde_json::from_str(trimmed)
                .map_err(|_| AppError::BadRequest("JSON cookies không đúng định dạng".to_string()))?;
            let raw_list = if let Some(arr) = parsed.as_array() {
                arr
            } else if let Some(arr) = parsed.get("cookies").and_then(Value::as_array) {
                arr
            } else {
                return Err(AppError::BadRequest(
                    "JSON cookies phải là mảng [...] hoặc object { \"cookies\": [...] }".to_string(),
                ));
            };

            raw_list.iter().filter_map(parse_cookie_object).collect()
        } else if trimmed.contains('=') {
            let cleaned = strip_cookie_header_prefix(trimmed);
            cleaned
                .split(';')
                .map(str::trim)
                .filter(|part| !part.is_empty())
                .filter_map(|pair| {
                    let eq_idx = pair.find('=')?;
                    if eq_idx == 0 {
                        return None;
                    }
                    let name = pair[..eq_idx].trim();
                    let value = pair[eq_idx + 1..].trim();
                    if name.is_empty() {
                        return None;
                    }
                    Some(StoredCookie {
                        name: name.to_string(),
                        value: value.to_string(),
                        domain: ".facebook.com".to_string(),
                        path: "/".to_string(),
                        http_only: false,
                        secure: true,
                        same_site: "Lax".to_string(),
                        expires: -1,
                    })
                })
                .collect()
        } else {
            return Err(AppError::BadRequest(
                "Không nhận diện được định dạng cookies (hỗ trợ JSON từ Cookie-Editor hoặc chuỗi c_user=...; xs=...)"
                    .to_string(),
            ));
        };

        self.save_cookies_list(&normalized)
    }

    pub fn save_cookies_list(&self, cookies: &[StoredCookie]) -> AppResult<usize> {
        let normalized: Vec<StoredCookie> = cookies
            .iter()
            .filter(|c| !c.name.trim().is_empty())
            .map(|c| StoredCookie {
                name: c.name.clone(),
                value: c.value.clone(),
                domain: if c.domain.is_empty() {
                    ".facebook.com".to_string()
                } else {
                    c.domain.clone()
                },
                path: if c.path.is_empty() {
                    "/".to_string()
                } else {
                    c.path.clone()
                },
                http_only: c.http_only,
                secure: c.secure,
                same_site: normalize_same_site(&c.same_site),
                expires: c.expires,
            })
            .collect();

        if normalized.is_empty() {
            return Err(AppError::BadRequest(
                "Không tìm thấy cookie hợp lệ nào".to_string(),
            ));
        }

        let json = serde_json::to_string_pretty(&normalized)
            .map_err(|e| AppError::Internal(format!("Lỗi tuần tự hóa cookies: {e}")))?;
        atomic_write_file_sync(&self.cookies_path, &json)?;
        Ok(normalized.len())
    }

    pub fn load_cookies(&self) -> Vec<StoredCookie> {
        let raw = match read_file_with_retry(&self.cookies_path) {
            Ok(s) => s,
            Err(_) => return Vec::new(),
        };
        serde_json::from_str::<Vec<StoredCookie>>(&raw).unwrap_or_default()
    }

    /// Requires BOTH non-empty `c_user` AND non-empty `xs` cookies (FB-L2).
    pub fn has_auth_cookies(&self) -> bool {
        let cookies = self.load_cookies();
        let has_c_user = cookies
            .iter()
            .any(|c| c.name == "c_user" && !c.value.trim().is_empty());
        let has_xs = cookies
            .iter()
            .any(|c| c.name == "xs" && !c.value.trim().is_empty());
        has_c_user && has_xs
    }

    pub fn delete_cookies(&self) -> AppResult<()> {
        if let Err(err) = fs::remove_file(&self.cookies_path) {
            if err.kind() != std::io::ErrorKind::NotFound {
                return Err(AppError::Io(err));
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::MockEnv;
    use crate::models::HttpPagePatch;
    use serde_json::json;
    use tempfile::tempdir;

    fn make_store(env: MockEnv) -> (tempfile::TempDir, Store) {
        let dir = tempdir().expect("create tempdir");
        let store = Store::with_env(dir.path(), Arc::new(env)).expect("init store");
        (dir, store)
    }

    #[test]
    fn make_secret_hint_handles_empty_short_long_and_utf8() {
        assert_eq!(make_secret_hint(""), "");
        assert_eq!(make_secret_hint("   "), "");
        assert_eq!(make_secret_hint("12345678"), "****");
        assert_eq!(make_secret_hint("abcd"), "****");
        assert_eq!(
            make_secret_hint("123456789:ABCDEF_SECRET_TOKEN_XYZ"),
            "1234..._XYZ"
        );
        // UTF-8 multi-byte safety (Vietnamese + emoji): must never panic on byte boundary
        assert_eq!(make_secret_hint("TiếngViệt🔥🔐1234"), "Tiến...1234");
    }

    #[test]
    fn compute_pin_digest_matches_exact_sha256_prefix() {
        assert_eq!(compute_pin_digest(""), "");
        assert_eq!(compute_pin_digest("   "), "");

        let expected = {
            let mut h = Sha256::new();
            h.update(b"fb-pin:9999");
            hex::encode(h.finalize())[..16].to_string()
        };
        assert_eq!(compute_pin_digest("9999"), expected);
        assert_eq!(compute_pin_digest("  9999  "), expected);
        assert_eq!(compute_pin_digest("9999").len(), 16);
        assert_ne!(compute_pin_digest("9999"), compute_pin_digest("1111"));
    }

    #[test]
    fn atomic_write_creates_dirs_overwrites_and_leaves_no_tmp_files() {
        let dir = tempdir().expect("tempdir");
        let target = dir.path().join("nested").join("file.json");

        atomic_write_file_sync(&target, r#"{"v":1}"#).expect("first write");
        assert_eq!(fs::read_to_string(&target).expect("read v1"), r#"{"v":1}"#);

        atomic_write_file_sync(&target, r#"{"v":2}"#).expect("overwrite");
        assert_eq!(fs::read_to_string(&target).expect("read v2"), r#"{"v":2}"#);

        let nested_entries: Vec<String> = fs::read_dir(dir.path().join("nested"))
            .expect("readdir")
            .filter_map(|e| e.ok().and_then(|d| d.file_name().into_string().ok()))
            .collect();
        assert_eq!(nested_entries, vec!["file.json".to_string()]);
    }

    #[test]
    fn default_seeding_respects_non_secret_env_and_never_persists_secrets() {
        let env = MockEnv::from_pairs([
            ("CHECK_INTERVAL_MIN_SECONDS", "20"),
            ("CHECK_INTERVAL_MAX_SECONDS", "10"), // < min -> must clamp to 20
            ("ACTIVE_HOURS_ENABLED", "false"),
            ("ACTIVE_START_TIME", "8:05"),
            ("ACTIVE_END_TIME", "23:30"),
            ("HEADLESS", "false"),
            ("ALLOW_PUBLIC_BOT_ACCESS", "false"),
            ("TELEGRAM_BOT_TOKEN", "env-secret-token-123456"),
            ("TELEGRAM_CHAT_ID", "999888"),
            ("BOT_ACCESS_PIN", "4321"),
            ("CHROME_PATH", r"C:\Program Files\Google\Chrome\Application\chrome.exe"),
        ]);

        let (dir, store) = make_store(env);
        assert_eq!(store.save_count(), 1);

        let pages = store.get_pages();
        assert_eq!(pages.len(), 1);
        assert_eq!(pages[0].id, "page_quocanhld");
        assert_eq!(pages[0].url, "https://www.facebook.com/quocanhld");
        assert_eq!(pages[0].slug, "quocanhld");
        assert_eq!(pages[0].mode, PageMode::Browser);
        assert!(pages[0].enabled);

        let logs = store.get_logs(10);
        assert_eq!(logs.len(), 1);
        assert_eq!(logs[0].level, LogLevel::Info);

        let eff = store.get_settings();
        assert_eq!(eff.check_interval_min_seconds, 20);
        assert_eq!(eff.check_interval_max_seconds, 20);
        assert!(!eff.active_hours_enabled);
        assert_eq!(eff.active_start_time, "08:05");
        assert_eq!(eff.active_end_time, "23:30");
        assert!(!eff.headless);
        assert!(!eff.allow_public_bot_access);
        assert_eq!(eff.telegram_bot_token, "env-secret-token-123456");
        assert_eq!(eff.telegram_chat_id, "999888");
        assert_eq!(eff.bot_access_pin, "4321");
        assert_eq!(
            eff.chrome_path,
            r"C:\Program Files\Google\Chrome\Application\chrome.exe"
        );

        let disk_raw = fs::read_to_string(dir.path().join("store.json")).expect("read store.json");
        assert!(!disk_raw.contains("env-secret-token-123456"));
        assert!(!disk_raw.contains("999888"));
        assert!(!disk_raw.contains("4321"));
        assert!(!disk_raw.contains("chrome.exe"));
    }

    #[test]
    fn corrupt_store_json_and_non_object_root_create_bak_and_recover() {
        // Case 1: Syntax error
        let dir1 = tempdir().expect("tempdir1");
        fs::write(dir1.path().join("store.json"), "{not valid json!!!").expect("write corrupt");
        let store1 = Store::with_env(dir1.path(), Arc::new(MockEnv::new())).expect("recover syntax");
        assert_eq!(store1.get_pages().len(), 1);

        let entries1: Vec<String> = fs::read_dir(dir1.path())
            .expect("readdir")
            .filter_map(|e| e.ok().and_then(|d| d.file_name().into_string().ok()))
            .collect();
        assert!(
            entries1
                .iter()
                .any(|f| f.starts_with("store.json.corrupt.") && f.ends_with(".bak")),
            "expected corrupt .bak file, got {entries1:?}"
        );
        assert!(
            !entries1.iter().any(|f| f.ends_with(".tmp")),
            "must not leave stray .tmp files"
        );

        // Case 2: Non-object root (JSON array)
        let dir2 = tempdir().expect("tempdir2");
        fs::write(dir2.path().join("store.json"), "[1, 2, 3]").expect("write array root");
        let store2 = Store::with_env(dir2.path(), Arc::new(MockEnv::new())).expect("recover array");
        assert_eq!(store2.get_pages().len(), 1);
        let entries2: Vec<String> = fs::read_dir(dir2.path())
            .expect("readdir")
            .filter_map(|e| e.ok().and_then(|d| d.file_name().into_string().ok()))
            .collect();
        assert!(entries2
            .iter()
            .any(|f| f.starts_with("store.json.corrupt.") && f.ends_with(".bak")));
    }

    #[test]
    fn non_syntax_io_error_never_wipes_store_path() {
        // Cross-platform: a directory at store.json fails fs::read_to_string with an IO error,
        // NOT NotFound and NOT a JSON syntax error -> must propagate Err(AppError::Io) untouched.
        let dir = tempdir().expect("tempdir");
        let store_path = dir.path().join("store.json");
        fs::create_dir(&store_path).expect("create dir at store.json");
        let sentinel = store_path.join("keep.txt");
        fs::write(&sentinel, "do-not-delete").expect("write sentinel");

        let err = Store::with_env(dir.path(), Arc::new(MockEnv::new()))
            .expect_err("non-syntax IO error must propagate");
        assert!(matches!(err, AppError::Io(_)));
        assert!(sentinel.is_file(), "must never wipe store.json on IO error");
    }

    #[cfg(windows)]
    #[test]
    fn windows_exclusive_lock_transient_io_error_never_wipes_store_json() {
        use std::os::windows::fs::OpenOptionsExt;

        let (dir, store) = make_store(MockEnv::new());
        store
            .add_page(AddPageRequest {
                url: "https://www.facebook.com/vtv24".to_string(),
                name: Some("VTV24".to_string()),
                ..Default::default()
            })
            .expect("add page");
        let snapshot_before = fs::read_to_string(store.store_path()).expect("snapshot before");

        let lock_file = OpenOptions::new()
            .read(true)
            .write(true)
            .share_mode(0)
            .open(store.store_path())
            .expect("lock store.json exclusively");

        let err = Store::with_env(dir.path(), Arc::new(MockEnv::new()))
            .expect_err("locked store.json must return Err(Io)");
        assert!(matches!(err, AppError::Io(_)));

        drop(lock_file);

        let snapshot_after = fs::read_to_string(store.store_path()).expect("snapshot after");
        assert_eq!(
            snapshot_after, snapshot_before,
            "store.json must remain byte-for-byte identical after transient lock error"
        );
    }

    #[test]
    fn env_precedence_overrides_store_json_and_scrubs_on_save() {
        let dir = tempdir().expect("tempdir");
        fs::write(
            dir.path().join("store.json"),
            serde_json::to_string(&json!({
                "settings": {
                    "telegramBotToken": "old-store-token",
                    "telegramChatId": "1111",
                    "botAccessPin": "oldpin",
                    "chromePath": r"C:\evil\cmd.exe"
                },
                "pages": [],
                "subscribers": [],
                "posts": [],
                "logs": []
            }))
            .expect("serialize seed"),
        )
        .expect("write seed");

        let env = MockEnv::from_pairs([
            ("TELEGRAM_BOT_TOKEN", "env-runtime-token-999"),
            ("TELEGRAM_CHAT_ID", "9999"),
            ("BOT_ACCESS_PIN", "7777"),
            ("CHROME_PATH", r"C:\Program Files\Google\Chrome\Application\chrome.exe"),
        ]);

        let store = Store::with_env(dir.path(), Arc::new(env)).expect("load store");
        let eff = store.get_settings();
        assert_eq!(eff.telegram_bot_token, "env-runtime-token-999");
        assert_eq!(eff.telegram_chat_id, "9999");
        assert_eq!(eff.bot_access_pin, "7777");
        assert_eq!(
            eff.chrome_path,
            r"C:\Program Files\Google\Chrome\Application\chrome.exe"
        );

        // Save store and verify env secrets & chromePath are NEVER persisted
        store
            .update_settings(SettingsPatch {
                auto_check_enabled: Some(false),
                ..Default::default()
            })
            .expect("update settings");

        let raw_disk = fs::read_to_string(store.store_path()).expect("read disk");
        assert!(!raw_disk.contains("env-runtime-token-999"));
        assert!(!raw_disk.contains("7777"));
        assert!(!raw_disk.contains("cmd.exe"));
        assert!(!raw_disk.contains("chrome.exe"));
    }

    #[test]
    fn masked_settings_and_update_settings_security_invariants() {
        let (_dir, store) = make_store(MockEnv::new());

        // Set secrets
        store
            .update_settings(SettingsPatch {
                telegram_bot_token: Some("123456789:ABCDEF_SECRET_TOKEN_XYZ".to_string()),
                telegram_chat_id: Some(" 555666777 ".to_string()),
                bot_access_pin: Some("8492".to_string()),
                ..Default::default()
            })
            .expect("set secrets");

        assert_eq!(store.get_pin_version(), 2);
        assert_eq!(store.get_pin_digest(), compute_pin_digest("8492"));

        let masked = store.get_masked_settings();
        assert_eq!(masked.telegram_bot_token, "");
        assert!(masked.has_telegram_bot_token);
        assert_eq!(masked.telegram_bot_token_hint, "1234..._XYZ");
        assert_eq!(masked.bot_access_pin, "");
        assert!(masked.has_bot_access_pin);
        assert_eq!(masked.chrome_path, "");
        assert_eq!(masked.telegram_chat_id, "555666777");

        let masked_json = serde_json::to_string(&masked).expect("serialize masked");
        assert!(!masked_json.contains("ABCDEF_SECRET_TOKEN"));
        assert!(!masked_json.contains("8492"));
        assert!(!masked_json.contains("pinVersion"));

        // Empty secrets preserve existing values & do NOT bump pin_version
        store
            .update_settings(SettingsPatch {
                telegram_bot_token: Some("   ".to_string()),
                bot_access_pin: Some("".to_string()),
                ..Default::default()
            })
            .expect("preserve secrets");
        assert_eq!(
            store.get_settings().telegram_bot_token,
            "123456789:ABCDEF_SECRET_TOKEN_XYZ"
        );
        assert_eq!(store.get_settings().bot_access_pin, "8492");
        assert_eq!(store.get_pin_version(), 2);

        // Same PIN does not bump pin_version
        store
            .update_settings(SettingsPatch {
                bot_access_pin: Some("8492".to_string()),
                ..Default::default()
            })
            .expect("same pin");
        assert_eq!(store.get_pin_version(), 2);

        // Different PIN bumps pin_version
        store
            .update_settings(SettingsPatch {
                bot_access_pin: Some("1111".to_string()),
                ..Default::default()
            })
            .expect("new pin");
        assert_eq!(store.get_pin_version(), 3);

        // Explicit clear clears secret and bumps pin_version
        store
            .update_settings(SettingsPatch {
                clear_telegram_bot_token: Some(true),
                telegram_bot_token: Some("ignored-when-clear".to_string()),
                clear_bot_access_pin: Some(true),
                bot_access_pin: Some("ignored-when-clear".to_string()),
                ..Default::default()
            })
            .expect("clear secrets");
        assert_eq!(store.get_settings().telegram_bot_token, "");
        assert_eq!(store.get_settings().bot_access_pin, "");
        assert_eq!(store.get_pin_version(), 4);

        // chromePath present (even null or empty) MUST reject with BadRequest (400)
        for bad_json in [
            r#"{"chromePath":"C:\\Windows\\System32\\calc.exe"}"#,
            r#"{"chromePath":null}"#,
            r#"{"chromePath":""}"#,
        ] {
            let patch: SettingsPatch = serde_json::from_str(bad_json).expect("parse patch");
            let err = store
                .update_settings(patch)
                .expect_err("chromePath mutation must be rejected");
            assert!(matches!(err, AppError::BadRequest(_)));
            assert!(err.to_string().contains("CHROME_PATH"));
        }
    }

    #[test]
    fn max_post_age_minutes_and_interval_coercion_match_legacy() {
        let (_dir, store) = make_store(MockEnv::new());

        store
            .update_settings(SettingsPatch {
                max_post_age_minutes: Some(json!(45)),
                check_interval_min_seconds: Some(json!(2)),
                check_interval_max_seconds: Some(json!(1)),
                max_posts_per_check: Some(json!(99)),
                ..Default::default()
            })
            .expect("set baseline");

        let s = store.get_settings();
        assert_eq!(s.max_post_age_minutes, 45);
        assert_eq!(s.check_interval_min_seconds, 3);
        assert_eq!(s.check_interval_max_seconds, 3);
        assert_eq!(s.max_posts_per_check, 15);

        // Blank, whitespace, null, non-numeric MUST preserve 45 (FB-M6)
        for val in [
            Some(json!("")),
            Some(json!("   ")),
            Some(Value::Null),
            Some(json!("not-a-number")),
            None,
        ] {
            store
                .update_settings(SettingsPatch {
                    max_post_age_minutes: val,
                    ..Default::default()
                })
                .expect("preserve max_post_age_minutes");
            assert_eq!(store.get_settings().max_post_age_minutes, 45);
        }

        // Explicit "0" and 0 MUST set 0
        store
            .update_settings(SettingsPatch {
                max_post_age_minutes: Some(json!("0")),
                ..Default::default()
            })
            .expect("set string 0");
        assert_eq!(store.get_settings().max_post_age_minutes, 0);

        store
            .update_settings(SettingsPatch {
                max_post_age_minutes: Some(json!(30)),
                ..Default::default()
            })
            .expect("set 30");
        store
            .update_settings(SettingsPatch {
                max_post_age_minutes: Some(json!(0)),
                ..Default::default()
            })
            .expect("set numeric 0");
        assert_eq!(store.get_settings().max_post_age_minutes, 0);
    }

    #[test]
    fn pages_crud_rss_ssrf_validation_caps_and_single_bulk_save() {
        let (_dir, store) = make_store(MockEnv::new());

        // Add valid page
        let added = store
            .add_page(AddPageRequest {
                url: "https://www.facebook.com/vtv24".to_string(),
                name: Some("VTV24".to_string()),
                enabled: Some(true),
                ..Default::default()
            })
            .expect("add vtv24");
        assert_eq!(added.slug, "vtv24");

        // Duplicate rejected
        assert!(matches!(
            store.add_page(AddPageRequest {
                url: "https://m.facebook.com/vtv24/".to_string(),
                ..Default::default()
            }),
            Err(AppError::BadRequest(_))
        ));

        // SSRF / invalid RSS URL rejected in add_page & update_page (FB-H4)
        assert!(matches!(
            store.add_page(AddPageRequest {
                url: "https://www.facebook.com/ssrfpage".to_string(),
                mode: Some("rss".to_string()),
                rss_url: Some("http://127.0.0.1:3456/feed".to_string()),
                ..Default::default()
            }),
            Err(AppError::BadRequest(_))
        ));
        assert!(matches!(
            store.update_page(
                "page_quocanhld",
                InternalPagePatch {
                    mode: Some("rss".to_string()),
                    rss_url: Some("http://127.0.0.1:3456/feed".to_string()),
                    ..Default::default()
                }
            ),
            Err(AppError::BadRequest(_))
        ));
        assert!(matches!(
            store.update_page(
                "page_quocanhld",
                InternalPagePatch {
                    rss_url: Some("javascript:alert(1)".to_string()),
                    ..Default::default()
                }
            ),
            Err(AppError::BadRequest(_))
        ));

        let ok_rss = store
            .update_page(
                "page_quocanhld",
                InternalPagePatch {
                    mode: Some("rss".to_string()),
                    rss_url: Some("https://rss.example.com/feed.xml".to_string()),
                    ..Default::default()
                },
            )
            .expect("valid public rss url");
        assert_eq!(ok_rss.mode, PageMode::Rss);
        assert_eq!(ok_rss.rss_url, "https://rss.example.com/feed.xml");

        // seen_post_ids & seen_fingerprints capped at 300
        let many_ids: Vec<String> = (0..350).map(|i| format!("fb_{i}")).collect();
        let many_fps: Vec<String> = (0..350).map(|i| format!("fp_{i}")).collect();
        let capped = store
            .update_page(
                &added.id,
                InternalPagePatch {
                    seen_post_ids: Some(many_ids),
                    seen_fingerprints: Some(many_fps),
                    last_post_id: Some(Some("fb_0".to_string())),
                    consecutive_errors: Some(2),
                    ..Default::default()
                },
            )
            .expect("update internal fields");
        assert_eq!(capped.seen_post_ids.len(), 300);
        assert_eq!(capped.seen_fingerprints.len(), 300);

        // HttpPagePatch ignores internal fields (FB-M6)
        let http_patch: HttpPagePatch = serde_json::from_value(json!({
            "name": "Safe Name",
            "seenPostIds": [],
            "lastPostId": "forged",
            "consecutiveErrors": 999
        }))
        .expect("parse http patch");
        let after_http = store
            .update_page(&added.id, http_patch.into())
            .expect("apply http patch");
        assert_eq!(after_http.name, "Safe Name");
        assert_eq!(after_http.seen_post_ids.len(), 300);
        assert_eq!(after_http.last_post_id.as_deref(), Some("fb_0"));
        assert_eq!(after_http.consecutive_errors, 2);

        // bulk_toggle_pages performs EXACTLY ONE atomic save (FB-H2)
        let saves_before = store.save_count();
        let toggled = store.bulk_toggle_pages(false).expect("bulk toggle");
        assert_eq!(store.save_count() - saves_before, 1);
        assert!(toggled.iter().all(|p| !p.enabled));

        // Remove page by slug (case-insensitive)
        let removed = store.remove_page("VTV24").expect("remove by slug");
        assert_eq!(removed.id, added.id);
        assert!(matches!(
            store.remove_page("nonexistent"),
            Err(AppError::NotFound(_))
        ));
    }

    #[test]
    fn subscribers_and_active_recipient_pin_rotation_and_fail_closed() {
        let (_dir, store) = make_store(MockEnv::new());
        store
            .update_settings(SettingsPatch {
                telegram_chat_id: Some("1000".to_string()),
                allow_public_bot_access: Some(true),
                bot_access_pin: Some("1111".to_string()),
                ..Default::default()
            })
            .expect("configure bot");

        // Unlock subscriber 2000 with current pin_version + pin_digest
        let res = store
            .upsert_subscriber(UpsertSubscriberInput {
                chat_id: "2000".to_string(),
                title: Some("User 2000".to_string()),
                enabled: Some(true),
                authorized: Some(true),
                pin_version: Some(store.get_pin_version()),
                pin_digest: Some(store.get_pin_digest()),
                ..Default::default()
            })
            .expect("upsert 2000");
        assert!(res.is_new);
        assert_eq!(store.get_active_recipient_chat_ids(), vec!["1000", "2000"]);

        // Disable public access -> immediately revokes 2000 (FB-C2)
        store
            .update_settings(SettingsPatch {
                allow_public_bot_access: Some(false),
                ..Default::default()
            })
            .expect("disable public");
        assert_eq!(store.get_active_recipient_chat_ids(), vec!["1000"]);

        // Re-enable public access and rotate PIN -> 2000 invalidated until re-unlock
        store
            .update_settings(SettingsPatch {
                allow_public_bot_access: Some(true),
                bot_access_pin: Some("2222".to_string()),
                ..Default::default()
            })
            .expect("rotate pin");
        assert_eq!(store.get_active_recipient_chat_ids(), vec!["1000"]);

        // Re-unlock 2000 with new PIN version + digest
        let res2 = store
            .upsert_subscriber(UpsertSubscriberInput {
                chat_id: "2000".to_string(),
                pin_version: Some(store.get_pin_version()),
                pin_digest: Some(store.get_pin_digest()),
                ..Default::default()
            })
            .expect("re-unlock 2000");
        assert!(!res2.is_new);
        assert_eq!(store.get_active_recipient_chat_ids(), vec!["1000", "2000"]);

        // Disabling subscriber 2000 removes from recipients
        store
            .update_subscriber(
                "2000",
                SubscriberPatch {
                    enabled: Some(false),
                    ..Default::default()
                },
            )
            .expect("disable 2000");
        assert_eq!(store.get_active_recipient_chat_ids(), vec!["1000"]);

        // Upsert on disabled subscriber preserves enabled=false
        store
            .upsert_subscriber(UpsertSubscriberInput {
                chat_id: "2000".to_string(),
                title: Some("Renamed".to_string()),
                enabled: Some(true),
                ..Default::default()
            })
            .expect("upsert existing");
        let sub = store.get_subscriber("2000").expect("exists");
        assert!(!sub.enabled);
        assert_eq!(sub.title, "Renamed");

        // Removing subscriber
        store.remove_subscriber("2000").expect("remove 2000");
        assert!(store.get_subscriber("2000").is_none());
        assert!(matches!(
            store.remove_subscriber("2000"),
            Err(AppError::NotFound(_))
        ));
    }

    #[test]
    fn posts_and_logs_enforce_caps_newest_first() {
        let (_dir, store) = make_store(MockEnv::new());

        for i in 0..115 {
            store
                .add_post_record(NewPostRecord {
                    page_id: "page_quocanhld".to_string(),
                    page_name: "Test".to_string(),
                    post_id: format!("p_{i}"),
                    url: format!("https://www.facebook.com/quocanhld/posts/{i}"),
                    text: format!("Body {i}"),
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
        assert_eq!(posts[0].post_id, "p_114");
        assert_eq!(store.get_posts(5).len(), 5);

        for i in 0..130 {
            store
                .add_log(LogLevel::Info, format!("Log {i}"))
                .expect("add log");
        }
        let logs = store.get_logs(200);
        assert_eq!(logs.len(), 120);
        assert_eq!(logs[0].message, "Log 129");
        assert_eq!(store.get_logs(10).len(), 10);
    }

    #[test]
    fn cookies_formats_normalization_and_auth_cookie_pair_check() {
        let (_dir, store) = make_store(MockEnv::new());
        assert!(!store.has_cookies_file());
        assert!(!store.has_auth_cookies());

        // Raw Cookie header string (with Cookie: prefix)
        let n1 = store
            .save_cookies_json("Cookie: c_user=1000123456; xs=abc%3Adef; fr=xyz;")
            .expect("raw header");
        assert_eq!(n1, 3);
        assert!(store.has_cookies_file());
        assert!(store.has_auth_cookies());

        // c_user alone without xs -> false (FB-L2)
        let n2 = store
            .save_cookies_json(
                r#"[{"name":"c_user","value":"999","sameSite":"no_restriction","expirationDate":1799999999.9}]"#,
            )
            .expect("array json");
        assert_eq!(n2, 1);
        assert!(!store.has_auth_cookies());
        let loaded = store.load_cookies();
        assert_eq!(loaded[0].same_site, "None");
        assert_eq!(loaded[0].expires, 1_799_999_999);

        // xs alone without c_user -> false (FB-L2)
        store
            .save_cookies_json(r#"{"cookies":[{"name":"xs","value":"tok123"}]}"#)
            .expect("object wrapper json");
        assert!(!store.has_auth_cookies());

        // Both c_user AND xs -> true
        store
            .save_cookies_json(
                r#"[{"name":"c_user","value":"123456"},{"name":"xs","value":"abc123"}]"#,
            )
            .expect("both cookies");
        assert!(store.has_auth_cookies());

        // Invalid inputs rejected with BadRequest
        assert!(matches!(
            store.save_cookies_json("   "),
            Err(AppError::BadRequest(_))
        ));
        assert!(matches!(
            store.save_cookies_json("{invalid"),
            Err(AppError::BadRequest(_))
        ));
        assert!(matches!(
            store.save_cookies_json("not-cookies-at-all"),
            Err(AppError::BadRequest(_))
        ));

        store.delete_cookies().expect("delete cookies");
        assert!(!store.has_cookies_file());
        assert!(!store.has_auth_cookies());
    }

    #[test]
    fn browser_profile_and_session_status_lifecycle() {
        let (_dir, store) = make_store(MockEnv::new());
        assert!(!store.has_browser_profile());
        assert!(!store.get_session_status().logged_in);

        // Saving logged_in=true without a non-empty profile dir still reports logged_in=false
        store.save_session_status(true).expect("save status");
        assert!(!store.get_session_status().logged_in);
        assert!(store.get_session_status().updated_at.is_some());

        // Once profile dir has content, logged_in becomes true
        fs::create_dir_all(store.profile_dir()).expect("mkdir profile");
        fs::write(store.profile_dir().join("Default"), "session").expect("write profile file");
        assert!(store.has_browser_profile());
        assert!(store.get_session_status().logged_in);

        // Clearing removes both profile dir and session status file
        store.clear_browser_profile().expect("clear profile");
        assert!(!store.has_browser_profile());
        assert!(!store.get_session_status().logged_in);
        assert!(store.get_session_status().updated_at.is_none());
    }

    #[test]
    fn env_pin_change_invalidates_prior_unlocked_subscribers_on_reload() {
        let dir = tempdir().expect("tempdir");

        // Run 1: unlock subscriber 2000 while BOT_ACCESS_PIN=1111 in env
        let env1 = MockEnv::from_pairs([
            ("TELEGRAM_CHAT_ID", "1000"),
            ("BOT_ACCESS_PIN", "1111"),
            ("ALLOW_PUBLIC_BOT_ACCESS", "true"),
        ]);
        let store1 = Store::with_env(dir.path(), Arc::new(env1)).expect("init store1");
        store1
            .upsert_subscriber(UpsertSubscriberInput {
                chat_id: "2000".to_string(),
                title: Some("Phone".to_string()),
                enabled: Some(true),
                authorized: Some(true),
                pin_version: Some(store1.get_pin_version()),
                pin_digest: Some(store1.get_pin_digest()),
                ..Default::default()
            })
            .expect("unlock with env pin 1111");
        assert_eq!(store1.get_active_recipient_chat_ids(), vec!["1000", "2000"]);

        // Run 2: reload with rotated BOT_ACCESS_PIN=2222 in env (even without incrementing pinVersion)
        let env2 = MockEnv::from_pairs([
            ("TELEGRAM_CHAT_ID", "1000"),
            ("BOT_ACCESS_PIN", "2222"),
            ("ALLOW_PUBLIC_BOT_ACCESS", "true"),
        ]);
        let store2 = Store::with_env(dir.path(), Arc::new(env2)).expect("reload store2");
        assert_eq!(
            store2.get_active_recipient_chat_ids(),
            vec!["1000"],
            "rotated env BOT_ACCESS_PIN must invalidate old subscriber digest"
        );
    }
}
