use std::any::Any;
use std::collections::HashSet;
use std::fmt;
use std::future::Future;
use std::panic::AssertUnwindSafe;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use async_trait::async_trait;
use chrono::{DateTime, Local, LocalResult, SecondsFormat, TimeZone, Utc};
use futures_util::FutureExt;
use tokio::sync::{watch, Mutex as AsyncMutex};

use crate::error::{AppError, AppResult};
use crate::models::{
    CheckAllSummary, InternalPagePatch, LogLevel, MonitorStatus, NewPostRecord, PageCheckResult,
    PageConfig, PageMode, ScrapeResult, ScrapedPost, Settings,
};
use crate::services::facebook_scraper::FacebookScraper;
use crate::services::rss_fetcher::fetch_rss_posts;
use crate::services::store::Store;
use crate::services::telegram::{MonitorControl, NotifyDeliverySummary, TelegramService};
use crate::utils::post_age::{
    build_post_fingerprint, parse_facebook_timestamp_age_minutes, TimestampInput,
};
use crate::utils::schedule::{is_within_active_hours, pick_random_interval_ms};

const MAX_SEEN_ITEMS: usize = 300;
const IDLE_WAIT_MS: u64 = 20_000;
const DEFAULT_MAX_POSTS_PER_CHECK: usize = 5;

/// Default wall-clock provider returning current Unix epoch milliseconds.
pub fn default_now_ms() -> i64 {
    Utc::now().timestamp_millis()
}

fn local_datetime_from_ms(ms: i64) -> DateTime<Local> {
    match Local.timestamp_millis_opt(ms) {
        LocalResult::Single(dt) => dt,
        LocalResult::Ambiguous(earliest, _) => earliest,
        LocalResult::None => Local::now(),
    }
}

fn iso_from_ms(ms: i64) -> String {
    match Utc.timestamp_millis_opt(ms) {
        LocalResult::Single(dt) => dt.to_rfc3339_opts(SecondsFormat::Millis, true),
        _ => Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true),
    }
}

fn round_delay_seconds(delay_ms: u64) -> f64 {
    ((delay_ms as f64 / 1000.0) * 10.0).round() / 10.0
}

fn panic_payload_to_string(payload: Box<dyn Any + Send>) -> String {
    if let Some(s) = payload.downcast_ref::<&str>() {
        (*s).to_string()
    } else if let Some(s) = payload.downcast_ref::<String>() {
        s.clone()
    } else {
        "Lỗi không xác định (panic)".to_string()
    }
}

/// Merges `new_items` ahead of `existing_items`, preserving first-seen insertion order
/// and capping the resulting ring buffer at `cap` items.
fn merge_unique_capped<I1, I2>(new_items: I1, existing_items: I2, cap: usize) -> Vec<String>
where
    I1: IntoIterator<Item = String>,
    I2: IntoIterator<Item = String>,
{
    let mut out = Vec::with_capacity(cap.min(64));
    let mut seen = HashSet::new();
    for item in new_items.into_iter().chain(existing_items) {
        if out.len() >= cap {
            break;
        }
        if !item.is_empty() && seen.insert(item.clone()) {
            out.push(item);
        }
    }
    out
}

/// Injectable browser-scraping backend port for `MonitorService`.
#[async_trait]
pub trait PageScraperPort: Send + Sync {
    async fn scrape_page(&self, page: &PageConfig, store: &Store) -> AppResult<ScrapeResult>;
    async fn close_browser(&self);
}

/// Injectable RSS/Atom feed fetching port for `MonitorService`.
#[async_trait]
pub trait RssFetcherPort: Send + Sync {
    async fn fetch_rss(&self, rss_url: &str, max_posts: usize) -> AppResult<ScrapeResult>;
}

/// Injectable notification delivery port for `MonitorService`.
#[async_trait]
pub trait PostNotifierPort: Send + Sync {
    async fn notify_post(
        &self,
        page: &PageConfig,
        post: &ScrapedPost,
    ) -> AppResult<NotifyDeliverySummary>;
}

/// Default production `PageScraperPort` adapter backed by `FacebookScraper`.
pub struct DefaultPageScraper {
    scraper: Arc<FacebookScraper>,
}

impl DefaultPageScraper {
    pub fn new(scraper: Arc<FacebookScraper>) -> Self {
        Self { scraper }
    }
}

impl fmt::Debug for DefaultPageScraper {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DefaultPageScraper").finish()
    }
}

#[async_trait]
impl PageScraperPort for DefaultPageScraper {
    async fn scrape_page(&self, page: &PageConfig, store: &Store) -> AppResult<ScrapeResult> {
        self.scraper.scrape_page(page, store).await
    }

    async fn close_browser(&self) {
        self.scraper.close_shared_browser().await;
    }
}

/// Default production `RssFetcherPort` adapter backed by `rss_fetcher::fetch_rss_posts`.
#[derive(Debug, Default, Clone, Copy)]
pub struct DefaultRssFetcher;

#[async_trait]
impl RssFetcherPort for DefaultRssFetcher {
    async fn fetch_rss(&self, rss_url: &str, max_posts: usize) -> AppResult<ScrapeResult> {
        fetch_rss_posts(rss_url, max_posts, None).await
    }
}

/// Default production `PostNotifierPort` adapter backed by `TelegramService`.
pub struct TelegramPostNotifier {
    telegram: Arc<TelegramService>,
}

impl TelegramPostNotifier {
    pub fn new(telegram: Arc<TelegramService>) -> Self {
        Self { telegram }
    }
}

impl fmt::Debug for TelegramPostNotifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TelegramPostNotifier").finish()
    }
}

#[async_trait]
impl PostNotifierPort for TelegramPostNotifier {
    async fn notify_post(
        &self,
        page: &PageConfig,
        post: &ScrapedPost,
    ) -> AppResult<NotifyDeliverySummary> {
        self.telegram.send_post_notification(page, post, None).await
    }
}

/// Dependency bundle for `MonitorService` supporting both production adapters and deterministic mocks.
pub struct MonitorDeps {
    pub scraper: Arc<dyn PageScraperPort>,
    pub rss_fetcher: Arc<dyn RssFetcherPort>,
    pub notifier: Arc<dyn PostNotifierPort>,
    pub is_login_window_open: Arc<dyn Fn() -> bool + Send + Sync>,
    pub now_ms_fn: Arc<dyn Fn() -> i64 + Send + Sync>,
}

impl MonitorDeps {
    /// Builds production `MonitorDeps` wired to `FacebookScraper`, `rss_fetcher`, and `TelegramService`.
    pub fn production(
        scraper: Arc<FacebookScraper>,
        telegram: Arc<TelegramService>,
        is_login_window_open: Arc<dyn Fn() -> bool + Send + Sync>,
    ) -> Self {
        Self {
            scraper: Arc::new(DefaultPageScraper::new(scraper)),
            rss_fetcher: Arc::new(DefaultRssFetcher),
            notifier: Arc::new(TelegramPostNotifier::new(telegram)),
            is_login_window_open,
            now_ms_fn: Arc::new(default_now_ms),
        }
    }
}

impl fmt::Debug for MonitorDeps {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MonitorDeps").finish()
    }
}

#[derive(Debug, Default)]
struct SchedulerState {
    active: bool,
    next_run_at: Option<String>,
    last_delay_seconds: Option<f64>,
    last_in_window_state: Option<bool>,
}

struct CheckingGuard<'a> {
    flag: &'a AtomicBool,
}

impl<'a> CheckingGuard<'a> {
    fn new(flag: &'a AtomicBool) -> Self {
        flag.store(true, Ordering::SeqCst);
        Self { flag }
    }
}

impl Drop for CheckingGuard<'_> {
    fn drop(&mut self) {
        self.flag.store(false, Ordering::SeqCst);
    }
}

struct EnrichedPost {
    post: ScrapedPost,
    fingerprint: Option<String>,
    age_minutes: Option<f64>,
}

enum TickOutcome {
    Stop,
    Continue { in_window: bool },
}

async fn sleep_or_cancel(
    delay_ms: u64,
    generation: u64,
    rx: &mut watch::Receiver<u64>,
) -> bool {
    if *rx.borrow_and_update() != generation {
        return false;
    }
    let sleep = tokio::time::sleep(Duration::from_millis(delay_ms));
    tokio::pin!(sleep);
    loop {
        tokio::select! {
            _ = &mut sleep => {
                return *rx.borrow() == generation;
            }
            changed = rx.changed() => {
                if changed.is_err() || *rx.borrow() != generation {
                    return false;
                }
            }
        }
    }
}

/// Core monitoring, scheduling, and deduplication service.
///
/// Guarantees:
/// - **FB-H3**: Single-flight FIFO queue (`queue_lock`) serializing scrapes and browser closes,
///   plus generation-counted resilient active-hours scheduler that always reschedules on errors.
/// - **FB-M3**: Marks `seen_post_ids` and `seen_fingerprints` ONLY after Telegram delivery succeeds
///   (or for baseline/skipped-old posts), ensuring failed posts retry in chronological order.
pub struct MonitorService {
    store: Arc<Store>,
    deps: MonitorDeps,
    queue_lock: AsyncMutex<()>,
    is_checking: AtomicBool,
    scheduler_gen: AtomicU64,
    scheduler_gen_tx: watch::Sender<u64>,
    scheduler_state: Mutex<SchedulerState>,
}

impl fmt::Debug for MonitorService {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MonitorService")
            .field("is_checking", &self.is_checking())
            .field("scheduler_gen", &self.current_scheduler_gen())
            .finish()
    }
}

impl MonitorService {
    pub fn new(store: Arc<Store>, deps: MonitorDeps) -> Arc<Self> {
        let (scheduler_gen_tx, _rx) = watch::channel(0u64);
        Arc::new(Self {
            store,
            deps,
            queue_lock: AsyncMutex::new(()),
            is_checking: AtomicBool::new(false),
            scheduler_gen: AtomicU64::new(0),
            scheduler_gen_tx,
            scheduler_state: Mutex::new(SchedulerState::default()),
        })
    }

    fn lock_scheduler_state(&self) -> MutexGuard<'_, SchedulerState> {
        self.scheduler_state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Serializes all scrape runs and browser close operations through a single FIFO async mutex
    /// with an RAII `is_checking` drop guard (FB-H3).
    async fn enqueue<F, Fut, T>(&self, task: F) -> T
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = T>,
    {
        let _queue_guard = self.queue_lock.lock().await;
        let _checking_guard = CheckingGuard::new(&self.is_checking);
        task().await
    }

    fn is_now_within_active_hours(&self, settings: &Settings) -> bool {
        if !settings.active_hours_enabled {
            return true;
        }
        let now_local = local_datetime_from_ms((self.deps.now_ms_fn)());
        is_within_active_hours(
            now_local,
            &settings.active_start_time,
            &settings.active_end_time,
        )
    }

    fn is_gen_active(&self, generation: u64) -> bool {
        let state = self.lock_scheduler_state();
        state.active && self.scheduler_gen.load(Ordering::SeqCst) == generation
    }

    fn cancel_scheduler_state(&self) {
        let mut state = self.lock_scheduler_state();
        state.active = false;
        state.next_run_at = None;
        state.last_delay_seconds = None;
        let next_gen = self.scheduler_gen.fetch_add(1, Ordering::SeqCst).wrapping_add(1);
        let _ = self.scheduler_gen_tx.send_replace(next_gen);
    }

    fn record_scheduled_delay(
        &self,
        generation: u64,
        delay_ms: u64,
        is_idle_wait: bool,
    ) -> bool {
        let now_ms = (self.deps.now_ms_fn)();
        let next_run_ms = now_ms.saturating_add(i64::try_from(delay_ms).unwrap_or(i64::MAX));
        let next_run_iso = iso_from_ms(next_run_ms);
        let delay_secs = if is_idle_wait {
            None
        } else {
            Some(round_delay_seconds(delay_ms))
        };

        let mut state = self.lock_scheduler_state();
        if !state.active || self.scheduler_gen.load(Ordering::SeqCst) != generation {
            return false;
        }
        state.next_run_at = Some(next_run_iso);
        state.last_delay_seconds = delay_secs;
        true
    }

    pub fn is_checking(&self) -> bool {
        self.is_checking.load(Ordering::SeqCst)
    }

    pub fn current_scheduler_gen(&self) -> u64 {
        self.scheduler_gen.load(Ordering::SeqCst)
    }

    pub fn get_status(&self) -> MonitorStatus {
        let settings = self.store.get_settings();
        let within_active_hours = self.is_now_within_active_hours(&settings);
        let (last_delay_seconds, next_run_at) = {
            let state = self.lock_scheduler_state();
            (state.last_delay_seconds, state.next_run_at.clone())
        };
        MonitorStatus {
            is_checking: self.is_checking(),
            auto_check_enabled: settings.auto_check_enabled,
            check_interval_min_seconds: settings.check_interval_min_seconds,
            check_interval_max_seconds: settings.check_interval_max_seconds,
            active_hours_enabled: settings.active_hours_enabled,
            active_start_time: settings.active_start_time,
            active_end_time: settings.active_end_time,
            within_active_hours,
            last_delay_seconds,
            next_run_at,
        }
    }

    /// Queued browser close via `queue_lock` — NEVER kills a browser mid-scrape (FB-H3).
    pub async fn close_browser_safely(&self) {
        self.enqueue(|| async {
            self.deps.scraper.close_browser().await;
        })
        .await;
    }

    /// Starts (or restarts) the generation-tracked active-hours scheduler loop.
    pub fn start_scheduler(self: &Arc<Self>) {
        // Cancel prior scheduler without closing the shared browser if we are about to continue.
        self.cancel_scheduler_state();

        let settings = self.store.get_settings();
        if !settings.auto_check_enabled {
            if let Ok(handle) = tokio::runtime::Handle::try_current() {
                let this = Arc::clone(self);
                handle.spawn(async move {
                    this.close_browser_safely().await;
                });
            }
            return;
        }

        let in_window = self.is_now_within_active_hours(&settings);
        let (generation, initial_delay_ms, mut gen_rx) = {
            let mut state = self.lock_scheduler_state();
            state.active = true;
            state.last_in_window_state = if in_window { None } else { Some(false) };
            let next_gen = self.scheduler_gen.fetch_add(1, Ordering::SeqCst).wrapping_add(1);
            let _ = self.scheduler_gen_tx.send_replace(next_gen);
            let rx = self.scheduler_gen_tx.subscribe();

            let delay_ms = if in_window {
                pick_random_interval_ms(
                    settings.check_interval_min_seconds,
                    settings.check_interval_max_seconds,
                )
            } else {
                IDLE_WAIT_MS
            };

            let now_ms = (self.deps.now_ms_fn)();
            let next_run_ms = now_ms.saturating_add(i64::try_from(delay_ms).unwrap_or(i64::MAX));
            state.next_run_at = Some(iso_from_ms(next_run_ms));
            state.last_delay_seconds = if in_window {
                Some(round_delay_seconds(delay_ms))
            } else {
                None
            };
            (next_gen, delay_ms, rx)
        };

        if !in_window {
            let _ = self.store.add_log(
                LogLevel::Info,
                format!(
                    "🌙 Hiện ngoài khung giờ tự động ({}–{}). Hệ thống sẽ tự động bắt đầu quét vào lúc {}.",
                    settings.active_start_time,
                    settings.active_end_time,
                    settings.active_start_time
                ),
            );
        }

        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            let this = Arc::clone(self);
            handle.spawn(async move {
                let mut delay_ms = initial_delay_ms;
                loop {
                    if !sleep_or_cancel(delay_ms, generation, &mut gen_rx).await {
                        break;
                    }
                    match this.run_scheduled_tick(generation).await {
                        Some(next_delay) => delay_ms = next_delay,
                        None => break,
                    }
                }
            });
        } else {
            tracing::warn!("MonitorService::start_scheduler called without an active Tokio runtime");
        }
    }

    /// Stops the active scheduler generation immediately and optionally queues a safe browser close.
    pub async fn stop_scheduler(&self, close_browser: bool) {
        self.cancel_scheduler_state();
        if close_browser {
            self.close_browser_safely().await;
        }
    }

    /// Restarts the scheduler with updated settings from `Store`.
    pub fn restart_scheduler(self: &Arc<Self>) {
        self.start_scheduler();
    }

    /// Executes a single scheduler tick for `generation` and returns `Some(next_delay_ms)`
    /// if the generation remains active, or `None` if stopped/superseded.
    ///
    /// Always catches unexpected errors/panics and reschedules while `generation` is active (FB-H3).
    pub async fn run_scheduled_tick(&self, generation: u64) -> Option<u64> {
        if !self.is_gen_active(generation) {
            return None;
        }

        let in_window = match AssertUnwindSafe(self.execute_tick_body(generation))
            .catch_unwind()
            .await
        {
            Ok(Ok(TickOutcome::Stop)) => return None,
            Ok(Ok(TickOutcome::Continue { in_window })) => in_window,
            Ok(Err(err_msg)) => {
                let _ = self.store.add_log(
                    LogLevel::Error,
                    format!("Lỗi chu kỳ kiểm tra tự động: {err_msg}"),
                );
                true
            }
            Err(panic_payload) => {
                let msg = panic_payload_to_string(panic_payload);
                let _ = self.store.add_log(
                    LogLevel::Error,
                    format!("Lỗi chu kỳ kiểm tra tự động: {msg}"),
                );
                true
            }
        };

        // Equivalent to JS `finally`: always reschedule while this generation is still active.
        if !self.is_gen_active(generation) {
            return None;
        }

        let latest_settings = self.store.get_settings();
        if !latest_settings.auto_check_enabled {
            self.stop_scheduler(true).await;
            return None;
        }

        if !in_window {
            if self.record_scheduled_delay(generation, IDLE_WAIT_MS, true) {
                Some(IDLE_WAIT_MS)
            } else {
                None
            }
        } else {
            let next_delay_ms = pick_random_interval_ms(
                latest_settings.check_interval_min_seconds,
                latest_settings.check_interval_max_seconds,
            );
            if self.record_scheduled_delay(generation, next_delay_ms, false) {
                Some(next_delay_ms)
            } else {
                None
            }
        }
    }

    async fn execute_tick_body(&self, generation: u64) -> Result<TickOutcome, String> {
        if !self.is_gen_active(generation) {
            return Ok(TickOutcome::Stop);
        }

        let settings = self.store.get_settings();
        if !settings.auto_check_enabled {
            self.stop_scheduler(true).await;
            return Ok(TickOutcome::Stop);
        }

        let in_window = self.is_now_within_active_hours(&settings);

        if !in_window {
            let should_log_and_close = {
                let mut state = self.lock_scheduler_state();
                if state.last_in_window_state != Some(false) {
                    state.last_in_window_state = Some(false);
                    true
                } else {
                    false
                }
            };
            if should_log_and_close {
                let _ = self.store.add_log(
                    LogLevel::Info,
                    format!(
                        "🌙 Đã hết khung giờ hoạt động ({}–{}) — tạm nghỉ và đóng trình duyệt nền cho đến {}.",
                        settings.active_start_time,
                        settings.active_end_time,
                        settings.active_start_time
                    ),
                );
                self.close_browser_safely().await;
            }
            return Ok(TickOutcome::Continue { in_window: false });
        }

        let transitioned_into_window = {
            let mut state = self.lock_scheduler_state();
            let was_out = state.last_in_window_state == Some(false);
            state.last_in_window_state = Some(true);
            was_out
        };

        if transitioned_into_window {
            let _ = self.store.add_log(
                LogLevel::Info,
                format!(
                    "☀️ Đã vào khung giờ hoạt động ({}–{}) — bắt đầu quét tự động mỗi {}–{} giây.",
                    settings.active_start_time,
                    settings.active_end_time,
                    settings.check_interval_min_seconds,
                    settings.check_interval_max_seconds
                ),
            );
        }

        if !(self.deps.is_login_window_open)() && !self.is_checking() {
            self.check_all_enabled_pages(true).await;
        }

        Ok(TickOutcome::Continue { in_window: true })
    }

    /// Checks all enabled pages sequentially under `queue_lock`.
    pub async fn check_all_enabled_pages(&self, silent_no_change: bool) -> CheckAllSummary {
        if (self.deps.is_login_window_open)() {
            return CheckAllSummary {
                checked: 0,
                notified: 0,
                errors: 0,
                skipped: Some(true),
                reason: Some(
                    "Đang mở cửa sổ trình duyệt đăng nhập Facebook. Hãy hoàn tất đăng nhập trước khi quét."
                        .to_string(),
                ),
                results: Vec::new(),
            };
        }

        self.enqueue(|| async move {
            let mut summary = CheckAllSummary::default();
            let enabled_pages: Vec<PageConfig> = self
                .store
                .get_pages()
                .into_iter()
                .filter(|p| p.enabled)
                .collect();

            if enabled_pages.is_empty() {
                if !silent_no_change {
                    let _ = self.store.add_log(
                        LogLevel::Info,
                        "Không có trang nào đang bật thông báo để kiểm tra.",
                    );
                }
                return summary;
            }

            for page in enabled_pages {
                if (self.deps.is_login_window_open)() {
                    break;
                }
                summary.checked += 1;
                match self
                    .run_single_page_check(&page.id, false, silent_no_change)
                    .await
                {
                    Ok(res) => {
                        if res.error.is_some() {
                            summary.errors += 1;
                        } else {
                            summary.notified += res.notified_count;
                        }
                        summary.results.push(res);
                    }
                    Err(err) => {
                        summary.errors += 1;
                        summary.results.push(PageCheckResult {
                            page_id: page.id,
                            page_name: page.name,
                            found: 0,
                            notified_count: 0,
                            failed_notify_count: None,
                            skipped_old_count: None,
                            is_first_run: None,
                            latest_post: None,
                            error: Some(err.to_string()),
                            auth_required: Some(err.auth_required()),
                        });
                    }
                }
            }

            summary
        })
        .await
    }

    /// Checks a single page by ID or slug sequentially under `queue_lock`.
    pub async fn check_page(
        &self,
        page_id: &str,
        force_notify_latest: bool,
        silent_no_change: bool,
    ) -> AppResult<PageCheckResult> {
        if (self.deps.is_login_window_open)() {
            return Err(AppError::BadRequest(
                "Đang mở cửa sổ trình duyệt đăng nhập Facebook. Hãy đăng nhập xong trước khi quét."
                    .to_string(),
            ));
        }

        self.enqueue(|| self.run_single_page_check(page_id, force_notify_latest, silent_no_change))
            .await
    }

    /// Ergonomic alias for [`MonitorService::check_page`].
    pub async fn check_single_page(
        &self,
        page_id: &str,
        force_notify_latest: bool,
        silent_no_change: bool,
    ) -> AppResult<PageCheckResult> {
        self.check_page(page_id, force_notify_latest, silent_no_change)
            .await
    }

    /// Ergonomic alias for [`MonitorService::check_all_enabled_pages`].
    pub async fn check_all_pages(&self, silent_no_change: bool) -> CheckAllSummary {
        self.check_all_enabled_pages(silent_no_change).await
    }

    /// Triggers an immediate manual scan of all enabled pages (with verbose no-change logs).
    pub async fn trigger_check_now(&self) -> CheckAllSummary {
        self.check_all_enabled_pages(false).await
    }

    async fn run_single_page_check(
        &self,
        page_id: &str,
        force_notify_latest: bool,
        silent_no_change: bool,
    ) -> AppResult<PageCheckResult> {
        let Some(page) = self.store.get_page(page_id) else {
            return Err(AppError::NotFound("Không tìm thấy trang".to_string()));
        };

        let settings = self.store.get_settings();
        let now_ms = (self.deps.now_ms_fn)();
        let now = iso_from_ms(now_ms);

        let fetch_result = match page.mode {
            PageMode::Rss => {
                let max_posts = if settings.max_posts_per_check == 0 {
                    DEFAULT_MAX_POSTS_PER_CHECK
                } else {
                    settings.max_posts_per_check as usize
                };
                self.deps.rss_fetcher.fetch_rss(&page.rss_url, max_posts).await
            }
            PageMode::Browser => self.deps.scraper.scrape_page(&page, &self.store).await,
        };

        let fetched = match fetch_result {
            Ok(res) => res,
            Err(err) => {
                let err_msg = err.to_string();
                let same_error = page.last_error.as_deref() == Some(err_msg.as_str());
                let consecutive_errors = if same_error {
                    page.consecutive_errors.saturating_add(1)
                } else {
                    1
                };
                let auth_required = err.auth_required();

                let _ = self.store.update_page(
                    &page.id,
                    InternalPagePatch {
                        last_checked_at: Some(Some(now)),
                        last_error: Some(Some(err_msg.clone())),
                        auth_required: Some(auth_required),
                        consecutive_errors: Some(consecutive_errors),
                        ..Default::default()
                    },
                );

                // Deduplicate identical consecutive scrape error logs (log on 1, 6, 12, ...)
                if !same_error || consecutive_errors == 1 || consecutive_errors % 6 == 0 {
                    let suffix = if consecutive_errors > 1 {
                        format!(" (lặp lại {consecutive_errors} lần)")
                    } else {
                        String::new()
                    };
                    let _ = self.store.add_log(
                        LogLevel::Error,
                        format!("[{}] {err_msg}{suffix}", page.name),
                    );
                }

                return Ok(PageCheckResult {
                    page_id: page.id,
                    page_name: page.name,
                    found: 0,
                    notified_count: 0,
                    failed_notify_count: None,
                    skipped_old_count: None,
                    is_first_run: None,
                    latest_post: None,
                    error: Some(err_msg),
                    auth_required: Some(auth_required),
                });
            }
        };

        if fetched.posts.is_empty() {
            let _ = self.store.update_page(
                &page.id,
                InternalPagePatch {
                    last_checked_at: Some(Some(now)),
                    last_error: Some(Some("Không tìm thấy bài viết nào".to_string())),
                    consecutive_errors: Some(page.consecutive_errors.saturating_add(1)),
                    ..Default::default()
                },
            );
            return Ok(PageCheckResult {
                page_id: page.id,
                page_name: page.name,
                found: 0,
                notified_count: 0,
                failed_notify_count: None,
                skipped_old_count: None,
                is_first_run: None,
                latest_post: None,
                error: None,
                auth_required: None,
            });
        }

        let posts: Vec<EnrichedPost> = fetched
            .posts
            .into_iter()
            .map(|p| {
                let fingerprint = build_post_fingerprint(&p.text, p.image_url.as_deref());
                let age_minutes = match p.creation_time {
                    Some(ts) => {
                        parse_facebook_timestamp_age_minutes(TimestampInput::Unix(ts), now_ms)
                    }
                    None => parse_facebook_timestamp_age_minutes(
                        TimestampInput::Text(&p.timestamp_text),
                        now_ms,
                    ),
                };
                EnrichedPost {
                    post: p,
                    fingerprint,
                    age_minutes,
                }
            })
            .collect();

        let mut updated_name = page.name.clone();
        if let Some(ref title) = fetched.page_title {
            if !title.is_empty() && page.name == page.slug {
                updated_name = title.clone();
            }
        }

        let seen_id_set: HashSet<&str> = page.seen_post_ids.iter().map(String::as_str).collect();
        let seen_fp_set: HashSet<&str> =
            page.seen_fingerprints.iter().map(String::as_str).collect();
        let is_first_run = seen_id_set.is_empty();
        let max_post_age_minutes = settings.max_post_age_minutes;

        let is_already_seen = |ep: &EnrichedPost| -> bool {
            seen_id_set.contains(ep.post.post_id.as_str())
                || ep
                    .fingerprint
                    .as_deref()
                    .is_some_and(|fp| seen_fp_set.contains(fp))
        };

        let is_too_old = |ep: &EnrichedPost| -> bool {
            max_post_age_minutes > 0
                && ep
                    .age_minutes
                    .is_some_and(|age| age > f64::from(max_post_age_minutes))
        };

        let latest_non_pinned_idx = posts
            .iter()
            .position(|ep| !ep.post.is_pinned)
            .unwrap_or(0);

        let mut posts_to_notify_indices: Vec<usize> = Vec::new();
        let mut skipped_old_count: usize = 0;

        if force_notify_latest {
            posts_to_notify_indices.push(latest_non_pinned_idx);
        } else if is_first_run {
            if settings.first_run_notify_latest {
                if !is_too_old(&posts[latest_non_pinned_idx]) {
                    posts_to_notify_indices.push(latest_non_pinned_idx);
                }
            } else {
                let _ = self.store.add_log(
                    LogLevel::Info,
                    format!(
                        "[{updated_name}] Đã quét lần đầu ({} bài) và lưu mốc. Chỉ bài đăng MỚI phát sinh sau thời điểm này mới gửi về Telegram.",
                        posts.len()
                    ),
                );
            }
        } else {
            let mut fresh_indices: Vec<usize> = Vec::new();
            let mut batch_fp_seen: HashSet<&str> = HashSet::new();

            for (idx, ep) in posts.iter().enumerate() {
                if is_already_seen(ep) {
                    if !ep.post.is_pinned {
                        break;
                    }
                    // Pinned posts at the top NEVER hide newer unpinned posts below them.
                    continue;
                }

                if let Some(fp) = ep.fingerprint.as_deref() {
                    if !batch_fp_seen.insert(fp) {
                        continue;
                    }
                }

                if is_too_old(ep) {
                    skipped_old_count += 1;
                    continue;
                }

                fresh_indices.push(idx);
            }

            // Deliver oldest-to-newest so Telegram timeline matches chronological order.
            fresh_indices.reverse();
            posts_to_notify_indices = fresh_indices;
        }

        let mut notified_count: usize = 0;
        let mut failed_post_ids: HashSet<String> = HashSet::new();
        let mut failed_post_fps: HashSet<String> = HashSet::new();

        let can_send_telegram = !settings.telegram_bot_token.trim().is_empty()
            && !self.store.get_active_recipient_chat_ids().is_empty();

        let mut page_for_notify = page.clone();
        page_for_notify.name = updated_name.clone();

        for (pos, &post_idx) in posts_to_notify_indices.iter().enumerate() {
            let ep = &posts[post_idx];
            let mut notified = false;
            let mut notify_error: Option<String> = None;

            if can_send_telegram {
                match self
                    .deps
                    .notifier
                    .notify_post(&page_for_notify, &ep.post)
                    .await
                {
                    Ok(summary) if summary.total > 0 && summary.delivered == 0 => {
                        let msg =
                            "Không gửi được thông báo tới tài khoản Telegram nào".to_string();
                        let _ = self.store.add_log(
                            LogLevel::Error,
                            format!("[{updated_name}] Lỗi gửi Telegram: {msg}"),
                        );
                        notify_error = Some(msg);
                    }
                    Ok(_) => {
                        notified = true;
                        notified_count += 1;
                    }
                    Err(err) => {
                        let msg = err.to_string();
                        let _ = self.store.add_log(
                            LogLevel::Error,
                            format!("[{updated_name}] Lỗi gửi Telegram: {msg}"),
                        );
                        notify_error = Some(msg);
                    }
                }
            } else {
                notify_error = Some("Chưa cấu hình Telegram Bot Token hoặc Chat ID".to_string());
                let _ = self.store.add_log(
                    LogLevel::Warn,
                    format!(
                        "[{updated_name}] Phát hiện bài mới nhưng chưa cấu hình Telegram để gửi thông báo."
                    ),
                );
            }

            if !notified {
                // FB-M3: Never mark failed post or any newer posts in the same batch as seen,
                // preserving delivery order and ensuring automatic retry on the next check.
                for &unsent_idx in &posts_to_notify_indices[pos..] {
                    let unsent = &posts[unsent_idx];
                    failed_post_ids.insert(unsent.post.post_id.clone());
                    if let Some(ref fp) = unsent.fingerprint {
                        failed_post_fps.insert(fp.clone());
                    }
                }
            }

            let recent_posts = self.store.get_posts(5);
            let already_recorded_failure = !notified
                && recent_posts
                    .iter()
                    .any(|r| r.page_id == page.id && r.post_id == ep.post.post_id && !r.notified);

            if notified || !already_recorded_failure {
                let _ = self.store.add_post_record(NewPostRecord {
                    page_id: page.id.clone(),
                    page_name: updated_name.clone(),
                    post_id: ep.post.post_id.clone(),
                    url: ep.post.url.clone(),
                    text: ep.post.text.clone(),
                    image_url: ep.post.image_url.clone(),
                    timestamp_text: ep.post.timestamp_text.clone(),
                    notified,
                    notify_error,
                    detected_at: Some(now.clone()),
                });
            }

            if !notified {
                break;
            }
        }

        if is_first_run && posts_to_notify_indices.is_empty() {
            let latest = &posts[latest_non_pinned_idx].post;
            let _ = self.store.add_post_record(NewPostRecord {
                page_id: page.id.clone(),
                page_name: updated_name.clone(),
                post_id: latest.post_id.clone(),
                url: latest.url.clone(),
                text: latest.text.clone(),
                image_url: latest.image_url.clone(),
                timestamp_text: latest.timestamp_text.clone(),
                notified: false,
                notify_error: Some("Bài mốc ban đầu (chưa gửi thông báo)".to_string()),
                detected_at: Some(now.clone()),
            });
        }

        // FB-M3: Persist seen_post_ids and seen_fingerprints ONLY for successfully processed posts
        // (or baseline/skipped-old posts), never for posts whose Telegram delivery failed.
        let posts_to_mark_seen: Vec<&EnrichedPost> = posts
            .iter()
            .filter(|ep| {
                !failed_post_ids.contains(&ep.post.post_id)
                    && !ep
                        .fingerprint
                        .as_ref()
                        .is_some_and(|fp| failed_post_fps.contains(fp))
            })
            .collect();

        let unique_seen_ids = merge_unique_capped(
            posts_to_mark_seen.iter().map(|ep| ep.post.post_id.clone()),
            page.seen_post_ids.iter().cloned(),
            MAX_SEEN_ITEMS,
        );

        let unique_seen_fps = merge_unique_capped(
            posts_to_mark_seen.iter().filter_map(|ep| {
                ep.fingerprint
                    .as_ref()
                    .filter(|fp| !failed_post_fps.contains(*fp))
                    .cloned()
            }),
            page.seen_fingerprints.iter().cloned(),
            MAX_SEEN_ITEMS,
        );

        let newest_processed_post = posts_to_mark_seen
            .iter()
            .find(|ep| !ep.post.is_pinned)
            .or_else(|| posts_to_mark_seen.first())
            .map(|ep| &ep.post);

        let newest_post = posts[latest_non_pinned_idx].post.clone();
        let recovered_from_error = page.last_error.is_some();

        let next_last_post_id = newest_processed_post
            .map(|p| p.post_id.clone())
            .or_else(|| page.last_post_id.clone());
        let next_last_post_url = newest_processed_post
            .map(|p| p.url.clone())
            .or_else(|| page.last_post_url.clone());
        let next_last_error = if !failed_post_ids.is_empty() {
            Some("Gửi thông báo Telegram thất bại (sẽ thử lại ở lượt sau)".to_string())
        } else {
            None
        };

        let _ = self.store.update_page(
            &page.id,
            InternalPagePatch {
                name: Some(updated_name.clone()),
                seen_post_ids: Some(unique_seen_ids),
                seen_fingerprints: Some(unique_seen_fps),
                last_post_id: Some(next_last_post_id),
                last_post_url: Some(next_last_post_url),
                last_checked_at: Some(Some(now.clone())),
                last_success_at: Some(Some(now)),
                last_error: Some(next_last_error),
                auth_required: Some(false),
                consecutive_errors: Some(0),
                ..Default::default()
            },
        );

        if recovered_from_error && failed_post_ids.is_empty() {
            let _ = self.store.add_log(
                LogLevel::Success,
                format!(
                    "[{updated_name}] Đã khôi phục quét bình thường ({} bài).",
                    posts.len()
                ),
            );
        } else if notified_count > 0 {
            let _ = self.store.add_log(
                LogLevel::Success,
                format!(
                    "[{updated_name}] Đã gửi {notified_count} thông báo bài đăng mới qua Telegram!"
                ),
            );
        } else if skipped_old_count > 0 {
            let _ = self.store.add_log(
                LogLevel::Info,
                format!(
                    "[{updated_name}] Đã bỏ qua {skipped_old_count} bài cũ (> {max_post_age_minutes} phút) và lưu mốc chống trùng."
                ),
            );
        } else if !is_first_run && !silent_no_change && failed_post_ids.is_empty() {
            let _ = self.store.add_log(
                LogLevel::Info,
                format!("[{updated_name}] Kiểm tra xong — chưa có bài đăng mới."),
            );
        }

        Ok(PageCheckResult {
            page_id: page.id,
            page_name: updated_name,
            found: posts.len(),
            notified_count,
            failed_notify_count: Some(failed_post_ids.len()),
            skipped_old_count: Some(skipped_old_count),
            is_first_run: Some(is_first_run),
            latest_post: Some(newest_post),
            error: None,
            auth_required: None,
        })
    }
}

#[async_trait]
impl MonitorControl for MonitorService {
    fn get_status(&self) -> MonitorStatus {
        MonitorService::get_status(self)
    }

    fn is_checking(&self) -> bool {
        MonitorService::is_checking(self)
    }

    async fn check_all_enabled_pages(&self, silent_no_change: bool) -> CheckAllSummary {
        MonitorService::check_all_enabled_pages(self, silent_no_change).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;

    use chrono::{NaiveDate, NaiveTime};
    use serde_json::json;
    use tempfile::TempDir;
    use tokio::sync::Notify;

    use crate::config::MockEnv;
    use crate::models::{AddPageRequest, SettingsPatch};

    fn make_store() -> (TempDir, Arc<Store>) {
        let dir = TempDir::new().expect("create temp dir");
        let store = Store::with_env(dir.path(), Arc::new(MockEnv::new())).expect("create store");
        (dir, Arc::new(store))
    }

    fn post(id: &str, text: &str, timestamp: &str, is_pinned: bool) -> ScrapedPost {
        ScrapedPost {
            post_id: id.to_string(),
            url: format!("https://www.facebook.com/quocanhld/posts/{id}"),
            text: text.to_string(),
            image_url: None,
            timestamp_text: timestamp.to_string(),
            creation_time: None,
            is_pinned,
        }
    }

    fn local_ms(year: i32, month: u32, day: u32, hour: u32, min: u32) -> i64 {
        let date = NaiveDate::from_ymd_opt(year, month, day).expect("valid date");
        let time = NaiveTime::from_hms_opt(hour, min, 0).expect("valid time");
        let ndt = date.and_time(time);
        match Local.from_local_datetime(&ndt) {
            LocalResult::Single(dt) => dt.timestamp_millis(),
            LocalResult::Ambiguous(dt, _) => dt.timestamp_millis(),
            LocalResult::None => Utc::now().timestamp_millis(),
        }
    }

    struct MockScraper {
        result: Mutex<Result<ScrapeResult, (String, bool)>>,
        close_calls: AtomicUsize,
        events: Arc<Mutex<Vec<String>>>,
        panic_on_scrape: AtomicBool,
        started_notify: Option<Arc<Notify>>,
        gate_notify: Option<Arc<Notify>>,
        active_scrapes: AtomicUsize,
        max_concurrent: AtomicUsize,
        delay_ms: u64,
    }

    impl MockScraper {
        fn with_posts(title: Option<&str>, posts: Vec<ScrapedPost>) -> Arc<Self> {
            Arc::new(Self {
                result: Mutex::new(Ok(ScrapeResult {
                    page_title: title.map(ToString::to_string),
                    posts,
                })),
                close_calls: AtomicUsize::new(0),
                events: Arc::new(Mutex::new(Vec::new())),
                panic_on_scrape: AtomicBool::new(false),
                started_notify: None,
                gate_notify: None,
                active_scrapes: AtomicUsize::new(0),
                max_concurrent: AtomicUsize::new(0),
                delay_ms: 0,
            })
        }

        fn set_posts(&self, title: Option<&str>, posts: Vec<ScrapedPost>) {
            let mut guard = self.result.lock().expect("lock result");
            *guard = Ok(ScrapeResult {
                page_title: title.map(ToString::to_string),
                posts,
            });
        }

        fn set_error(&self, message: &str, auth_required: bool) {
            let mut guard = self.result.lock().expect("lock result");
            *guard = Err((message.to_string(), auth_required));
        }

        fn close_count(&self) -> usize {
            self.close_calls.load(Ordering::SeqCst)
        }
    }

    #[async_trait]
    impl PageScraperPort for MockScraper {
        async fn scrape_page(&self, _page: &PageConfig, _store: &Store) -> AppResult<ScrapeResult> {
            if self.panic_on_scrape.load(Ordering::SeqCst) {
                panic!("simulated unexpected scraper panic");
            }
            let current = self.active_scrapes.fetch_add(1, Ordering::SeqCst) + 1;
            self.max_concurrent.fetch_max(current, Ordering::SeqCst);

            self.events
                .lock()
                .expect("lock events")
                .push("scrape:start".to_string());

            if let Some(ref started) = self.started_notify {
                started.notify_one();
            }
            if let Some(ref gate) = self.gate_notify {
                gate.notified().await;
            }
            if self.delay_ms > 0 {
                tokio::time::sleep(Duration::from_millis(self.delay_ms)).await;
            }

            self.events
                .lock()
                .expect("lock events")
                .push("scrape:end".to_string());
            self.active_scrapes.fetch_sub(1, Ordering::SeqCst);

            let guard = self.result.lock().expect("lock result");
            match &*guard {
                Ok(res) => Ok(res.clone()),
                Err((msg, auth_req)) => Err(AppError::scraper(msg.clone(), *auth_req)),
            }
        }

        async fn close_browser(&self) {
            self.close_calls.fetch_add(1, Ordering::SeqCst);
            self.events
                .lock()
                .expect("lock events")
                .push("browser:close".to_string());
        }
    }

    struct MockRssFetcher {
        calls: Mutex<Vec<(String, usize)>>,
        posts: Mutex<Vec<ScrapedPost>>,
    }

    impl MockRssFetcher {
        fn new(posts: Vec<ScrapedPost>) -> Arc<Self> {
            Arc::new(Self {
                calls: Mutex::new(Vec::new()),
                posts: Mutex::new(posts),
            })
        }
    }

    #[async_trait]
    impl RssFetcherPort for MockRssFetcher {
        async fn fetch_rss(&self, rss_url: &str, max_posts: usize) -> AppResult<ScrapeResult> {
            self.calls
                .lock()
                .expect("lock rss calls")
                .push((rss_url.to_string(), max_posts));
            let posts = self.posts.lock().expect("lock rss posts").clone();
            Ok(ScrapeResult {
                page_title: None,
                posts,
            })
        }
    }

    struct MockNotifier {
        sent: Mutex<Vec<(String, ScrapedPost)>>,
        fail_all: AtomicBool,
        fail_post_id: Mutex<Option<String>>,
    }

    impl MockNotifier {
        fn new() -> Arc<Self> {
            Arc::new(Self {
                sent: Mutex::new(Vec::new()),
                fail_all: AtomicBool::new(false),
                fail_post_id: Mutex::new(None),
            })
        }

        fn set_fail_all(&self, fail: bool) {
            self.fail_all.store(fail, Ordering::SeqCst);
        }

        fn set_fail_post_id(&self, post_id: Option<&str>) {
            *self.fail_post_id.lock().expect("lock fail_post_id") =
                post_id.map(ToString::to_string);
        }

        fn sent_ids(&self) -> Vec<String> {
            self.sent
                .lock()
                .expect("lock sent")
                .iter()
                .map(|(_, p)| p.post_id.clone())
                .collect()
        }
    }

    #[async_trait]
    impl PostNotifierPort for MockNotifier {
        async fn notify_post(
            &self,
            page: &PageConfig,
            post: &ScrapedPost,
        ) -> AppResult<NotifyDeliverySummary> {
            if self.fail_all.load(Ordering::SeqCst) {
                return Err(AppError::telegram_api(
                    "Telegram 502 Bad Gateway",
                    Some(502),
                    None,
                    false,
                ));
            }
            if self
                .fail_post_id
                .lock()
                .expect("lock fail_post_id")
                .as_deref()
                == Some(post.post_id.as_str())
            {
                return Err(AppError::telegram_api(
                    "Telegram send error for target post",
                    Some(500),
                    None,
                    false,
                ));
            }
            self.sent
                .lock()
                .expect("lock sent")
                .push((page.id.clone(), post.clone()));
            Ok(NotifyDeliverySummary {
                delivered: 1,
                total: 1,
            })
        }
    }

    fn make_deps(
        scraper: Arc<dyn PageScraperPort>,
        rss: Arc<dyn RssFetcherPort>,
        notifier: Arc<dyn PostNotifierPort>,
        login_open: Arc<AtomicBool>,
        clock_ms: Arc<Mutex<i64>>,
    ) -> MonitorDeps {
        MonitorDeps {
            scraper,
            rss_fetcher: rss,
            notifier,
            is_login_window_open: Arc::new(move || login_open.load(Ordering::SeqCst)),
            now_ms_fn: Arc::new(move || *clock_ms.lock().expect("lock clock")),
        }
    }

    fn configure_telegram(store: &Store) {
        store
            .update_settings(SettingsPatch {
                telegram_bot_token: Some("123456:fake-token".to_string()),
                telegram_chat_id: Some("12345".to_string()),
                first_run_notify_latest: Some(false),
                max_post_age_minutes: Some(json!(60)),
                ..Default::default()
            })
            .expect("update telegram settings");
    }

    #[test]
    fn assert_monitor_service_is_send_and_sync_and_implements_monitor_control() {
        fn assert_send_sync<T: Send + Sync>() {}
        assert_send_sync::<MonitorService>();
        assert_send_sync::<MonitorDeps>();

        let (_dir, store) = make_store();
        let scraper = MockScraper::with_posts(None, Vec::new());
        let rss = MockRssFetcher::new(Vec::new());
        let notifier = MockNotifier::new();
        let monitor = MonitorService::new(
            store,
            make_deps(
                scraper,
                rss,
                notifier,
                Arc::new(AtomicBool::new(false)),
                Arc::new(Mutex::new(default_now_ms())),
            ),
        );
        let control: Arc<dyn MonitorControl> = monitor;
        assert!(!control.is_checking());
    }

    #[tokio::test]
    async fn first_run_baseline_seeding_pinned_post_traversal_and_no_duplicates() {
        let (_dir, store) = make_store();
        configure_telegram(&store);

        let scraper = MockScraper::with_posts(
            Some("Quốc Anh Official"),
            vec![
                post("pinned_1", "Bài ghim quan trọng", "2 ngày", true),
                post("post_10", "Bài cũ 10", "10 phút", false),
            ],
        );
        let notifier = MockNotifier::new();
        let monitor = MonitorService::new(
            Arc::clone(&store),
            make_deps(
                scraper.clone(),
                MockRssFetcher::new(Vec::new()),
                notifier.clone(),
                Arc::new(AtomicBool::new(false)),
                Arc::new(Mutex::new(default_now_ms())),
            ),
        );

        // Run 1: baseline seeding without spamming old posts
        let r1 = monitor
            .check_page("page_quocanhld", false, false)
            .await
            .expect("run 1");
        assert_eq!(r1.is_first_run, Some(true));
        assert_eq!(r1.notified_count, 0);
        assert_eq!(r1.found, 2);
        assert!(notifier.sent_ids().is_empty());

        let baseline_posts = store.get_posts(5);
        assert_eq!(baseline_posts.len(), 1);
        assert_eq!(baseline_posts[0].post_id, "post_10");
        assert!(!baseline_posts[0].notified);
        assert_eq!(
            baseline_posts[0].notify_error.as_deref(),
            Some("Bài mốc ban đầu (chưa gửi thông báo)")
        );

        // Run 2: new post appears BELOW the pinned post -> MUST be detected & sent!
        scraper.set_posts(
            Some("Quốc Anh Official"),
            vec![
                post("pinned_1", "Bài ghim quan trọng", "2 ngày", true),
                post("post_11", "Bài mới tinh 11", "1 phút", false),
                post("post_10", "Bài cũ 10", "15 phút", false),
            ],
        );
        let r2 = monitor
            .check_page("page_quocanhld", false, false)
            .await
            .expect("run 2");
        assert_eq!(r2.is_first_run, Some(false));
        assert_eq!(r2.notified_count, 1);
        assert_eq!(notifier.sent_ids(), vec!["post_11"]);

        // Run 3: unchanged feed -> zero duplicate sends
        let r3 = monitor
            .check_page("page_quocanhld", false, false)
            .await
            .expect("run 3");
        assert_eq!(r3.notified_count, 0);
        assert_eq!(notifier.sent_ids(), vec!["post_11"]);
    }

    #[tokio::test]
    async fn first_run_notify_latest_respects_max_age_and_skips_pinned() {
        let (_dir, store) = make_store();
        configure_telegram(&store);
        store
            .update_settings(SettingsPatch {
                first_run_notify_latest: Some(true),
                max_post_age_minutes: Some(json!(60)),
                ..Default::default()
            })
            .expect("enable first_run_notify_latest");

        let scraper = MockScraper::with_posts(
            None,
            vec![
                post("pinned_top", "Bài ghim", "5 ngày", true),
                post("fresh_latest", "Bài mới nhất 5 phút", "5 phút", false),
            ],
        );
        let notifier = MockNotifier::new();
        let monitor = MonitorService::new(
            Arc::clone(&store),
            make_deps(
                scraper,
                MockRssFetcher::new(Vec::new()),
                notifier.clone(),
                Arc::new(AtomicBool::new(false)),
                Arc::new(Mutex::new(default_now_ms())),
            ),
        );

        let res = monitor
            .check_page("page_quocanhld", false, false)
            .await
            .expect("first run notify");
        assert_eq!(res.is_first_run, Some(true));
        assert_eq!(res.notified_count, 1);
        assert_eq!(notifier.sent_ids(), vec!["fresh_latest"]);
    }

    #[tokio::test]
    async fn blocks_old_posts_scrolled_older_posts_and_fingerprint_duplicates_under_new_id() {
        let (_dir, store) = make_store();
        configure_telegram(&store);

        let mut base_post = post("post_base_1", "Bài mốc ban đầu", "2 giờ", false);
        base_post.image_url = Some("https://scontent.fbcdn.net/v/123_n.jpg?oh=AAA".to_string());

        let scraper = MockScraper::with_posts(Some("Test"), vec![base_post]);
        let notifier = MockNotifier::new();
        let monitor = MonitorService::new(
            Arc::clone(&store),
            make_deps(
                scraper.clone(),
                MockRssFetcher::new(Vec::new()),
                notifier.clone(),
                Arc::new(AtomicBool::new(false)),
                Arc::new(Mutex::new(default_now_ms())),
            ),
        );

        // Run 1: baseline
        monitor
            .check_page("page_quocanhld", false, false)
            .await
            .expect("baseline");
        assert!(notifier.sent_ids().is_empty());

        // Run 2: old 16h post above baseline + baseline + very old scrolled post below baseline
        let mut base_rotated = post("post_base_1", "Bài mốc ban đầu", "2 giờ", false);
        base_rotated.image_url = Some("https://scontent.fbcdn.net/v/123_n.jpg?oh=BBB".to_string());
        scraper.set_posts(
            Some("Test"),
            vec![
                post("old_post_16h", "Bài cũ 16 giờ mới lộ", "16 giờ", false),
                base_rotated.clone(),
                post("very_old_scrolled", "Bài cuộn sâu phía dưới", "", false),
            ],
        );
        let r2 = monitor
            .check_page("page_quocanhld", false, false)
            .await
            .expect("run 2");
        assert_eq!(r2.notified_count, 0);
        assert_eq!(r2.skipped_old_count, Some(1));
        assert!(notifier.sent_ids().is_empty());

        // Run 3: genuinely fresh post (5 min) -> MUST notify
        let mut fresh = post("brand_new_1", "Hàng mới về hôm nay!", "5 phút", false);
        fresh.image_url = Some("https://scontent.fbcdn.net/v/999_n.jpg?oh=FIRST".to_string());
        scraper.set_posts(
            Some("Test"),
            vec![
                fresh,
                post("old_post_16h", "Bài cũ 16 giờ mới lộ", "16 giờ", false),
                base_rotated.clone(),
            ],
        );
        let r3 = monitor
            .check_page("page_quocanhld", false, false)
            .await
            .expect("run 3");
        assert_eq!(r3.notified_count, 1);
        assert_eq!(notifier.sent_ids(), vec!["brand_new_1"]);

        // Run 4: same content & image with DIFFERENT post_id, URL, "Ẩn bớt", and rotated CDN query
        let renamed_dup = ScrapedPost {
            post_id: "brand_new_1_different_id_format".to_string(),
            url: "https://www.facebook.com/photo/?fbid=999".to_string(),
            text: "Hàng mới về hôm nay! Ẩn bớt".to_string(),
            image_url: Some("https://scontent.fbcdn.net/v/999_n.jpg?oh=SECOND".to_string()),
            timestamp_text: "10 phút".to_string(),
            creation_time: None,
            is_pinned: false,
        };
        scraper.set_posts(Some("Test"), vec![renamed_dup, base_rotated]);
        let r4 = monitor
            .check_page("page_quocanhld", false, false)
            .await
            .expect("run 4");
        assert_eq!(r4.notified_count, 0);
        assert_eq!(
            notifier.sent_ids(),
            vec!["brand_new_1"],
            "Fingerprint dedup must block renamed duplicate"
        );
    }

    #[tokio::test]
    async fn max_post_age_minutes_zero_allows_all_ages() {
        let (_dir, store) = make_store();
        configure_telegram(&store);
        store
            .update_settings(SettingsPatch {
                max_post_age_minutes: Some(json!(0)),
                ..Default::default()
            })
            .expect("set unlimited age");

        let scraper = MockScraper::with_posts(None, vec![post("p_base", "Mốc", "1 ngày", false)]);
        let notifier = MockNotifier::new();
        let monitor = MonitorService::new(
            Arc::clone(&store),
            make_deps(
                scraper.clone(),
                MockRssFetcher::new(Vec::new()),
                notifier.clone(),
                Arc::new(AtomicBool::new(false)),
                Arc::new(Mutex::new(default_now_ms())),
            ),
        );

        monitor
            .check_page("page_quocanhld", false, false)
            .await
            .expect("baseline");

        scraper.set_posts(
            None,
            vec![
                post("p_old_3d", "Bài đăng 3 ngày trước", "3 ngày", false),
                post("p_base", "Mốc", "4 ngày", false),
            ],
        );
        let res = monitor
            .check_page("page_quocanhld", false, false)
            .await
            .expect("unlimited age check");
        assert_eq!(res.notified_count, 1);
        assert_eq!(res.skipped_old_count, Some(0));
        assert_eq!(notifier.sent_ids(), vec!["p_old_3d"]);
    }

    #[tokio::test]
    async fn batch_fingerprint_dedup_and_oldest_to_newest_delivery_order() {
        let (_dir, store) = make_store();
        configure_telegram(&store);

        let scraper = MockScraper::with_posts(None, vec![post("p0", "Mốc 0", "30 phút", false)]);
        let notifier = MockNotifier::new();
        let monitor = MonitorService::new(
            Arc::clone(&store),
            make_deps(
                scraper.clone(),
                MockRssFetcher::new(Vec::new()),
                notifier.clone(),
                Arc::new(AtomicBool::new(false)),
                Arc::new(Mutex::new(default_now_ms())),
            ),
        );

        monitor
            .check_page("page_quocanhld", false, false)
            .await
            .expect("baseline");

        // Feed ordered newest-first with an in-batch duplicate of p2
        scraper.set_posts(
            None,
            vec![
                post("p2_primary", "Nội dung bài hai", "1 phút", false),
                post("p2_duplicate", "Nội dung bài hai Xem thêm", "1 phút", false),
                post("p1", "Nội dung bài một", "5 phút", false),
                post("p0", "Mốc 0", "35 phút", false),
            ],
        );
        let res = monitor
            .check_page("page_quocanhld", false, false)
            .await
            .expect("batch check");
        assert_eq!(res.notified_count, 2);
        // Must notify p1 (older) first, then p2_primary (newer), skipping p2_duplicate
        assert_eq!(notifier.sent_ids(), vec!["p1", "p2_primary"]);
    }

    #[tokio::test]
    async fn fb_m3_mark_seen_only_after_successful_send_preserves_order_and_retries() {
        let (_dir, store) = make_store();
        configure_telegram(&store);

        let scraper =
            MockScraper::with_posts(None, vec![post("p_base", "Bài mốc", "5 phút", false)]);
        let notifier = MockNotifier::new();
        let monitor = MonitorService::new(
            Arc::clone(&store),
            make_deps(
                scraper.clone(),
                MockRssFetcher::new(Vec::new()),
                notifier.clone(),
                Arc::new(AtomicBool::new(false)),
                Arc::new(Mutex::new(default_now_ms())),
            ),
        );

        // Run 1: baseline
        monitor
            .check_page("page_quocanhld", false, false)
            .await
            .expect("baseline");

        // Run 2: two new posts arrive while Telegram fails on the first (oldest) one
        notifier.set_fail_post_id(Some("p_new_1"));
        scraper.set_posts(
            None,
            vec![
                post("p_new_2", "Deal mới #2", "1 phút", false),
                post("p_new_1", "Deal mới #1", "2 phút", false),
                post("p_base", "Bài mốc", "10 phút", false),
            ],
        );
        let r_fail = monitor
            .check_page("page_quocanhld", false, false)
            .await
            .expect("failed notify check");
        assert_eq!(r_fail.notified_count, 0);
        assert_eq!(r_fail.failed_notify_count, Some(2));
        assert!(notifier.sent_ids().is_empty());

        let page_after_fail = store.get_page("page_quocanhld").expect("page exists");
        assert!(!page_after_fail.seen_post_ids.contains(&"p_new_1".to_string()));
        assert!(!page_after_fail.seen_post_ids.contains(&"p_new_2".to_string()));
        let fp1 = build_post_fingerprint("Deal mới #1", None).expect("fp1");
        let fp2 = build_post_fingerprint("Deal mới #2", None).expect("fp2");
        assert!(!page_after_fail.seen_fingerprints.contains(&fp1));
        assert!(!page_after_fail.seen_fingerprints.contains(&fp2));
        assert!(page_after_fail
            .last_error
            .as_deref()
            .unwrap_or("")
            .contains("thất bại"));

        // Run 2b: repeated failure (via full Telegram outage) must NOT create duplicate failed PostRecord entries
        notifier.set_fail_post_id(None);
        notifier.set_fail_all(true);
        let records_before = store.get_posts(10).len();
        monitor
            .check_page("page_quocanhld", false, false)
            .await
            .expect("second failed check");
        assert_eq!(store.get_posts(10).len(), records_before);

        // Run 3: Telegram recovers -> both posts deliver in chronological order and become seen
        notifier.set_fail_all(false);
        let r_ok = monitor
            .check_page("page_quocanhld", false, false)
            .await
            .expect("recovered check");
        assert_eq!(r_ok.notified_count, 2);
        assert_eq!(r_ok.failed_notify_count, Some(0));
        assert_eq!(notifier.sent_ids(), vec!["p_new_1", "p_new_2"]);

        let page_after_ok = store.get_page("page_quocanhld").expect("page exists");
        assert!(page_after_ok.seen_post_ids.contains(&"p_new_1".to_string()));
        assert!(page_after_ok.seen_post_ids.contains(&"p_new_2".to_string()));
        assert!(page_after_ok.seen_fingerprints.contains(&fp1));
        assert!(page_after_ok.seen_fingerprints.contains(&fp2));
        assert_eq!(page_after_ok.last_error, None);

        // Run 4: already seen -> no duplicates
        let r_dup = monitor
            .check_page("page_quocanhld", false, false)
            .await
            .expect("dup check");
        assert_eq!(r_dup.notified_count, 0);
        assert_eq!(notifier.sent_ids(), vec!["p_new_1", "p_new_2"]);
    }

    #[tokio::test]
    async fn unconfigured_telegram_keeps_new_post_unseen_until_configured() {
        let (_dir, store) = make_store();
        // Telegram token and chat ID intentionally left empty!
        let scraper =
            MockScraper::with_posts(None, vec![post("p_base", "Mốc", "5 phút", false)]);
        let notifier = MockNotifier::new();
        let monitor = MonitorService::new(
            Arc::clone(&store),
            make_deps(
                scraper.clone(),
                MockRssFetcher::new(Vec::new()),
                notifier.clone(),
                Arc::new(AtomicBool::new(false)),
                Arc::new(Mutex::new(default_now_ms())),
            ),
        );

        monitor
            .check_page("page_quocanhld", false, false)
            .await
            .expect("baseline");

        scraper.set_posts(
            None,
            vec![
                post("p_waiting", "Chờ cấu hình Telegram", "1 phút", false),
                post("p_base", "Mốc", "6 phút", false),
            ],
        );
        let r_unconfigured = monitor
            .check_page("page_quocanhld", false, false)
            .await
            .expect("unconfigured check");
        assert_eq!(r_unconfigured.notified_count, 0);
        assert_eq!(r_unconfigured.failed_notify_count, Some(1));
        assert!(!store
            .get_page("page_quocanhld")
            .expect("page")
            .seen_post_ids
            .contains(&"p_waiting".to_string()));

        // Configure Telegram now -> next scan delivers p_waiting
        configure_telegram(&store);
        let r_configured = monitor
            .check_page("page_quocanhld", false, false)
            .await
            .expect("configured check");
        assert_eq!(r_configured.notified_count, 1);
        assert_eq!(notifier.sent_ids(), vec!["p_waiting"]);
    }

    #[tokio::test]
    async fn rss_mode_routes_to_rss_fetcher_and_check_all_skips_disabled_pages() {
        let (_dir, store) = make_store();
        configure_telegram(&store);

        // Disable default browser page, add enabled RSS page
        store
            .update_page(
                "page_quocanhld",
                InternalPagePatch {
                    enabled: Some(false),
                    ..Default::default()
                },
            )
            .expect("disable default page");

        let rss_page = store
            .add_page(AddPageRequest {
                url: "https://www.facebook.com/vtv24".to_string(),
                name: Some("VTV24 RSS".to_string()),
                mode: Some("rss".to_string()),
                rss_url: Some("https://rss.example.com/vtv24.xml".to_string()),
                enabled: Some(true),
            })
            .expect("add rss page");

        let rss = MockRssFetcher::new(vec![post("rss_1", "Tin mới RSS", "2 phút", false)]);
        let notifier = MockNotifier::new();
        let monitor = MonitorService::new(
            Arc::clone(&store),
            make_deps(
                MockScraper::with_posts(None, Vec::new()),
                rss.clone(),
                notifier.clone(),
                Arc::new(AtomicBool::new(false)),
                Arc::new(Mutex::new(default_now_ms())),
            ),
        );

        let summary = monitor.trigger_check_now().await;
        assert_eq!(summary.checked, 1);
        assert_eq!(summary.errors, 0);
        assert_eq!(summary.results.len(), 1);
        assert_eq!(summary.results[0].page_id, rss_page.id);

        {
            let recorded_calls = rss.calls.lock().expect("lock calls");
            assert_eq!(recorded_calls.len(), 1);
            assert_eq!(recorded_calls[0].0, "https://rss.example.com/vtv24.xml");
            assert_eq!(recorded_calls[0].1, 5);
        }

        // force_notify_latest delivers even an already-seen post
        let forced = monitor
            .check_single_page(&rss_page.id, true, false)
            .await
            .expect("force notify");
        assert_eq!(forced.notified_count, 1);
        assert_eq!(notifier.sent_ids(), vec!["rss_1"]);
    }

    #[tokio::test]
    async fn deduplicates_consecutive_identical_scrape_errors_on_1_6_12_and_logs_recovery() {
        let (_dir, store) = make_store();
        let scraper = MockScraper::with_posts(None, Vec::new());
        scraper.set_error("Cần đăng nhập Facebook", true);

        let monitor = MonitorService::new(
            Arc::clone(&store),
            make_deps(
                scraper.clone(),
                MockRssFetcher::new(Vec::new()),
                MockNotifier::new(),
                Arc::new(AtomicBool::new(false)),
                Arc::new(Mutex::new(default_now_ms())),
            ),
        );

        for _ in 0..12 {
            let res = monitor
                .check_page("page_quocanhld", false, false)
                .await
                .expect("scrape error returned inside PageCheckResult");
            assert_eq!(res.auth_required, Some(true));
            assert_eq!(res.error.as_deref(), Some("Cần đăng nhập Facebook"));
        }

        let page = store.get_page("page_quocanhld").expect("page");
        assert!(page.auth_required);
        assert_eq!(page.consecutive_errors, 12);

        let err_logs: Vec<_> = store
            .get_logs(50)
            .into_iter()
            .filter(|l| l.level == LogLevel::Error)
            .collect();
        // Logged on attempts 1, 6, 12 only
        assert_eq!(err_logs.len(), 3);
        assert!(err_logs[0].message.contains("lặp lại 12 lần"));

        // Recovery clears error state and logs success
        scraper.set_posts(None, vec![post("p_recovered", "Khôi phục", "1 phút", false)]);
        let ok_res = monitor
            .check_page("page_quocanhld", false, false)
            .await
            .expect("recovered");
        assert_eq!(ok_res.error, None);
        let recovered_page = store.get_page("page_quocanhld").expect("page");
        assert!(!recovered_page.auth_required);
        assert_eq!(recovered_page.consecutive_errors, 0);
        assert_eq!(recovered_page.last_error, None);
        assert!(store
            .get_logs(10)
            .iter()
            .any(|l| l.level == LogLevel::Success && l.message.contains("khôi phục")));
    }

    #[tokio::test]
    async fn fb_h3_sequential_queue_serializes_scrapes_and_browser_close() {
        let (_dir, store) = make_store();
        let events = Arc::new(Mutex::new(Vec::new()));
        let started = Arc::new(Notify::new());
        let gate = Arc::new(Notify::new());

        let scraper = Arc::new(MockScraper {
            result: Mutex::new(Ok(ScrapeResult {
                page_title: Some("Test".to_string()),
                posts: Vec::new(),
            })),
            close_calls: AtomicUsize::new(0),
            events: Arc::clone(&events),
            panic_on_scrape: AtomicBool::new(false),
            started_notify: Some(Arc::clone(&started)),
            gate_notify: Some(Arc::clone(&gate)),
            active_scrapes: AtomicUsize::new(0),
            max_concurrent: AtomicUsize::new(0),
            delay_ms: 0,
        });

        let monitor = MonitorService::new(
            Arc::clone(&store),
            make_deps(
                scraper.clone(),
                MockRssFetcher::new(Vec::new()),
                MockNotifier::new(),
                Arc::new(AtomicBool::new(false)),
                Arc::new(Mutex::new(default_now_ms())),
            ),
        );

        let m1 = Arc::clone(&monitor);
        let check_task = tokio::spawn(async move { m1.check_page("page_quocanhld", false, false).await });

        started.notified().await;
        assert!(monitor.is_checking());

        let m2 = Arc::clone(&monitor);
        let stop_task = tokio::spawn(async move {
            m2.stop_scheduler(true).await;
        });

        // Give stop_task a chance to queue behind queue_lock; browser MUST NOT close yet
        tokio::task::yield_now().await;
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert_eq!(*events.lock().expect("lock events"), vec!["scrape:start"]);

        // Release scrape -> scrape finishes first, THEN browser closes
        gate.notify_one();
        check_task.await.expect("join check").expect("check ok");
        stop_task.await.expect("join stop");

        assert_eq!(
            *events.lock().expect("lock events"),
            vec!["scrape:start", "scrape:end", "browser:close"]
        );
        assert!(!monitor.is_checking());
        assert_eq!(scraper.max_concurrent.load(Ordering::SeqCst), 1);

        // Concurrent check_page calls also strictly serialize
        let scraper2 = Arc::new(MockScraper {
            result: Mutex::new(Ok(ScrapeResult {
                page_title: None,
                posts: vec![post("p1", "Hello", "1 phút", false)],
            })),
            close_calls: AtomicUsize::new(0),
            events: Arc::new(Mutex::new(Vec::new())),
            panic_on_scrape: AtomicBool::new(false),
            started_notify: None,
            gate_notify: None,
            active_scrapes: AtomicUsize::new(0),
            max_concurrent: AtomicUsize::new(0),
            delay_ms: 25,
        });
        let monitor2 = MonitorService::new(
            store,
            make_deps(
                scraper2.clone(),
                MockRssFetcher::new(Vec::new()),
                MockNotifier::new(),
                Arc::new(AtomicBool::new(false)),
                Arc::new(Mutex::new(default_now_ms())),
            ),
        );
        let (a, b) = tokio::join!(
            monitor2.check_page("page_quocanhld", false, false),
            monitor2.check_page("page_quocanhld", false, false),
        );
        assert!(a.is_ok());
        assert!(b.is_ok());
        assert_eq!(
            scraper2.max_concurrent.load(Ordering::SeqCst),
            1,
            "Concurrent page checks must never overlap"
        );
    }

    #[tokio::test]
    async fn login_window_open_skips_check_all_and_rejects_check_page() {
        let (_dir, store) = make_store();
        let login_open = Arc::new(AtomicBool::new(true));
        let monitor = MonitorService::new(
            store,
            make_deps(
                MockScraper::with_posts(None, Vec::new()),
                MockRssFetcher::new(Vec::new()),
                MockNotifier::new(),
                login_open,
                Arc::new(Mutex::new(default_now_ms())),
            ),
        );

        let summary = monitor.check_all_pages(false).await;
        assert_eq!(summary.skipped, Some(true));
        assert_eq!(summary.checked, 0);
        assert!(summary
            .reason
            .as_deref()
            .unwrap_or("")
            .contains("đăng nhập Facebook"));

        let err = monitor
            .check_page("page_quocanhld", false, false)
            .await
            .expect_err("must reject when login window open");
        assert!(matches!(err, AppError::BadRequest(_)));
    }

    #[tokio::test]
    async fn fb_h3_scheduler_reschedules_after_panic_ignores_stale_gen_and_honors_active_hours() {
        let (_dir, store) = make_store();
        store
            .update_settings(SettingsPatch {
                auto_check_enabled: Some(true),
                active_hours_enabled: Some(true),
                active_start_time: Some("16:00".to_string()),
                active_end_time: Some("22:00".to_string()),
                check_interval_min_seconds: Some(json!(13)),
                check_interval_max_seconds: Some(json!(15)),
                ..Default::default()
            })
            .expect("configure active hours");

        // Clock starts inside active hours (17:00)
        let clock_ms = Arc::new(Mutex::new(local_ms(2026, 12, 9, 17, 0)));
        let scraper = MockScraper::with_posts(None, Vec::new());
        scraper.panic_on_scrape.store(true, Ordering::SeqCst);

        let monitor = MonitorService::new(
            Arc::clone(&store),
            make_deps(
                scraper.clone(),
                MockRssFetcher::new(Vec::new()),
                MockNotifier::new(),
                Arc::new(AtomicBool::new(false)),
                Arc::clone(&clock_ms),
            ),
        );

        monitor.start_scheduler();
        let gen1 = monitor.current_scheduler_gen();
        assert!(monitor.get_status().within_active_hours);
        assert!(monitor.get_status().next_run_at.is_some());

        // Even if a tick panics unexpectedly, scheduler catches it, logs error, resets is_checking, and reschedules!
        let next_delay = monitor.run_scheduled_tick(gen1).await;
        assert!(!monitor.is_checking());
        assert!(
            matches!(next_delay, Some(ms) if (13_000..=15_000).contains(&ms)),
            "Scheduler must reschedule in 13..=15s after tick failure, got {next_delay:?}"
        );
        assert!(store
            .get_logs(10)
            .iter()
            .any(|l| l.level == LogLevel::Error && l.message.contains("Lỗi chu kỳ kiểm tra tự động")));

        // Move clock outside active hours (23:00) -> logs idle once, closes browser safely, waits 20s
        scraper.panic_on_scrape.store(false, Ordering::SeqCst);
        *clock_ms.lock().expect("lock clock") = local_ms(2026, 12, 9, 23, 0);
        assert!(!monitor.get_status().within_active_hours);

        let idle_delay_1 = monitor.run_scheduled_tick(gen1).await;
        assert_eq!(idle_delay_1, Some(IDLE_WAIT_MS));
        assert_eq!(scraper.close_count(), 1);
        assert_eq!(monitor.get_status().last_delay_seconds, None);

        // Second idle tick must NOT call close_browser again
        let idle_delay_2 = monitor.run_scheduled_tick(gen1).await;
        assert_eq!(idle_delay_2, Some(IDLE_WAIT_MS));
        assert_eq!(scraper.close_count(), 1);

        // Move clock back inside active hours (18:00) -> resumes scanning and sets last_delay_seconds
        *clock_ms.lock().expect("lock clock") = local_ms(2026, 12, 9, 18, 0);
        let active_delay = monitor.run_scheduled_tick(gen1).await;
        assert!(matches!(active_delay, Some(ms) if (13_000..=15_000).contains(&ms)));
        assert!(monitor.get_status().last_delay_seconds.is_some());

        // Restart bumps generation so gen1 becomes stale
        monitor.restart_scheduler();
        let gen2 = monitor.current_scheduler_gen();
        assert!(gen2 > gen1);
        assert_eq!(monitor.run_scheduled_tick(gen1).await, None);

        // Stop clears next_run_at and rejects gen2 as stale
        monitor.stop_scheduler(false).await;
        assert_eq!(monitor.get_status().next_run_at, None);
        assert_eq!(monitor.get_status().last_delay_seconds, None);
        assert_eq!(monitor.run_scheduled_tick(gen2).await, None);
        assert_eq!(monitor.get_status().next_run_at, None);
    }

    #[test]
    fn seen_ring_buffer_caps_at_300_preserving_newest_first_order() {
        let new_items = (0..10).map(|i| format!("new_{i}"));
        let existing_items = (0..300).map(|i| format!("old_{i}"));
        let merged = merge_unique_capped(new_items, existing_items, MAX_SEEN_ITEMS);

        assert_eq!(merged.len(), 300);
        assert_eq!(merged[0], "new_0");
        assert_eq!(merged[9], "new_9");
        assert_eq!(merged[10], "old_0");
        assert_eq!(merged[299], "old_289");
        assert!(!merged.contains(&"old_290".to_string()));
    }
}
