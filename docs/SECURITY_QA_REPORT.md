# Security & QA Audit Report — `fb-telegram-notifier-rs`

> **Auditor**: Agent 12 (QA & Security Auditor)  
> **Target Project**: `C:\Users\Admin\.gemini\antigravity\scratch\fb-telegram-notifier-rs`  
> **Legacy Reference (Read-Only, Verified Untouched)**: `C:\Users\Admin\.gemini\antigravity\scratch\fb-telegram-notifier`  
> **Baseline Spec**: `docs/ARCHITECTURE.md` (§9 Security Checklist) & `docs/TEAM_PLAN.md` (§6 Traceability Matrix)  
> **Overall Verdict**: **PASS — 100% Functional & Security Parity Achieved (0 Critical, 0 High, 0 Medium Findings)**

---

## 1. Test Execution Summary

All unit, binary, and integration test suites execute **100% offline** and **sandbox-safe** (zero OS TCP socket binds; Axum tested via `tower::ServiceExt::oneshot`; DNS/HTTP/Telegram/Browser/Clock dependencies injected via mock traits).

| Test Target | Suite Scope | Passed | Failed | Ignored | Duration |
| --- | --- | :---: | :---: | :---: | :---: |
| `src/lib.rs` (unit) | All library modules (`config`, `error`, `models`, `utils/*`, `services/*`, `server`) | **133** | 0 | 0 | 2.08s |
| `src/bin/fb_login.rs` (unit) | CDP cookie parsing, target selection, server URL normalization, `FB-M4` | **4** | 0 | 0 | 0.00s |
| `tests/core_tests.rs` | Full Rust integration port of legacy `tests/core.test.js` (+ Store CRUD caps) | **13** | 0 | 0 | 1.62s |
| `tests/security_regression_tests.rs` | End-to-end `FB-C1`..`FB-L2` & `FB-REG1`..`FB-REG3` security/regression suite | **20** | 0 | 0 | 0.41s |
| `tests/frontend_regression_tests.rs` | Static XSS/CSRF/DOM/launcher audit mirroring `tests/regression_frontend.test.js` | **7** | 0 | 0 | 0.01s |
| **TOTAL** | **All Automated Verification Targets** | **177** | **0** | **0** | **~4.12s** |

### Verification Commands Executed

```powershell
cargo test --offline
cargo clippy --offline --all-targets
cargo clippy --offline --test core_tests --test security_regression_tests --test frontend_regression_tests
```

- **`cargo test --offline`**: **Exit 0 — 177/177 passed, 0 failed, 0 ignored**.
- **Integration tests Clippy (`tests/*.rs`)**: **0 warnings, 0 errors**.
- **Library & binary Clippy (`src/*.rs`)**: **0 errors**, **0 security/correctness warnings in production code** (6 minor style warnings in `src/` + 2 warnings in `#[cfg(test)]` blocks — see Finding `LOW-02`).
- **Legacy Repository Integrity**: Confirmed `C:\Users\Admin\.gemini\antigravity\scratch\fb-telegram-notifier` was **never modified** (read-only inspection only).
- **Stray File Check**: Confirmed **no** stray `Telegram` file exists in `fb-telegram-notifier-rs` root.

---

## 2. Security & Regression Parity Matrix (`FB-C1`..`FB-L2`, `FB-REG1`..`FB-REG3`)

| ID | Control / Invariant | Audited Module(s) | Automated Verification Test(s) | Status |
| :---: | --- | --- | --- | :---: |
| **FB-C1** | Default loopback bind (`127.0.0.1`); fail-closed non-loopback refusal without `FB_API_TOKEN` | `config.rs`, `main.rs` | `fb_c1_validate_bind_config` | **PASS** |
| **FB-C1** | Host header allowlist on ALL `/api/*` incl. `/api/health` (missing/duplicate/foreign `Host` blocked `403`); optional `FB_API_TOKEN` (`401`/`403`/`200`, `X-API-Token` & `Bearer`, timing-safe); CSRF (`Sec-Fetch-Site`, `Origin`/`Referer`, `X-Requested-With`); 2MB body cap (`413`) | `server.rs`, `telegram.rs` | `fb_c1_api_middleware_host_token_csrf` | **PASS** |
| **FB-C1** | Secret redaction in `GET /api/state` & `PUT /api/settings` (`telegramBotToken`, `botAccessPin`, `chromePath`, no `pinVersion`); empty-input secret preservation; `chromePath` rejected (`400`) even when `""` or `null` | `models.rs`, `store.rs`, `server.rs` | `fb_c1_masked_state_and_chrome_path_rejection` | **PASS** |
| **FB-C3 / FB-C1** | `validate_browser_executable_path` blocks UNC (`\\`, `//`, `\\?\UNC\`), relative/`..`, control chars, `cmd.exe`/`powershell.exe`, directories; allows Chromium allowlist; zero shell interpolation in `build_login_browser_args` | `browser_finder.rs`, `facebook_scraper.rs`, `bin/fb_login.rs` | `fb_c3_and_fb_c1_browser_finder_and_safe_launch` | **PASS** |
| **FB-C2** | Fail-closed `allowPublicBotAccess=false`; `/id` pre-auth; Admin vs Subscriber RBAC (`/add`, `/toggle`, `/remove`, `/check`, `toggle:*`, `menu:check`, `menu:addhelp` Admin-only); immediate revocation on private toggle; PIN rotation & clear (`pinVersion` + `pinDigest`); timing-safe PIN compare (`subtle`) + 5-failure/15m per-chat lockout | `models.rs`, `store.rs`, `telegram.rs` | `fb_c2_telegram_rbac_pin_rotation_and_lockout` | **PASS** |
| **FB-H1** | `sanitize_http_url` blocks `javascript:`, `data:`, `vbscript:`, `file:`, `ftp:`, control chars, relative/protocol-relative URLs; RSS/Atom & Telegram HTML XSS neutralization; zero inline `on*=` handlers & sanitized `href`/`src` in `public/index.html` & `public/app.js` | `network_safety.rs`, `rss_fetcher.rs`, `telegram.rs`, `public/*` | `fb_h1_xss_url_sanitization_and_telegram_html`, `frontend_fb_h1_*` | **PASS** |
| **FB-H2** | Atomic `tmp` + `rename` writes with Windows lock retries; corrupt JSON & non-object root backed up to `store.json.corrupt.<ts>.bak`; transient I/O errors (incl. Windows exclusive lock) NEVER wipe `store.json`; `bulk_toggle_pages` performs single atomic save (`save_count` delta == 1) | `store.rs` | `fb_h2_store_atomic_recovery_and_single_bulk_save` | **PASS** |
| **FB-H3** | `MonitorService` FIFO `queue_lock` queues `close_browser_safely()` behind active scrapes; generation-counted `run_scheduled_tick` catches panics/errors & reschedules, ignoring stale `scheduler_gen`; `SharedBrowserPool` mutex serializes concurrent launches & detects crashes/disconnects | `monitor.rs`, `facebook_scraper.rs`, `server.rs` | `fb_h3_monitor_resilience_and_browser_pool_mutex` | **PASS** |
| **FB-H4** | SSRF blocks all private/reserved IPv4 & IPv6 CIDRs (incl. NAT64, 6to4, ULA, metadata, CGNAT, unparseable fail-closed), obfuscated IPv4, DNS rebinding with IP pinning (`resolve_to_addrs`), cross-hop redirects to metadata, 5-redirect cap, 2MB RSS cap & timeout, 10MB Telegram `sendPhoto` fallback cap, `add_page`/`update_page` `rssUrl` validation | `network_safety.rs`, `rss_fetcher.rs`, `telegram.rs`, `store.rs` | `fb_h4_ssrf_ip_dns_redirect_caps_and_rss_validation` | **PASS** |
| **FB-H5** | Runtime `.env` overrides `store.json` (`TELEGRAM_BOT_TOKEN`, `TELEGRAM_CHAT_ID`, `BOT_ACCESS_PIN`, `CHROME_PATH`), never persists env secrets or `chromePath` to disk, scrubs legacy `chromePath`, and invalidates stale subscribers on env `BOT_ACCESS_PIN` rotation | `config.rs`, `store.rs`, `telegram.rs` | `fb_h5_env_precedence_and_no_secret_persistence` | **PASS** |
| **FB-M1** | Telegram `poll_gen` prevents overlapping `getUpdates` loops across `restart_polling()`; exponential backoff & bot token redaction (`/bot<REDACTED>`) in all error logs | `telegram.rs` | `fb_m1_telegram_poll_gen_and_token_redaction` | **PASS** |
| **FB-M2** | Scraper omits `--no-sandbox` on Windows (even if `CHROMIUM_NO_SANDBOX=true`); structured `detect_pinned_from_story` avoids `{"is_pinned": false}` false positives; `does_story_match_tracked_page` filters foreign actors & skips `comments`/`feedback`/`attached_story` | `facebook_scraper.rs` | `fb_m2_scraper_windows_sandbox_pinned_and_actor_filter` | **PASS** |
| **FB-M3** | Monitor persists `seenPostIds`/`seenFingerprints` ONLY after successful Telegram delivery; failed and subsequent batch posts retry in chronological order without duplicates | `monitor.rs` | `fb_m3_monitor_mark_seen_only_after_send` | **PASS** |
| **FB-M4** | `should_preserve_session_on_close` preserves session on `< 1500ms` or pre-check close; `POST /api/browser/login` awaits `close_browser_safely()` before spawn and handles async/sync spawn failures gracefully; `DELETE /api/browser/session` awaits close & returns `409` if login open | `browser_finder.rs`, `bin/fb_login.rs`, `server.rs` | `fb_m4_login_session_preservation_and_spawn_errors` | **PASS** |
| **FB-M5** | (1) VN/EN date parsing & year rollover (no 2001 bug); (2) single-pass XML entity decode (`&amp;lt;` -> `&lt;`, emoji `> 0xFFFF`, `<guid>` IDs); (3) strict `facebook.com`/`fb.com` host check; (4) `escape_html` quotes & `maxPostAgeMinutes == 0` display + unlimited-age monitor behavior | `post_age.rs`, `rss_fetcher.rs`, `facebook_url.rs`, `telegram.rs`, `monitor.rs` | `fb_m5_parser_rss_url_and_telegram_edge_cases` | **PASS** |
| **FB-M6** | `PATCH /api/pages/:id` strict 5-field allowlist; `PATCH /api/subscribers/:chatId` strict 3-field allowlist; `PUT /api/settings` `maxPostAgeMinutes` blank/null/`"0"`/`0` coercion; frontend `busyActions` guards during 5s polling | `models.rs`, `store.rs`, `server.rs`, `public/app.js` | `fb_m6_patch_allowlist_and_settings_coercion`, `frontend_fb_m6_*` | **PASS** |
| **FB-L1** | `start.bat` & `login-facebook.bat` escape `-^>`, poll `/api/health`, target Rust binaries; zero stray `Telegram` file | `start.bat`, `login-facebook.bat` | `frontend_fb_l1_batch_launchers_escape_arrow_health_wait_and_no_stray_telegram_file` | **PASS** |
| **FB-L2** | `has_auth_cookies()` requires BOTH `c_user` AND `xs`; static `ServeDir` isolates `public/` and never exposes `.env` or `data/store.json`; HTML security defaults (`allowPublicBotAccess` unchecked, `chromePathDisplay` readonly disabled) & 100% `$('id')` DOM integrity | `store.rs`, `server.rs`, `public/index.html`, `public/app.js` | `fb_l1_l2_auth_cookies_and_static_file_isolation`, `frontend_fb_l2_*`, `frontend_dom_integrity_*` | **PASS** |
| **FB-REG1** | `quote_windows_arg` safe escaping + zero PowerShell `ConvertFrom-Json` / shell spawning across `fb_login.rs` & `facebook_scraper.rs` | `browser_finder.rs`, `bin/fb_login.rs`, `facebook_scraper.rs` | `fb_reg1_windows_arg_quoting_no_powershell` | **PASS** |
| **FB-REG2** | Internal Telegram `getUpdates` timeout reschedules polling with backoff; external `stop_polling()` exits cleanly without rescheduling | `telegram.rs` | `fb_reg2_telegram_timeout_vs_external_stop` | **PASS** |
| **FB-REG3** | Telegram `call_api` retries HTTP `429` respecting `parameters.retry_after` (`(retry_after + 0.5) * 1000` ms) | `telegram.rs` | `fb_reg3_telegram_429_retry_after` | **PASS** |

---

## 3. Codebase Security & Concurrency Audit

### 3.1 Static Safety Verification

- **Memory Safety (`unsafe` scan)**: **0 `unsafe` blocks** across the entire `src/` tree.
- **UTF-8 Slicing Audit**: Audited every `[..N]` / `[N..]` expression in `src/`. All 5 matches (`src/server.rs:296, 427`, `src/services/store.rs:437, 1622`, `src/services/telegram.rs:2530`) operate exclusively on verified ASCII prefixes, `find()` ASCII delimiters, hex output, or `&[&str]` slices. Zero UTF-8 panic risks on Vietnamese diacritics or emoji.
- **Security Improvements Beyond Legacy Node.js**:
  1. **True DNS-Rebinding Pinning & Proxy Bypass Immunity (`src/utils/network_safety.rs`)**: `ReqwestRawHttpClient` sets `.no_proxy()`, disables automatic redirects (`Policy::none()`), pins validated DNS results via `.resolve_to_addrs(domain, &socket_addrs)` on every hop, strips `Authorization`/`Cookie`/`Proxy-Authorization` across cross-origin redirects, and blocks RFC 2765 (`::ffff:0:0:0/96`), RFC 8215 (`64:ff9b:1::/48`), and 6to4 (`2002::/16`) private embeddings.
  2. **Zero Shell / Zero PowerShell Execution (`src/bin/fb_login.rs`, `src/services/facebook_scraper.rs`)**: Chromium is launched directly via `tokio::process::Command::new` (`CreateProcessW` on Windows), eliminating shell-quoting and PowerShell `ConvertFrom-Json` attack/bug surfaces entirely.
  3. **Hardened `Host` Header Validation (`src/server.rs:401-420`)**: Rejects duplicate `Host` headers, `Host`/URI-authority mismatches, and embedded control/`/`/`\`/`@` characters in addition to the loopback/configured-host allowlist.

### 3.2 Audit Findings (Non-Blocking Polish / Defense-in-Depth)

**Critical: 0 | High: 0 | Medium: 0 | Low: 4 | Informational: 1**

| ID | Severity | Location | Finding & Recommendation | Owner |
| :---: | :---: | --- | --- | :---: |
| **LOW-01** | Low | `src/services/facebook_scraper.rs:912` | `finalize_scraped_posts()` cleans `raw.raw_url` via `clean_facebook_post_url`, but preserves `raw.image_url` without running `sanitize_http_url()`. Both downstream sinks (`src/services/telegram.rs:1009` and `public/app.js:538`) already sanitize `image_url`, so there is **no exploitable XSS/SSRF**; however, sanitizing `raw.image_url` in `finalize_scraped_posts()` would add defense-in-depth at ingestion time. | Agent 7 |
| **LOW-02** | Low | `src/services/monitor.rs:1950` (test), `src/server.rs:303,1135,2079`, `src/services/facebook_scraper.rs:2097`, `src/services/telegram.rs:726,780,818` | `cargo clippy --all-targets` reports 1 `clippy::await_holding_lock` inside a unit test (`src/services/monitor.rs:1950`, not production code), 6 minor style warnings in `lib` (`question_mark`, `manual_find`, `unnecessary_sort_by`, `explicit_auto_deref` ×2, `too_many_arguments`), and 1 `type_complexity` in `server.rs` unit test. Recommend dropping the test lock before `.await` and tidying the 6 style warnings for a warning-free `cargo clippy --all-targets`. | Agents 7, 8, 9, 10 |
| **LOW-03** | Low | `src/services/store.rs:1008-1044` | `Store::add_page()` rejects duplicate normalized Facebook page URLs, while `Store::update_page()` does not check whether an updated `url` collides with another existing page's URL (matches legacy `store.js` behavior). Recommend rejecting cross-page URL collisions in `update_page()`. | Agent 5 |
| **LOW-04** | Low | `src/services/telegram.rs:525, 1624-1628` | `pin_attempts` map has no size cap/eviction for expired lockouts (bounded to distinct `chat_id`s sending `/unlock` when public access + PIN are enabled). Also matching legacy `telegram.js:662`, failed attempts do not reset to `0` after cooldown expires until a valid PIN succeeds (strict anti-brute-force, minor UX trade-off). Recommend pruning expired entries when `pin_attempts.len() > 1000`. | Agent 8 |
| **INFO-01** | Info | `README.md:13, 146, 159` | Documentation mentions `data/cookies.json` and `fb-session.json`, whereas actual files written by `Store` (matching legacy `store.js`) are `data/fb-cookies.json` and `data/fb-session-status.json`. Recommend updating those 3 paths in `README.md`. | Agent 11 |

---

## 4. Sign-Off Recommendation

All **177 automated tests** pass (`0` failures, `0` ignored), all **`FB-C1`..`FB-L2`** and **`FB-REG1`..`FB-REG3`** controls are verified end-to-end, static analysis confirms **0 `unsafe` blocks** and **0 UTF-8 slice hazards**, and the legacy Node.js project remains **100% untouched**.

**QA & Security Audit Status**: **APPROVED FOR RELEASE SIGN-OFF** (with optional cleanup of `LOW-01`..`INFO-01` at Tech Leader discretion).
