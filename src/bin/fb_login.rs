use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::{Duration, Instant};

use serde_json::{json, Value};

use fb_telegram_notifier::error::{AppError, AppResult};
use fb_telegram_notifier::models::StoredCookie;
use fb_telegram_notifier::services::facebook_scraper::{kill_pid_tree, CdpConnection};
use fb_telegram_notifier::services::store::Store;
use fb_telegram_notifier::utils::browser_finder::{
    build_login_browser_args, find_browser_executable, get_browser_display_name,
    should_preserve_session_on_close, validate_browser_executable_path,
};

const CDP_READY_TIMEOUT_MS: u64 = 20_000;
const COOKIE_POLL_INTERVAL_MS: u64 = 1_500;
const BANNER_AUTOCLOSE_DELAY_SECS: u64 = 3;

#[derive(Debug, Clone, PartialEq, Eq)]
struct CookieCheckOutcome {
    logged_in: bool,
    cookies: Vec<StoredCookie>,
    ok: bool,
}

fn allocate_loopback_port() -> AppResult<u16> {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").map_err(|e| {
        AppError::Internal(format!("Không thể cấp phát cổng debug cục bộ: {e}"))
    })?;
    let port = listener
        .local_addr()
        .map_err(|e| AppError::Internal(format!("Không đọc được cổng debug cục bộ: {e}")))?
        .port();
    drop(listener);
    Ok(port)
}

fn remove_pid_file_safe(pid_file: &Path) {
    let _ = std::fs::remove_file(pid_file);
}

fn is_facebook_cookie_domain(domain: &str) -> bool {
    let lower = domain.trim().trim_start_matches('.').to_ascii_lowercase();
    lower == "facebook.com" || lower.ends_with(".facebook.com")
}

fn normalize_cdp_same_site(raw: Option<&str>) -> String {
    match raw
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase()
        .as_str()
    {
        "strict" => "Strict".to_string(),
        "none" | "no_restriction" => "None".to_string(),
        _ => "Lax".to_string(),
    }
}

fn parse_cdp_cookies_to_stored(raw_cookies: &[Value]) -> Vec<StoredCookie> {
    raw_cookies
        .iter()
        .filter_map(|item| {
            let obj = item.as_object()?;
            let name = obj.get("name")?.as_str()?.trim();
            if name.is_empty() {
                return None;
            }
            let value = obj.get("value")?.as_str()?.to_string();
            let domain = obj
                .get("domain")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or(".facebook.com")
                .to_string();

            if !is_facebook_cookie_domain(&domain) {
                return None;
            }

            let path = obj
                .get("path")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("/")
                .to_string();
            let http_only = obj
                .get("httpOnly")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let secure = obj.get("secure").and_then(Value::as_bool).unwrap_or(true);
            let same_site = normalize_cdp_same_site(obj.get("sameSite").and_then(Value::as_str));
            let expires = obj
                .get("expires")
                .and_then(Value::as_f64)
                .filter(|v| v.is_finite())
                .map(|v| v.floor() as i64)
                .unwrap_or(-1);

            Some(StoredCookie {
                name: name.to_string(),
                value,
                domain,
                path,
                http_only,
                secure,
                same_site,
                expires,
            })
        })
        .collect()
}

fn evaluate_facebook_auth_cookies(raw_cookies: &[Value]) -> CookieCheckOutcome {
    let cookies = parse_cdp_cookies_to_stored(raw_cookies);
    let has_c_user = cookies.iter().any(|c| {
        c.name == "c_user"
            && !c.value.is_empty()
            && c.value.bytes().all(|b| b.is_ascii_digit())
    });
    let has_xs = cookies
        .iter()
        .any(|c| c.name == "xs" && !c.value.trim().is_empty());

    CookieCheckOutcome {
        logged_in: has_c_user && has_xs,
        cookies,
        ok: true,
    }
}

fn select_active_facebook_target_ws_url(targets: &[Value]) -> Option<String> {
    let page_targets: Vec<&Value> = targets
        .iter()
        .filter(|t| t.get("type").and_then(Value::as_str) == Some("page"))
        .collect();

    let preferred = page_targets.iter().copied().find(|t| {
        t.get("url")
            .and_then(Value::as_str)
            .is_some_and(|u| u.to_ascii_lowercase().contains("facebook.com"))
    });

    preferred
        .or_else(|| page_targets.first().copied())
        .and_then(|t| t.get("webSocketDebuggerUrl").and_then(Value::as_str))
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
}

async fn fetch_facebook_auth_cookies(
    browser_cdp: &CdpConnection,
    debug_port: u16,
) -> CookieCheckOutcome {
    // Primary path: browser-level Storage.getCookies
    if let Ok(res) = browser_cdp
        .send_command_with_timeout("Storage.getCookies", json!({}), 5_000)
        .await
    {
        if let Some(arr) = res.get("cookies").and_then(Value::as_array) {
            return evaluate_facebook_auth_cookies(arr);
        }
    }

    // Fallback path: page-level Network.getCookies for https://www.facebook.com
    if let Ok(targets) = CdpConnection::list_targets(debug_port, 3_000).await {
        if let Some(ws_url) = select_active_facebook_target_ws_url(&targets) {
            if let Ok(page_cdp) = CdpConnection::connect(&ws_url).await {
                let res = page_cdp
                    .send_command_with_timeout(
                        "Network.getCookies",
                        json!({ "urls": ["https://www.facebook.com"] }),
                        5_000,
                    )
                    .await;
                page_cdp.close().await;
                if let Ok(val) = res {
                    if let Some(arr) = val.get("cookies").and_then(Value::as_array) {
                        return evaluate_facebook_auth_cookies(arr);
                    }
                }
            }
        }
    }

    CookieCheckOutcome {
        logged_in: false,
        cookies: Vec::new(),
        ok: false,
    }
}

async fn inject_confirmation_banner(debug_port: u16) {
    let Ok(targets) = CdpConnection::list_targets(debug_port, 3_000).await else {
        return;
    };
    let Some(ws_url) = select_active_facebook_target_ws_url(&targets) else {
        return;
    };
    let Ok(page_cdp) = CdpConnection::connect(&ws_url).await else {
        return;
    };

    let banner_js = r#"(() => {
        if (!document.body) return false;
        const banner = document.createElement('div');
        banner.style.cssText = 'position:fixed;top:16px;left:50%;transform:translateX(-50%);z-index:999999;background:#16a34a;color:#fff;padding:14px 24px;border-radius:10px;font-size:16px;font-weight:700;box-shadow:0 8px 24px rgba(0,0,0,0.35);font-family:sans-serif;';
        banner.textContent = '✅ Đã lưu đăng nhập Facebook thành công! Cửa sổ sẽ tự đóng sau 3 giây...';
        document.body.appendChild(banner);
        return true;
    })()"#;

    let _ = page_cdp
        .send_command_with_timeout(
            "Runtime.evaluate",
            json!({
                "expression": banner_js,
                "returnByValue": true,
            }),
            3_000,
        )
        .await;
    page_cdp.close().await;
}

fn build_server_check_all_url(raw_host: &str, raw_port: &str) -> String {
    let trimmed_host = raw_host.trim();
    let target_host = match trimmed_host {
        "" | "0.0.0.0" | "::" | "[::]" => "127.0.0.1".to_string(),
        h if h.contains(':') && !h.starts_with('[') => format!("[{h}]"),
        h => h.to_string(),
    };
    let port = raw_port
        .trim()
        .parse::<u16>()
        .ok()
        .filter(|&p| p > 0)
        .unwrap_or(3456);
    format!("http://{target_host}:{port}/api/check-all")
}

async fn notify_running_server_check_all() {
    let raw_host = std::env::var("HOST").unwrap_or_default();
    let raw_port = std::env::var("PORT").unwrap_or_default();
    let url = build_server_check_all_url(&raw_host, &raw_port);
    let api_token = std::env::var("FB_API_TOKEN")
        .map(|v| v.trim().to_string())
        .unwrap_or_default();

    let Ok(client) = reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(10))
        .build()
    else {
        return;
    };

    let mut req = client.post(&url).header("X-Requested-With", "fetch");
    if !api_token.is_empty() {
        req = req.header("X-API-Token", api_token);
    }
    let _ = req.send().await;
}

async fn close_browser_cleanly(
    browser_cdp: Option<&CdpConnection>,
    child: &mut tokio::process::Child,
    browser_pid: Option<u32>,
) {
    if let Some(cdp) = browser_cdp {
        let _ = tokio::time::timeout(
            Duration::from_secs(2),
            cdp.send_command_with_timeout("Browser.close", json!({}), 2_000),
        )
        .await;
        cdp.close().await;
    }

    let exited = tokio::time::timeout(Duration::from_secs(2), child.wait())
        .await
        .is_ok();
    if !exited {
        if let Some(pid) = browser_pid {
            kill_pid_tree(pid);
        }
        let _ = child.start_kill();
        let _ = tokio::time::timeout(Duration::from_secs(2), child.wait()).await;
    }
}

async fn run_login_flow() -> AppResult<i32> {
    dotenvy::dotenv().ok();

    let data_dir = std::env::var("FB_DATA_DIR")
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("data"));

    let store = Store::new(data_dir)?;
    let settings = store.get_settings();
    let custom_chrome =
        (!settings.chrome_path.trim().is_empty()).then_some(settings.chrome_path.as_str());

    let Some(found_exe) = find_browser_executable(custom_chrome, store.env()) else {
        eprintln!("❌ Không tìm thấy Cốc Cốc / Chrome / Edge trên máy.");
        return Ok(1);
    };

    let exe_check = validate_browser_executable_path(&found_exe, true);
    let executable_path = match (exe_check.valid, exe_check.path) {
        (true, Some(p)) => p,
        _ => {
            eprintln!(
                "❌ Đường dẫn trình duyệt không hợp lệ: {}",
                exe_check
                    .reason
                    .unwrap_or_else(|| "không hợp lệ".to_string())
            );
            return Ok(1);
        }
    };

    let browser_name = get_browser_display_name(Some(&executable_path));
    std::fs::create_dir_all(store.profile_dir())?;
    let profile_dir_str = store.profile_dir().to_string_lossy().into_owned();

    println!(
        "🌐 Đang mở cửa sổ {browser_name} (hiện nổi) với thư mục phiên riêng: {profile_dir_str}"
    );

    let pid_file = store.data_dir().join("fb-login.pid");
    let previously_logged_in = store.get_session_status().logged_in;
    let session_started_at = Instant::now();

    // Clean any stale PID file from a previous failed attempt
    remove_pid_file_safe(&pid_file);

    let debug_port = allocate_loopback_port()?;
    let (validated_exe, browser_args) =
        build_login_browser_args(&executable_path, &profile_dir_str, debug_port)?;

    // Direct OS process launch via CreateProcessW / execvp — ZERO shell or PowerShell interpolation (FB-C1, FB-REG1)
    let mut cmd = tokio::process::Command::new(&validated_exe);
    cmd.args(&browser_args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());

    let mut child = cmd
        .spawn()
        .map_err(|e| AppError::Internal(format!("Không thể mở trình duyệt {browser_name}: {e}")))?;
    let browser_pid = child.id();

    if let Some(pid) = browser_pid {
        let _ = std::fs::write(&pid_file, pid.to_string());
    }

    let cdp_connect_result: AppResult<CdpConnection> = async {
        let version = CdpConnection::wait_for_version(debug_port, CDP_READY_TIMEOUT_MS).await?;
        let ws_url = version
            .get("webSocketDebuggerUrl")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                AppError::Internal(
                    "Trình duyệt không trả về webSocketDebuggerUrl từ CDP".to_string(),
                )
            })?;
        CdpConnection::connect(ws_url).await
    }
    .await;

    let browser_cdp = match cdp_connect_result {
        Ok(conn) => conn,
        Err(err) => {
            close_browser_cleanly(None, &mut child, browser_pid).await;
            remove_pid_file_safe(&pid_file);
            return Err(err);
        }
    };

    let mut detected_login = false;
    let mut completed_cookie_check = false;
    let mut interrupted_by_signal = false;

    // Immediate initial cookie check (do not wait 1.5s if user is already logged in)
    let initial_check = fetch_facebook_auth_cookies(&browser_cdp, debug_port).await;
    if initial_check.ok {
        completed_cookie_check = true;
    }

    if initial_check.logged_in {
        detected_login = true;
        let _ = store.save_session_status(true);
        let _ = store.save_cookies_list(&initial_check.cookies);
        println!(
            "✅ Đã phát hiện đăng nhập Facebook thành công! Tự đóng cửa sổ {browser_name} sau {BANNER_AUTOCLOSE_DELAY_SECS} giây..."
        );
        inject_confirmation_banner(debug_port).await;

        tokio::select! {
            _ = tokio::time::sleep(Duration::from_secs(BANNER_AUTOCLOSE_DELAY_SECS)) => {}
            _ = tokio::signal::ctrl_c() => {
                interrupted_by_signal = true;
            }
            _ = browser_cdp.wait_closed() => {}
        }

        close_browser_cleanly(Some(&browser_cdp), &mut child, browser_pid).await;
    } else {
        let mut poll_ticker = tokio::time::interval(Duration::from_millis(COOKIE_POLL_INTERVAL_MS));
        poll_ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        poll_ticker.tick().await; // consume immediate tick

        let ctrl_c = tokio::signal::ctrl_c();
        tokio::pin!(ctrl_c);

        loop {
            tokio::select! {
                _ = &mut ctrl_c => {
                    interrupted_by_signal = true;
                    break;
                }
                _ = child.wait() => {
                    break;
                }
                _ = browser_cdp.wait_closed() => {
                    break;
                }
                _ = poll_ticker.tick() => {
                    let check = fetch_facebook_auth_cookies(&browser_cdp, debug_port).await;
                    if check.ok {
                        completed_cookie_check = true;
                    }
                    if check.logged_in {
                        detected_login = true;
                        let _ = store.save_session_status(true);
                        let _ = store.save_cookies_list(&check.cookies);
                        println!(
                            "✅ Đã phát hiện đăng nhập Facebook thành công! Tự đóng cửa sổ {browser_name} sau {BANNER_AUTOCLOSE_DELAY_SECS} giây..."
                        );
                        inject_confirmation_banner(debug_port).await;

                        tokio::select! {
                            _ = tokio::time::sleep(Duration::from_secs(BANNER_AUTOCLOSE_DELAY_SECS)) => {}
                            _ = &mut ctrl_c => {
                                interrupted_by_signal = true;
                            }
                            _ = browser_cdp.wait_closed() => {}
                        }
                        break;
                    }
                }
            }
        }

        close_browser_cleanly(Some(&browser_cdp), &mut child, browser_pid).await;
    }

    remove_pid_file_safe(&pid_file);

    if interrupted_by_signal && !detected_login {
        return Ok(0);
    }

    let elapsed_ms = session_started_at.elapsed().as_millis() as u64;

    if detected_login {
        let _ = store.save_session_status(true);
        println!("✅ Đã lưu phiên đăng nhập Facebook thành công!");
        // When run standalone (not spawned by server), ask running server to rescan pages
        if std::env::var("FB_LOGIN_MANAGED_BY_SERVER")
            .ok()
            .as_deref()
            != Some("1")
        {
            notify_running_server_check_all().await;
        }
    } else if should_preserve_session_on_close(
        elapsed_ms,
        completed_cookie_check,
        previously_logged_in,
    ) {
        println!(
            "ℹ️ Cửa sổ {browser_name} đóng sớm ({elapsed_ms}ms) — giữ nguyên trạng thái phiên đăng nhập trước đó."
        );
    } else {
        let _ = store.save_session_status(false);
        println!("⚠️ Cửa sổ {browser_name} đã đóng nhưng chưa phát hiện đăng nhập Facebook.");
    }

    Ok(0)
}

#[tokio::main]
async fn main() {
    match run_login_flow().await {
        Ok(code) => {
            if code != 0 {
                std::process::exit(code);
            }
        }
        Err(err) => {
            eprintln!("❌ Lỗi: {err}");
            std::process::exit(1);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn evaluate_facebook_auth_cookies_requires_numeric_c_user_and_non_empty_xs() {
        let valid_raw = vec![
            json!({
                "name": "c_user",
                "value": "100012345678",
                "domain": ".facebook.com",
                "path": "/",
                "httpOnly": false,
                "secure": true,
                "sameSite": "None",
                "expires": 1800000000.9
            }),
            json!({
                "name": "xs",
                "value": "42%3Aabcdef%3A2",
                "domain": ".facebook.com",
                "path": "/",
                "httpOnly": true,
                "secure": true,
                "sameSite": "None",
                "expires": 1800000000.0
            }),
            // Unrelated domain cookie must be filtered out
            json!({
                "name": "other",
                "value": "val",
                "domain": ".google.com",
                "path": "/"
            }),
        ];

        let outcome = evaluate_facebook_auth_cookies(&valid_raw);
        assert!(outcome.ok);
        assert!(outcome.logged_in);
        assert_eq!(outcome.cookies.len(), 2);
        assert_eq!(outcome.cookies[0].expires, 1_800_000_000);

        // Non-numeric c_user must be rejected
        let bad_c_user = vec![
            json!({ "name": "c_user", "value": "not-digits", "domain": ".facebook.com" }),
            json!({ "name": "xs", "value": "valid_xs", "domain": ".facebook.com" }),
        ];
        assert!(!evaluate_facebook_auth_cookies(&bad_c_user).logged_in);

        // Missing xs must be rejected
        let missing_xs = vec![
            json!({ "name": "c_user", "value": "100012345678", "domain": ".facebook.com" }),
        ];
        assert!(!evaluate_facebook_auth_cookies(&missing_xs).logged_in);

        // Blank xs must be rejected
        let blank_xs = vec![
            json!({ "name": "c_user", "value": "100012345678", "domain": ".facebook.com" }),
            json!({ "name": "xs", "value": "   ", "domain": ".facebook.com" }),
        ];
        assert!(!evaluate_facebook_auth_cookies(&blank_xs).logged_in);
    }

    #[test]
    fn select_active_facebook_target_prefers_facebook_page_over_other_targets() {
        let targets = vec![
            json!({
                "type": "service_worker",
                "url": "https://www.facebook.com/sw.js",
                "webSocketDebuggerUrl": "ws://127.0.0.1:9222/devtools/page/sw"
            }),
            json!({
                "type": "page",
                "url": "about:blank",
                "webSocketDebuggerUrl": "ws://127.0.0.1:9222/devtools/page/blank"
            }),
            json!({
                "type": "page",
                "url": "https://www.facebook.com/home.php",
                "webSocketDebuggerUrl": "ws://127.0.0.1:9222/devtools/page/fb1"
            }),
        ];

        assert_eq!(
            select_active_facebook_target_ws_url(&targets).as_deref(),
            Some("ws://127.0.0.1:9222/devtools/page/fb1")
        );

        let no_fb_targets = vec![json!({
            "type": "page",
            "url": "about:blank",
            "webSocketDebuggerUrl": "ws://127.0.0.1:9222/devtools/page/blank"
        })];
        assert_eq!(
            select_active_facebook_target_ws_url(&no_fb_targets).as_deref(),
            Some("ws://127.0.0.1:9222/devtools/page/blank")
        );
    }

    #[test]
    fn build_server_check_all_url_normalizes_wildcard_hosts_and_default_port() {
        assert_eq!(
            build_server_check_all_url("", ""),
            "http://127.0.0.1:3456/api/check-all"
        );
        assert_eq!(
            build_server_check_all_url("0.0.0.0", "8080"),
            "http://127.0.0.1:8080/api/check-all"
        );
        assert_eq!(
            build_server_check_all_url("::", "0"),
            "http://127.0.0.1:3456/api/check-all"
        );
        assert_eq!(
            build_server_check_all_url("::1", "3456"),
            "http://[::1]:3456/api/check-all"
        );
    }

    #[test]
    fn early_close_preservation_matches_fb_m4() {
        assert!(should_preserve_session_on_close(800, false, true));
        assert!(should_preserve_session_on_close(5_000, false, true));
        assert!(!should_preserve_session_on_close(5_000, true, true));
    }
}
