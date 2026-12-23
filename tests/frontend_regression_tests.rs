//! Frontend & Windows launcher security/regression test suite for `fb-telegram-notifier` (Rust).
//!
//! Static and structural verification mirroring legacy `tests/regression_frontend.test.js`
//! (`FB-H1`, `FB-C1`, `FB-M6`, `FB-L1`, `FB-L2`) against `public/index.html`, `public/app.js`,
//! `start.bat`, `login-facebook.bat`, and repository layout.

use std::collections::HashSet;
use std::path::{Path, PathBuf};

use regex::Regex;

fn project_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn read_repo_file(rel: &str) -> String {
    let path = project_root().join(rel);
    std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("failed to read {}: {e}", path.display()))
}

// =========================================================================
// FB-H1: Zero inline event handlers & safe XSS URL/HTML sanitization
// =========================================================================

#[test]
fn frontend_fb_h1_zero_inline_event_handlers() {
    let app_js = read_repo_file("public/app.js");
    let index_html = read_repo_file("public/index.html");

    let inline_handler_re = Regex::new(
        r"(?i)\bon(?:click|error|load|submit|change|input|mouseover|mouseout|focus|blur|keydown|keyup)\s*=",
    )
    .expect("valid inline handler regex");

    assert!(
        !inline_handler_re.is_match(&app_js),
        "public/app.js must not contain inline event handler attributes (onclick=, onerror=, etc.)"
    );
    assert!(
        !inline_handler_re.is_match(&index_html),
        "public/index.html must not contain inline event handler attributes"
    );
}

#[test]
fn frontend_fb_h1_xss_url_sanitization_and_safe_inner_html_rendering() {
    let app_js = read_repo_file("public/app.js");

    // escapeHtml must escape &, <, >, ", and single quote (')
    assert!(app_js.contains("function escapeHtml("));
    assert!(app_js.contains("&amp;"));
    assert!(app_js.contains("&lt;"));
    assert!(app_js.contains("&gt;"));
    assert!(app_js.contains("&quot;"));
    assert!(app_js.contains("&#39;"));

    // sanitizeHttpUrl must reject control chars and require explicit http:// or https://
    assert!(app_js.contains("function sanitizeHttpUrl("));
    assert!(app_js.contains(r"[\u0000-\u001F\u007F]"));
    assert!(app_js.contains(r"/^https?:\/\/[^/\s\\]/i"));
    assert!(app_js.contains("parsed.protocol !== 'http:' && parsed.protocol !== 'https:'"));

    // All dynamic href= and src= interpolations in public/app.js MUST use sanitized URLs + escapeHtml
    let attr_interp_re = Regex::new(r#"(?i)\b(?:href|src)\s*=\s*"\$\{([^}]+)\}""#)
        .expect("valid href/src interpolation regex");
    let interpolations: Vec<String> = attr_interp_re
        .captures_iter(&app_js)
        .filter_map(|c| c.get(1).map(|m| m.as_str().trim().to_string()))
        .collect();
    assert!(
        !interpolations.is_empty(),
        "expected dynamic href/src interpolations in public/app.js"
    );
    for expr in &interpolations {
        assert!(
            expr.starts_with("escapeHtml(safe"),
            "unsafe URL interpolation in HTML attribute (expected escapeHtml(safe...)): {expr}"
        );
    }

    // Verify sanitizeHttpUrl is called for p.url, p.lastPostUrl, post.url, and post.imageUrl
    assert!(app_js.contains("sanitizeHttpUrl(p.lastPostUrl)"));
    assert!(app_js.contains("sanitizeHttpUrl(p.url)"));
    assert!(app_js.contains("sanitizeHttpUrl(post.imageUrl)"));
    assert!(app_js.contains("sanitizeHttpUrl(post.url)"));

    // External links use rel="noopener noreferrer"
    assert!(app_js.contains(r#"target="_blank" rel="noopener noreferrer""#));

    // Delegated login trigger & programmatic image error hiding (no inline onclick=/onerror=)
    assert!(app_js.contains(r#"data-action="open-fb-login""#));
    assert!(app_js.contains(r#"closest('[data-action="open-fb-login"]')"#));
    assert!(app_js.contains("img.addEventListener('error'"));
    assert!(app_js.contains("$('postsList').addEventListener(\n  'error'"));

    // renderLogs allowlists log level CSS classes
    assert!(app_js.contains("new Set(['info', 'success', 'warn', 'error'])"));
}

// =========================================================================
// FB-C1: CSRF header, X-API-Token modal/sessionStorage, masked state contract
// =========================================================================

#[test]
fn frontend_fb_c1_csrf_headers_api_token_and_masked_settings_contract() {
    let app_js = read_repo_file("public/app.js");

    // api() always sends X-Requested-With: fetch and optional X-API-Token from sessionStorage
    assert!(app_js.contains("'X-Requested-With': 'fetch'"));
    assert!(app_js.contains("sessionStorage.getItem('fb_api_token')"));
    assert!(app_js.contains("'X-API-Token': apiToken"));
    assert!(app_js.contains("openApiTokenModal("));

    // Masked /api/state contract: checks hasTelegramBotToken instead of plaintext telegramBotToken
    assert!(app_js.contains("state.settings?.hasTelegramBotToken"));
    assert!(app_js.contains("settings.hasTelegramBotToken"));
    assert!(app_js.contains("settings.telegramBotTokenHint"));
    assert!(app_js.contains("settings.hasBotAccessPin"));

    // buildSettingsPayload MUST NEVER send chromePath and must omit blank secrets & blank maxPostAgeMinutes
    let start_idx = app_js
        .find("function buildSettingsPayload()")
        .expect("buildSettingsPayload defined");
    let end_idx = app_js[start_idx..]
        .find("\nfunction renderState(")
        .map(|i| start_idx + i)
        .expect("end of buildSettingsPayload");
    let build_payload_fn = &app_js[start_idx..end_idx];

    assert!(
        !build_payload_fn.contains("payload.chromePath"),
        "buildSettingsPayload must NEVER populate payload.chromePath"
    );
    assert!(build_payload_fn.contains("if (botToken)"));
    assert!(build_payload_fn.contains("if (accessPin)"));
    assert!(build_payload_fn.contains("payload.clearBotAccessPin = true"));
    assert!(build_payload_fn.contains("if (rawMaxAge !== '')"));

    // btnTestTelegram & btnDetectChat omit blank telegramBotToken
    assert!(app_js.contains("if (tokenVal) body.telegramBotToken = tokenVal"));
    assert!(app_js.contains("const body = tokenVal ? { telegramBotToken: tokenVal } : {}"));
}

// =========================================================================
// FB-M6: Busy-button guards during 5s polling & try/catch/finally error handling
// =========================================================================

#[test]
fn frontend_fb_m6_busy_action_guards_and_error_recovery() {
    let app_js = read_repo_file("public/app.js");

    for action_key in [
        "btnEnableAll",
        "btnDisableAll",
        "btnCheckAll",
        "btnSaveSettings",
        "btnTestTelegram",
        "btnDetectChat",
        "btnOpenFbLogin",
        "btnCancelFbLogin",
        "btnClearSession",
        "btnSaveCookies",
        "btnDeleteCookies",
    ] {
        assert!(
            app_js.contains(&format!("busyActions.set('{action_key}'")),
            "missing busyActions.set for {action_key}"
        );
        assert!(
            app_js.contains(&format!("busyActions.delete('{action_key}')")),
            "missing busyActions.delete in finally for {action_key}"
        );
    }

    // Per-page & per-subscriber busy keys guarded across 5s re-renders
    assert!(app_js.contains("isActionBusy(`page-check:${p.id}`)"));
    assert!(app_js.contains("isActionBusy(`page-send:${p.id}`)"));
    assert!(app_js.contains("isActionBusy(`page-delete:${p.id}`)"));
    assert!(app_js.contains("isActionBusy(`sub-delete:${s.chatId}`)"));
    assert!(app_js.contains("setInterval(loadState, 5000)"));
}

// =========================================================================
// FB-L2: HTML security defaults, read-only CHROME_PATH, c_user+xs & DOM IDs
// =========================================================================

#[test]
fn frontend_fb_l2_html_security_defaults_and_labels() {
    let index_html = read_repo_file("public/index.html");

    // Active hours dynamic label
    assert!(index_html.contains(r#"id="activeHoursRangeLabel""#));

    // chromePathDisplay must be readonly and disabled, explaining CHROME_PATH in .env
    let chrome_input_re =
        Regex::new(r#"(?s)<input[^>]*id="chromePathDisplay"[^>]*readonly[^>]*disabled[^>]*>"#)
            .expect("valid chromePathDisplay regex");
    assert!(
        chrome_input_re.is_match(&index_html),
        "chromePathDisplay must be readonly and disabled"
    );
    assert!(index_html.contains("CHROME_PATH"));
    assert!(index_html.contains(".env"));

    // allowPublicBotAccess checkbox MUST default unchecked (fail-closed FB-C2)
    let public_checked_re =
        Regex::new(r#"(?i)<input\s+[^>]*id="allowPublicBotAccess"[^>]*\bchecked\b"#)
            .expect("valid allowPublicBotAccess regex");
    assert!(
        !public_checked_re.is_match(&index_html),
        "allowPublicBotAccess checkbox must default unchecked (fail-closed)"
    );

    // Cookie guidance must mention both c_user and xs
    let cookie_pair_re = Regex::new(r"(?is)c_user.*xs").expect("valid c_user/xs regex");
    assert!(
        cookie_pair_re.is_match(&index_html),
        "index.html cookie instructions must mention both c_user and xs"
    );

    // API Token modal exists in index.html
    for required_id in [
        "apiTokenModal",
        "apiTokenForm",
        "apiTokenInput",
        "btnApiToken",
        "btnClearApiToken",
        "btnCloseApiToken",
        "btnSaveApiToken",
    ] {
        assert!(
            index_html.contains(&format!(r#"id="{required_id}""#)),
            "missing required modal element id={required_id}"
        );
    }
}

#[test]
fn frontend_dom_integrity_every_dollar_id_exists_in_index_html() {
    let app_js = read_repo_file("public/app.js");
    let index_html = read_repo_file("public/index.html");

    let html_id_re = Regex::new(r#"\bid="([^"]+)""#).expect("valid html id regex");
    let html_ids: HashSet<String> = html_id_re
        .captures_iter(&index_html)
        .filter_map(|c| c.get(1).map(|m| m.as_str().to_string()))
        .collect();

    let js_ref_re = Regex::new(r"\$\('([^']+)'\)").expect("valid $('id') regex");
    let mut missing = Vec::new();
    for cap in js_ref_re.captures_iter(&app_js) {
        if let Some(id_match) = cap.get(1) {
            let id = id_match.as_str();
            if !html_ids.contains(id) {
                missing.push(id.to_string());
            }
        }
    }

    assert!(
        missing.is_empty(),
        "public/app.js references DOM IDs missing from public/index.html: {missing:?}"
    );
}

// =========================================================================
// FB-L1: Batch launcher escaping (-^>), /api/health wait, no stray Telegram file
// =========================================================================

#[test]
fn frontend_fb_l1_batch_launchers_escape_arrow_health_wait_and_no_stray_telegram_file() {
    let root = project_root();
    let start_bat = read_repo_file("start.bat");
    let login_bat = read_repo_file("login-facebook.bat");

    let unescaped_echo_arrow =
        Regex::new(r"(?i)^\s*echo\b.*->").expect("valid unescaped echo arrow regex");

    for (name, content) in [("start.bat", &start_bat), ("login-facebook.bat", &login_bat)] {
        assert!(
            content.contains("-^>"),
            "{name} must escape -> as -^> in echo output"
        );
        for (idx, line) in content.lines().enumerate() {
            assert!(
                !unescaped_echo_arrow.is_match(line),
                "{name}:{} contains unescaped '->' in echo (would redirect output to stray Telegram file!): {line}",
                idx + 1
            );
        }
    }

    assert!(
        start_bat.contains("/api/health"),
        "start.bat must wait for /api/health before opening the browser"
    );
    assert!(
        start_bat.contains("fb-telegram-notifier.exe"),
        "start.bat must launch fb-telegram-notifier.exe"
    );
    assert!(
        login_bat.contains("fb-login.exe"),
        "login-facebook.bat must launch fb-login.exe"
    );

    // Zero stray "Telegram" file in project root
    assert!(
        !Path::new(&root.join("Telegram")).exists(),
        "stray Telegram file must not exist in project root"
    );

    // Essential ported assets & DX files exist
    for required_asset in [
        "public/styles.css",
        "app-icon.ico",
        "data/.gitkeep",
        ".env.example",
        ".gitignore",
        "README.md",
    ] {
        assert!(
            root.join(required_asset).is_file(),
            "missing required project asset: {required_asset}"
        );
    }
}
