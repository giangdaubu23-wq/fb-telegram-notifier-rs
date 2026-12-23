use std::path::{Path, PathBuf};

use crate::config::EnvProvider;
use crate::error::{AppError, AppResult};

/// Allowlisted Chromium-based browser executable basenames across Windows, macOS, and Linux (FB-C1).
pub const ALLOWED_BROWSER_BASENAMES: &[&str] = &[
    // Windows
    "browser.exe",
    "chrome.exe",
    "msedge.exe",
    "brave.exe",
    "chromium.exe",
    // macOS
    "coccoc",
    "google chrome",
    "microsoft edge",
    "chromium",
    "brave browser",
    // Linux
    "google-chrome",
    "google-chrome-stable",
    "chromium-browser",
    "microsoft-edge",
    "microsoft-edge-stable",
    "brave-browser",
    "coccoc-browser",
];

/// Result of validating a custom or env-provided browser executable path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BrowserPathValidation {
    pub valid: bool,
    pub path: Option<String>,
    pub reason: Option<String>,
}

impl BrowserPathValidation {
    fn ok(path: String) -> Self {
        Self {
            valid: true,
            path: Some(path),
            reason: None,
        }
    }

    fn invalid(reason: impl Into<String>) -> Self {
        Self {
            valid: false,
            path: None,
            reason: Some(reason.into()),
        }
    }
}

fn is_unc_path(path: &str) -> bool {
    if path.starts_with("\\\\")
        || path.starts_with("//")
        || path.starts_with("\\/")
        || path.starts_with("/\\")
    {
        return true;
    }
    path.to_ascii_lowercase().starts_with(r"\\?\unc\")
}

fn is_absolute_local_path(path: &str) -> bool {
    let bytes = path.as_bytes();
    // Windows drive-rooted absolute path (e.g. C:\... or D:/...)
    if bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && (bytes[2] == b'\\' || bytes[2] == b'/')
    {
        return true;
    }
    // POSIX rooted absolute path (UNC prefixes // and /\ are rejected before this check)
    path.starts_with('/')
}

fn has_parent_traversal(path: &str) -> bool {
    path.split(['\\', '/']).any(|segment| segment == "..")
}

fn extract_basename_lower(path: &str) -> String {
    if path.ends_with('\\') || path.ends_with('/') {
        return String::new();
    }
    path.rsplit(['\\', '/'])
        .next()
        .unwrap_or("")
        .to_lowercase()
}

/// Validates a browser executable path (`CHROME_PATH` / custom path):
/// - Rejects ASCII control characters (`<= 0x1F` or `0x7F`, including CR/LF/NUL)
/// - Rejects empty/whitespace paths
/// - Rejects UNC network paths (`\\...`, `//...`, `\\?\UNC\...`, mixed leading slashes)
/// - Rejects relative paths and `..` traversal components
/// - Requires executable basename (splitting on both `\` and `/`) to match `ALLOWED_BROWSER_BASENAMES`
/// - When `check_exists == true`, verifies the path exists and is a regular file
pub fn validate_browser_executable_path(
    custom_path: &str,
    check_exists: bool,
) -> BrowserPathValidation {
    if custom_path.bytes().any(|b| b <= 0x1F || b == 0x7F) {
        return BrowserPathValidation::invalid(
            "Đường dẫn trình duyệt chứa ký tự điều khiển không hợp lệ",
        );
    }

    let trimmed = custom_path.trim();
    if trimmed.is_empty() {
        return BrowserPathValidation::invalid("Đường dẫn trình duyệt trống");
    }

    if is_unc_path(trimmed) {
        return BrowserPathValidation::invalid(
            "Không cho phép đường dẫn mạng UNC cho CHROME_PATH",
        );
    }

    if !is_absolute_local_path(trimmed) {
        return BrowserPathValidation::invalid(
            "Đường dẫn trình duyệt phải là đường dẫn tuyệt đối",
        );
    }

    if has_parent_traversal(trimmed) {
        return BrowserPathValidation::invalid(
            "Đường dẫn trình duyệt không được chứa thành phần tương đối (..)",
        );
    }

    let base_name = extract_basename_lower(trimmed);
    if !ALLOWED_BROWSER_BASENAMES.contains(&base_name.as_str()) {
        return BrowserPathValidation::invalid(format!(
            "Tên file thực thi \"{base_name}\" không thuộc danh sách trình duyệt Chromium được phép"
        ));
    }

    if check_exists {
        match std::fs::metadata(trimmed) {
            Ok(meta) if meta.is_file() => {}
            Ok(_) => {
                return BrowserPathValidation::invalid("File thực thi trình duyệt không tồn tại");
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                return BrowserPathValidation::invalid("File thực thi trình duyệt không tồn tại");
            }
            Err(_) => {
                return BrowserPathValidation::invalid(
                    "Không thể truy cập file thực thi trình duyệt",
                );
            }
        }
    }

    BrowserPathValidation::ok(trimmed.to_string())
}

#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
fn windows_browser_candidates(env: &dyn EnvProvider) -> Vec<PathBuf> {
    let program_files = match env.get_var("PROGRAMFILES") {
        Some(v) if !v.trim().is_empty() => v.trim().to_string(),
        _ => r"C:\Program Files".to_string(),
    };
    let program_files_x86 = match env.get_var("PROGRAMFILES(X86)") {
        Some(v) if !v.trim().is_empty() => v.trim().to_string(),
        _ => r"C:\Program Files (x86)".to_string(),
    };
    let local_app_data = env.get_trimmed("LOCALAPPDATA");

    let mut candidates = Vec::with_capacity(9);

    // 1. Cốc Cốc (highest priority)
    candidates.push(
        Path::new(&program_files)
            .join("CocCoc")
            .join("Browser")
            .join("Application")
            .join("browser.exe"),
    );
    candidates.push(
        Path::new(&program_files_x86)
            .join("CocCoc")
            .join("Browser")
            .join("Application")
            .join("browser.exe"),
    );
    if !local_app_data.is_empty() {
        candidates.push(
            Path::new(&local_app_data)
                .join("CocCoc")
                .join("Browser")
                .join("Application")
                .join("browser.exe"),
        );
    }

    // 2. Google Chrome
    candidates.push(
        Path::new(&program_files)
            .join("Google")
            .join("Chrome")
            .join("Application")
            .join("chrome.exe"),
    );
    candidates.push(
        Path::new(&program_files_x86)
            .join("Google")
            .join("Chrome")
            .join("Application")
            .join("chrome.exe"),
    );
    if !local_app_data.is_empty() {
        candidates.push(
            Path::new(&local_app_data)
                .join("Google")
                .join("Chrome")
                .join("Application")
                .join("chrome.exe"),
        );
    }

    // 3. Microsoft Edge
    candidates.push(
        Path::new(&program_files_x86)
            .join("Microsoft")
            .join("Edge")
            .join("Application")
            .join("msedge.exe"),
    );
    candidates.push(
        Path::new(&program_files)
            .join("Microsoft")
            .join("Edge")
            .join("Application")
            .join("msedge.exe"),
    );

    // 4. Brave
    if !local_app_data.is_empty() {
        candidates.push(
            Path::new(&local_app_data)
                .join("BraveSoftware")
                .join("Brave-Browser")
                .join("Application")
                .join("brave.exe"),
        );
    }

    candidates
}

#[cfg(target_os = "windows")]
fn platform_browser_candidates(env: &dyn EnvProvider) -> Vec<PathBuf> {
    windows_browser_candidates(env)
}

#[cfg(target_os = "macos")]
fn platform_browser_candidates(_env: &dyn EnvProvider) -> Vec<PathBuf> {
    vec![
        PathBuf::from("/Applications/CocCoc.app/Contents/MacOS/CocCoc"),
        PathBuf::from("/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"),
        PathBuf::from("/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge"),
        PathBuf::from("/Applications/Chromium.app/Contents/MacOS/Chromium"),
        PathBuf::from("/Applications/Brave Browser.app/Contents/MacOS/Brave Browser"),
    ]
}

#[cfg(not(any(target_os = "windows", target_os = "macos")))]
fn platform_browser_candidates(_env: &dyn EnvProvider) -> Vec<PathBuf> {
    vec![
        PathBuf::from("/usr/bin/google-chrome"),
        PathBuf::from("/usr/bin/google-chrome-stable"),
        PathBuf::from("/usr/bin/chromium"),
        PathBuf::from("/usr/bin/chromium-browser"),
        PathBuf::from("/usr/bin/microsoft-edge"),
        PathBuf::from("/usr/bin/microsoft-edge-stable"),
        PathBuf::from("/usr/bin/brave-browser"),
        PathBuf::from("/usr/bin/coccoc-browser"),
    ]
}

/// Automatically discovers an installed Chromium-based browser executable.
/// Priority on Windows: Cốc Cốc -> Google Chrome -> Microsoft Edge -> Brave.
/// If `custom_path` is `Some`, uses it; otherwise reads `CHROME_PATH` from `env`.
/// Invalid custom paths emit a warning and safely fall back to auto-discovery.
pub fn find_browser_executable(
    custom_path: Option<&str>,
    env: &dyn EnvProvider,
) -> Option<String> {
    let effective_custom = match custom_path {
        Some(path) => Some(path.to_string()),
        None => env.get_var("CHROME_PATH"),
    };

    if let Some(raw_custom) = effective_custom {
        if !raw_custom.trim().is_empty() {
            let check = validate_browser_executable_path(&raw_custom, true);
            if check.valid {
                return check.path;
            }
            tracing::warn!(
                "[browserFinder] Bỏ qua CHROME_PATH không hợp lệ: {}",
                check.reason.as_deref().unwrap_or("không hợp lệ")
            );
        }
    }

    for candidate in platform_browser_candidates(env) {
        let candidate_str = candidate.to_string_lossy().into_owned();
        let check = validate_browser_executable_path(&candidate_str, true);
        if check.valid {
            return check.path;
        }
    }

    None
}

/// Returns a friendly Vietnamese display name for the detected browser executable path.
pub fn get_browser_display_name(executable_path: Option<&str>) -> &'static str {
    let Some(path) = executable_path else {
        return "Trình duyệt";
    };
    if path.trim().is_empty() {
        return "Trình duyệt";
    }
    let lower = path.to_lowercase();
    if lower.contains("coccoc") {
        return "Cốc Cốc";
    }
    if lower.contains("chrome") {
        return "Chrome";
    }
    if lower.contains("msedge") || lower.contains("edge") {
        return "Edge";
    }
    if lower.contains("brave") {
        return "Brave";
    }
    "Trình duyệt"
}

/// Quotes a single CLI argument safely for Windows `CreateProcess` / `CommandLineToArgvW` rules (FB-REG1).
pub fn quote_windows_arg(arg: &str) -> String {
    if !arg.is_empty() && !arg.chars().any(|c| c.is_whitespace() || c == '"') {
        return arg.to_string();
    }

    let mut out = String::with_capacity(arg.len() + 2);
    out.push('"');

    let mut pending_backslashes: usize = 0;
    for ch in arg.chars() {
        if ch == '\\' {
            pending_backslashes += 1;
        } else if ch == '"' {
            for _ in 0..(pending_backslashes * 2) {
                out.push('\\');
            }
            out.push('\\');
            out.push('"');
            pending_backslashes = 0;
        } else {
            for _ in 0..pending_backslashes {
                out.push('\\');
            }
            out.push(ch);
            pending_backslashes = 0;
        }
    }

    for _ in 0..(pending_backslashes * 2) {
        out.push('\\');
    }
    out.push('"');
    out
}

/// Builds validated Chromium executable path + CLI argv for interactive Facebook login
/// (zero shell/PowerShell interpolation; passed directly to `Command::new`).
pub fn build_login_browser_args(
    executable_path: &str,
    profile_dir: &str,
    debug_port: u16,
) -> AppResult<(String, Vec<String>)> {
    let check = validate_browser_executable_path(executable_path, false);
    let validated_exe = match (check.valid, check.path) {
        (true, Some(path)) => path,
        _ => {
            return Err(AppError::BadRequest(format!(
                "Đường dẫn trình duyệt không hợp lệ: {}",
                check.reason.unwrap_or_else(|| "không hợp lệ".to_string())
            )));
        }
    };

    if profile_dir.bytes().any(|b| b <= 0x1F || b == 0x7F) {
        return Err(AppError::BadRequest(
            "Thư mục phiên trình duyệt chứa ký tự điều khiển không hợp lệ".to_string(),
        ));
    }

    let trimmed_profile = profile_dir.trim();
    if trimmed_profile.is_empty() {
        return Err(AppError::BadRequest(
            "Thư mục phiên trình duyệt không được để trống".to_string(),
        ));
    }

    if debug_port == 0 {
        return Err(AppError::BadRequest(
            "Cổng debug trình duyệt không hợp lệ".to_string(),
        ));
    }

    let args = vec![
        format!("--remote-debugging-port={debug_port}"),
        "--remote-debugging-address=127.0.0.1".to_string(),
        format!("--user-data-dir={trimmed_profile}"),
        "--no-first-run".to_string(),
        "--no-default-browser-check".to_string(),
        "--new-window".to_string(),
        "--disable-blink-features=AutomationControlled".to_string(),
        "https://www.facebook.com/login".to_string(),
    ];

    Ok((validated_exe, args))
}

/// Decides whether to preserve the previous logged-in status when the login browser closes
/// without detecting a new login (prevents clearing valid sessions on early `< 1500ms` close
/// or before the first cookie check completes — FB-M4).
pub fn should_preserve_session_on_close(
    elapsed_ms: u64,
    completed_cookie_check: bool,
    previously_logged_in: bool,
) -> bool {
    if elapsed_ms < 1500 {
        return true;
    }
    if !completed_cookie_check && previously_logged_in {
        return true;
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::MockEnv;
    use tempfile::TempDir;

    fn create_file(path: &Path) {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).expect("create parent dirs");
        }
        std::fs::write(path, b"stub").expect("write stub executable");
    }

    #[test]
    fn rejects_unc_paths_in_all_forms() {
        for unc in [
            r"\\attacker\share\chrome.exe",
            "//attacker/share/chrome.exe",
            r"\\?\UNC\attacker\share\chrome.exe",
            r"\\?\unc\attacker\share\browser.exe",
            r"\\?\C:\Program Files\Google\Chrome\Application\chrome.exe",
            r"\/attacker/share/chrome.exe",
            r"/\attacker\share\chrome.exe",
        ] {
            let res = validate_browser_executable_path(unc, false);
            assert!(!res.valid, "expected UNC path to be rejected: {unc}");
            assert!(res.path.is_none());
            assert!(
                res.reason
                    .as_deref()
                    .unwrap_or("")
                    .contains("UNC"),
                "expected UNC reason for {unc}, got {:?}",
                res.reason
            );
        }
    }

    #[test]
    fn rejects_relative_paths_and_parent_traversal() {
        for bad in [
            "chrome.exe",
            "browser.exe",
            "./chrome.exe",
            r".\chrome.exe",
            "../chrome.exe",
            r"..\chrome.exe",
            "subdir/chrome.exe",
            "C:chrome.exe",
            r"C:\Program Files\..\Windows\chrome.exe",
            "/usr/bin/../local/bin/google-chrome",
        ] {
            let res = validate_browser_executable_path(bad, false);
            assert!(!res.valid, "expected relative/traversal path rejected: {bad}");
            assert!(res.path.is_none());
        }
    }

    #[test]
    fn rejects_control_characters_empty_and_non_allowlisted_binaries() {
        // Empty / whitespace
        assert!(!validate_browser_executable_path("", false).valid);
        assert!(!validate_browser_executable_path("   ", false).valid);

        // Control chars (newlines, NUL, DEL, tab)
        for ctrl in [
            "C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe\n",
            "C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe\r\n",
            "C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe\0",
            "C:\\Program Files\\\x07Google\\Chrome\\Application\\chrome.exe",
            "C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe\x7f",
        ] {
            let res = validate_browser_executable_path(ctrl, false);
            assert!(!res.valid, "expected control char rejected: {ctrl:?}");
        }

        // Dangerous non-allowlisted binaries (cmd.exe, powershell.exe, calc.exe, sh, etc.)
        for non_browser in [
            r"C:\Windows\System32\cmd.exe",
            r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
            r"C:\Windows\System32\calc.exe",
            r"C:\Tools\pwsh.exe",
            r"C:\evil\chrome.exe\cmd.exe",
            r"C:\evil/chrome.exe/powershell.exe",
            r"C:\evil\chrome.exe\",
            "/bin/sh",
            "/usr/bin/bash",
            "/usr/bin/python3",
        ] {
            let res = validate_browser_executable_path(non_browser, false);
            assert!(
                !res.valid,
                "expected non-allowlisted binary rejected: {non_browser}"
            );
        }
    }

    #[test]
    fn accepts_all_allowlisted_basenames_case_insensitively_and_validates_files_on_disk() {
        // Check all allowlisted basenames with absolute paths (check_exists = false)
        for name in ALLOWED_BROWSER_BASENAMES {
            let win_path = format!(r"C:\Browsers\{name}");
            let res = validate_browser_executable_path(&win_path, false);
            assert!(res.valid, "expected allowlisted Windows path valid: {win_path}");
            assert_eq!(res.path.as_deref(), Some(win_path.as_str()));

            let posix_path = format!("/opt/browsers/{name}");
            let res_posix = validate_browser_executable_path(&posix_path, false);
            assert!(
                res_posix.valid,
                "expected allowlisted POSIX path valid: {posix_path}"
            );
        }

        // Case-insensitive matching and outer-space trimming
        let upper = validate_browser_executable_path(
            r"  C:\Program Files\Google\Chrome\Application\CHROME.EXE  ",
            false,
        );
        assert!(upper.valid);
        assert_eq!(
            upper.path.as_deref(),
            Some(r"C:\Program Files\Google\Chrome\Application\CHROME.EXE")
        );

        // Real files on disk (check_exists = true)
        let dir = TempDir::new().expect("create temp dir");
        let fake_chrome = dir.path().join("chrome.exe");
        let fake_browser = dir.path().join("browser.exe");
        let fake_edge = dir.path().join("msedge.exe");
        let fake_brave = dir.path().join("brave.exe");
        let fake_chromium = dir.path().join("chromium.exe");
        let fake_cmd = dir.path().join("cmd.exe");
        let fake_ps = dir.path().join("powershell.exe");
        let dir_named_chrome = dir.path().join("dir_case").join("chrome.exe");

        for p in [
            &fake_chrome,
            &fake_browser,
            &fake_edge,
            &fake_brave,
            &fake_chromium,
            &fake_cmd,
            &fake_ps,
        ] {
            create_file(p);
        }
        std::fs::create_dir_all(&dir_named_chrome).expect("create dir named chrome.exe");

        for valid_file in [
            &fake_chrome,
            &fake_browser,
            &fake_edge,
            &fake_brave,
            &fake_chromium,
        ] {
            let s = valid_file.to_string_lossy();
            let res = validate_browser_executable_path(&s, true);
            assert!(res.valid, "expected existing allowlisted file valid: {s}");
            assert_eq!(res.path.as_deref(), Some(s.as_ref()));
        }

        // cmd.exe and powershell.exe rejected even when they exist on disk
        assert!(!validate_browser_executable_path(&fake_cmd.to_string_lossy(), true).valid);
        assert!(!validate_browser_executable_path(&fake_ps.to_string_lossy(), true).valid);

        // Directory named chrome.exe rejected because it is not a regular file
        assert!(
            !validate_browser_executable_path(&dir_named_chrome.to_string_lossy(), true).valid
        );

        // Missing file rejected when check_exists = true
        let missing = dir.path().join("missing").join("chrome.exe");
        assert!(!validate_browser_executable_path(&missing.to_string_lossy(), true).valid);
    }

    #[test]
    fn find_browser_executable_prefers_valid_custom_path_and_falls_back_on_invalid() {
        let dir = TempDir::new().expect("create temp dir");
        let custom_chrome = dir.path().join("custom").join("chrome.exe");
        let fake_cmd = dir.path().join("custom").join("cmd.exe");
        create_file(&custom_chrome);
        create_file(&fake_cmd);

        let empty_root = dir.path().join("empty_programs");
        std::fs::create_dir_all(&empty_root).expect("create empty root");
        let empty_root_str = empty_root.to_string_lossy().into_owned();

        let env = MockEnv::from_pairs([
            ("PROGRAMFILES", empty_root_str.as_str()),
            ("PROGRAMFILES(X86)", empty_root_str.as_str()),
            ("LOCALAPPDATA", empty_root_str.as_str()),
        ]);

        // Valid explicit custom_path wins
        let found = find_browser_executable(Some(&custom_chrome.to_string_lossy()), &env);
        assert_eq!(found.as_deref(), Some(custom_chrome.to_string_lossy().as_ref()));

        // Valid CHROME_PATH in env wins when custom_path is None
        let env_with_chrome = env
            .clone()
            .with_var("CHROME_PATH", custom_chrome.to_string_lossy().into_owned());
        let found_env = find_browser_executable(None, &env_with_chrome);
        assert_eq!(
            found_env.as_deref(),
            Some(custom_chrome.to_string_lossy().as_ref())
        );

        // Invalid custom_path (cmd.exe or UNC) is ignored (never returned)
        let blocked_cmd = find_browser_executable(Some(&fake_cmd.to_string_lossy()), &env);
        assert_ne!(
            blocked_cmd.as_deref(),
            Some(fake_cmd.to_string_lossy().as_ref())
        );
        let blocked_unc = find_browser_executable(Some(r"\\attacker\share\chrome.exe"), &env);
        assert_ne!(blocked_unc.as_deref(), Some(r"\\attacker\share\chrome.exe"));
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn windows_auto_detect_priority_coccoc_chrome_edge_brave() {
        let dir = TempDir::new().expect("create temp dir");
        let pf = dir.path().join("ProgramFiles");
        let pf86 = dir.path().join("ProgramFilesX86");
        let local = dir.path().join("LocalAppData");

        let coccoc = pf.join(r"CocCoc\Browser\Application\browser.exe");
        let chrome = pf.join(r"Google\Chrome\Application\chrome.exe");
        let edge = pf86.join(r"Microsoft\Edge\Application\msedge.exe");
        let brave = local.join(r"BraveSoftware\Brave-Browser\Application\brave.exe");

        create_file(&coccoc);
        create_file(&chrome);
        create_file(&edge);
        create_file(&brave);

        let env = MockEnv::from_pairs([
            ("PROGRAMFILES", pf.to_string_lossy().into_owned()),
            ("PROGRAMFILES(X86)", pf86.to_string_lossy().into_owned()),
            ("LOCALAPPDATA", local.to_string_lossy().into_owned()),
        ]);

        // 1. Cốc Cốc wins when all 4 are installed
        assert_eq!(
            find_browser_executable(None, &env).as_deref(),
            Some(coccoc.to_string_lossy().as_ref())
        );

        // 2. Remove Cốc Cốc -> Google Chrome wins
        std::fs::remove_file(&coccoc).expect("remove coccoc");
        assert_eq!(
            find_browser_executable(None, &env).as_deref(),
            Some(chrome.to_string_lossy().as_ref())
        );

        // 3. Remove Chrome -> Microsoft Edge wins
        std::fs::remove_file(&chrome).expect("remove chrome");
        assert_eq!(
            find_browser_executable(None, &env).as_deref(),
            Some(edge.to_string_lossy().as_ref())
        );

        // 4. Remove Edge -> Brave wins
        std::fs::remove_file(&edge).expect("remove edge");
        assert_eq!(
            find_browser_executable(None, &env).as_deref(),
            Some(brave.to_string_lossy().as_ref())
        );

        // 5. Remove Brave -> None
        std::fs::remove_file(&brave).expect("remove brave");
        assert_eq!(find_browser_executable(None, &env), None);
    }

    #[test]
    fn browser_display_names_match_legacy() {
        assert_eq!(get_browser_display_name(None), "Trình duyệt");
        assert_eq!(get_browser_display_name(Some("")), "Trình duyệt");
        assert_eq!(get_browser_display_name(Some("   ")), "Trình duyệt");
        assert_eq!(
            get_browser_display_name(Some(
                r"C:\Program Files\CocCoc\Browser\Application\browser.exe"
            )),
            "Cốc Cốc"
        );
        assert_eq!(
            get_browser_display_name(Some("/Applications/CocCoc.app/Contents/MacOS/CocCoc")),
            "Cốc Cốc"
        );
        assert_eq!(
            get_browser_display_name(Some(
                r"C:\Program Files\Google\Chrome\Application\chrome.exe"
            )),
            "Chrome"
        );
        assert_eq!(
            get_browser_display_name(Some(
                r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe"
            )),
            "Edge"
        );
        assert_eq!(
            get_browser_display_name(Some(
                r"C:\Users\Admin\AppData\Local\BraveSoftware\Brave-Browser\Application\brave.exe"
            )),
            "Brave"
        );
        assert_eq!(
            get_browser_display_name(Some(r"C:\Custom\chromium.exe")),
            "Trình duyệt"
        );
    }

    #[test]
    fn quote_windows_arg_handles_plain_spaces_quotes_and_trailing_backslashes() {
        assert_eq!(quote_windows_arg(""), r#""""#);
        assert_eq!(quote_windows_arg("--no-first-run"), "--no-first-run");
        assert_eq!(
            quote_windows_arg("--remote-debugging-port=9333"),
            "--remote-debugging-port=9333"
        );
        assert_eq!(quote_windows_arg(r#"a "b" c"#), r#""a \"b\" c""#);
        assert_eq!(
            quote_windows_arg(r"--user-data-dir=C:\Users\My Name\data\fb profile\"),
            r#""--user-data-dir=C:\Users\My Name\data\fb profile\\""#
        );
        assert_eq!(quote_windows_arg(r#"foo\"bar\"#), r#""foo\\\"bar\\""#);
    }

    #[test]
    fn build_login_browser_args_validates_exe_and_preserves_tricky_profile_verbatim() {
        // Rejects invalid executable (UNC or cmd.exe)
        assert!(
            build_login_browser_args(r"\\attacker\share\chrome.exe", r"C:\profile", 9222).is_err()
        );
        assert!(build_login_browser_args(r"C:\Windows\System32\cmd.exe", r"C:\profile", 9222).is_err());
        assert!(build_login_browser_args(r"C:\chrome.exe", "", 9222).is_err());
        assert!(build_login_browser_args(r"C:\chrome.exe", r"C:\profile", 0).is_err());

        // Accepts valid executable with Unicode curly quotes / spaces in profile path without interpolation
        let tricky_exe = "C:\\Users\\O\u{2019}Neil\\chrome.exe";
        let tricky_profile = "C:\\Users\\O'Neil\\\u{2018}; Start-Process calc.exe; \u{2019}\\profile";
        let (exe, args) =
            build_login_browser_args(tricky_exe, tricky_profile, 9222).expect("valid login args");

        assert_eq!(exe, tricky_exe);
        assert!(args.contains(&"--remote-debugging-port=9222".to_string()));
        assert!(args.contains(&"--remote-debugging-address=127.0.0.1".to_string()));
        assert!(args.contains(&format!("--user-data-dir={tricky_profile}")));
        assert!(args.contains(&"--no-first-run".to_string()));
        assert!(args.contains(&"--no-default-browser-check".to_string()));
        assert!(args.contains(&"--new-window".to_string()));
        assert!(args.contains(&"--disable-blink-features=AutomationControlled".to_string()));
        assert!(args.contains(&"https://www.facebook.com/login".to_string()));
    }

    #[test]
    fn should_preserve_session_on_close_matches_fb_m4() {
        assert!(should_preserve_session_on_close(0, false, false));
        assert!(should_preserve_session_on_close(800, false, true));
        assert!(should_preserve_session_on_close(1499, true, false));
        assert!(should_preserve_session_on_close(1500, false, true));
        assert!(should_preserve_session_on_close(5000, false, true));
        assert!(!should_preserve_session_on_close(1500, false, false));
        assert!(!should_preserve_session_on_close(5000, true, true));
        assert!(!should_preserve_session_on_close(5000, true, false));
    }
}
