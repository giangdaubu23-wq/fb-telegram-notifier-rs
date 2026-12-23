use std::sync::OnceLock;

use percent_encoding::{utf8_percent_encode, AsciiSet, NON_ALPHANUMERIC};
use regex::Regex;
use sha2::{Digest, Sha256};
use url::Url;

use crate::error::{AppError, AppResult};

/// Matches JavaScript `encodeURIComponent` unescaped set: `A-Z a-z 0-9 - _ . ! ~ * ' ( )`.
const ENCODE_URI_COMPONENT_SET: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'_')
    .remove(b'.')
    .remove(b'!')
    .remove(b'~')
    .remove(b'*')
    .remove(b'\'')
    .remove(b'(')
    .remove(b')');

const SUB_PAGES: &[&str] = &[
    "posts",
    "about",
    "photos",
    "videos",
    "reels",
    "mentions",
    "reviews",
    "followers",
    "following",
];

const KEEP_POST_QUERY_PARAMS: &[&str] = &[
    "story_fbid",
    "id",
    "fbid",
    "set",
    "v",
    "multi_permalinks",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NormalizedFbPage {
    pub url: String,
    pub slug: String,
}

fn has_explicit_scheme(s: &str) -> bool {
    let mut bytes = s.bytes();
    let Some(first) = bytes.next() else {
        return false;
    };
    if !first.is_ascii_alphabetic() {
        return false;
    }
    for b in bytes {
        if b == b':' {
            return true;
        }
        if !(b.is_ascii_alphanumeric() || matches!(b, b'+' | b'.' | b'-')) {
            return false;
        }
    }
    false
}

fn starts_with_ignore_ascii_case(s: &str, prefix: &str) -> bool {
    s.as_bytes()
        .get(..prefix.len())
        .is_some_and(|head| head.eq_ignore_ascii_case(prefix.as_bytes()))
}

fn strip_prefix_ignore_ascii_case<'a>(s: &'a str, prefix: &str) -> Option<&'a str> {
    let head = s.as_bytes().get(..prefix.len())?;
    if head.eq_ignore_ascii_case(prefix.as_bytes()) {
        s.get(prefix.len()..)
    } else {
        None
    }
}

fn starts_with_http_scheme(s: &str) -> bool {
    starts_with_ignore_ascii_case(s, "http:") || starts_with_ignore_ascii_case(s, "https:")
}

fn starts_with_http_double_slash(s: &str) -> bool {
    starts_with_ignore_ascii_case(s, "http://") || starts_with_ignore_ascii_case(s, "https://")
}

fn is_bare_facebook_domain_path(s: &str) -> bool {
    let rest = strip_prefix_ignore_ascii_case(s, "www.")
        .or_else(|| strip_prefix_ignore_ascii_case(s, "m."))
        .or_else(|| strip_prefix_ignore_ascii_case(s, "mbasic."))
        .or_else(|| strip_prefix_ignore_ascii_case(s, "web."))
        .unwrap_or(s);
    starts_with_ignore_ascii_case(rest, "facebook.com/")
        || starts_with_ignore_ascii_case(rest, "fb.com/")
}

fn is_allowed_facebook_host(host: &str) -> bool {
    let lower = host.to_ascii_lowercase();
    lower == "facebook.com"
        || (lower.ends_with(".facebook.com") && !lower.starts_with('.'))
        || lower == "fb.com"
        || (lower.ends_with(".fb.com") && !lower.starts_with('.'))
}

fn first_non_empty_query_param(url: &Url, key: &str) -> Option<String> {
    url.query_pairs()
        .find(|(k, _)| k == key)
        .map(|(_, v)| v.into_owned())
        .filter(|v| !v.is_empty())
}

fn post_id_path_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)/(?:posts|permalink|videos|reel|reels|photos/[^/]+)/([A-Za-z0-9._-]+)")
            .expect("valid static Facebook post ID regex")
    })
}

/// Chuẩn hóa URL trang Facebook từ URL đầy đủ hoặc username/slug.
///
/// Hỗ trợ:
/// - `https://www.facebook.com/quocanhld`
/// - `https://fb.com/quocanhld/`
/// - `https://m.facebook.com/profile.php?id=1000123456789`
/// - `quocanhld` hoặc `@quocanhld`
/// - `/pages/Ten-Trang/123456789`, `/p/Ten-Trang-123456/`, `/groups/ten-nhom`
pub fn normalize_facebook_page_url(input: &str) -> AppResult<NormalizedFbPage> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Err(AppError::BadRequest(
            "URL trang Facebook không được để trống".to_string(),
        ));
    }

    // Chặn các scheme nguy hiểm (javascript:, data:, file:, ftp:, ...)
    if has_explicit_scheme(trimmed) && !starts_with_http_scheme(trimmed) {
        return Err(AppError::BadRequest(
            "URL trang Facebook không hợp lệ (chỉ hỗ trợ http/https)".to_string(),
        ));
    }

    // Nếu người dùng chỉ nhập username / slug (vd: "quocanhld" hoặc "@quocanhld")
    let raw = if starts_with_http_double_slash(trimmed) {
        trimmed.to_string()
    } else {
        let without_at = trimmed.strip_prefix('@').unwrap_or(trimmed);
        if is_bare_facebook_domain_path(without_at) {
            format!("https://{without_at}")
        } else {
            format!(
                "https://www.facebook.com/{}",
                without_at.trim_start_matches('/')
            )
        }
    };

    let parsed = Url::parse(&raw)
        .map_err(|_| AppError::BadRequest("URL trang Facebook không hợp lệ".to_string()))?;

    if parsed.scheme() != "http" && parsed.scheme() != "https" {
        return Err(AppError::BadRequest(
            "URL trang Facebook chỉ hỗ trợ giao thức http/https".to_string(),
        ));
    }

    let host = parsed.host_str().unwrap_or("");
    if !is_allowed_facebook_host(host) {
        return Err(AppError::BadRequest(
            "URL phải thuộc tên miền facebook.com hoặc fb.com".to_string(),
        ));
    }

    // Giữ profile.php?id=... nếu là trang theo ID
    let clean_path = parsed.path().trim_end_matches('/');
    if clean_path == "/profile.php" {
        let Some(id) = first_non_empty_query_param(&parsed, "id") else {
            return Err(AppError::BadRequest(
                "URL profile.php phải có tham số ?id=...".to_string(),
            ));
        };
        let encoded_id = utf8_percent_encode(&id, ENCODE_URI_COMPONENT_SET).to_string();
        return Ok(NormalizedFbPage {
            url: format!("https://www.facebook.com/profile.php?id={encoded_id}"),
            slug: id,
        });
    }

    // Hỗ trợ /pages/Ten-Trang/123456789 hoặc /p/Ten-Trang-123456/ hoặc /username
    let mut segments: Vec<&str> = clean_path.split('/').filter(|s| !s.is_empty()).collect();
    if segments.is_empty() {
        return Err(AppError::BadRequest(
            "Thiếu tên trang (username/ID) trong URL Facebook".to_string(),
        ));
    }

    // Loại bỏ các đường dẫn phụ không phải trang gốc như /posts, /about, /photos
    if segments.len() >= 2 {
        if let Some(last) = segments.last() {
            let last_lower = last.to_ascii_lowercase();
            if SUB_PAGES.contains(&last_lower.as_str()) {
                segments.pop();
            }
        }
    }

    let Some(last_segment) = segments.last() else {
        return Err(AppError::BadRequest(
            "Thiếu tên trang (username/ID) trong URL Facebook".to_string(),
        ));
    };

    let normalized_path = format!("/{}", segments.join("/"));
    let slug = (*last_segment).to_string();

    Ok(NormalizedFbPage {
        url: format!("https://www.facebook.com{normalized_path}"),
        slug,
    })
}

/// Làm sạch URL bài đăng Facebook (bỏ các query tracking như `__cft__`, `__tn__`).
pub fn clean_facebook_post_url(href: &str) -> String {
    let trimmed = href.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    if has_explicit_scheme(trimmed) && !starts_with_http_scheme(trimmed) {
        return String::new();
    }

    let Ok(base) = Url::parse("https://www.facebook.com") else {
        return String::new();
    };
    let Ok(parsed) = base.join(trimmed) else {
        return String::new();
    };
    if parsed.scheme() != "http" && parsed.scheme() != "https" {
        return String::new();
    }

    // Giữ đúng các tham số nhận diện bài viết theo thứ tự xuất hiện đầu tiên (giống URLSearchParams.set)
    let mut kept: Vec<(String, String)> = Vec::new();
    for (k, v) in parsed.query_pairs() {
        if KEEP_POST_QUERY_PARAMS.contains(&k.as_ref()) {
            if let Some(existing) = kept.iter_mut().find(|(ek, _)| ek.as_str() == k.as_ref()) {
                existing.1 = v.into_owned();
            } else {
                kept.push((k.into_owned(), v.into_owned()));
            }
        }
    }

    let qs = if kept.is_empty() {
        String::new()
    } else {
        let mut serializer_url = base;
        {
            let mut pairs = serializer_url.query_pairs_mut();
            pairs.clear();
            for (k, v) in &kept {
                pairs.append_pair(k, v);
            }
        }
        serializer_url.query().unwrap_or("").to_string()
    };

    let pathname = parsed.path().trim_end_matches('/');
    if qs.is_empty() {
        format!("https://www.facebook.com{pathname}")
    } else {
        format!("https://www.facebook.com{pathname}?{qs}")
    }
}

/// Tạo ID ổn định cho bài viết để tránh gửi thông báo trùng lặp.
pub fn extract_stable_post_id(url: &str, text: &str, image_url: Option<&str>) -> String {
    if !url.is_empty() {
        if let Ok(parsed) = Url::parse(url) {
            if let Some(story_fbid) = first_non_empty_query_param(&parsed, "story_fbid") {
                return format!("story_{story_fbid}");
            }
            if let Some(fbid) = first_non_empty_query_param(&parsed, "fbid") {
                return format!("fbid_{fbid}");
            }
            if let Some(v_param) = first_non_empty_query_param(&parsed, "v") {
                return format!("video_{v_param}");
            }
            if let Some(caps) = post_id_path_regex().captures(parsed.path()) {
                if let Some(id_match) = caps.get(1) {
                    if !id_match.as_str().is_empty() {
                        return format!("fb_{}", id_match.as_str());
                    }
                }
            }
        }
    }

    let text_prefix: String = text.trim().chars().take(300).collect();
    let image_base = image_url
        .unwrap_or("")
        .split('?')
        .next()
        .unwrap_or("");
    let basis = format!("{text_prefix}|{image_base}");
    let digest = Sha256::digest(basis.as_bytes());
    let hex_digest = hex::encode(digest);
    let short_hex: String = hex_digest.chars().take(16).collect();
    format!("hash_{short_hex}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalize_standard_urls_usernames_and_subdomains() {
        assert_eq!(
            normalize_facebook_page_url("https://www.facebook.com/quocanhld").expect("www url"),
            NormalizedFbPage {
                url: "https://www.facebook.com/quocanhld".to_string(),
                slug: "quocanhld".to_string(),
            }
        );

        assert_eq!(
            normalize_facebook_page_url("quocanhld").expect("plain username"),
            NormalizedFbPage {
                url: "https://www.facebook.com/quocanhld".to_string(),
                slug: "quocanhld".to_string(),
            }
        );

        assert_eq!(
            normalize_facebook_page_url("@quocanhld").expect("at username"),
            NormalizedFbPage {
                url: "https://www.facebook.com/quocanhld".to_string(),
                slug: "quocanhld".to_string(),
            }
        );

        assert_eq!(
            normalize_facebook_page_url("https://facebook.com/quocanhld").expect("apex facebook"),
            NormalizedFbPage {
                url: "https://www.facebook.com/quocanhld".to_string(),
                slug: "quocanhld".to_string(),
            }
        );

        assert_eq!(
            normalize_facebook_page_url("https://mbasic.facebook.com/quocanhld").expect("mbasic"),
            NormalizedFbPage {
                url: "https://www.facebook.com/quocanhld".to_string(),
                slug: "quocanhld".to_string(),
            }
        );

        assert_eq!(
            normalize_facebook_page_url("https://fb.com/quocanhld/").expect("fb.com"),
            NormalizedFbPage {
                url: "https://www.facebook.com/quocanhld".to_string(),
                slug: "quocanhld".to_string(),
            }
        );

        assert_eq!(
            normalize_facebook_page_url("https://m.fb.com/quocanhld").expect("m.fb.com"),
            NormalizedFbPage {
                url: "https://www.facebook.com/quocanhld".to_string(),
                slug: "quocanhld".to_string(),
            }
        );

        assert_eq!(
            normalize_facebook_page_url("m.facebook.com/quocanhld").expect("bare m.facebook.com"),
            NormalizedFbPage {
                url: "https://www.facebook.com/quocanhld".to_string(),
                slug: "quocanhld".to_string(),
            }
        );

        assert_eq!(
            normalize_facebook_page_url("web.facebook.com/quocanhld/")
                .expect("bare web.facebook.com"),
            NormalizedFbPage {
                url: "https://www.facebook.com/quocanhld".to_string(),
                slug: "quocanhld".to_string(),
            }
        );

        assert_eq!(
            normalize_facebook_page_url("fb.com/quocanhld").expect("bare fb.com"),
            NormalizedFbPage {
                url: "https://www.facebook.com/quocanhld".to_string(),
                slug: "quocanhld".to_string(),
            }
        );
    }

    #[test]
    fn normalize_profile_php_pages_groups_and_subpaths() {
        assert_eq!(
            normalize_facebook_page_url("https://www.facebook.com/profile.php?id=1000123456")
                .expect("profile.php"),
            NormalizedFbPage {
                url: "https://www.facebook.com/profile.php?id=1000123456".to_string(),
                slug: "1000123456".to_string(),
            }
        );

        assert_eq!(
            normalize_facebook_page_url(
                "https://m.facebook.com/profile.php?id=1000123456789&mibextid=ZbWKwL"
            )
            .expect("mobile profile.php strips extra params"),
            NormalizedFbPage {
                url: "https://www.facebook.com/profile.php?id=1000123456789".to_string(),
                slug: "1000123456789".to_string(),
            }
        );

        assert_eq!(
            normalize_facebook_page_url("https://www.facebook.com/profile.php?id=a%20b")
                .expect("percent-encodes profile id"),
            NormalizedFbPage {
                url: "https://www.facebook.com/profile.php?id=a%20b".to_string(),
                slug: "a b".to_string(),
            }
        );

        assert_eq!(
            normalize_facebook_page_url("https://m.facebook.com/quocanhld/posts/")
                .expect("strips /posts"),
            NormalizedFbPage {
                url: "https://www.facebook.com/quocanhld".to_string(),
                slug: "quocanhld".to_string(),
            }
        );

        for sub in [
            "posts",
            "about",
            "photos",
            "videos",
            "reels",
            "mentions",
            "reviews",
            "followers",
            "following",
            "POSTS",
        ] {
            let input = format!("https://www.facebook.com/vtv24/{sub}/");
            let res = normalize_facebook_page_url(&input).expect("subpage stripped");
            assert_eq!(res.url, "https://www.facebook.com/vtv24");
            assert_eq!(res.slug, "vtv24");
        }

        assert_eq!(
            normalize_facebook_page_url("https://www.facebook.com/pages/Ten-Trang/123456789/posts")
                .expect("pages path"),
            NormalizedFbPage {
                url: "https://www.facebook.com/pages/Ten-Trang/123456789".to_string(),
                slug: "123456789".to_string(),
            }
        );

        assert_eq!(
            normalize_facebook_page_url("https://www.facebook.com/p/Ten-Trang-123456/")
                .expect("p path"),
            NormalizedFbPage {
                url: "https://www.facebook.com/p/Ten-Trang-123456".to_string(),
                slug: "Ten-Trang-123456".to_string(),
            }
        );

        assert_eq!(
            normalize_facebook_page_url("https://www.facebook.com/groups/rustlang/posts/")
                .expect("groups path"),
            NormalizedFbPage {
                url: "https://www.facebook.com/groups/rustlang".to_string(),
                slug: "rustlang".to_string(),
            }
        );
    }

    #[test]
    fn normalize_rejects_spoofed_hosts_bad_schemes_and_missing_ids() {
        // FB-M5 #3 spoofed domains
        for bad_url in [
            "https://evilfacebook.com/quocanhld",
            "https://evilfb.com/quocanhld",
            "https://facebook.com.evil.com/quocanhld",
            "https://fb.com.attacker.net/quocanhld",
            "https://www.facebook.com.evil.org/quocanhld",
            "https://facebook.com@evil.com/quocanhld",
            "https://google.com/abc",
            "https://.facebook.com/quocanhld",
        ] {
            let Err(err) = normalize_facebook_page_url(bad_url) else {
                panic!("must reject spoofed host: {bad_url}");
            };
            assert!(
                err.to_string().contains("facebook.com"),
                "unexpected error for {bad_url}: {err}"
            );
        }

        // Dangerous schemes
        for bad_scheme in [
            "javascript:alert(1)",
            "JavaScript:alert(1)",
            "data:text/html,<script>alert(1)</script>",
            "vbscript:msgbox(1)",
            "file:///C:/Windows/win.ini",
            "ftp://facebook.com/quocanhld",
        ] {
            assert!(
                normalize_facebook_page_url(bad_scheme).is_err(),
                "must reject scheme: {bad_scheme}"
            );
        }

        // Empty / missing page / missing profile id
        assert!(normalize_facebook_page_url("").is_err());
        assert!(normalize_facebook_page_url("   ").is_err());
        assert!(normalize_facebook_page_url("https://www.facebook.com/").is_err());
        assert!(normalize_facebook_page_url("https://www.facebook.com/profile.php").is_err());
        assert!(normalize_facebook_page_url("https://www.facebook.com/profile.php?id=").is_err());
    }

    #[test]
    fn clean_facebook_post_url_strips_tracking_and_preserves_identity_params() {
        let dirty = "https://www.facebook.com/quocanhld/posts/pfbid02abc123?__cft__[0]=XYZ&__tn__=%2CO%2CP-R";
        assert_eq!(
            clean_facebook_post_url(dirty),
            "https://www.facebook.com/quocanhld/posts/pfbid02abc123"
        );

        let permalink =
            "https://www.facebook.com/permalink.php?story_fbid=987654&id=111&__tn__=R&mibextid=abc";
        assert_eq!(
            clean_facebook_post_url(permalink),
            "https://www.facebook.com/permalink.php?story_fbid=987654&id=111"
        );

        let relative = "/quocanhld/posts/123456/?__cft__[0]=foo";
        assert_eq!(
            clean_facebook_post_url(relative),
            "https://www.facebook.com/quocanhld/posts/123456"
        );

        let watch = "https://m.facebook.com/watch/?v=998877&ref=sharing";
        assert_eq!(
            clean_facebook_post_url(watch),
            "https://www.facebook.com/watch?v=998877"
        );

        let group_multi =
            "https://www.facebook.com/groups/mygroup/?multi_permalinks=555&ref=share";
        assert_eq!(
            clean_facebook_post_url(group_multi),
            "https://www.facebook.com/groups/mygroup?multi_permalinks=555"
        );

        // Repeated kept param overwrites value in-place, preserving first-seen key order
        let repeated = "https://www.facebook.com/photo/?fbid=111&set=a.222&fbid=333&__tn__=E";
        assert_eq!(
            clean_facebook_post_url(repeated),
            "https://www.facebook.com/photo?fbid=333&set=a.222"
        );

        // Dangerous schemes and empty inputs return empty string
        assert_eq!(clean_facebook_post_url(""), "");
        assert_eq!(clean_facebook_post_url("   "), "");
        assert_eq!(clean_facebook_post_url("javascript:alert(1)"), "");
        assert_eq!(clean_facebook_post_url("data:text/html,xss"), "");
        assert_eq!(clean_facebook_post_url("vbscript:msgbox(1)"), "");
    }

    #[test]
    fn extract_stable_post_id_handles_all_url_variants_and_utf8_hash_fallback() {
        assert_eq!(
            extract_stable_post_id(
                "https://www.facebook.com/quocanhld/posts/pfbid02abc123",
                "hello",
                None
            ),
            "fb_pfbid02abc123"
        );

        assert_eq!(
            extract_stable_post_id(
                "https://www.facebook.com/quocanhld/posts/1234567890",
                "",
                None
            ),
            "fb_1234567890"
        );

        assert_eq!(
            extract_stable_post_id(
                "https://www.facebook.com/permalink.php?story_fbid=987654&id=111",
                "",
                None
            ),
            "story_987654"
        );

        assert_eq!(
            extract_stable_post_id(
                "https://www.facebook.com/photo/?fbid=555666&set=a.111",
                "",
                None
            ),
            "fbid_555666"
        );

        assert_eq!(
            extract_stable_post_id("https://www.facebook.com/watch?v=777888", "", None),
            "video_777888"
        );

        assert_eq!(
            extract_stable_post_id("https://www.facebook.com/quocanhld/videos/444333", "", None),
            "fb_444333"
        );

        assert_eq!(
            extract_stable_post_id("https://www.facebook.com/reel/999000111", "", None),
            "fb_999000111"
        );

        assert_eq!(
            extract_stable_post_id("https://www.facebook.com/reels/999000222", "", None),
            "fb_999000222"
        );

        assert_eq!(
            extract_stable_post_id(
                "https://www.facebook.com/quocanhld/photos/pcb.12345/67890/",
                "",
                None
            ),
            "fb_67890"
        );

        assert_eq!(
            extract_stable_post_id(
                "https://www.facebook.com/groups/123/permalink/888999/",
                "",
                None
            ),
            "fb_888999"
        );

        // Fallback SHA-256 hash is deterministic, ignores image query params, and is UTF-8 safe
        let long_vn = "Bài viết tiếng Việt rất dài có dấu và biểu tượng 🔥 ".repeat(20);
        let id1 = extract_stable_post_id(
            "https://www.facebook.com/quocanhld",
            &long_vn,
            Some("https://scontent.fbcdn.net/v/img.jpg?oh=AAA"),
        );
        let id2 = extract_stable_post_id(
            "",
            &long_vn,
            Some("https://scontent.fbcdn.net/v/img.jpg?oh=BBB"),
        );
        assert!(id1.starts_with("hash_"));
        assert_eq!(id1.len(), "hash_".len() + 16);
        assert_eq!(id1, id2);

        // Verify exact SHA-256 parity with Node.js basis format
        let simple_id = extract_stable_post_id(
            "",
            "  Xin chào  ",
            Some("https://cdn.example.com/a.jpg?sig=1"),
        );
        let expected_hex = hex::encode(Sha256::digest(
            "Xin chào|https://cdn.example.com/a.jpg".as_bytes(),
        ));
        let expected_short: String = expected_hex.chars().take(16).collect();
        assert_eq!(simple_id, format!("hash_{expected_short}"));
    }
}
