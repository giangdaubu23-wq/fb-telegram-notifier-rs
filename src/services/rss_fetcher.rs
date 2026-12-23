use std::sync::OnceLock;

use regex::{Captures, Regex};
use sha2::{Digest, Sha256};

use crate::error::{AppError, AppResult};
use crate::models::{ScrapeResult, ScrapedPost};
use crate::utils::facebook_url::extract_stable_post_id;
use crate::utils::network_safety::{
    safe_fetch_bytes_with_client, safe_fetch_text, RawHttpClient, SafeFetchOptions,
};

pub use crate::utils::network_safety::sanitize_http_url;

pub const MAX_RSS_BYTES: usize = 2 * 1024 * 1024; // 2MB
pub const RSS_TIMEOUT_MS: u64 = 15_000; // 15s

const MAX_POST_TEXT_CHARS: usize = 1500;
const EMPTY_POST_TEXT_FALLBACK: &str = "(Bài viết không có nội dung chữ)";
const RSS_USER_AGENT: &str = "fb-telegram-notifier/1.0";
const RSS_ACCEPT_HEADER: &str =
    "application/rss+xml, application/atom+xml, application/xml, text/xml";

#[derive(Clone, Copy)]
enum Tag {
    Title,
    ContentEncoded,
    Description,
    Link,
    Guid,
    PubDate,
    Content,
    Summary,
    Id,
    Published,
    Updated,
}

fn cdata_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?s)<!\[CDATA\[(.*?)\]\]>").expect("valid static cdata regex"))
}

fn xml_entity_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)&(?:#x([0-9a-f]+)|#([0-9]+)|(lt|gt|quot|apos|amp));")
            .expect("valid static xml_entity regex")
    })
}

fn br_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?i)<br\s*/?>").expect("valid static br regex"))
}

fn closing_p_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?i)</p>").expect("valid static closing_p regex"))
}

fn html_tag_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"<[^>]+>").expect("valid static html_tag regex"))
}

fn multi_newline_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\n{3,}").expect("valid static multi_newline regex"))
}

fn enclosure_img_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r#"(?i)<enclosure\s(?:[^>]*?\s)?url\s*=\s*(?:"([^"]+)"|'([^']+)')"#)
            .expect("valid static enclosure_img regex")
    })
}

fn media_img_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r#"(?i)<media:(?:content|thumbnail)\s(?:[^>]*?\s)?url\s*=\s*(?:"([^"]+)"|'([^']+)')"#,
        )
        .expect("valid static media_img regex")
    })
}

fn html_img_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r#"(?i)<img\s(?:[^>]*?\s)?src\s*=\s*(?:"([^"]+)"|'([^']+)')"#)
            .expect("valid static html_img regex")
    })
}

fn atom_link_tag_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?is)<link\s[^>]*>").expect("valid static atom_link_tag regex"))
}

fn href_attr_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r#"(?i)\shref\s*=\s*(?:"([^"]+)"|'([^']+)')"#)
            .expect("valid static href_attr regex")
    })
}

fn rel_attr_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r#"(?i)\srel\s*=\s*(?:"([^"]*)"|'([^']*)')"#)
            .expect("valid static rel_attr regex")
    })
}

fn type_attr_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r#"(?i)\stype\s*=\s*(?:"([^"]*)"|'([^']*)')"#)
            .expect("valid static type_attr regex")
    })
}

fn rss_item_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?is)<item(?:\s+(?:[^/>]|/[^>])*)?>(.*?)</item\s*>")
            .expect("valid static rss_item regex")
    })
}

fn atom_entry_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?is)<entry(?:\s+(?:[^/>]|/[^>])*)?>(.*?)</entry\s*>")
            .expect("valid static atom_entry regex")
    })
}

fn tag_regex(tag: Tag) -> &'static Regex {
    match tag {
        Tag::Title => {
            static RE: OnceLock<Regex> = OnceLock::new();
            RE.get_or_init(|| {
                Regex::new(r"(?is)<title(?:\s+(?:[^/>]|/[^>])*)?>(.*?)</title\s*>")
                    .expect("valid static title tag regex")
            })
        }
        Tag::ContentEncoded => {
            static RE: OnceLock<Regex> = OnceLock::new();
            RE.get_or_init(|| {
                Regex::new(
                    r"(?is)<content:encoded(?:\s+(?:[^/>]|/[^>])*)?>(.*?)</content:encoded\s*>",
                )
                .expect("valid static content:encoded tag regex")
            })
        }
        Tag::Description => {
            static RE: OnceLock<Regex> = OnceLock::new();
            RE.get_or_init(|| {
                Regex::new(r"(?is)<description(?:\s+(?:[^/>]|/[^>])*)?>(.*?)</description\s*>")
                    .expect("valid static description tag regex")
            })
        }
        Tag::Link => {
            static RE: OnceLock<Regex> = OnceLock::new();
            RE.get_or_init(|| {
                Regex::new(r"(?is)<link(?:\s+(?:[^/>]|/[^>])*)?>(.*?)</link\s*>")
                    .expect("valid static link tag regex")
            })
        }
        Tag::Guid => {
            static RE: OnceLock<Regex> = OnceLock::new();
            RE.get_or_init(|| {
                Regex::new(r"(?is)<guid(?:\s+(?:[^/>]|/[^>])*)?>(.*?)</guid\s*>")
                    .expect("valid static guid tag regex")
            })
        }
        Tag::PubDate => {
            static RE: OnceLock<Regex> = OnceLock::new();
            RE.get_or_init(|| {
                Regex::new(r"(?is)<pubDate(?:\s+(?:[^/>]|/[^>])*)?>(.*?)</pubDate\s*>")
                    .expect("valid static pubDate tag regex")
            })
        }
        Tag::Content => {
            static RE: OnceLock<Regex> = OnceLock::new();
            RE.get_or_init(|| {
                Regex::new(r"(?is)<content(?:\s+(?:[^/>]|/[^>])*)?>(.*?)</content\s*>")
                    .expect("valid static content tag regex")
            })
        }
        Tag::Summary => {
            static RE: OnceLock<Regex> = OnceLock::new();
            RE.get_or_init(|| {
                Regex::new(r"(?is)<summary(?:\s+(?:[^/>]|/[^>])*)?>(.*?)</summary\s*>")
                    .expect("valid static summary tag regex")
            })
        }
        Tag::Id => {
            static RE: OnceLock<Regex> = OnceLock::new();
            RE.get_or_init(|| {
                Regex::new(r"(?is)<id(?:\s+(?:[^/>]|/[^>])*)?>(.*?)</id\s*>")
                    .expect("valid static id tag regex")
            })
        }
        Tag::Published => {
            static RE: OnceLock<Regex> = OnceLock::new();
            RE.get_or_init(|| {
                Regex::new(r"(?is)<published(?:\s+(?:[^/>]|/[^>])*)?>(.*?)</published\s*>")
                    .expect("valid static published tag regex")
            })
        }
        Tag::Updated => {
            static RE: OnceLock<Regex> = OnceLock::new();
            RE.get_or_init(|| {
                Regex::new(r"(?is)<updated(?:\s+(?:[^/>]|/[^>])*)?>(.*?)</updated\s*>")
                    .expect("valid static updated tag regex")
            })
        }
    }
}

fn first_quoted_capture<'a>(caps: &Captures<'a>) -> Option<&'a str> {
    caps.get(1).or_else(|| caps.get(2)).map(|m| m.as_str())
}

fn non_empty_sanitized(raw_url: &str) -> Option<String> {
    let safe = sanitize_http_url(raw_url);
    if safe.is_empty() {
        None
    } else {
        Some(safe)
    }
}

fn truncate_chars(s: &str, max_chars: usize) -> String {
    s.chars().take(max_chars).collect()
}

fn extract_tag(block: &str, tag: Tag) -> String {
    tag_regex(tag)
        .captures(block)
        .and_then(|caps| caps.get(1))
        .map(|m| m.as_str().trim().to_string())
        .unwrap_or_default()
}

fn extract_atom_link(block: &str) -> String {
    let mut first_alternate: Option<String> = None;
    let mut first_non_enclosure: Option<String> = None;
    let mut first_any: Option<String> = None;

    for link_match in atom_link_tag_re().find_iter(block) {
        let tag = link_match.as_str();
        let Some(raw_href) = href_attr_re()
            .captures(tag)
            .and_then(|c| first_quoted_capture(&c))
        else {
            continue;
        };

        let decoded_href = decode_xml_entities(raw_href).trim().to_string();
        if decoded_href.is_empty() {
            continue;
        }

        let rel = rel_attr_re()
            .captures(tag)
            .and_then(|c| first_quoted_capture(&c))
            .map(|r| r.trim().to_ascii_lowercase());

        if first_any.is_none() {
            first_any = Some(decoded_href.clone());
        }

        match rel.as_deref() {
            None | Some("") | Some("alternate") => {
                if first_alternate.is_none() {
                    first_alternate = Some(decoded_href);
                }
            }
            Some("enclosure") => {}
            Some(_) => {
                if first_non_enclosure.is_none() {
                    first_non_enclosure = Some(decoded_href);
                }
            }
        }
    }

    if let Some(link) = first_alternate.or(first_non_enclosure).or(first_any) {
        return link;
    }

    decode_xml_entities(&extract_tag(block, Tag::Link))
        .trim()
        .to_string()
}

fn resolve_rss_post_id(
    post_url: &str,
    guid: &str,
    text: &str,
    image_url: Option<&str>,
) -> String {
    if !post_url.is_empty() {
        let from_url = extract_stable_post_id(post_url, text, image_url);
        if !from_url.starts_with("hash_") {
            return from_url;
        }
    }

    if !guid.is_empty() {
        let from_guid_url = extract_stable_post_id(guid, text, image_url);
        if !from_guid_url.starts_with("hash_") {
            return from_guid_url;
        }
        let digest = Sha256::digest(guid.as_bytes());
        let short_hex: String = hex::encode(digest).chars().take(16).collect();
        return format!("guid_{short_hex}");
    }

    extract_stable_post_id(post_url, text, image_url)
}

fn build_rss_fetch_options(options: Option<SafeFetchOptions>) -> SafeFetchOptions {
    let mut opts = options.unwrap_or_else(|| SafeFetchOptions {
        timeout_ms: RSS_TIMEOUT_MS,
        max_bytes: MAX_RSS_BYTES,
        ..SafeFetchOptions::default()
    });

    if opts.timeout_ms == 0 {
        opts.timeout_ms = RSS_TIMEOUT_MS;
    }
    if opts.max_bytes == 0 {
        opts.max_bytes = MAX_RSS_BYTES;
    }

    if !opts
        .headers
        .iter()
        .any(|(k, _)| k.eq_ignore_ascii_case("user-agent"))
    {
        opts.headers
            .push(("User-Agent".to_string(), RSS_USER_AGENT.to_string()));
    }

    if !opts
        .headers
        .iter()
        .any(|(k, _)| k.eq_ignore_ascii_case("accept"))
    {
        opts.headers
            .push(("Accept".to_string(), RSS_ACCEPT_HEADER.to_string()));
    }

    opts
}

/// Decode XML/HTML entities in a single pass so `&amp;lt;` becomes `&lt;` and NEVER
/// double-unescapes to `<`, while numeric entities `> 0xFFFF` (emoji) are preserved via
/// `char::from_u32` (FB-M5 #2).
pub fn decode_xml_entities(input: &str) -> String {
    if input.is_empty() {
        return String::new();
    }

    let stripped = cdata_re().replace_all(input, |caps: &Captures<'_>| {
        caps.get(1).map_or("", |m| m.as_str()).to_string()
    });

    xml_entity_re()
        .replace_all(&stripped, |caps: &Captures<'_>| {
            let full = caps.get(0).map_or("", |m| m.as_str());
            if let Some(hex_match) = caps.get(1) {
                return u32::from_str_radix(hex_match.as_str(), 16)
                    .ok()
                    .and_then(char::from_u32)
                    .map(|c| c.to_string())
                    .unwrap_or_else(|| full.to_string());
            }
            if let Some(dec_match) = caps.get(2) {
                return dec_match
                    .as_str()
                    .parse::<u32>()
                    .ok()
                    .and_then(char::from_u32)
                    .map(|c| c.to_string())
                    .unwrap_or_else(|| full.to_string());
            }
            if let Some(named_match) = caps.get(3) {
                return match named_match.as_str().to_ascii_lowercase().as_str() {
                    "lt" => "<".to_string(),
                    "gt" => ">".to_string(),
                    "quot" => "\"".to_string(),
                    "apos" => "'".to_string(),
                    "amp" => "&".to_string(),
                    _ => full.to_string(),
                };
            }
            full.to_string()
        })
        .into_owned()
}

/// Decode XML entities in an HTML fragment, preserve `<br>` / `</p>` line breaks, strip remaining
/// HTML tags, collapse excessive blank lines, and trim.
pub fn strip_html(html: &str) -> String {
    if html.is_empty() {
        return String::new();
    }
    let decoded = decode_xml_entities(html);
    let with_br = br_re().replace_all(&decoded, "\n");
    let with_p = closing_p_re().replace_all(&with_br, "\n");
    let without_tags = html_tag_re().replace_all(&with_p, "");
    let collapsed = multi_newline_re().replace_all(&without_tags, "\n\n");
    collapsed.trim().to_string()
}

/// Extract the first safe `http://` or `https://` image URL from an RSS/Atom item block.
/// Checks `<enclosure url="...">`, `<media:content|thumbnail url="...">`, decoded `<img src="...">`,
/// and Atom `<link rel="enclosure" type="image/..." href="...">`, sanitizing every candidate
/// through [`sanitize_http_url`] to block `javascript:` / `data:` / `vbscript:` XSS URLs (FB-H1).
pub fn extract_first_image(block: &str) -> Option<String> {
    if block.is_empty() {
        return None;
    }

    for caps in enclosure_img_re().captures_iter(block) {
        if let Some(raw_url) = first_quoted_capture(&caps) {
            let safe = sanitize_http_url(&decode_xml_entities(raw_url));
            if !safe.is_empty() {
                return Some(safe);
            }
        }
    }

    for caps in media_img_re().captures_iter(block) {
        if let Some(raw_url) = first_quoted_capture(&caps) {
            let safe = sanitize_http_url(&decode_xml_entities(raw_url));
            if !safe.is_empty() {
                return Some(safe);
            }
        }
    }

    let decoded = decode_xml_entities(block);
    for caps in html_img_re().captures_iter(&decoded) {
        if let Some(raw_url) = first_quoted_capture(&caps) {
            let safe = sanitize_http_url(raw_url);
            if !safe.is_empty() {
                return Some(safe);
            }
        }
    }

    for link_match in atom_link_tag_re().find_iter(block) {
        let tag = link_match.as_str();
        let is_enclosure = rel_attr_re()
            .captures(tag)
            .and_then(|c| first_quoted_capture(&c))
            .is_some_and(|rel| rel.trim().eq_ignore_ascii_case("enclosure"));
        if !is_enclosure {
            continue;
        }
        let is_image = type_attr_re()
            .captures(tag)
            .and_then(|c| first_quoted_capture(&c))
            .is_some_and(|mime| mime.trim().to_ascii_lowercase().starts_with("image/"));
        if !is_image {
            continue;
        }
        if let Some(raw_url) = href_attr_re()
            .captures(tag)
            .and_then(|c| first_quoted_capture(&c))
        {
            let safe = sanitize_http_url(&decode_xml_entities(raw_url));
            if !safe.is_empty() {
                return Some(safe);
            }
        }
    }

    None
}

/// Parse RSS 2.0 (`<item>`) or Atom (`<entry>`) XML into normalized [`ScrapedPost`] items.
/// Uses `fallback_url` (sanitized via [`sanitize_http_url`]) only when an item lacks a valid
/// `http(s)` `<link>` and `<guid>`/`<id>`.
pub fn parse_rss_or_atom(xml: &str, fallback_url: &str, max_posts: usize) -> Vec<ScrapedPost> {
    if max_posts == 0 || xml.is_empty() {
        return Vec::new();
    }

    let source = xml.trim_start_matches('\u{FEFF}');
    let fallback_safe = non_empty_sanitized(fallback_url);
    let mut posts = Vec::new();

    // RSS 2.0 <item>
    for caps in rss_item_re().captures_iter(source).take(max_posts) {
        let block = caps.get(1).map_or("", |m| m.as_str());
        let title = strip_html(&extract_tag(block, Tag::Title));
        let content_encoded = strip_html(&extract_tag(block, Tag::ContentEncoded));
        let description = if content_encoded.is_empty() {
            strip_html(&extract_tag(block, Tag::Description))
        } else {
            content_encoded
        };

        let raw_link = decode_xml_entities(&extract_tag(block, Tag::Link))
            .trim()
            .to_string();
        let raw_guid = decode_xml_entities(&extract_tag(block, Tag::Guid))
            .trim()
            .to_string();
        let pub_date = decode_xml_entities(&extract_tag(block, Tag::PubDate))
            .trim()
            .to_string();
        let image_url = extract_first_image(block);

        let full_text = if !description.is_empty() {
            description
        } else if !title.is_empty() {
            title
        } else {
            EMPTY_POST_TEXT_FALLBACK.to_string()
        };

        let item_url = non_empty_sanitized(&raw_link).or_else(|| non_empty_sanitized(&raw_guid));
        let post_url = item_url
            .clone()
            .or_else(|| fallback_safe.clone())
            .unwrap_or_default();
        let post_id = resolve_rss_post_id(
            item_url.as_deref().unwrap_or(""),
            &raw_guid,
            &full_text,
            image_url.as_deref(),
        );

        posts.push(ScrapedPost {
            post_id,
            url: post_url,
            text: truncate_chars(&full_text, MAX_POST_TEXT_CHARS),
            image_url,
            timestamp_text: pub_date,
            creation_time: None,
            is_pinned: false,
        });
    }

    if !posts.is_empty() {
        return posts;
    }

    // Atom <entry>
    for caps in atom_entry_re().captures_iter(source).take(max_posts) {
        let block = caps.get(1).map_or("", |m| m.as_str());
        let title = strip_html(&extract_tag(block, Tag::Title));
        let content_body = strip_html(&extract_tag(block, Tag::Content));
        let content = if content_body.is_empty() {
            strip_html(&extract_tag(block, Tag::Summary))
        } else {
            content_body
        };

        let raw_link = extract_atom_link(block);
        let entry_id = decode_xml_entities(&extract_tag(block, Tag::Id))
            .trim()
            .to_string();
        let raw_published = extract_tag(block, Tag::Published);
        let raw_timestamp = if raw_published.is_empty() {
            extract_tag(block, Tag::Updated)
        } else {
            raw_published
        };
        let timestamp_text = decode_xml_entities(&raw_timestamp).trim().to_string();
        let image_url = extract_first_image(block);

        let full_text = if !content.is_empty() {
            content
        } else if !title.is_empty() {
            title
        } else {
            EMPTY_POST_TEXT_FALLBACK.to_string()
        };

        let item_url = non_empty_sanitized(&raw_link).or_else(|| non_empty_sanitized(&entry_id));
        let post_url = item_url
            .clone()
            .or_else(|| fallback_safe.clone())
            .unwrap_or_default();
        let post_id = resolve_rss_post_id(
            item_url.as_deref().unwrap_or(""),
            &entry_id,
            &full_text,
            image_url.as_deref(),
        );

        posts.push(ScrapedPost {
            post_id,
            url: post_url,
            text: truncate_chars(&full_text, MAX_POST_TEXT_CHARS),
            image_url,
            timestamp_text,
            creation_time: None,
            is_pinned: false,
        });
    }

    posts
}

/// Parse RSS 2.0 or Atom XML feed into normalized [`ScrapedPost`] items (exact parity with
/// legacy `parseRssXml`).
pub fn parse_rss_xml(xml: &str, max_posts: usize) -> Vec<ScrapedPost> {
    parse_rss_or_atom(xml, "", max_posts)
}

/// Fetch and parse an RSS 2.0 or Atom feed using SSRF-safe HTTP fetching (2MB limit, 15s timeout,
/// IP/DNS/redirect validation) (FB-H4).
pub async fn fetch_rss_posts(
    rss_url: &str,
    max_posts: usize,
    options: Option<SafeFetchOptions>,
) -> AppResult<ScrapeResult> {
    if rss_url.trim().is_empty() {
        return Err(AppError::BadRequest(
            "Chưa cấu hình RSS URL cho trang này".to_string(),
        ));
    }

    let fetch_options = build_rss_fetch_options(options);
    let xml = safe_fetch_text(rss_url, fetch_options).await?;
    let posts = parse_rss_xml(&xml, max_posts);
    Ok(ScrapeResult {
        page_title: None,
        posts,
    })
}

/// Offline-testable counterpart of [`fetch_rss_posts`] accepting an injectable [`RawHttpClient`].
pub async fn fetch_rss_posts_with_client(
    rss_url: &str,
    max_posts: usize,
    options: Option<SafeFetchOptions>,
    client: &dyn RawHttpClient,
) -> AppResult<ScrapeResult> {
    if rss_url.trim().is_empty() {
        return Err(AppError::BadRequest(
            "Chưa cấu hình RSS URL cho trang này".to_string(),
        ));
    }

    let fetch_options = build_rss_fetch_options(options);
    let response = safe_fetch_bytes_with_client(rss_url, fetch_options, client).await?;
    let xml = String::from_utf8_lossy(&response.bytes);
    let posts = parse_rss_xml(&xml, max_posts);
    Ok(ScrapeResult {
        page_title: None,
        posts,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::net::{IpAddr, Ipv4Addr};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use async_trait::async_trait;

    use crate::utils::network_safety::{DnsResolver, RawHttpResponse};
    use crate::utils::post_age::{
        build_post_fingerprint, parse_facebook_timestamp_age_minutes, TimestampInput,
    };

    struct StaticDnsResolver {
        ips: Vec<IpAddr>,
    }

    impl StaticDnsResolver {
        fn new(ips: Vec<IpAddr>) -> Arc<Self> {
            Arc::new(Self { ips })
        }
    }

    #[async_trait]
    impl DnsResolver for StaticDnsResolver {
        async fn resolve(&self, _host: &str) -> Result<Vec<IpAddr>, String> {
            Ok(self.ips.clone())
        }
    }

    #[derive(Debug, Clone)]
    struct CapturedRequest {
        url: String,
        headers: Vec<(String, String)>,
        max_bytes: usize,
    }

    struct MockHttpClient {
        responses: Mutex<Vec<RawHttpResponse>>,
        captured: Mutex<Vec<CapturedRequest>>,
        calls: AtomicUsize,
        delay_ms: u64,
    }

    impl MockHttpClient {
        fn with_responses(responses: Vec<RawHttpResponse>) -> Self {
            Self {
                responses: Mutex::new(responses),
                captured: Mutex::new(Vec::new()),
                calls: AtomicUsize::new(0),
                delay_ms: 0,
            }
        }

        fn with_delay(responses: Vec<RawHttpResponse>, delay_ms: u64) -> Self {
            Self {
                responses: Mutex::new(responses),
                captured: Mutex::new(Vec::new()),
                calls: AtomicUsize::new(0),
                delay_ms,
            }
        }

        fn call_count(&self) -> usize {
            self.calls.load(Ordering::SeqCst)
        }

        fn captured_requests(&self) -> Vec<CapturedRequest> {
            self.captured.lock().expect("lock captured").clone()
        }
    }

    #[async_trait]
    impl RawHttpClient for MockHttpClient {
        async fn get_once(
            &self,
            url: &str,
            _resolved_ips: &[IpAddr],
            headers: &[(String, String)],
            _timeout_ms: u64,
            max_bytes: usize,
        ) -> AppResult<RawHttpResponse> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            {
                let mut guard = self.captured.lock().expect("lock captured");
                guard.push(CapturedRequest {
                    url: url.to_string(),
                    headers: headers.to_vec(),
                    max_bytes,
                });
            }
            if self.delay_ms > 0 {
                tokio::time::sleep(Duration::from_millis(self.delay_ms)).await;
            }
            let next = {
                let mut guard = self.responses.lock().expect("lock responses");
                if guard.is_empty() {
                    None
                } else {
                    Some(guard.remove(0))
                }
            };
            next.ok_or_else(|| AppError::Internal("no mock HTTP response configured".to_string()))
        }
    }

    #[test]
    fn decode_xml_entities_single_pass_cdata_and_emoji() {
        // FB-M5 #2: no double-unescape!
        assert_eq!(
            decode_xml_entities("&amp;lt;script&amp;gt;"),
            "&lt;script&gt;"
        );
        assert_eq!(decode_xml_entities("&#38;lt;b&amp;gt;"), "&lt;b&gt;");

        // Emoji > 0xFFFF via char::from_u32 (decimal & hex, case-insensitive)
        assert_eq!(
            decode_xml_entities("Deal hot &#128293; &#x1F680; &#X1f389;"),
            "Deal hot 🔥 🚀 🎉"
        );

        // Named entities (case-insensitive)
        assert_eq!(
            decode_xml_entities("&lt;a href=&quot;x&quot;&gt;Tom &amp; Jerry&apos;s&LT;/a&GT;"),
            "<a href=\"x\">Tom & Jerry's</a>"
        );

        // CDATA stripping across newlines and preserving literal `$1`
        assert_eq!(
            decode_xml_entities("<![CDATA[Giá chỉ $100\n&amp; miễn phí ship]]>"),
            "Giá chỉ $100\n& miễn phí ship"
        );

        // Out-of-range, surrogate, and overflowing numeric entities stay intact without panicking
        assert_eq!(decode_xml_entities("&#x110000;"), "&#x110000;");
        assert_eq!(decode_xml_entities("&#xD800;"), "&#xD800;");
        assert_eq!(
            decode_xml_entities("&#99999999999999999999;"),
            "&#99999999999999999999;"
        );

        assert_eq!(decode_xml_entities(""), "");
    }

    #[test]
    fn strip_html_preserves_breaks_and_does_not_strip_single_pass_escaped_tags() {
        assert_eq!(
            strip_html("<![CDATA[<p>Dòng 1</p><br/><br><br /><p>Dòng 2</p>]]>"),
            "Dòng 1\n\nDòng 2"
        );
        assert_eq!(
            strip_html("Same text &#128293; &amp;lt;tag&amp;gt;"),
            "Same text 🔥 &lt;tag&gt;"
        );
        assert_eq!(strip_html(""), "");
    }

    #[test]
    fn extract_first_image_supports_enclosure_media_img_and_blocks_xss() {
        // Priority 1: <enclosure>
        let with_enclosure = r#"
            <enclosure url="https://cdn.example.com/encl.jpg?a=1&amp;b=2" type="image/jpeg" />
            <media:content url="https://cdn.example.com/media.jpg" />
            <description><![CDATA[<img src="https://cdn.example.com/body.jpg" />]]></description>
        "#;
        assert_eq!(
            extract_first_image(with_enclosure).as_deref(),
            Some("https://cdn.example.com/encl.jpg?a=1&b=2")
        );

        // Priority 2: <media:content> / <media:thumbnail> (multiline, skips data-url)
        let with_media = r#"
            <media:thumbnail
                data-url="https://cdn.example.com/ignore.jpg"
                url='https://cdn.example.com/thumb.png'
            />
        "#;
        assert_eq!(
            extract_first_image(with_media).as_deref(),
            Some("https://cdn.example.com/thumb.png")
        );

        // Priority 3: <img src> inside XML-escaped description (ignores data-src)
        let escaped_img = r#"
            <description>&lt;p&gt;Ảnh mới&lt;/p&gt;&lt;img data-src=&quot;https://cdn.example.com/lazy.jpg&quot; src=&quot;https://cdn.example.com/real.jpg&quot; /&gt;</description>
        "#;
        assert_eq!(
            extract_first_image(escaped_img).as_deref(),
            Some("https://cdn.example.com/real.jpg")
        );

        // Priority 4: Atom <link rel="enclosure" type="image/..."> (ignores audio enclosure)
        let atom_enclosure = r#"
            <link rel="enclosure" type="audio/mpeg" href="https://cdn.example.com/audio.mp3" />
            <link rel="enclosure" type="image/webp" href="https://cdn.example.com/atom.webp" />
        "#;
        assert_eq!(
            extract_first_image(atom_enclosure).as_deref(),
            Some("https://cdn.example.com/atom.webp")
        );

        // Skips XSS enclosure and falls back to safe media image
        let mixed_xss = r#"
            <enclosure url="javascript:alert(1)" type="image/jpeg" />
            <media:content url="data:image/svg+xml,<svg/>" />
            <description><![CDATA[<img src="https://cdn.example.com/safe.jpg" />]]></description>
        "#;
        assert_eq!(
            extract_first_image(mixed_xss).as_deref(),
            Some("https://cdn.example.com/safe.jpg")
        );

        // All unsafe URLs -> None
        let all_xss = r#"
            <enclosure url="javascript:alert(3)" type="image/jpeg" />
            <media:thumbnail url="vbscript:msgbox(1)" />
            <description><![CDATA[<img src="data:text/html,xss" />]]></description>
        "#;
        assert_eq!(extract_first_image(all_xss), None);
    }

    #[test]
    fn parse_rss_xml_extracts_rss2_posts_with_cdata_images_and_pubdate() {
        let sample_rss = "\u{FEFF}<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
            <rss version=\"2.0\" xmlns:content=\"http://purl.org/rss/1.0/modules/content/\">\
              <channel>\
                <item>\
                  <title>Bài đăng test</title>\
                  <link>https://www.facebook.com/quocanhld/posts/123456</link>\
                  <description><![CDATA[<p>Xin chào mọi người!</p><img src=\"https://example.com/photo.jpg\" />]]></description>\
                  <pubDate>Wed, 09 Dec 2026 10:00:00 GMT</pubDate>\
                </item>\
                <item>\
                  <title>Ưu tiên content:encoded</title>\
                  <link>https://www.facebook.com/permalink.php?story_fbid=987654&amp;id=111</link>\
                  <description>Tóm tắt ngắn</description>\
                  <content:encoded><![CDATA[<p>Nội dung đầy đủ hơn!</p>]]></content:encoded>\
                  <pubDate>Wed, 09 Dec 2026 09:30:00 GMT</pubDate>\
                </item>\
              </channel>\
            </rss>";

        let posts = parse_rss_xml(sample_rss, 5);
        assert_eq!(posts.len(), 2);

        assert_eq!(posts[0].post_id, "fb_123456");
        assert_eq!(posts[0].url, "https://www.facebook.com/quocanhld/posts/123456");
        assert_eq!(posts[0].text, "Xin chào mọi người!");
        assert_eq!(
            posts[0].image_url.as_deref(),
            Some("https://example.com/photo.jpg")
        );
        assert_eq!(posts[0].timestamp_text, "Wed, 09 Dec 2026 10:00:00 GMT");
        assert_eq!(posts[0].creation_time, None);
        assert!(!posts[0].is_pinned);

        assert_eq!(posts[1].post_id, "story_987654");
        assert_eq!(
            posts[1].url,
            "https://www.facebook.com/permalink.php?story_fbid=987654&id=111"
        );
        assert_eq!(posts[1].text, "Nội dung đầy đủ hơn!");

        // Verify post_age integration with parsed RSS pubDate & fingerprint
        let now_ms = chrono::DateTime::parse_from_rfc2822("Wed, 09 Dec 2026 10:15:00 GMT")
            .expect("valid rfc2822")
            .timestamp_millis();
        let age = parse_facebook_timestamp_age_minutes(
            TimestampInput::Text(&posts[0].timestamp_text),
            now_ms,
        );
        assert_eq!(age, Some(15.0));
        let fp = build_post_fingerprint(&posts[0].text, posts[0].image_url.as_deref());
        assert!(fp.is_some_and(|v| v.starts_with("fp_")));
    }

    #[test]
    fn parse_rss_xml_guid_gives_distinct_deterministic_ids_and_no_double_unescape() {
        let xml = r#"<?xml version="1.0"?>
        <rss version="2.0"><channel>
          <item>
            <title>Same Title</title>
            <link>https://example.com/feed</link>
            <guid isPermaLink="false">unique-guid-alpha</guid>
            <description>Same text &#128293; &amp;lt;tag&amp;gt;</description>
          </item>
          <item>
            <title>Same Title</title>
            <link>https://example.com/feed</link>
            <guid isPermaLink="false">unique-guid-beta</guid>
            <description>Same text &#128293; &amp;lt;tag&amp;gt;</description>
          </item>
        </channel></rss>"#;

        let posts = parse_rss_xml(xml, 5);
        assert_eq!(posts.len(), 2);
        assert_ne!(posts[0].post_id, posts[1].post_id);
        assert!(posts[0].post_id.starts_with("guid_"));
        assert_eq!(posts[0].post_id.len(), "guid_".len() + 16);
        assert_eq!(posts[0].text, "Same text 🔥 &lt;tag&gt;");
    }

    #[test]
    fn parse_rss_xml_extracts_atom_entries_with_links_dates_and_fallback_text() {
        let atom_xml = r#"<?xml version="1.0" encoding="utf-8"?>
        <feed xmlns="http://www.w3.org/2005/Atom">
          <title>Trang Test</title>
          <entry>
            <title>Tiêu đề Atom</title>
            <id>https://www.facebook.com/quocanhld/posts/777888</id>
            <link rel="self" href="https://example.com/atom/self" />
            <link rel="enclosure" type="image/jpeg" href="https://cdn.example.com/atom-pic.jpg" />
            <link rel="alternate" type="text/html" href="https://www.facebook.com/quocanhld/posts/777888" />
            <published>2026-12-09T10:00:00Z</published>
            <updated>2026-12-09T11:00:00Z</updated>
            <content type="html">&lt;p&gt;Nội dung Atom&lt;/p&gt;</content>
          </entry>
          <entry>
            <title></title>
            <id>urn:uuid:empty-atom-entry</id>
            <link href="https://example.com/entry/2" />
            <updated>2026-12-09T09:00:00Z</updated>
            <summary></summary>
          </entry>
        </feed>"#;

        let posts = parse_rss_xml(atom_xml, 5);
        assert_eq!(posts.len(), 2);

        assert_eq!(posts[0].post_id, "fb_777888");
        assert_eq!(
            posts[0].url,
            "https://www.facebook.com/quocanhld/posts/777888"
        );
        assert_eq!(posts[0].text, "Nội dung Atom");
        assert_eq!(
            posts[0].image_url.as_deref(),
            Some("https://cdn.example.com/atom-pic.jpg")
        );
        assert_eq!(posts[0].timestamp_text, "2026-12-09T10:00:00Z");

        assert!(posts[1].post_id.starts_with("guid_"));
        assert_eq!(posts[1].url, "https://example.com/entry/2");
        assert_eq!(posts[1].text, "(Bài viết không có nội dung chữ)");
        assert_eq!(posts[1].timestamp_text, "2026-12-09T09:00:00Z");
    }

    #[test]
    fn parse_rss_and_atom_strip_xss_urls_and_respect_fallback_url() {
        // FB-H1: XSS links and images in RSS 2.0
        let xss_rss = r#"<?xml version="1.0"?>
        <rss version="2.0"><channel>
          <item>
            <title>XSS test</title>
            <link>javascript:alert(1)</link>
            <guid>javascript:alert(2)</guid>
            <enclosure url="javascript:alert(3)" type="image/jpeg" />
            <description><![CDATA[<img src="javascript:alert(4)" /><p>Safe body</p>]]></description>
          </item>
        </channel></rss>"#;

        let posts = parse_rss_xml(xss_rss, 5);
        assert_eq!(posts.len(), 1);
        assert_eq!(posts[0].url, "");
        assert_eq!(posts[0].image_url, None);
        assert_eq!(posts[0].text, "Safe body");

        // Fallback URL in parse_rss_or_atom applies only when safe http(s)
        let with_safe_fallback =
            parse_rss_or_atom(xss_rss, "https://www.facebook.com/quocanhld", 5);
        assert_eq!(
            with_safe_fallback[0].url,
            "https://www.facebook.com/quocanhld"
        );

        let with_xss_fallback = parse_rss_or_atom(xss_rss, "javascript:alert(99)", 5);
        assert_eq!(with_xss_fallback[0].url, "");

        // FB-H1: XSS link in Atom
        let xss_atom = r#"<?xml version="1.0"?>
        <feed xmlns="http://www.w3.org/2005/Atom">
          <entry>
            <title>Atom XSS</title>
            <id>tag:example.com,2026:1</id>
            <link href="javascript:alert(9)" />
            <summary>Atom body</summary>
          </entry>
        </feed>"#;
        let atom_posts = parse_rss_xml(xss_atom, 5);
        assert_eq!(atom_posts.len(), 1);
        assert_eq!(atom_posts[0].url, "");
        assert_eq!(atom_posts[0].text, "Atom body");
    }

    #[test]
    fn parse_rss_xml_truncates_vietnamese_and_emoji_utf8_safely_and_honors_max_posts() {
        let long_vn = "Tiếng Việt có dấu ệ ổ ữ đ và biểu tượng 🔥🚀 ".repeat(100);
        assert!(long_vn.chars().count() > MAX_POST_TEXT_CHARS);

        let xml = format!(
            r#"<rss version="2.0"><channel>
                <item><title>1</title><link>https://www.facebook.com/p/posts/1</link><description>{long_vn}</description></item>
                <item><title>2</title><link>https://www.facebook.com/p/posts/2</link><description>Bài thứ 2</description></item>
                <item><title>3</title><link>https://www.facebook.com/p/posts/3</link><description>Bài thứ 3</description></item>
            </channel></rss>"#
        );

        let capped = parse_rss_xml(&xml, 2);
        assert_eq!(capped.len(), 2);
        assert_eq!(capped[0].text.chars().count(), MAX_POST_TEXT_CHARS);
        assert_eq!(capped[1].post_id, "fb_2");

        assert!(parse_rss_xml(&xml, 0).is_empty());
    }

    #[tokio::test]
    async fn fetch_rss_posts_with_client_fetches_parses_and_sets_default_headers() {
        let xml_body = r#"<?xml version="1.0" encoding="UTF-8"?>
        <rss version="2.0"><channel>
          <item>
            <title>Tin mới</title>
            <link>https://www.facebook.com/vtv24/posts/555</link>
            <description><![CDATA[<p>Cập nhật tiếng Việt!</p>]]></description>
            <pubDate>Wed, 09 Dec 2026 10:00:00 GMT</pubDate>
          </item>
        </channel></rss>"#;

        let client = MockHttpClient::with_responses(vec![RawHttpResponse {
            status: 200,
            location: None,
            content_type: "application/rss+xml; charset=utf-8".to_string(),
            bytes: xml_body.as_bytes().to_vec(),
        }]);
        let opts = SafeFetchOptions {
            resolver: Some(StaticDnsResolver::new(vec![IpAddr::V4(Ipv4Addr::new(
                93, 184, 216, 34,
            ))])),
            ..SafeFetchOptions::default()
        };

        let result =
            fetch_rss_posts_with_client("https://public.example.com/rss.xml", 5, Some(opts), &client)
                .await
                .expect("fetch should succeed");

        assert_eq!(result.page_title, None);
        assert_eq!(result.posts.len(), 1);
        assert_eq!(result.posts[0].post_id, "fb_555");
        assert_eq!(result.posts[0].text, "Cập nhật tiếng Việt!");

        assert_eq!(client.call_count(), 1);
        let reqs = client.captured_requests();
        assert_eq!(reqs[0].url, "https://public.example.com/rss.xml");
        assert_eq!(reqs[0].max_bytes, MAX_RSS_BYTES);
        assert!(reqs[0]
            .headers
            .iter()
            .any(|(k, v)| k.eq_ignore_ascii_case("user-agent") && v == RSS_USER_AGENT));
        assert!(reqs[0]
            .headers
            .iter()
            .any(|(k, v)| k.eq_ignore_ascii_case("accept") && v == RSS_ACCEPT_HEADER));
    }

    #[tokio::test]
    async fn fetch_rss_posts_with_client_rejects_empty_url_ssrf_dns_redirect_oversize_and_timeout() {
        let client = MockHttpClient::with_responses(vec![]);

        // 1. Empty / whitespace URL (both fetch_rss_posts and fetch_rss_posts_with_client)
        let empty_direct = fetch_rss_posts("", 5, None)
            .await
            .expect_err("empty rss_url must fail");
        assert!(empty_direct.to_string().contains("Chưa cấu hình RSS URL"));

        let empty_err = fetch_rss_posts_with_client("   ", 5, None, &client)
            .await
            .expect_err("empty rss_url must fail");
        assert!(empty_err.to_string().contains("Chưa cấu hình RSS URL"));
        assert_eq!(client.call_count(), 0);

        // 2. Direct loopback / metadata / bad scheme blocked before HTTP call (FB-H4)
        for bad_url in [
            "http://127.0.0.1:3456/api/state",
            "http://localhost/feed.xml",
            "http://169.254.169.254/latest/meta-data/",
            "javascript:alert(1)",
            "\nhttps://public.example.com/feed.xml",
        ] {
            assert!(
                fetch_rss_posts(bad_url, 5, None).await.is_err(),
                "fetch_rss_posts must reject unsafe URL before network I/O: {bad_url}"
            );
            assert!(
                fetch_rss_posts_with_client(bad_url, 5, None, &client)
                    .await
                    .is_err(),
                "must reject unsafe URL: {bad_url}"
            );
        }
        assert_eq!(client.call_count(), 0);

        // 3. DNS rebinding to private IP blocked before HTTP call (FB-H4)
        let rebind_opts = SafeFetchOptions {
            resolver: Some(StaticDnsResolver::new(vec![IpAddr::V4(Ipv4Addr::new(
                127, 0, 0, 1,
            ))])),
            ..SafeFetchOptions::default()
        };
        let rebind_err = fetch_rss_posts_with_client(
            "https://rebind.example.com/feed.xml",
            5,
            Some(rebind_opts),
            &client,
        )
        .await
        .expect_err("private DNS resolution must fail");
        assert!(rebind_err.to_string().contains("nội bộ"));
        assert_eq!(client.call_count(), 0);

        // 4. Redirect to AWS metadata IP blocked (FB-H4)
        let redirect_client = MockHttpClient::with_responses(vec![RawHttpResponse {
            status: 302,
            location: Some("http://169.254.169.254/latest/meta-data/".to_string()),
            content_type: String::new(),
            bytes: Vec::new(),
        }]);
        let public_opts = || SafeFetchOptions {
            resolver: Some(StaticDnsResolver::new(vec![IpAddr::V4(Ipv4Addr::new(
                93, 184, 216, 34,
            ))])),
            ..SafeFetchOptions::default()
        };
        let redir_err = fetch_rss_posts_with_client(
            "https://public.example.com/rss",
            5,
            Some(public_opts()),
            &redirect_client,
        )
        .await
        .expect_err("redirect to metadata IP must fail");
        let redir_msg = redir_err.to_string();
        assert!(redir_msg.contains("nội bộ") || redir_msg.contains("loopback"));
        assert_eq!(redirect_client.call_count(), 1);

        // 5. Response exceeding max_bytes rejected (FB-H4)
        let huge_client = MockHttpClient::with_responses(vec![RawHttpResponse {
            status: 200,
            location: None,
            content_type: "application/xml".to_string(),
            bytes: vec![b'a'; 2048],
        }]);
        let mut small_cap_opts = public_opts();
        small_cap_opts.max_bytes = 1024;
        let cap_err = fetch_rss_posts_with_client(
            "https://public.example.com/huge.xml",
            5,
            Some(small_cap_opts),
            &huge_client,
        )
        .await
        .expect_err("oversize response must fail");
        assert!(cap_err.to_string().contains("vượt quá giới hạn"));

        // 6. Timeout enforced (FB-H4)
        let slow_client = MockHttpClient::with_delay(
            vec![RawHttpResponse {
                status: 200,
                location: None,
                content_type: "application/xml".to_string(),
                bytes: b"<rss></rss>".to_vec(),
            }],
            200,
        );
        let mut fast_timeout_opts = public_opts();
        fast_timeout_opts.timeout_ms = 30;
        let timeout_err = fetch_rss_posts_with_client(
            "https://public.example.com/slow.xml",
            5,
            Some(fast_timeout_opts),
            &slow_client,
        )
        .await
        .expect_err("slow feed must time out");
        assert!(timeout_err.to_string().to_ascii_lowercase().contains("timeout"));

        // 7. Upstream HTTP error status propagated
        let err_client = MockHttpClient::with_responses(vec![RawHttpResponse {
            status: 503,
            location: None,
            content_type: "text/plain".to_string(),
            bytes: Vec::new(),
        }]);
        let upstream_err = fetch_rss_posts_with_client(
            "https://public.example.com/down.xml",
            5,
            Some(public_opts()),
            &err_client,
        )
        .await
        .expect_err("HTTP 503 must fail");
        assert!(matches!(
            upstream_err,
            AppError::HttpUpstream { status: 503, .. }
        ));
    }
}
