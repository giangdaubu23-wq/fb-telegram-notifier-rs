use std::borrow::Cow;
use std::sync::OnceLock;

use chrono::{
    DateTime, Datelike, Duration, Local, LocalResult, NaiveDate, NaiveDateTime, NaiveTime,
    TimeZone, Utc,
};
use regex::Regex;
use sha2::{Digest, Sha256};
use unicode_normalization::UnicodeNormalization;
use url::Url;

const TWO_DAYS_MS: i64 = 2 * 86_400_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TimestampInput<'a> {
    /// Unix timestamp in seconds (`< 1e12`) or milliseconds (`>= 1e12`).
    Unix(i64),
    /// Human-readable Facebook timestamp (Vietnamese, English, ISO 8601, or RFC 2822).
    Text(&'a str),
}

fn en_month_from_str(month: &str) -> Option<u32> {
    match month {
        "jan" | "january" => Some(1),
        "feb" | "february" => Some(2),
        "mar" | "march" => Some(3),
        "apr" | "april" => Some(4),
        "may" => Some(5),
        "jun" | "june" => Some(6),
        "jul" | "july" => Some(7),
        "aug" | "august" => Some(8),
        "sep" | "sept" | "september" => Some(9),
        "oct" | "october" => Some(10),
        "nov" | "november" => Some(11),
        "dec" | "december" => Some(12),
        _ => None,
    }
}

fn iso_prefix_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"^\d{4}-\d{2}-\d{2}[T\s]\d{2}:\d{2}").expect("valid static iso_prefix regex")
    })
}

fn rfc2822_prefix_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"^[A-Za-z]{3},\s+\d{1,2}\s+[A-Za-z]{3}\s+\d{4}\s+\d{2}:\d{2}")
            .expect("valid static rfc2822_prefix regex")
    })
}

fn seconds_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"^(\d+)\s*(?:giay|s|sec|secs|second|seconds)\b")
            .expect("valid static seconds regex")
    })
}

fn minutes_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"^(\d+)\s*(?:phut|p|m|min|mins|minute|minutes)\b")
            .expect("valid static minutes regex")
    })
}

fn hours_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"^(\d+)\s*(?:gio|g|h|hr|hrs|hour|hours)\b").expect("valid static hours regex")
    })
}

fn today_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^(?:hom nay|today)\b").expect("valid static today regex"))
}

fn yesterday_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^(?:hom qua|yesterday)\b").expect("valid static yesterday regex"))
}

fn time_of_day_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(\d{1,2}):(\d{2})(?:\s*(am|pm))?").expect("valid static time_of_day regex")
    })
}

fn days_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^(\d+)\s*(?:ngay|d|day|days)\b").expect("valid static days regex"))
}

fn weeks_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"^(\d+)\s*(?:tuan|w|wk|wks|week|weeks)\b").expect("valid static weeks regex")
    })
}

fn rel_months_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"^(\d+)\s*(?:thang|mo|mos|month|months)(?:\s+truoc|\s+ago)?$")
            .expect("valid static rel_months regex")
    })
}

fn years_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"^(\d+)\s*(?:nam|y|yr|yrs|year|years)\b").expect("valid static years regex")
    })
}

fn vn_date_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(\d{1,2})\s*thang\s*(\d{1,2})(?:[,\s]+(?:nam\s*)?(\d{4}))?(?:\s*luc\s*(\d{1,2}):(\d{2}))?",
        )
        .expect("valid static vn_date regex")
    })
}

fn en_day_month_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?:^|\b)(\d{1,2})\s+([a-z]+)(?:[,\s]+(\d{4}))?(?:\s+at\s+(\d{1,2}):(\d{2})(?:\s*(am|pm))?)?(?:\b|$)",
        )
        .expect("valid static en_day_month regex")
    })
}

fn en_month_day_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?:^|\b)([a-z]+)\s+(\d{1,2})(?:[,\s]+(\d{4}))?(?:\s+at\s+(\d{1,2}):(\d{2})(?:\s*(am|pm))?)?(?:\b|$)",
        )
        .expect("valid static en_month_day regex")
    })
}

fn four_digit_year_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\b\d{4}\b").expect("valid static four_digit_year regex"))
}

fn fingerprint_noise_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)\b(?:xem them|an bot|see more|see less)\b")
            .expect("valid static fingerprint_noise regex")
    })
}

fn strip_suffix_ignore_ascii_case<'a>(s: &'a str, suffix: &str) -> Option<&'a str> {
    if s.len() < suffix.len() {
        return None;
    }
    let split_at = s.len() - suffix.len();
    let tail = s.as_bytes().get(split_at..)?;
    if tail.eq_ignore_ascii_case(suffix.as_bytes()) {
        s.get(..split_at)
    } else {
        None
    }
}

fn local_datetime_from_ms(ms: i64) -> Option<DateTime<Local>> {
    match Local.timestamp_millis_opt(ms) {
        LocalResult::Single(dt) => Some(dt),
        LocalResult::Ambiguous(earliest, _) => Some(earliest),
        LocalResult::None => None,
    }
}

fn naive_local_to_timestamp_ms(ndt: NaiveDateTime) -> Option<i64> {
    match Local.from_local_datetime(&ndt) {
        LocalResult::Single(dt) => Some(dt.timestamp_millis()),
        LocalResult::Ambiguous(earliest, _) => Some(earliest.timestamp_millis()),
        LocalResult::None => {
            // DST spring-forward gap: advance 1 hour to match JS local Date resolution
            let one_hour = Duration::from_std(std::time::Duration::from_secs(3600)).ok()?;
            let shifted = ndt + one_hour;
            match Local.from_local_datetime(&shifted) {
                LocalResult::Single(dt) => Some(dt.timestamp_millis()),
                LocalResult::Ambiguous(earliest, _) => Some(earliest.timestamp_millis()),
                LocalResult::None => None,
            }
        }
    }
}

fn apply_ampm(mut hour: u32, ampm: Option<&str>) -> u32 {
    match ampm {
        Some("pm") if hour < 12 => hour += 12,
        Some("am") if hour == 12 => hour = 0,
        _ => {}
    }
    hour
}

fn age_minutes_from_ms(now_ms: i64, target_ms: i64) -> f64 {
    ((now_ms as f64 - target_ms as f64) / 60_000.0).max(0.0)
}

fn parse_iso_or_rfc2822_ms(raw: &str) -> Option<i64> {
    // 1. Standard RFC 3339 ("2026-12-09T14:00:00Z", "2026-12-09T14:00:00+07:00", etc.)
    if let Ok(dt) = DateTime::parse_from_rfc3339(raw) {
        return Some(dt.timestamp_millis());
    }

    // 2. Standard RFC 2822 ("Wed, 09 Dec 2026 10:00:00 GMT", "+0700", etc.)
    if let Ok(dt) = DateTime::parse_from_rfc2822(raw) {
        return Some(dt.timestamp_millis());
    }

    // 2b. RFC 2822 ending in "UTC" (not in RFC 2822 obs-zone list)
    if let Some(prefix) = strip_suffix_ignore_ascii_case(raw, " utc") {
        let normalized = format!("{prefix} +0000");
        if let Ok(dt) = DateTime::parse_from_rfc2822(&normalized) {
            return Some(dt.timestamp_millis());
        }
    }

    // 3. ISO 8601 with explicit offset / trailing Z (including missing seconds or compact +0700)
    let iso_candidate: Cow<'_, str> = if let Some(prefix) = raw.strip_suffix(['Z', 'z']) {
        Cow::Owned(format!("{prefix}+00:00"))
    } else {
        Cow::Borrowed(raw)
    };
    for fmt in [
        "%Y-%m-%dT%H:%M:%S%.f%:z",
        "%Y-%m-%d %H:%M:%S%.f%:z",
        "%Y-%m-%dT%H:%M:%S%:z",
        "%Y-%m-%d %H:%M:%S%:z",
        "%Y-%m-%dT%H:%M:%S%.f%z",
        "%Y-%m-%d %H:%M:%S%.f%z",
        "%Y-%m-%dT%H:%M:%S%z",
        "%Y-%m-%d %H:%M:%S%z",
        "%Y-%m-%dT%H:%M%:z",
        "%Y-%m-%d %H:%M%:z",
        "%Y-%m-%dT%H:%M%z",
        "%Y-%m-%d %H:%M%z",
    ] {
        if let Ok(dt) = DateTime::parse_from_str(&iso_candidate, fmt) {
            return Some(dt.timestamp_millis());
        }
    }

    // 4. ISO 8601 date-time without timezone -> local time (matches JS Date.parse)
    for fmt in [
        "%Y-%m-%dT%H:%M:%S%.f",
        "%Y-%m-%d %H:%M:%S%.f",
        "%Y-%m-%dT%H:%M:%S",
        "%Y-%m-%d %H:%M:%S",
        "%Y-%m-%dT%H:%M",
        "%Y-%m-%d %H:%M",
    ] {
        if let Ok(ndt) = NaiveDateTime::parse_from_str(raw, fmt) {
            return naive_local_to_timestamp_ms(ndt);
        }
    }

    // 5. RFC 2822 without seconds ("Wed, 09 Dec 2026 10:00 GMT" / "UTC" / "+0700")
    let rfc_candidate: Cow<'_, str> =
        if let Some(prefix) = strip_suffix_ignore_ascii_case(raw, " gmt") {
            Cow::Owned(format!("{prefix} +0000"))
        } else if let Some(prefix) = strip_suffix_ignore_ascii_case(raw, " utc") {
            Cow::Owned(format!("{prefix} +0000"))
        } else {
            Cow::Borrowed(raw)
        };
    for fmt in ["%a, %d %b %Y %H:%M %z", "%a, %d %b %Y %H:%M %:z"] {
        if let Ok(dt) = DateTime::parse_from_str(&rfc_candidate, fmt) {
            return Some(dt.timestamp_millis());
        }
    }

    None
}

fn parse_fallback_dated_ms(raw: &str) -> Option<i64> {
    if let Some(ms) = parse_iso_or_rfc2822_ms(raw) {
        return Some(ms);
    }

    // Date-only ISO "YYYY-MM-DD" parses as UTC midnight in JS Date.parse
    if let Ok(date) = NaiveDate::parse_from_str(raw, "%Y-%m-%d") {
        if let Some(ndt) = date.and_hms_opt(0, 0, 0) {
            return Some(Utc.from_utc_datetime(&ndt).timestamp_millis());
        }
    }

    // "YYYY/MM/DD" parses as local midnight in JS Date.parse
    if let Ok(date) = NaiveDate::parse_from_str(raw, "%Y/%m/%d") {
        if let Some(ndt) = date.and_hms_opt(0, 0, 0) {
            return naive_local_to_timestamp_ms(ndt);
        }
    }

    None
}

fn compute_date_age_minutes(
    year_explicit: Option<i32>,
    month: u32,
    day: u32,
    hour: u32,
    min: u32,
    now_ms: i64,
) -> Option<f64> {
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return None;
    }
    let now_dt = local_datetime_from_ms(now_ms)?;
    let year = year_explicit.unwrap_or_else(|| now_dt.year());
    let time = NaiveTime::from_hms_opt(hour, min, 0)?;
    let date = NaiveDate::from_ymd_opt(year, month, day)?;
    let mut candidate_ms = naive_local_to_timestamp_ms(date.and_time(time))?;

    // Nếu không ghi năm và ngày đó rơi vào tương lai (> 2 ngày), lùi về năm trước
    if year_explicit.is_none() && candidate_ms > now_ms.saturating_add(TWO_DAYS_MS) {
        let prev_date = NaiveDate::from_ymd_opt(year - 1, month, day)?;
        candidate_ms = naive_local_to_timestamp_ms(prev_date.and_time(time))?;
    }

    Some(age_minutes_from_ms(now_ms, candidate_ms))
}

fn parse_positive_f64(cap: Option<regex::Match<'_>>) -> Option<f64> {
    cap?.as_str().parse::<f64>().ok().filter(|v| v.is_finite())
}

/// Bỏ dấu tiếng Việt chuẩn NFD (loại bỏ combining marks `\u{0300}..=\u{036f}`) và chuyển `đ`/`Đ` thành `d`.
/// Bảo đảm khớp byte-for-byte với `str.normalize('NFD').replace(/[\u0300-\u036f]/g, '').replace(/[đĐ]/g, 'd')` trong Node.js.
pub fn strip_vietnamese_diacritics(s: &str) -> String {
    s.nfd()
        .filter(|&c| !('\u{0300}'..='\u{036f}').contains(&c))
        .map(|c| match c {
            'đ' | 'Đ' => 'd',
            other => other,
        })
        .collect()
}

/// Phân tích thời gian bài đăng Facebook (tiếng Việt, tiếng Anh hoặc ISO/RFC2822/Unix timestamp)
/// thành số phút đã trôi qua tính đến `now_ms`.
/// Trả về `None` nếu không nhận diện được.
pub fn parse_facebook_timestamp_age_minutes(
    input: TimestampInput<'_>,
    now_ms: i64,
) -> Option<f64> {
    let raw = match input {
        TimestampInput::Unix(ts) => {
            let ts_ms = if ts < 1_000_000_000_000 {
                ts.saturating_mul(1000)
            } else {
                ts
            };
            return Some(age_minutes_from_ms(now_ms, ts_ms));
        }
        TimestampInput::Text(text) => text.trim(),
    };

    if raw.is_empty() {
        return None;
    }

    // ISO 8601 hoặc RFC 2822 có năm đầy đủ + giờ cụ thể (RSS pubDate / Atom updated)
    if iso_prefix_re().is_match(raw) || rfc2822_prefix_re().is_match(raw) {
        if let Some(parsed_ms) = parse_iso_or_rfc2822_ms(raw) {
            return Some(age_minutes_from_ms(now_ms, parsed_ms));
        }
    }

    // Chuẩn hóa bỏ dấu tiếng Việt (NFD) để regex \b hoạt động chính xác 100%
    let lower = strip_vietnamese_diacritics(raw)
        .to_lowercase()
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");

    // "Vừa xong" / "Just now" / "Now" / "Mới đây"
    if matches!(lower.as_str(), "vua xong" | "just now" | "now" | "moi day") {
        return Some(0.0);
    }

    // Giây: "30 giây", "30s", "30 sec", "30 secs"
    if let Some(caps) = seconds_re().captures(&lower) {
        if let Some(n) = parse_positive_f64(caps.get(1)) {
            return Some((n / 60.0).max(0.0));
        }
    }

    // Phút: "5 phút", "5p", "5m", "5 min", "5 mins", "5 minutes"
    if let Some(caps) = minutes_re().captures(&lower) {
        if let Some(n) = parse_positive_f64(caps.get(1)) {
            return Some(n);
        }
    }

    // Giờ: "2 giờ", "2g", "2h", "2 hr", "2 hrs", "2 hours"
    if let Some(caps) = hours_re().captures(&lower) {
        if let Some(n) = parse_positive_f64(caps.get(1)) {
            return Some(n * 60.0);
        }
    }

    // Hôm nay / Today (ví dụ: "Hôm nay lúc 13:30", "Today at 1:30 PM")
    if today_re().is_match(&lower) {
        if let Some(tcaps) = time_of_day_re().captures(&lower) {
            let raw_hour = tcaps.get(1)?.as_str().parse::<u32>().ok()?;
            let mins = tcaps.get(2)?.as_str().parse::<u32>().ok()?;
            let hours = apply_ampm(raw_hour, tcaps.get(3).map(|m| m.as_str()));
            let now_dt = local_datetime_from_ms(now_ms)?;
            let time = NaiveTime::from_hms_opt(hours, mins, 0)?;
            let candidate_ms = naive_local_to_timestamp_ms(now_dt.date_naive().and_time(time))?;
            return Some(age_minutes_from_ms(now_ms, candidate_ms));
        }
        return Some(0.0);
    }

    // Hôm qua / Yesterday (ví dụ: "Hôm qua lúc 20:15" hoặc "Yesterday at 8:15 PM")
    if yesterday_re().is_match(&lower) {
        if let Some(tcaps) = time_of_day_re().captures(&lower) {
            let raw_hour = tcaps.get(1)?.as_str().parse::<u32>().ok()?;
            let mins = tcaps.get(2)?.as_str().parse::<u32>().ok()?;
            let hours = apply_ampm(raw_hour, tcaps.get(3).map(|m| m.as_str()));
            let now_dt = local_datetime_from_ms(now_ms)?;
            let yesterday = now_dt.date_naive().pred_opt()?;
            let time = NaiveTime::from_hms_opt(hours, mins, 0)?;
            let candidate_ms = naive_local_to_timestamp_ms(yesterday.and_time(time))?;
            return Some(age_minutes_from_ms(now_ms, candidate_ms));
        }
        return Some(24.0 * 60.0);
    }

    // Ngày: "3 ngày", "3d", "3 days"
    if let Some(caps) = days_re().captures(&lower) {
        if let Some(n) = parse_positive_f64(caps.get(1)) {
            return Some(n * 24.0 * 60.0);
        }
    }

    // Tuần: "1 tuần", "2w", "2 weeks"
    if let Some(caps) = weeks_re().captures(&lower) {
        if let Some(n) = parse_positive_f64(caps.get(1)) {
            return Some(n * 7.0 * 24.0 * 60.0);
        }
    }

    // Tháng tương đối: "2 tháng", "2 mos", "2 months" (chú ý phân biệt với "17 tháng 10")
    if let Some(caps) = rel_months_re().captures(&lower) {
        if let Some(n) = parse_positive_f64(caps.get(1)) {
            return Some(n * 30.0 * 24.0 * 60.0);
        }
    }

    // Năm: "1 năm", "1y", "1 yr", "1 year"
    if let Some(caps) = years_re().captures(&lower) {
        if let Some(n) = parse_positive_f64(caps.get(1)) {
            return Some(n * 365.0 * 24.0 * 60.0);
        }
    }

    // Ngày tháng tiếng Việt: "17 Tháng 10", "17 tháng 10, 2025", "17 tháng 10 lúc 09:30"
    if let Some(caps) = vn_date_re().captures(&lower) {
        let day = caps.get(1).and_then(|m| m.as_str().parse::<u32>().ok());
        let month = caps.get(2).and_then(|m| m.as_str().parse::<u32>().ok());
        if let (Some(day), Some(month)) = (day, month) {
            let year_explicit = caps.get(3).and_then(|m| m.as_str().parse::<i32>().ok());
            let hour = caps
                .get(4)
                .and_then(|m| m.as_str().parse::<u32>().ok())
                .unwrap_or(12);
            let min = caps
                .get(5)
                .and_then(|m| m.as_str().parse::<u32>().ok())
                .unwrap_or(0);
            if let Some(age) = compute_date_age_minutes(year_explicit, month, day, hour, min, now_ms)
            {
                return Some(age);
            }
        }
    }

    // Ngày tháng tiếng Anh dạng 1: Day Month [Year] [at HH:MM [am|pm]]
    // vd: "17 October", "17 Oct 2025", "17 October at 09:30"
    for caps in en_day_month_re().captures_iter(&lower) {
        let Some(month_word) = caps.get(2).map(|m| m.as_str()) else {
            continue;
        };
        let Some(month) = en_month_from_str(month_word) else {
            continue;
        };
        let Some(day) = caps.get(1).and_then(|m| m.as_str().parse::<u32>().ok()) else {
            continue;
        };
        if !(1..=31).contains(&day) {
            continue;
        }
        let year_explicit = caps.get(3).and_then(|m| m.as_str().parse::<i32>().ok());
        let raw_hour = caps
            .get(4)
            .and_then(|m| m.as_str().parse::<u32>().ok())
            .unwrap_or(12);
        let min = caps
            .get(5)
            .and_then(|m| m.as_str().parse::<u32>().ok())
            .unwrap_or(0);
        let hour = apply_ampm(raw_hour, caps.get(6).map(|m| m.as_str()));
        if let Some(age) = compute_date_age_minutes(year_explicit, month, day, hour, min, now_ms) {
            return Some(age);
        }
    }

    // Ngày tháng tiếng Anh dạng 2: Month Day [Year] [at HH:MM [am|pm]]
    // vd: "October 17", "Oct 17, 2025", "October 17 at 09:30"
    for caps in en_month_day_re().captures_iter(&lower) {
        let Some(month_word) = caps.get(1).map(|m| m.as_str()) else {
            continue;
        };
        let Some(month) = en_month_from_str(month_word) else {
            continue;
        };
        let Some(day_match) = caps.get(2) else {
            continue;
        };
        // Emulate JS negative lookahead `(?!\d)` safely without lookahead regex syntax
        if lower
            .get(day_match.end()..)
            .is_some_and(|rest| rest.starts_with(|c: char| c.is_ascii_digit()))
        {
            continue;
        }
        let Ok(day) = day_match.as_str().parse::<u32>() else {
            continue;
        };
        if !(1..=31).contains(&day) {
            continue;
        }
        let year_explicit = caps.get(3).and_then(|m| m.as_str().parse::<i32>().ok());
        let raw_hour = caps
            .get(4)
            .and_then(|m| m.as_str().parse::<u32>().ok())
            .unwrap_or(12);
        let min = caps
            .get(5)
            .and_then(|m| m.as_str().parse::<u32>().ok())
            .unwrap_or(0);
        let hour = apply_ampm(raw_hour, caps.get(6).map(|m| m.as_str()));
        if let Some(age) = compute_date_age_minutes(year_explicit, month, day, hour, min, now_ms) {
            return Some(age);
        }
    }

    // ISO / RFC 2822 / YYYY-MM-DD fallback (chỉ chấp nhận khi có năm 4 chữ số để tránh lỗi năm 2001)
    if four_digit_year_re().is_match(raw) {
        if let Some(parsed_ms) = parse_fallback_dated_ms(raw) {
            return Some(age_minutes_from_ms(now_ms, parsed_ms));
        }
    }

    None
}

/// Tạo dấu vân tay nội dung ổn định (`fp_<16-hex>`) để chống gửi trùng ngay cả khi Facebook thay đổi
/// định dạng URL (`pfbid` <-> numeric ID) hoặc xoay vòng tham số ảnh CDN (`?oh=...&oe=...`).
pub fn build_post_fingerprint(text: &str, image_url: Option<&str>) -> Option<String> {
    let lowered = strip_vietnamese_diacritics(text).to_lowercase();
    let without_noise = fingerprint_noise_re().replace_all(&lowered, "");
    let collapsed = without_noise
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    let norm_text: String = collapsed.chars().take(260).collect();

    let image_stable_key = match image_url {
        Some(raw_img) if !raw_img.is_empty() => match Url::parse(raw_img) {
            Ok(u) => {
                let last_segment = u.path().split('/').rfind(|seg| !seg.is_empty());
                last_segment.unwrap_or_else(|| u.path()).to_string()
            }
            Err(_) => raw_img.split('?').next().unwrap_or("").to_string(),
        },
        _ => String::new(),
    };

    if norm_text.is_empty() && image_stable_key.is_empty() {
        return None;
    }

    let basis = format!("{norm_text}|{image_stable_key}");
    let digest = Sha256::digest(basis.as_bytes());
    let hex_digest = hex::encode(digest);
    let short_hex: String = hex_digest.chars().take(16).collect();
    Some(format!("fp_{short_hex}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn local_ms(year: i32, month: u32, day: u32, hour: u32, min: u32, sec: u32) -> i64 {
        let date = NaiveDate::from_ymd_opt(year, month, day).expect("valid test date");
        let time = NaiveTime::from_hms_opt(hour, min, sec).expect("valid test time");
        naive_local_to_timestamp_ms(date.and_time(time)).expect("valid local datetime")
    }

    #[test]
    fn strip_vietnamese_diacritics_matches_nodejs_nfd_behavior() {
        assert_eq!(
            strip_vietnamese_diacritics("Hàng mới về hôm nay! Ẩn bớt"),
            "Hang moi ve hom nay! An bot"
        );
        assert_eq!(
            strip_vietnamese_diacritics("Đẹp quá đi — ĐỒNG HỒ đeo tay"),
            "dep qua di — dONG HO deo tay"
        );
        assert_eq!(
            strip_vietnamese_diacritics("Vừa xong • 15 phút • 2 giờ • 1 tuần • 17 Tháng 10"),
            "Vua xong • 15 phut • 2 gio • 1 tuan • 17 Thang 10"
        );
    }

    #[test]
    fn parses_unix_seconds_and_milliseconds() {
        let now_ms = 1_765_263_600_000_i64; // 2025-12-09T07:00:00Z
        let ten_min_ago_sec = (now_ms / 1000) - 600;
        let ten_min_ago_ms = now_ms - 600_000;
        let future_sec = (now_ms / 1000) + 300;

        assert_eq!(
            parse_facebook_timestamp_age_minutes(TimestampInput::Unix(ten_min_ago_sec), now_ms),
            Some(10.0)
        );
        assert_eq!(
            parse_facebook_timestamp_age_minutes(TimestampInput::Unix(ten_min_ago_ms), now_ms),
            Some(10.0)
        );
        assert_eq!(
            parse_facebook_timestamp_age_minutes(TimestampInput::Unix(future_sec), now_ms),
            Some(0.0)
        );
    }

    #[test]
    fn parses_vietnamese_and_english_relative_timestamps() {
        let now = DateTime::parse_from_rfc3339("2026-12-09T14:00:00+07:00")
            .expect("rfc3339")
            .timestamp_millis();

        assert_eq!(
            parse_facebook_timestamp_age_minutes(TimestampInput::Text("Vừa xong"), now),
            Some(0.0)
        );
        assert_eq!(
            parse_facebook_timestamp_age_minutes(TimestampInput::Text("Mới đây"), now),
            Some(0.0)
        );
        assert_eq!(
            parse_facebook_timestamp_age_minutes(TimestampInput::Text("Just now"), now),
            Some(0.0)
        );
        assert_eq!(
            parse_facebook_timestamp_age_minutes(TimestampInput::Text("Now"), now),
            Some(0.0)
        );
        assert_eq!(
            parse_facebook_timestamp_age_minutes(TimestampInput::Text("30 giây"), now),
            Some(0.5)
        );
        assert_eq!(
            parse_facebook_timestamp_age_minutes(TimestampInput::Text("30s"), now),
            Some(0.5)
        );
        assert_eq!(
            parse_facebook_timestamp_age_minutes(TimestampInput::Text("5 phút"), now),
            Some(5.0)
        );
        assert_eq!(
            parse_facebook_timestamp_age_minutes(TimestampInput::Text("12 phút"), now),
            Some(12.0)
        );
        assert_eq!(
            parse_facebook_timestamp_age_minutes(TimestampInput::Text("5p"), now),
            Some(5.0)
        );
        assert_eq!(
            parse_facebook_timestamp_age_minutes(TimestampInput::Text("5m"), now),
            Some(5.0)
        );
        assert_eq!(
            parse_facebook_timestamp_age_minutes(TimestampInput::Text("2 giờ"), now),
            Some(120.0)
        );
        assert_eq!(
            parse_facebook_timestamp_age_minutes(TimestampInput::Text("2g"), now),
            Some(120.0)
        );
        assert_eq!(
            parse_facebook_timestamp_age_minutes(TimestampInput::Text("2 hrs"), now),
            Some(120.0)
        );
        assert_eq!(
            parse_facebook_timestamp_age_minutes(TimestampInput::Text("16 giờ"), now),
            Some(960.0)
        );
        assert_eq!(
            parse_facebook_timestamp_age_minutes(TimestampInput::Text("3 ngày"), now),
            Some(4320.0)
        );
        assert_eq!(
            parse_facebook_timestamp_age_minutes(TimestampInput::Text("3d"), now),
            Some(4320.0)
        );
        assert_eq!(
            parse_facebook_timestamp_age_minutes(TimestampInput::Text("1 tuần"), now),
            Some(10080.0)
        );
        assert_eq!(
            parse_facebook_timestamp_age_minutes(TimestampInput::Text("2w"), now),
            Some(20160.0)
        );
        assert_eq!(
            parse_facebook_timestamp_age_minutes(TimestampInput::Text("2 tháng"), now),
            Some(2.0 * 30.0 * 1440.0)
        );
        assert_eq!(
            parse_facebook_timestamp_age_minutes(TimestampInput::Text("2 tháng trước"), now),
            Some(2.0 * 30.0 * 1440.0)
        );
        assert_eq!(
            parse_facebook_timestamp_age_minutes(TimestampInput::Text("2 months ago"), now),
            Some(2.0 * 30.0 * 1440.0)
        );
        assert_eq!(
            parse_facebook_timestamp_age_minutes(TimestampInput::Text("1 năm"), now),
            Some(365.0 * 1440.0)
        );
        assert_eq!(
            parse_facebook_timestamp_age_minutes(TimestampInput::Text("2 yrs"), now),
            Some(2.0 * 365.0 * 1440.0)
        );
    }

    #[test]
    fn parses_today_and_yesterday_in_vietnamese_and_english() {
        let now = local_ms(2026, 12, 9, 14, 0, 0);

        // FB-M5 #1 exact assertions
        assert_eq!(
            parse_facebook_timestamp_age_minutes(TimestampInput::Text("Hôm nay lúc 13:30"), now),
            Some(30.0)
        );
        assert_eq!(
            parse_facebook_timestamp_age_minutes(TimestampInput::Text("Today at 1:15 PM"), now),
            Some(45.0)
        );
        assert_eq!(
            parse_facebook_timestamp_age_minutes(TimestampInput::Text("Hôm nay"), now),
            Some(0.0)
        );
        assert_eq!(
            parse_facebook_timestamp_age_minutes(TimestampInput::Text("Hôm qua lúc 14:30"), now),
            Some(23.5 * 60.0)
        );
        assert_eq!(
            parse_facebook_timestamp_age_minutes(TimestampInput::Text("Yesterday at 8:15 PM"), now),
            Some(17.75 * 60.0)
        );
        assert_eq!(
            parse_facebook_timestamp_age_minutes(TimestampInput::Text("Hôm qua"), now),
            Some(1440.0)
        );
        assert_eq!(
            parse_facebook_timestamp_age_minutes(TimestampInput::Text("Yesterday"), now),
            Some(1440.0)
        );
    }

    #[test]
    fn parses_vietnamese_and_english_absolute_dates_with_year_rollover() {
        let now = local_ms(2026, 12, 9, 14, 0, 0);

        // Vietnamese absolute dates
        let vn_oct17 = parse_facebook_timestamp_age_minutes(TimestampInput::Text("17 Tháng 10"), now)
            .expect("17 Tháng 10");
        assert!(vn_oct17 > 50.0 * 1440.0 && vn_oct17 < 55.0 * 1440.0);

        let vn_mar15 = parse_facebook_timestamp_age_minutes(
            TimestampInput::Text("15 tháng 3 lúc 10:00"),
            now,
        )
        .expect("15 tháng 3 lúc 10:00");
        let expected_mar15 = (now - local_ms(2026, 3, 15, 10, 0, 0)) as f64 / 60_000.0;
        assert!((vn_mar15 - expected_mar15).abs() < 0.01);

        let vn_2025 = parse_facebook_timestamp_age_minutes(
            TimestampInput::Text("17 tháng 10, 2025"),
            now,
        )
        .expect("17 tháng 10, 2025");
        let vn_2025_days = vn_2025 / 1440.0;
        assert!((417.0..=419.0).contains(&vn_2025_days));

        // FB-M5 #1 English dates (NO 2001 year bug!)
        let oct17_age =
            parse_facebook_timestamp_age_minutes(TimestampInput::Text("17 October"), now)
                .expect("17 October");
        let oct17_days = oct17_age / 1440.0;
        assert!(
            (52.0..=54.0).contains(&oct17_days),
            "Expected ~53 days for '17 October', got {oct17_days}"
        );

        let oct17_2025 =
            parse_facebook_timestamp_age_minutes(TimestampInput::Text("17 Oct 2025"), now)
                .expect("17 Oct 2025");
        let oct17_2025_days = oct17_2025 / 1440.0;
        assert!(
            (417.0..=419.0).contains(&oct17_2025_days),
            "Expected ~418 days for '17 Oct 2025', got {oct17_2025_days}"
        );

        let month_day_2025 =
            parse_facebook_timestamp_age_minutes(TimestampInput::Text("Oct 17, 2025"), now)
                .expect("Oct 17, 2025");
        let month_day_2025_days = month_day_2025 / 1440.0;
        assert!((417.0..=419.0).contains(&month_day_2025_days));

        let month_day_time = parse_facebook_timestamp_age_minutes(
            TimestampInput::Text("October 17 at 9:30 AM"),
            now,
        )
        .expect("October 17 at 9:30 AM");
        let expected_oct17_time = (now - local_ms(2026, 10, 17, 9, 30, 0)) as f64 / 60_000.0;
        assert!((month_day_time - expected_oct17_time).abs() < 0.01);

        // Year rollover: on Jan 5, 2026, "28 tháng 12" and "Dec 28" roll back to Dec 28, 2025
        let jan_now = local_ms(2026, 1, 5, 14, 0, 0);
        let vn_rollover =
            parse_facebook_timestamp_age_minutes(TimestampInput::Text("28 tháng 12"), jan_now)
                .expect("28 tháng 12 rollover");
        let en_rollover =
            parse_facebook_timestamp_age_minutes(TimestampInput::Text("Dec 28"), jan_now)
                .expect("Dec 28 rollover");
        let expected_rollover = (jan_now - local_ms(2025, 12, 28, 12, 0, 0)) as f64 / 60_000.0;
        assert!((vn_rollover - expected_rollover).abs() < 0.01);
        assert!((en_rollover - expected_rollover).abs() < 0.01);
    }

    #[test]
    fn parses_iso8601_rfc2822_and_rejects_unrecognized_inputs() {
        let now = DateTime::parse_from_rfc3339("2026-12-09T12:00:00Z")
            .expect("rfc3339")
            .timestamp_millis();

        assert_eq!(
            parse_facebook_timestamp_age_minutes(
                TimestampInput::Text("2026-12-09T11:30:00Z"),
                now
            ),
            Some(30.0)
        );
        assert_eq!(
            parse_facebook_timestamp_age_minutes(
                TimestampInput::Text("2026-12-09T18:30:00+07:00"),
                now
            ),
            Some(30.0)
        );
        assert_eq!(
            parse_facebook_timestamp_age_minutes(
                TimestampInput::Text("2026-12-09T11:45Z"),
                now
            ),
            Some(15.0)
        );
        assert_eq!(
            parse_facebook_timestamp_age_minutes(
                TimestampInput::Text("Wed, 09 Dec 2026 10:00:00 GMT"),
                now
            ),
            Some(120.0)
        );
        assert_eq!(
            parse_facebook_timestamp_age_minutes(
                TimestampInput::Text("Wed, 09 Dec 2026 10:00:00 UTC"),
                now
            ),
            Some(120.0)
        );
        assert_eq!(
            parse_facebook_timestamp_age_minutes(TimestampInput::Text("2026-12-09"), now),
            Some(720.0)
        );

        // Unrecognized / invalid inputs must return None (never invent year 2001)
        for invalid in [
            "",
            "   ",
            "Sponsored",
            "Được tài trợ",
            "October 2025",
            "17 Foo",
            "32 tháng 10",
            "17 tháng 13",
            "31 February",
        ] {
            assert_eq!(
                parse_facebook_timestamp_age_minutes(TimestampInput::Text(invalid), now),
                None,
                "expected None for {invalid:?}"
            );
        }
    }

    #[test]
    fn build_post_fingerprint_is_stable_utf8_safe_and_matches_nodejs_digest() {
        let fp1 = build_post_fingerprint(
            "Hàng mới về hôm nay!",
            Some("https://scontent.fbcdn.net/v/999_n.jpg?oh=FIRST&oe=111"),
        )
        .expect("fp1");
        let fp2 = build_post_fingerprint(
            "  Hàng   mới về hôm nay! Ẩn bớt  ",
            Some("https://scontent.fbcdn.net/v/999_n.jpg?oh=SECOND&oe=222"),
        )
        .expect("fp2");
        assert_eq!(fp1, fp2);
        assert!(fp1.starts_with("fp_"));
        assert_eq!(fp1.len(), "fp_".len() + 16);

        // Verify byte-for-byte SHA-256 parity with Node.js basis: "hang moi ve hom nay!|999_n.jpg"
        let expected_hex = hex::encode(Sha256::digest("hang moi ve hom nay!|999_n.jpg".as_bytes()));
        let expected_short: String = expected_hex.chars().take(16).collect();
        assert_eq!(fp1, format!("fp_{expected_short}"));

        // English UI noise removal ("See more" / "See less")
        let fp_en1 = build_post_fingerprint("Big sale today! See more", None).expect("fp_en1");
        let fp_en2 = build_post_fingerprint("Big sale today! See less", None).expect("fp_en2");
        assert_eq!(fp_en1, fp_en2);

        // Vietnamese uppercase Đ / lowercase đ normalization parity
        let fp_d1 = build_post_fingerprint("Đẹp quá đi", None).expect("fp_d1");
        let fp_d2 = build_post_fingerprint("dep qua di", None).expect("fp_d2");
        assert_eq!(fp_d1, fp_d2);

        // Empty text + empty/None image returns None
        assert_eq!(build_post_fingerprint("", None), None);
        assert_eq!(build_post_fingerprint("   Xem thêm   ", Some("")), None);

        // Image-only post produces a valid fingerprint
        let fp_img = build_post_fingerprint("", Some("https://scontent.fbcdn.net/v/abc.jpg?oh=1"))
            .expect("image-only fp");
        assert!(fp_img.starts_with("fp_"));

        // >260 Vietnamese + emoji chars must truncate safely by Unicode scalar count without panicking
        let long_text = "Khuyến mãi đặc biệt 🎉 tiếng Việt có dấu ".repeat(20);
        let fp_long = build_post_fingerprint(&long_text, None).expect("long utf8 fp");
        assert!(fp_long.starts_with("fp_"));
        assert_eq!(fp_long.len(), 19);
    }
}
