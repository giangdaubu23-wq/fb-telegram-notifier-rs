use chrono::{DateTime, Local, Timelike};
use rand::Rng;

/// Minimum allowed check interval in seconds.
pub const MIN_CHECK_INTERVAL_SECONDS: u32 = 3;
/// Maximum allowed check interval in seconds (24 hours).
pub const MAX_CHECK_INTERVAL_SECONDS: u32 = 86_400;

/// Parses an `"HH:MM"` (or `"H:MM"`) time string into total minutes since midnight (`0..=1439`).
pub fn parse_time_to_minutes(time_str: &str) -> Option<u32> {
    let trimmed = time_str.trim();
    let (hour_str, min_str) = trimmed.split_once(':')?;
    if !(1..=2).contains(&hour_str.len()) || min_str.len() != 2 {
        return None;
    }
    if !hour_str.bytes().all(|b| b.is_ascii_digit()) || !min_str.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    let hours: u32 = hour_str.parse().ok()?;
    let minutes: u32 = min_str.parse().ok()?;
    if hours > 23 || minutes > 59 {
        return None;
    }
    Some(hours * 60 + minutes)
}

/// Normalizes a valid time string to zero-padded `"HH:MM"`, returning `fallback` when invalid.
pub fn normalize_time_string(time_str: &str, fallback: &str) -> String {
    match parse_time_to_minutes(time_str) {
        Some(mins) => format!("{:02}:{:02}", mins / 60, mins % 60),
        None => fallback.to_string(),
    }
}

/// Checks whether `(hour, minute)` falls inside the half-open active-hours window `[start_time, end_time)`.
/// - Supports daytime windows (e.g., `16:00` -> `22:00`) and overnight windows (e.g., `22:00` -> `06:00`).
/// - Returns `true` if `start_time` or `end_time` is unparseable or equal (24/7 mode).
pub fn is_within_active_hours_hm(
    hour: u32,
    minute: u32,
    start_time: &str,
    end_time: &str,
) -> bool {
    let (Some(start_min), Some(end_min)) = (
        parse_time_to_minutes(start_time),
        parse_time_to_minutes(end_time),
    ) else {
        return true;
    };

    if start_min == end_min {
        return true;
    }

    if hour > 23 || minute > 59 {
        return false;
    }

    let cur_min = hour * 60 + minute;
    if start_min < end_min {
        cur_min >= start_min && cur_min < end_min
    } else {
        // Overnight window (e.g. 22:00 -> 06:00)
        cur_min >= start_min || cur_min < end_min
    }
}

/// Checks whether `now` falls inside the half-open active-hours window `[start_time, end_time)`.
pub fn is_within_active_hours(
    now: DateTime<Local>,
    start_time: &str,
    end_time: &str,
) -> bool {
    is_within_active_hours_hm(now.hour(), now.minute(), start_time, end_time)
}

/// Deterministic helper computing a jittered interval in milliseconds within `[min_seconds, max_seconds]`
/// (clamped to `3..=86400` seconds, with `max >= min`) using `rand_unit` in `[0.0, 1.0)`.
pub fn pick_random_interval_ms_with(min_seconds: u32, max_seconds: u32, rand_unit: f64) -> u64 {
    let min_s = min_seconds.clamp(MIN_CHECK_INTERVAL_SECONDS, MAX_CHECK_INTERVAL_SECONDS);
    let max_s = max_seconds.clamp(min_s, MAX_CHECK_INTERVAL_SECONDS);
    let min_ms = u64::from(min_s) * 1000;
    let max_ms = u64::from(max_s) * 1000;
    let unit = if rand_unit.is_nan() {
        0.0
    } else {
        rand_unit.clamp(0.0, 0.999_999_999)
    };
    let span = (max_ms - min_ms + 1) as f64;
    let offset = (unit * span).floor() as u64;
    (min_ms + offset).min(max_ms)
}

/// Picks a random interval in milliseconds within `[min_seconds, max_seconds]`
/// (clamped to `3..=86400` seconds, with `max >= min`).
pub fn pick_random_interval_ms(min_seconds: u32, max_seconds: u32) -> u64 {
    let mut rng = rand::thread_rng();
    let rand_unit: f64 = rng.gen();
    pick_random_interval_ms_with(min_seconds, max_seconds, rand_unit)
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    fn local_hm(hour: u32, minute: u32) -> DateTime<Local> {
        Local
            .with_ymd_and_hms(2026, 12, 9, hour, minute, 0)
            .earliest()
            .expect("valid local datetime")
    }

    #[test]
    fn parse_time_to_minutes_valid_and_invalid_inputs() {
        assert_eq!(parse_time_to_minutes("0:00"), Some(0));
        assert_eq!(parse_time_to_minutes("00:00"), Some(0));
        assert_eq!(parse_time_to_minutes("9:05"), Some(545));
        assert_eq!(parse_time_to_minutes(" 16:00 "), Some(960));
        assert_eq!(parse_time_to_minutes("22:30"), Some(1350));
        assert_eq!(parse_time_to_minutes("23:59"), Some(1439));

        for invalid in [
            "",
            "   ",
            "24:00",
            "12:60",
            "12:5",
            "123:00",
            "-1:00",
            "+1:00",
            "12:00:00",
            "ab:cd",
            "12",
        ] {
            assert_eq!(
                parse_time_to_minutes(invalid),
                None,
                "expected None for {invalid:?}"
            );
        }
    }

    #[test]
    fn normalize_time_string_pads_valid_and_uses_fallback_for_invalid() {
        assert_eq!(normalize_time_string("9:05", "16:00"), "09:05");
        assert_eq!(normalize_time_string(" 0:00 ", "16:00"), "00:00");
        assert_eq!(normalize_time_string("22:00", "16:00"), "22:00");
        assert_eq!(normalize_time_string("invalid", "16:00"), "16:00");
        assert_eq!(normalize_time_string("", "22:00"), "22:00");
        assert_eq!(normalize_time_string("24:00", "22:00"), "22:00");
    }

    #[test]
    fn is_within_active_hours_daytime_half_open_boundaries() {
        // Default schedule: [16:00, 22:00)
        assert!(!is_within_active_hours(local_hm(15, 59), "16:00", "22:00"));
        assert!(is_within_active_hours(local_hm(16, 0), "16:00", "22:00"));
        assert!(is_within_active_hours(local_hm(19, 30), "16:00", "22:00"));
        assert!(is_within_active_hours(local_hm(21, 59), "16:00", "22:00"));
        assert!(!is_within_active_hours(local_hm(22, 0), "16:00", "22:00"));
        assert!(!is_within_active_hours(local_hm(0, 0), "16:00", "22:00"));
    }

    #[test]
    fn is_within_active_hours_overnight_window_and_edge_cases() {
        // Overnight schedule: [22:00, 06:00)
        assert!(!is_within_active_hours_hm(21, 59, "22:00", "06:00"));
        assert!(is_within_active_hours_hm(22, 0, "22:00", "06:00"));
        assert!(is_within_active_hours_hm(23, 0, "22:00", "06:00"));
        assert!(is_within_active_hours_hm(23, 59, "22:00", "06:00"));
        assert!(is_within_active_hours_hm(0, 0, "22:00", "06:00"));
        assert!(is_within_active_hours_hm(5, 59, "22:00", "06:00"));
        assert!(!is_within_active_hours_hm(6, 0, "22:00", "06:00"));
        assert!(!is_within_active_hours_hm(12, 0, "22:00", "06:00"));

        // Equal start and end -> always active (24/7)
        assert!(is_within_active_hours_hm(0, 0, "16:00", "16:00"));
        assert!(is_within_active_hours_hm(16, 0, "16:00", "16:00"));
        assert!(is_within_active_hours_hm(23, 59, "00:00", "00:00"));

        // Unparseable start or end -> fails open to active (matches legacy schedule.js)
        assert!(is_within_active_hours_hm(12, 0, "bad", "22:00"));
        assert!(is_within_active_hours_hm(12, 0, "16:00", "25:99"));
        assert!(is_within_active_hours_hm(12, 0, "", ""));

        // Out-of-range hour/minute on valid non-equal window
        assert!(!is_within_active_hours_hm(24, 0, "16:00", "22:00"));
        assert!(!is_within_active_hours_hm(16, 60, "16:00", "22:00"));
    }

    #[test]
    fn pick_random_interval_ms_with_clamps_and_hits_exact_bounds() {
        // Exact 13-15s jitter boundaries
        assert_eq!(pick_random_interval_ms_with(13, 15, 0.0), 13_000);
        assert_eq!(pick_random_interval_ms_with(13, 15, 0.999_999), 15_000);
        assert_eq!(pick_random_interval_ms_with(13, 15, 0.5), 14_000);

        // Clamps below minimum 3s
        assert_eq!(pick_random_interval_ms_with(0, 0, 0.0), 3_000);
        assert_eq!(pick_random_interval_ms_with(0, 0, 0.999_999), 3_000);
        assert_eq!(pick_random_interval_ms_with(1, 2, 0.5), 3_000);

        // Inverted min > max clamps max up to min
        assert_eq!(pick_random_interval_ms_with(20, 10, 0.0), 20_000);
        assert_eq!(pick_random_interval_ms_with(20, 10, 0.999_999), 20_000);

        // Clamps above maximum 86400s
        assert_eq!(
            pick_random_interval_ms_with(100_000, 200_000, 0.0),
            86_400_000
        );
        assert_eq!(
            pick_random_interval_ms_with(100_000, 200_000, 0.999_999),
            86_400_000
        );
        assert_eq!(pick_random_interval_ms_with(3, 100_000, 0.999_999_999), 86_400_000);

        // Out-of-range and non-finite rand_unit values
        assert_eq!(pick_random_interval_ms_with(13, 15, -5.0), 13_000);
        assert_eq!(pick_random_interval_ms_with(13, 15, 1.0), 15_000);
        assert_eq!(pick_random_interval_ms_with(13, 15, f64::INFINITY), 15_000);
        assert_eq!(
            pick_random_interval_ms_with(13, 15, f64::NEG_INFINITY),
            13_000
        );
        assert_eq!(pick_random_interval_ms_with(13, 15, f64::NAN), 13_000);
    }

    #[test]
    fn pick_random_interval_ms_stays_within_bounds() {
        for _ in 0..100 {
            let ms = pick_random_interval_ms(13, 15);
            assert!(
                (13_000..=15_000).contains(&ms),
                "expected 13000..=15000, got {ms}"
            );
        }

        for _ in 0..20 {
            let ms = pick_random_interval_ms(1, 2);
            assert_eq!(ms, 3_000);
        }
    }
}
