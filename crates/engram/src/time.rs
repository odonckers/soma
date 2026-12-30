//! Pure-Rust UTC RFC 3339 timestamp helpers with zero external date dependencies.

use std::time::{SystemTime, UNIX_EPOCH};

use synapse::ids::Timestamp;

/// Returns the current wall-clock time as Unix seconds.
pub fn now_unix_secs() -> i64 {
    let dur = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    i64::try_from(dur.as_secs()).unwrap_or(i64::MAX)
}

/// Returns the current wall-clock time as a validated UTC RFC 3339 [`Timestamp`].
pub fn now_timestamp() -> Timestamp {
    unix_secs_to_timestamp(now_unix_secs())
}

/// Converts Unix seconds (UTC) into a civil `(year, month, day)` using Howard Hinnant's algorithm.
fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = u64::try_from(z - era * 146_097).unwrap_or(0);
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = i64::try_from(yoe).unwrap_or(0) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    let month = u32::try_from(m).unwrap_or(1);
    let day = u32::try_from(d).unwrap_or(1);
    (year, month, day)
}

/// Converts civil `(year, month, day)` into days since Unix epoch (1970-01-01).
fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let m = i64::from(month);
    let d = i64::from(day);
    let y = if m <= 2 { year - 1 } else { year };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = if m > 2 { m - 3 } else { m + 9 };
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// Formats Unix seconds as an RFC 3339 UTC [`Timestamp`].
///
/// # Panics
///
/// Never panics for valid calendar dates produced by `civil_from_days`.
pub fn unix_secs_to_timestamp(secs: i64) -> Timestamp {
    let days = secs.div_euclid(86_400);
    let sod = secs.rem_euclid(86_400);
    let (year, month, day) = civil_from_days(days);
    let hour = sod / 3_600;
    let minute = (sod % 3_600) / 60;
    let second = sod % 60;
    let formatted = format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z");
    Timestamp::parse(&formatted).expect("formatted UTC timestamp must be valid")
}

/// Parses a validated RFC 3339 UTC [`Timestamp`] into Unix seconds (truncating sub-second precision).
pub fn timestamp_to_unix_secs(ts: &Timestamp) -> Option<i64> {
    let s = ts.as_str();
    let year: i64 = s.get(0..4)?.parse().ok()?;
    let month: u32 = s.get(5..7)?.parse().ok()?;
    let day: u32 = s.get(8..10)?.parse().ok()?;
    let hour: i64 = s.get(11..13)?.parse().ok()?;
    let minute: i64 = s.get(14..16)?.parse().ok()?;
    let second: i64 = s.get(17..19)?.parse().ok()?;
    let days = days_from_civil(year, month, day);
    Some(days * 86_400 + hour * 3_600 + minute * 60 + second)
}

/// Formats a `SystemTime` as a UTC RFC 3339 [`Timestamp`].
pub fn system_time_to_timestamp(t: SystemTime) -> Timestamp {
    let secs = t
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX));
    unix_secs_to_timestamp(secs)
}

/// Returns today's UTC calendar day string (`YYYY-MM-DD`).
pub fn today_utc_day() -> String {
    now_timestamp().utc_date().to_owned()
}
