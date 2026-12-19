//! RFC 3339 §§4.2–4.3 and 5.6–5.7. ACME wire times may specify a numeric offset.
//! The separate resume reader accepts only the UTC spelling required by design §10.1.

use std::{
    str::FromStr,
    time::{Duration, SystemTime},
};

use jiff::civil::DateTime;

use crate::FailureKind;

use super::{civil, system_time};

/// Return an exact UTC instant or reject invalid, out-of-range or sub-tick input.
pub(crate) fn timestamp(text: &str) -> Result<SystemTime, FailureKind> {
    let utc = parse(text).ok_or(FailureKind::InvalidResponse)?;
    // Checked clock arithmetic may still discard precision on a coarser platform.
    system_time(utc)
        .filter(|&time| civil(time) == Some(utc))
        .ok_or(FailureKind::InvalidResponse)
}

fn parse(text: &str) -> Option<DateTime> {
    // RFC 3339 §5.6 with the year, second and precision limits from design §10.1.
    // The longest spelling has nine fractional digits and a six-byte numeric offset.
    if !(20..=35).contains(&text.len()) {
        return None;
    }
    let (year, rest) = digits(text, 4)?;
    let (month, rest) = digits(rest.strip_prefix('-')?, 2)?;
    let (day, rest) = digits(rest.strip_prefix('-')?, 2)?;
    let (hour, rest) = digits(rest.strip_prefix(['T', 't'])?, 2)?;
    let (minute, rest) = digits(rest.strip_prefix(':')?, 2)?;
    let (second, rest) = digits(rest.strip_prefix(':')?, 2)?;
    if year == 0 || second > 59 {
        return None;
    }
    let (nanos, zone) = if let Some(tail) = rest.strip_prefix('.') {
        let count = tail.bytes().take_while(u8::is_ascii_digit).count();
        if !(1..=9).contains(&count) {
            return None;
        }
        let (fraction, zone) = digits::<i32>(tail, count)?;
        let places = 9_u32.checked_sub(u32::try_from(count).ok()?)?;
        (fraction.checked_mul(10_i32.checked_pow(places)?)?, zone)
    } else {
        (0, rest)
    };
    let local = DateTime::new(year, month, day, hour, minute, second, nanos).ok()?;
    normalize(local, zone)
}

fn digits<T: FromStr>(text: &str, width: usize) -> Option<(T, &str)> {
    let (field, rest) = text.split_at_checked(width)?;
    if !field.as_bytes().iter().all(u8::is_ascii_digit) {
        return None;
    }
    Some((field.parse().ok()?, rest))
}

fn normalize(local: DateTime, zone: &str) -> Option<DateTime> {
    // RFC 3339 §§4.2–4.3. Subtract the signed offset. Even -00:00 specifies a
    // known UTC instant, though the sender's local offset is unknown.
    if matches!(zone, "Z" | "z") {
        return Some(local);
    }
    let (sign, rest) = zone.split_at_checked(1)?;
    let (hours, rest) = digits::<u64>(rest, 2)?;
    let (minutes, end) = digits::<u64>(rest.strip_prefix(':')?, 2)?;
    if hours > 23 || minutes > 59 || !end.is_empty() {
        return None;
    }
    let offset = Duration::from_hours(hours).checked_add(Duration::from_mins(minutes))?;
    match sign {
        "+" => local.checked_sub(offset).ok(),
        "-" => local.checked_add(offset).ok(),
        _ => None,
    }
}

#[cfg(test)]
mod tests;
