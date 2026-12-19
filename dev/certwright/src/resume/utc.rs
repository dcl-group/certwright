//! Design §10.1 narrows RFC 3339 §§5.6–5.7 to four positive year digits, literal T and Z,
//! seconds 00–59 and at most nine fractional digits. No offset or local clock is involved.

use std::time::SystemTime;

use jiff::civil::DateTime;

use crate::protocol::{civil, system_time};

use super::ResumeError;

// YYYY-MM-DDTHH:MM:SS.fffffffffZ, including the decimal point and UTC suffix.
pub(super) const MAX_BYTES: usize = 30;

pub(super) fn observation(time: SystemTime) -> Result<DateTime, ResumeError> {
    civil(time)
        .filter(|&date| system_time(date) == Some(time))
        .ok_or(ResumeError::InvalidTime)
}

pub(super) fn parse(text: &str) -> Result<SystemTime, ResumeError> {
    let date = calendar(text).ok_or(ResumeError::InvalidTime)?;
    // Some platforms silently discard sub-tick precision in checked clock arithmetic.
    system_time(date)
        .filter(|&time| civil(time) == Some(date))
        .ok_or(ResumeError::InvalidTime)
}

fn calendar(text: &str) -> Option<DateTime> {
    let (year, rest) = text.strip_suffix('Z')?.split_at_checked(4)?;
    if !year.as_bytes().iter().all(u8::is_ascii_digit) {
        return None;
    }
    let year = year.parse::<i16>().ok().filter(|&y| y > 0)?;
    let (month, rest) = component(rest, '-')?;
    let (day, rest) = component(rest, '-')?;
    let (hour, rest) = component(rest, 'T')?;
    let (minute, rest) = component(rest, ':')?;
    let (second, rest) = component(rest, ':')?;
    let nanos = if rest.is_empty() {
        0
    } else {
        let digits = rest.strip_prefix('.')?;
        if !(1..=9).contains(&digits.len()) || !digits.as_bytes().iter().all(u8::is_ascii_digit) {
            return None;
        }
        let places = 9_u32.checked_sub(u32::try_from(digits.len()).ok()?)?;
        digits
            .parse::<i32>()
            .ok()?
            .checked_mul(10_i32.checked_pow(places)?)?
    };
    DateTime::new(year, month, day, hour, minute, second, nanos).ok()
}

fn component(text: &str, separator: char) -> Option<(i8, &str)> {
    let (digits, rest) = text.strip_prefix(separator)?.split_at_checked(2)?;
    if !digits.as_bytes().iter().all(u8::is_ascii_digit) {
        return None;
    }
    Some((digits.parse().ok()?, rest))
}
