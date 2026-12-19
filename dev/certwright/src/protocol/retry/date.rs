//! Exact HTTP-date grammar, with no locale, time zone lookup or wall-clock read.

use std::time::{SystemTime, UNIX_EPOCH};

use jiff::civil::{DateTime, Weekday, datetime};

// Use civil arithmetic for UTC. This includes the very last day of the four-digit year range.
const EPOCH: DateTime = datetime(1970, 1, 1, 0, 0, 0, 0);

pub(crate) fn civil(time: SystemTime) -> Option<DateTime> {
    let value = match time.duration_since(UNIX_EPOCH) {
        Ok(delta) => EPOCH.checked_add(delta),
        Err(before) => EPOCH.checked_sub(before.duration()),
    }
    .ok()?;
    (value.year() >= 1).then_some(value)
}

pub(crate) fn system_time(date: DateTime) -> Option<SystemTime> {
    let offset = date.duration_since(EPOCH);
    if offset.is_negative() {
        UNIX_EPOCH.checked_sub(offset.unsigned_abs())
    } else {
        UNIX_EPOCH.checked_add(offset.unsigned_abs())
    }
}

// A syntactically and calendrically valid date can exceed the local clock or storage range.
// Keep that case distinct from a malformed field, even when neither has a usable instant.
pub(super) struct ParsedDate {
    pub(super) instant: Option<SystemTime>,
}

// RFC 9110 §5.6.7. Month, weekday, capitalization, SP and GMT are all significant.
pub(super) fn parse(raw: &[u8], observed: SystemTime) -> Option<ParsedDate> {
    let text = str::from_utf8(raw).ok()?;
    let (weekday, day, month, year, time, obsolete) =
        if let Some((day_name, tail)) = text.split_once(", ") {
            if day_name.len() == 3 {
                let [day, month, year, time, "GMT"] = parts(tail, ' ')? else {
                    return None;
                };
                (
                    weekday(day_name, false)?,
                    two(day)?,
                    month_number(month)?,
                    year,
                    time,
                    false,
                )
            } else {
                let [date, time, "GMT"] = parts(tail, ' ')? else {
                    return None;
                };
                let [day, month, year] = parts(date, '-')?;
                (
                    weekday(day_name, true)?,
                    two(day)?,
                    month_number(month)?,
                    year,
                    time,
                    true,
                )
            }
        } else {
            let (day_name, tail) = text.split_once(' ')?;
            let (month, tail) = tail.split_once(' ')?;
            let (day, rest) = tail.split_at_checked(2)?;
            let [time, year] = parts(rest.strip_prefix(' ')?, ' ')?;
            let day = if let Some(digit) = day.strip_prefix(' ') {
                decimal(digit, 1)?.try_into().ok()?
            } else {
                two(day)?
            };
            (
                weekday(day_name, false)?,
                day,
                month_number(month)?,
                year,
                time,
                false,
            )
        };
    let [h, m, s] = parts(time, ':')?;
    let (hour, minute, second) = (two(h)?, two(m)?, two(s)?);
    let year = if obsolete {
        let short = decimal(year, 2)?;
        expanded_year(short, (month, day, hour, minute, second), civil(observed)?)?
    } else {
        decimal(year, 4)?
    };
    // RFC 5322 §3.3 defines the year and weekday semantics. Do not normalize impossible
    // dates or coerce a leap second to another time in our 00–59 second UTC model.
    if year < 1900 {
        return None;
    }
    // Design §4.4. The RFC 850 rule can select years 10000 through 10049. A Gregorian
    // cycle has 400 years and 146097 days (whole weeks, RFC 3339 Appendices B and C). Validate
    // the same calendar and weekday one cycle earlier without using it as a retry date.
    let calendar_year = if year > 9999 {
        year.checked_sub(400)?
    } else {
        year
    };
    let date = DateTime::new(calendar_year, month, day, hour, minute, second, 0).ok()?;
    if date.weekday() != weekday {
        return None;
    }
    let instant = if calendar_year == year {
        system_time(date)
    } else {
        None
    };
    Some(ParsedDate { instant })
}

// RFC 9110 §5.6.7 and design §4.4. Choose the most recent matching year no later
// than the fiftieth anniversary *before* validating the date and its weekday.
fn expanded_year(short: i16, fields: (i8, i8, i8, i8, i8), now: DateTime) -> Option<i16> {
    let upper = now.year().checked_add(50)?;
    // Fifty years after a leap year is never a leap year. Cap its anniversary at February 28.
    let day = if now.month() == 2 {
        now.day().min(28)
    } else {
        now.day()
    };
    let limit = (now.month(), day, now.hour(), now.minute(), now.second());
    let offset = upper.checked_sub(short)?.rem_euclid(100);
    let candidate = upper.checked_sub(offset)?;
    if candidate == upper && fields > limit {
        candidate.checked_sub(100)
    } else {
        Some(candidate)
    }
}

fn parts<const N: usize>(text: &str, separator: char) -> Option<[&str; N]> {
    let mut result = [""; N];
    let mut tokens = text.split(separator);
    for token in &mut result {
        *token = tokens.next()?;
    }
    tokens.next().is_none().then_some(result)
}

fn two(text: &str) -> Option<i8> {
    decimal(text, 2)?.try_into().ok()
}

fn decimal(text: &str, n: usize) -> Option<i16> {
    if text.len() != n || !text.as_bytes().iter().all(u8::is_ascii_digit) {
        return None;
    }
    text.parse().ok()
}

// RFC 9110 §5.6.7, day-name and day-name-l.
fn weekday(text: &str, long: bool) -> Option<Weekday> {
    Some(match (text, long) {
        ("Mon", false) | ("Monday", true) => Weekday::Monday,
        ("Tue", false) | ("Tuesday", true) => Weekday::Tuesday,
        ("Wed", false) | ("Wednesday", true) => Weekday::Wednesday,
        ("Thu", false) | ("Thursday", true) => Weekday::Thursday,
        ("Fri", false) | ("Friday", true) => Weekday::Friday,
        ("Sat", false) | ("Saturday", true) => Weekday::Saturday,
        ("Sun", false) | ("Sunday", true) => Weekday::Sunday,
        _ => return None,
    })
}

// RFC 9110 §5.6.7, month.
fn month_number(text: &str) -> Option<i8> {
    Some(match text {
        "Jan" => 1,
        "Feb" => 2,
        "Mar" => 3,
        "Apr" => 4,
        "May" => 5,
        "Jun" => 6,
        "Jul" => 7,
        "Aug" => 8,
        "Sep" => 9,
        "Oct" => 10,
        "Nov" => 11,
        "Dec" => 12,
        _ => return None,
    })
}
