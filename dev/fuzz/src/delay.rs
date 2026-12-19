//! Independent retry oracle for the fixed 2026-12-18T00:00:00Z fuzz clock.
//!
//! RFC 9110 sections 5.6.7 and 10.2.3, RFC 5322 §3.3 and design §4.4. Use fixed
//! byte positions and Gregorian day counts instead of the client's date library.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use certwright::{DateStatus, RetryAdvice, RetrySource, RetryStatus};

use crate::{parts, with_fields};

// The last whole second supported by the resume grammar, design §10.1.
const NOW: i64 = 1_797_552_000;
const LAST: i64 = 253_402_300_799;

fn instant(seconds: i64) -> SystemTime {
    let magnitude = Duration::from_secs(seconds.unsigned_abs());
    if seconds < 0 {
        UNIX_EPOCH.checked_sub(magnitude)
    } else {
        UNIX_EPOCH.checked_add(magnitude)
    }
    .unwrap()
}

fn digits(s: &str) -> Option<i64> {
    s.bytes()
        .all(|b| b.is_ascii_digit())
        .then(|| s.parse().ok())?
}

fn ordinal(year: i64) -> i64 {
    // Days before January 1, with January 1 of year 1 at day zero (Monday).
    let y = year - 1;
    365 * y + y / 4 - y / 100 + y / 400
}

fn date(raw: &[u8]) -> Option<i64> {
    // RFC 9110 §5.6.7. Reject non-ASCII before cutting the fixed-width productions.
    let text = str::from_utf8(raw.trim_ascii()).ok()?;
    if !text.is_ascii() {
        return None;
    }
    let (weekday, month, day, year, time) = if let Some((name, tail)) = text.split_once(", ") {
        match tail.len() {
            24 if name.len() == 3
                && &tail[2..3] == " "
                && &tail[6..7] == " "
                && &tail[11..12] == " "
                && &tail[20..] == " GMT" =>
            {
                (name, &tail[3..6], &tail[..2], &tail[7..11], &tail[12..20])
            }
            22 if name.len() > 3
                && &tail[2..3] == "-"
                && &tail[6..7] == "-"
                && &tail[9..10] == " "
                && &tail[18..] == " GMT" =>
            {
                (name, &tail[3..6], &tail[..2], &tail[7..9], &tail[10..18])
            }
            _ => return None,
        }
    } else {
        if text.len() != 24 || [3, 7, 10, 19].iter().any(|&i| text.as_bytes()[i] != b' ') {
            return None;
        }
        let day = text[8..10].strip_prefix(' ').unwrap_or(&text[8..10]);
        (&text[..3], &text[4..7], day, &text[20..], &text[11..19])
    };
    if time.as_bytes()[2] != b':' || time.as_bytes()[5] != b':' {
        return None;
    }
    let hour = digits(&time[..2])?;
    let minute = digits(&time[3..5])?;
    let second = digits(&time[6..])?;
    let day_number = digits(day)?;
    let month_index = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ]
    .iter()
    .position(|&n| n == month)?;
    let mut full_year = digits(year)?;
    if year.len() == 2 {
        // For this fixed observation the inclusive cutoff is 2076-12-18T00:00:00Z.
        full_year += if (full_year, month_index, day_number, hour, minute, second)
            <= (76, 11, 18, 0, 0, 0)
        {
            2000
        } else {
            1900
        };
    }
    let mut lengths = [31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
    if ordinal(full_year + 1) - ordinal(full_year) == 366 {
        lengths[1] = 29;
    }
    if full_year < 1900
        || !(1..=lengths[month_index]).contains(&day_number)
        || hour > 23
        || minute > 59
        || second > 59
    {
        return None;
    }
    let days = ordinal(full_year) + lengths[..month_index].iter().sum::<i64>() + day_number - 1;
    let names = [
        "Monday",
        "Tuesday",
        "Wednesday",
        "Thursday",
        "Friday",
        "Saturday",
        "Sunday",
    ];
    let name = names[usize::try_from(days % 7).ok()?];
    if weekday != if year.len() == 2 { name } else { &name[..3] } {
        return None;
    }
    Some((days - ordinal(1970)) * 86_400 + 3600 * hour + 60 * minute + second)
}

fn check(advice: &RetryAdvice, dates: &[&[u8]], delays: &[&[u8]]) {
    let server = match dates {
        [one] => date(one),
        _ => None,
    };
    let date_status = match dates {
        [] => DateStatus::Missing,
        [_] if server.is_some() => DateStatus::Valid,
        [_] => DateStatus::Invalid,
        _ => DateStatus::Ambiguous,
    };
    assert_eq!(advice.observed_at(), instant(NOW));
    assert_eq!(advice.date_status(), date_status);
    assert_eq!(advice.server_date(), server.map(instant));
    let mut source = None;
    let mut absolute = None;
    let mut seconds = None;
    let status = match delays {
        [] => RetryStatus::Missing,
        [one] => {
            let raw = one.trim_ascii();
            if !raw.is_empty() && raw.iter().all(u8::is_ascii_digit) {
                source = Some(RetrySource::DelaySeconds);
                seconds = digits(str::from_utf8(raw).unwrap());
            } else if let Some(target) = date(raw) {
                source = Some(RetrySource::HttpDate);
                absolute = Some(instant(target));
                // Compare both waits. A fast server must never shorten the delay.
                seconds = Some((target - NOW).max(target - server.unwrap_or(NOW)).max(0));
            }
            if source.is_none() {
                RetryStatus::Invalid
            } else if seconds.is_some_and(|s| s <= LAST - NOW) {
                RetryStatus::Valid
            } else {
                seconds = None;
                RetryStatus::Overflow
            }
        }
        _ => RetryStatus::Ambiguous,
    };
    assert_eq!(advice.status(), status);
    assert_eq!(advice.source(), source);
    assert_eq!(advice.retry_date(), absolute);
    assert_eq!(advice.earliest(), seconds.map(|s| instant(NOW + s)));
    assert_eq!(
        advice.delay(),
        seconds.map(|s| Duration::from_secs(s.unsigned_abs()))
    );
    if let Some(at) = advice.earliest() {
        assert!((instant(NOW)..=instant(LAST)).contains(&at));
    }
}

/// Check response field multiplicity, exact dates, decimal bounds and adjusted retry instants.
///
/// # Panics
///
/// Reports a different grammar, range, status, source or wait from the independent calculation.
pub fn retry(input: &[u8]) {
    // Preserve untagged Date + Retry-After samples. Explicit tags vary Date multiplicity.
    let (n, fields) = if let Some(tail) = input.strip_prefix(b"@0\0") {
        (0, tail)
    } else if let Some(tail) = input.strip_prefix(b"@2\0") {
        (2, tail)
    } else {
        (1, input)
    };
    let values: Vec<_> = parts(fields).collect();
    let (dates, delays) = values.split_at(n.min(values.len()));
    let mut headers: Vec<_> = dates.iter().map(|&v| ("Date", v)).collect();
    headers.extend(delays.iter().map(|&v| ("Retry-After", v)));
    // Include the mandatory Content-Type below. The synthetic transport receives decoded fields.
    let bytes = headers
        .iter()
        .map(|(k, v)| k.len() + v.len() + 2)
        .sum::<usize>()
        + "Content-Type".len()
        + "application/json".len()
        + 2;
    let valid = headers.len() < 256
        && bytes <= 65_536
        && values
            .iter()
            .all(|v| v.iter().all(|&b| b == b'\t' || (b >= b' ' && b != 127)));
    let response = with_fields(headers);
    assert_eq!(response.outcome.is_ok(), valid);
    if valid {
        check(response.receipt().unwrap().advice(), dates, delays);
    } else {
        assert!(response.receipt().is_none() && response.reads == 0);
    }
}

#[cfg(test)]
mod tests {
    use super::{LAST, date, retry};

    #[test]
    fn epoch_controls_cover_each_form_and_the_inclusive_anniversary() {
        // RFC 9110 §5.6.7. UTC seconds independently checked with a Gregorian calendar.
        for (text, expected) in [
            ("Mon, 01 Jan 1900 00:00:00 GMT", -2_208_988_800),
            ("Thu, 01 Jan 1970 00:00:00 GMT", 0),
            ("Sun, 06 Nov 1994 08:49:37 GMT", 784_111_777),
            ("Sunday, 06-Nov-94 08:49:37 GMT", 784_111_777),
            ("Sun Nov  6 08:49:37 1994", 784_111_777),
            ("Sun Nov 06 08:49:37 1994", 784_111_777),
            ("Tue, 29 Feb 2000 23:59:59 GMT", 951_868_799),
            ("Friday, 18-Dec-76 00:00:00 GMT", 3_375_475_200),
            ("Saturday, 18-Dec-76 00:00:01 GMT", 219_715_201),
            ("Fri, 31 Dec 9999 23:59:59 GMT", LAST),
        ] {
            assert_eq!(date(text.as_bytes()), Some(expected));
            retry(format!("@0\0{text}").as_bytes());
        }
        for text in [
            "Thu, 01 Jan 1899 00:00:00 GMT",
            "Thu, 01 Jan 1970 00:00:60 GMT",
            "Tue, 29 Feb 1900 00:00:00 GMT",
            "Mon, 01 Jan 1970 00:00:00 GMT",
            "Friday, 18-Dec-76 00:00:01 GMT",
            "Sun Nov 6 08:49:37 1994",
            "Sun, 06 Nov 1994 08:49:37 UTC",
        ] {
            assert!(date(text.as_bytes()).is_none());
            retry(format!("{text}\0{text}").as_bytes());
        }
    }

    #[test]
    fn adjusted_overflow_invalid_and_ambiguous_stay_distinct() {
        // RFC 9110 §10.2.3 and design §4.4.
        for fields in [
            "@0\0 0\t",
            "@0\0",
            "\0+17",
            "\x00251604748799",
            "\x00251604748800",
            "invalid\0",
            "invalid\0-1",
            "invalid\0not-a-date",
            "Thu, 01 Jan 1970 00:00:00 GMT\0Fri, 31 Dec 9999 23:59:59 GMT",
            "Thu, 17 Dec 2026 23:59:50 GMT\0Fri, 18 Dec 2026 00:01:00 GMT",
            "Fri, 18 Dec 2026 00:01:00 GMT\0Fri, 18 Dec 2026 00:01:00 GMT",
            "Thu, 01 Jan 1970 00:00:00 GMT",
            "@2\0Thu, 01 Jan 1970 00:00:00 GMT\0Thu, 01 Jan 1970 00:00:00 GMT\0 7 ",
            "invalid\0 7 \0 7 ",
            "invalid\x0018446744073709551616",
            "invalid\x0018446744073709551616x",
        ] {
            retry(fields.as_bytes());
        }
        retry(b"missing\0\xff");
        retry(b"missing\0bad\nfield");
        retry(&vec![b'9'; 65_537]);
    }
}
