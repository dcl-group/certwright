//! RFC 3339 §§4.2–4.3 and 5.6–5.8, RFC 8555 §7.4 and design §10.1.
//! The expected Unix offsets are independent of the civil time implementation.

use std::time::{Duration, UNIX_EPOCH};

use crate::FailureKind;

use super::timestamp;

#[test]
fn published_examples_and_gregorian_rollover() {
    // RFC 3339 §5.8 and RFC 8555 §§7.1.3 and 7.4. Include a leap century and both
    // directions across midnight. Integer offsets were checked with Python datetime.
    for (text, seconds, nanos) in [
        ("1985-04-12T23:20:50.52Z", 482_196_050, 520_000_000),
        ("1996-12-19T16:39:57-08:00", 851_042_397, 0),
        ("2016-01-20T14:09:07.99Z", 1_453_298_947, 990_000_000),
        ("2016-01-01T00:04:00+04:00", 1_451_592_240, 0),
        ("2000-03-01T00:00:00+00:01", 951_868_740, 0),
        ("2400-02-29t23:59:59-23:59", 13_574_735_939, 0),
    ] {
        let expected = UNIX_EPOCH
            .checked_add(Duration::new(seconds, nanos))
            .unwrap();
        assert_eq!(timestamp(text), Ok(expected));
    }
    let before = UNIX_EPOCH
        .checked_sub(Duration::new(1_041_337_172, 130_000_000))
        .unwrap();
    assert_eq!(timestamp("1937-01-01T12:00:27.87+00:20"), Ok(before));
}

#[test]
fn every_numeric_offset_uses_the_correct_sign_and_full_minutes() {
    // RFC 3339 §§4.2–4.3 and 5.6. A zero offset in any spelling gives the same instant.
    for suffix in ["Z", "z", "+00:00", "-00:00"] {
        assert_eq!(
            timestamp(&format!("1970-01-01t00:00:00{suffix}")),
            Ok(UNIX_EPOCH)
        );
    }
    for minutes in 0..1_440 {
        let zone = format!("{:02}:{:02}", minutes / 60, minutes % 60);
        let offset = Duration::from_mins(minutes);
        assert_eq!(
            timestamp(&format!("1970-01-01T00:00:00+{zone}")),
            Ok(UNIX_EPOCH.checked_sub(offset).unwrap())
        );
        assert_eq!(
            timestamp(&format!("1970-01-01T00:00:00-{zone}")),
            Ok(UNIX_EPOCH.checked_add(offset).unwrap())
        );
    }
}

#[test]
fn require_exact_platform_precision_and_a_representable_utc_year() {
    // Design §10.1. Some clocks cannot store year 1 or a single nanosecond.
    let invalid = FailureKind::InvalidResponse;
    let first = UNIX_EPOCH.checked_sub(Duration::from_hours(17_259_888));
    assert_eq!(timestamp("0001-01-01T23:59:00+23:59"), first.ok_or(invalid));
    let last = UNIX_EPOCH.checked_add(Duration::from_secs(253_402_300_799));
    assert_eq!(timestamp("9999-12-31T00:00:59-23:59"), last.ok_or(invalid));
    for (digits, nanos) in [
        ("1", 100_000_000),
        ("01", 10_000_000),
        ("001", 1_000_000),
        ("0001", 100_000),
        ("00001", 10_000),
        ("000001", 1_000),
        ("0000001", 100),
        ("00000001", 10),
        ("000000001", 1),
        ("123456789", 123_456_789),
        ("999999999", 999_999_999),
    ] {
        let offset = Duration::from_nanos(nanos);
        let exact = UNIX_EPOCH
            .checked_add(offset)
            .filter(|time| time.duration_since(UNIX_EPOCH).ok() == Some(offset));
        let text = format!("1969-12-31T00:01:00.{digits}-23:59");
        assert_eq!(timestamp(&text), exact.ok_or(invalid));
    }
    let tick = Duration::from_nanos(1);
    let exact = UNIX_EPOCH
        .checked_sub(tick)
        .filter(|&time| UNIX_EPOCH.duration_since(time).ok() == Some(tick));
    assert_eq!(
        timestamp("1969-12-31T23:59:59.999999999Z"),
        exact.ok_or(invalid)
    );
}

#[test]
fn reject_bad_dates_truncation_overflow_and_permissive_iso_variants() {
    // RFC 3339 §§5.6–5.7 with local rejection of leap seconds and excess precision.
    let longest = "2000-02-29T23:59:59.123456700-23:59";
    assert!(timestamp(longest).is_ok());
    for end in 0..longest.len() {
        assert_eq!(
            timestamp(&longest[..end]),
            Err(FailureKind::InvalidResponse)
        );
    }
    for text in [
        "0000-01-01T00:00:00Z",
        "0001-01-01T00:00:00+00:01",
        "9999-12-31T23:59:59-00:01",
        "10000-01-01T00:00:00Z",
        "+123-01-01T00:00:00Z",
        "2020-00-01T00:00:00Z",
        "2020-13-01T00:00:00Z",
        "2020-01-00T00:00:00Z",
        "2020-04-31T00:00:00Z",
        "1900-02-29T00:00:00Z",
        "2100-02-29T00:00:00Z",
        "2000-01-01T24:00:00Z",
        "2000-01-01T00:60:00Z",
        "2016-12-31T23:59:60Z",
        "2017-01-01T00:59:60+01:00",
        "2025-01-01T00:00:00.Z",
        "2025-01-01T00:00:00.1234567890Z",
        "2025-01-01T00:00:00.0000000000Z",
        "2025-01-01T00:00:00,1Z",
        "2025-01-01T00:00:00.1",
        "2025-01-01 00:00:00Z",
        "2025-1-01T00:00:00+00:00",
        "2025-01-01T00:00Z",
        "2025-01-01T00:00:+0Z",
        "2025-01-01T00:00:00+24:00",
        "2025-01-01T00:00:00-01:60",
        "2025-01-01T00:00:00+0000",
        "2025-01-01T00:00:00+1:00",
        "2025-01-01T00:00:00+00:00:00",
        "2025-01-01T00:00:00Z+00:00",
        "2025-01-01T00:00:00z ",
        " 2025-01-01T00:00:00Z",
        "2025-01-01T00:00:00Z\n",
        "2025-01-01T00:00:00Z[UTC]",
        "2025-0é-01T00:00:00Z",
        "2025-01-01T00:00:00−01:00",
    ] {
        assert_eq!(timestamp(text), Err(FailureKind::InvalidResponse));
    }
}
