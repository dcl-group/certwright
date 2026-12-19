//! RFC 3339 §§5.6–5.7 and the narrower storage grammar in design §10.1.
//! All offsets from the epoch are independent of the client's calendar conversion.

use std::time::{Duration, UNIX_EPOCH};

use certwright::ResumeError;

use super::{Context, changed};

fn instant(text: &str, before_epoch: bool, delta: Duration) {
    let context = Context::new();
    let document = changed("observed_at", &format!(r#""{text}""#));
    let decoded = context.restore(&document);
    let expected = if before_epoch {
        UNIX_EPOCH
            .checked_sub(delta)
            .filter(|&t| UNIX_EPOCH.duration_since(t).ok() == Some(delta))
    } else {
        UNIX_EPOCH
            .checked_add(delta)
            .filter(|t| t.duration_since(UNIX_EPOCH).ok() == Some(delta))
    };
    // A platform clock can have a narrower range or coarser ticks than the stored instant.
    let Some(time) = expected else {
        assert_eq!(decoded.unwrap_err(), ResumeError::InvalidTime);
        return;
    };
    assert_eq!(decoded.unwrap().observed_at(), time);
    let projected = context.project(time, "valid").unwrap();
    assert!(projected.encode().unwrap().as_bytes() == document.as_bytes());
}

#[test]
fn calendar_endpoints_leap_days_and_both_sides_of_the_epoch() {
    instant(
        "0001-01-01T00:00:00Z",
        true,
        Duration::from_hours(17_259_888),
    );
    instant("1969-12-31T23:59:58.999999999Z", true, Duration::new(1, 1));
    instant(
        "1969-12-31T23:59:59.999999999Z",
        true,
        Duration::from_nanos(1),
    );
    instant("1969-12-31T23:59:59.75Z", true, Duration::from_millis(250));
    instant("1970-01-01T00:00:00Z", false, Duration::ZERO);
    instant("2000-02-29T00:00:00Z", false, Duration::from_hours(264_384));
    instant(
        "9999-12-31T23:59:59Z",
        false,
        Duration::from_secs(253_402_300_799),
    );
    instant(
        "9999-12-31T23:59:59.999999999Z",
        false,
        Duration::new(253_402_300_799, 999_999_999),
    );
}

#[test]
fn fractions_keep_every_representable_digit_without_rounding() {
    for (digits, nanos) in [
        ("1", 100_000_000),
        ("02", 20_000_000),
        ("123", 123_000_000),
        ("0004", 400_000),
        ("12345", 123_450_000),
        ("000006", 6_000),
        ("1234567", 123_456_700),
        ("00000008", 80),
        ("123456789", 123_456_789),
        ("000000001", 1),
    ] {
        instant(
            &format!("1970-01-01T00:00:00.{digits}Z"),
            false,
            Duration::from_nanos(nanos),
        );
    }
    let context = Context::new();
    for (literal, nanos) in [(".0", 0), (".000000000", 0), (".120000000", 120_000_000)] {
        let value = format!(r#""1970-01-01T00:00:00{literal}Z""#);
        let restored = context.restore(changed("observed_at", &value)).unwrap();
        assert_eq!(
            restored.observed_at().duration_since(UNIX_EPOCH).unwrap(),
            Duration::from_nanos(nanos)
        );
        assert_eq!(
            context
                .restore(restored.encode().unwrap())
                .unwrap()
                .observed_at(),
            restored.observed_at()
        );
    }
}

#[test]
fn reject_offsets_leap_seconds_impossible_dates_and_noncanonical_grammar() {
    let context = Context::new();
    for (index, text) in [
        "0000-01-01T00:00:00Z",
        "10000-01-01T00:00:00Z",
        "001-01-01T00:00:00Z",
        "+123-01-01T00:00:00Z",
        "-123-01-01T00:00:00Z",
        "2024-+1-01T00:00:00Z",
        "1900-02-29T00:00:00Z",
        "2001-02-29T00:00:00Z",
        "2000-02-30T00:00:00Z",
        "2024-00-01T00:00:00Z",
        "2024-13-01T00:00:00Z",
        "2024-01-00T00:00:00Z",
        "2024-04-31T00:00:00Z",
        "2024-1-01T00:00:00Z",
        "2024-01-1T00:00:00Z",
        "2016-12-31T23:59:60Z",
        "2024-01-01T24:00:00Z",
        "2024-01-01T00:60:00Z",
        "2024-01-01T0:00:00Z",
        "2024-01-01 00:00:00Z",
        "2024-01-01t00:00:00Z",
        "2024-01-01T00:00:00z",
        "2024-01-01T00:00:00",
        "2024-01-01T00:00:00+00:00",
        "2024-01-01T00:00:00-00:00",
        "2024-01-01T00:00:00+05:30",
        "2024-01-01T00:00:00.Z",
        "2024-01-01T00:00:00.1234567890Z",
        "2024-01-01T00:00:00,1Z",
        "2024-01-01T00:00:00.+1Z",
        "2024-01-01T00:00:00.１Z",
        "2024-01-01T00:00:00.1.2Z",
        "2024-01-01T00:00:00ZZ",
        "2024-01-01T00:00:00Z ",
        "200é-01-01T00:00:00Z",
        "2024-0é-01T00:00:00Z",
    ]
    .into_iter()
    .enumerate()
    {
        let value = format!(r#""{text}""#);
        assert!(
            context.restore(changed("observed_at", &value)).is_err(),
            "case {index}"
        );
    }
}

#[test]
fn out_of_range_local_observations_cannot_be_submitted_for_encoding() {
    let context = Context::new();
    for outside in [
        UNIX_EPOCH.checked_sub(Duration::from_secs(62_135_596_801)),
        UNIX_EPOCH.checked_add(Duration::from_hours(70_389_528)),
        UNIX_EPOCH.checked_add(Duration::from_secs(i64::MAX.unsigned_abs())),
        UNIX_EPOCH.checked_sub(Duration::from_secs(i64::MAX.unsigned_abs())),
    ]
    .into_iter()
    .flatten()
    {
        assert_eq!(
            context.project(outside, "valid").unwrap_err(),
            ResumeError::InvalidTime
        );
    }
}
