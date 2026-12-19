//! RFC 9110 §§5.6.7 and 10.2.3. Expected Unix seconds use fixed calendar observations.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::{
    DateStatus, RetryAdvice, RetrySource, RetryStatus,
    protocol::retry,
    transport::{ResponseFields, RetryEvidence},
};

use super::limits;

fn at(seconds: u64) -> SystemTime {
    UNIX_EPOCH
        .checked_add(Duration::from_secs(seconds))
        .unwrap()
}

fn advice(observed: SystemTime, fields: &[(&str, &[u8])]) -> RetryAdvice {
    let (_, values) = ResponseFields::project(fields.iter().copied(), &limits()).unwrap();
    retry(&values, observed)
}

fn after(observed: SystemTime, field: &str) -> RetryAdvice {
    advice(observed, &[("Retry-After", field.as_bytes())])
}

#[test]
fn separate_unavailable_missing_ambiguous_invalid_zero_and_overflow() {
    let missing = advice(UNIX_EPOCH, &[]);
    assert_eq!(missing.status(), RetryStatus::Missing);
    assert_eq!(missing.date_status(), DateStatus::Missing);
    let unavailable = retry(&RetryEvidence::Unavailable, UNIX_EPOCH);
    assert_eq!(unavailable.status(), RetryStatus::Unavailable);
    assert_eq!(unavailable.date_status(), DateStatus::Unavailable);
    let repeated = advice(UNIX_EPOCH, &[("Retry-After", b"1"), ("retry-after", b"1")]);
    assert_eq!(repeated.status(), RetryStatus::Ambiguous);
    for none in [missing, unavailable, repeated] {
        assert_eq!(none.earliest(), None);
        assert_eq!(none.delay(), None);
        assert_eq!(none.source(), None);
    }
    for raw in [
        "",
        " ",
        "+1",
        "-0",
        "1.0",
        "1 0",
        "1, 2",
        "18446744073709551616x",
        "private-MARKER",
    ] {
        let invalid = after(UNIX_EPOCH, raw);
        assert_eq!(invalid.status(), RetryStatus::Invalid);
        assert_eq!(invalid.delay(), None);
        assert!(!format!("{invalid:#?}").contains("private-MARKER"));
    }
    for raw in [
        "18446744073709551616",
        "18446744073709551615",
        "253402300800",
    ] {
        let overflow = after(UNIX_EPOCH, raw);
        assert_eq!(overflow.status(), RetryStatus::Overflow);
        assert_eq!(overflow.source(), Some(RetrySource::DelaySeconds));
        assert_eq!(overflow.earliest(), None);
    }
    let zero = after(UNIX_EPOCH, "\t 0000 \t");
    assert_eq!(zero.status(), RetryStatus::Valid);
    assert_eq!(zero.earliest(), Some(UNIX_EPOCH));
    assert_eq!(zero.delay(), Some(Duration::ZERO));
    let long = format!("{}12", "0".repeat(60_000));
    assert_eq!(
        after(UNIX_EPOCH, &long).delay(),
        Some(Duration::from_secs(12))
    );
}

#[test]
fn dates_require_strict_grammar_and_consistent_weekdays() {
    let observed = at(784_111_700);
    // All three examples from RFC 9110 §5.6.7 denote 1994-11-06T08:49:37Z.
    for raw in [
        "Sun, 06 Nov 1994 08:49:37 GMT",
        "Sunday, 06-Nov-94 08:49:37 GMT",
        "Sun Nov  6 08:49:37 1994",
        "Sun Nov 06 08:49:37 1994",
    ] {
        let result = after(observed, raw);
        assert_eq!(result.source(), Some(RetrySource::HttpDate));
        assert_eq!(result.retry_date(), Some(at(784_111_777)));
        assert_eq!(result.delay(), Some(Duration::from_secs(77)));
    }
    for raw in [
        "Sun,  6 Nov 1994 08:49:37 GMT",
        "Sun, 06 nov 1994 08:49:37 GMT",
        "Sun, 06 Nov 1994 08:49:37 UTC",
        "sun, 06 Nov 1994 08:49:37 GMT",
        "Mon, 06 Nov 1994 08:49:37 GMT",
        "Sun, 06-Nov-94 08:49:37 GMT",
        "Sunday, 06 Nov 1994 08:49:37 GMT",
        "Sun Nov 6 08:49:37 1994",
        "Sun Nov  6 08:49:37 94",
        "Sun Nov  6 08:49:37 1994 GMT",
        "Sun, 06 Nov 1994 24:49:37 GMT",
        "Sun, 06 Nov 1994 08:60:37 GMT",
        "Sun, 06 Nov 1994 08:49:60 GMT",
        "Sun, 06 Nov 1994 08:49:37.0 GMT",
        "Sun, 06 Nov 1994 08:49:37 GMT junk",
        "Mon, 29 Feb 2100 00:00:00 GMT",
    ] {
        assert_eq!(after(observed, raw).status(), RetryStatus::Invalid);
    }
    let invalid = advice(observed, &[("Retry-After", b"\x80")]);
    assert_eq!(invalid.status(), RetryStatus::Invalid);
}

#[test]
fn full_rolling_year_boundary_precedes_weekday_validation() {
    // At midday on 2050-01-01, roll one second past the inclusive 2100 boundary to 2000.
    let observed = at(2_524_651_200);
    let boundary = after(observed, "Friday, 01-Jan-00 12:00:00 GMT");
    assert_eq!(boundary.retry_date(), Some(at(4_102_488_000)));
    let past = after(observed, "Saturday, 01-Jan-00 12:00:01 GMT");
    assert_eq!(past.retry_date(), Some(at(946_728_001)));
    assert_eq!(past.delay(), Some(Duration::ZERO));
    assert_eq!(
        after(observed, "Friday, 01-Jan-00 12:00:01 GMT").status(),
        RetryStatus::Invalid
    );
    // The chosen year 2000 admits a leap day even though 2100 does not.
    let leap = after(observed, "Tuesday, 29-Feb-00 12:00:00 GMT");
    assert_eq!(leap.retry_date(), Some(at(951_825_600)));
    let leap_observation = at(1_709_209_800);
    let inclusive = after(leap_observation, "Wednesday, 28-Feb-74 12:30:00 GMT");
    assert_eq!(inclusive.delay(), Some(Duration::from_hours(438_288)));
    let previous = after(leap_observation, "Thursday, 28-Feb-74 12:30:01 GMT");
    assert_eq!(previous.delay(), Some(Duration::ZERO));
}

#[test]
fn the_rolling_year_can_exceed_the_resume_grammar_without_being_malformed() {
    // RFC 9110 §5.6.7 and design §4.4. At 9950-01-01T00:00:00Z the inclusive
    // fiftieth anniversary is Saturday, January 1 of year 10000.
    let observed = at(251_824_464_000);
    let next = "Saturday, 01-Jan-00 00:00:00 GMT";
    let overflow = advice(
        observed,
        &[("Retry-After", next.as_bytes()), ("Date", next.as_bytes())],
    );
    assert_eq!(overflow.status(), RetryStatus::Overflow);
    assert_eq!(overflow.source(), Some(RetrySource::HttpDate));
    assert_eq!(overflow.delay(), None);
    assert_eq!(overflow.earliest(), None);
    assert_eq!(overflow.retry_date(), None);
    assert_eq!(overflow.date_status(), DateStatus::Invalid);
    assert_eq!(overflow.server_date(), None);
    // One second later in the field selects year 9900. Moving the observation
    // back to 9949 places the inclusive boundary in year 9999.
    let older = after(observed, "Monday, 01-Jan-00 00:00:01 GMT");
    assert_eq!(older.retry_date(), Some(at(250_246_627_201)));
    assert_eq!(older.delay(), Some(Duration::ZERO));
    let last = after(at(251_792_928_000), "Friday, 01-Jan-99 00:00:00 GMT");
    assert_eq!(last.retry_date(), Some(at(253_370_764_800)));
    for malformed in [
        "Friday, 01-Jan-00 00:00:00 GMT",
        "Saturday, 01-Jan-10000 00:00:00 GMT",
        "Tuesday, 30-Feb-00 00:00:00 GMT",
        "Tuesday, 29-Feb-00 00:00:60 GMT",
    ] {
        assert_eq!(
            after(at(253_402_300_799), malformed).status(),
            RetryStatus::Invalid
        );
    }
    assert_eq!(
        after(at(253_402_300_799), "Tuesday, 29-Feb-00 00:00:00 GMT").status(),
        RetryStatus::Overflow
    );
}

#[test]
fn absolute_skew_can_only_extend_a_wait_and_decimal_ignores_date() {
    let observed = UNIX_EPOCH
        .checked_add(Duration::from_millis(10_750))
        .unwrap();
    let target = ("Retry-After", b"Thu, 01 Jan 1970 00:00:20 GMT".as_slice());
    let slow = ("Date", b"Thu, 01 Jan 1970 00:00:05 GMT".as_slice());
    let fast = ("Date", b"Thu, 01 Jan 1970 00:00:25 GMT".as_slice());
    let skewed = advice(observed, &[target, slow]);
    assert_eq!(skewed.observed_at(), observed);
    assert_eq!(skewed.date_status(), DateStatus::Valid);
    assert_eq!(skewed.server_date(), Some(at(5)));
    assert_eq!(skewed.retry_date(), Some(at(20)));
    assert_eq!(skewed.delay(), Some(Duration::from_secs(15)));
    assert_eq!(
        skewed.earliest(),
        observed.checked_add(Duration::from_secs(15))
    );
    let ahead = advice(observed, &[target, fast]);
    assert_eq!(ahead.delay(), Some(Duration::from_millis(9_250)));
    let ambiguous = advice(observed, &[target, slow, slow]);
    assert_eq!(ambiguous.date_status(), DateStatus::Ambiguous);
    assert_eq!(ambiguous.server_date(), None);
    assert_eq!(ambiguous.earliest(), Some(at(20)));
    let invalid = advice(observed, &[target, ("Date", b"private-MARKER")]);
    assert_eq!(invalid.date_status(), DateStatus::Invalid);
    assert_eq!(invalid.earliest(), Some(at(20)));
    let decimal = advice(observed, &[("Retry-After", b"005"), slow]);
    assert_eq!(decimal.source(), Some(RetrySource::DelaySeconds));
    assert_eq!(decimal.server_date(), Some(at(5)));
    assert_eq!(
        decimal.earliest(),
        observed.checked_add(Duration::from_secs(5))
    );
    let past = advice(at(30), &[target, slow]);
    assert_eq!(past.earliest(), Some(at(45)));
}

#[test]
fn resume_year_limit_applies_to_the_adjusted_instant_without_wrapping() {
    let end = at(253_402_300_799);
    let last = "Fri, 31 Dec 9999 23:59:59 GMT";
    assert_eq!(after(UNIX_EPOCH, last).earliest(), Some(end));
    assert_eq!(after(UNIX_EPOCH, "253402300799").earliest(), Some(end));
    assert_eq!(after(end, "0").earliest(), Some(end));
    assert_eq!(after(end, "1").status(), RetryStatus::Overflow);
    let skewed = advice(
        at(1),
        &[
            ("Retry-After", last.as_bytes()),
            ("Date", b"Thu, 01 Jan 1970 00:00:00 GMT"),
        ],
    );
    assert_eq!(skewed.status(), RetryStatus::Overflow);
    assert_eq!(skewed.retry_date(), Some(end));
    assert_eq!(skewed.earliest(), None);
    if let Some(extreme) = UNIX_EPOCH.checked_add(Duration::from_secs(i64::MAX.unsigned_abs())) {
        assert_eq!(after(extreme, "0").status(), RetryStatus::Overflow);
        assert_eq!(after(extreme, "1").status(), RetryStatus::Overflow);
    }
}
