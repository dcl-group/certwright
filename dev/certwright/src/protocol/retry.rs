//! RFC 9110 §§5.6.7, 6.6.1 and 10.2.3. Resolve advice once, at head receipt.

use std::time::{Duration, SystemTime};

use crate::transport::{RetryEvidence, RetryField};

use super::syntax::ows;

pub(super) mod date;

/// The usability of Retry-After, independent of any hold or scheduling decision.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum RetryStatus {
    /// The decoder required the fields to be discarded.
    Unavailable,
    /// No Retry-After was received.
    Missing,
    /// More than one Retry-After was received.
    Ambiguous,
    /// The single value was malformed or was an impossible HTTP date.
    Invalid,
    /// The decimal delay, absolute time or adjusted earliest instant was out of range.
    Overflow,
    /// The earliest instant is available. A zero delay is valid.
    Valid,
}

/// Which form of Retry-After was observed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum RetrySource {
    /// Unsigned decimal seconds measured from receipt.
    DelaySeconds,
    /// An absolute HTTP date, possibly adjusted for server clock skew.
    HttpDate,
}

/// Availability of the optional server clock observation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum DateStatus {
    /// The decoder required the fields to be discarded.
    Unavailable,
    /// No Date field was received.
    Missing,
    /// Several Date fields were received. None was used.
    Ambiguous,
    /// One Date field failed validation.
    Invalid,
    /// One complete HTTP date was received.
    Valid,
}

/// Retry-After and Date interpreted against the same injected UTC observation.
///
/// This is evidence only. A missing earliest instant requires caller policy, never a zero
/// fallback. A provider hold can apply even if the body was unreadable or the head refused.
#[derive(Clone, Eq, PartialEq)]
pub struct RetryAdvice {
    observed: SystemTime,
    server: Result<SystemTime, DateStatus>,
    after: Result<After, RetryStatus>,
    earliest: Option<SystemTime>,
}

redacted!(RetryAdvice);

#[derive(Clone, Copy, Eq, PartialEq)]
enum After {
    Seconds(Option<u64>),
    Date(Option<SystemTime>),
}

impl RetryAdvice {
    /// The Retry-After classification, including overflow after skew adjustment.
    #[must_use]
    pub const fn status(&self) -> RetryStatus {
        match self.after {
            Err(status) => status,
            Ok(_) if self.earliest.is_none() => RetryStatus::Overflow,
            Ok(_) => RetryStatus::Valid,
        }
    }

    /// The recognized wire form, including valid syntax that overflowed.
    #[must_use]
    pub const fn source(&self) -> Option<RetrySource> {
        match self.after {
            Ok(After::Seconds(_)) => Some(RetrySource::DelaySeconds),
            Ok(After::Date(_)) => Some(RetrySource::HttpDate),
            Err(_) => None,
        }
    }

    /// The sole UTC sample used for both fields.
    #[must_use]
    pub const fn observed_at(&self) -> SystemTime {
        self.observed
    }

    /// The earliest absolute instant, without clamping to the operation deadline.
    #[must_use]
    pub const fn earliest(&self) -> Option<SystemTime> {
        self.earliest
    }

    /// The wait from receipt, including any extension due to server clock skew.
    #[must_use]
    pub fn delay(&self) -> Option<Duration> {
        self.earliest?.duration_since(self.observed).ok()
    }

    /// The unadjusted absolute Retry-After date, when the date fits the supported range.
    #[must_use]
    pub const fn retry_date(&self) -> Option<SystemTime> {
        match self.after {
            Ok(After::Date(date)) => date,
            _ => None,
        }
    }

    /// The Date classification, independent of the Retry-After form.
    #[must_use]
    pub const fn date_status(&self) -> DateStatus {
        match self.server {
            Ok(_) => DateStatus::Valid,
            Err(status) => status,
        }
    }

    /// The single valid server Date, when available.
    #[must_use]
    pub fn server_date(&self) -> Option<SystemTime> {
        self.server.ok()
    }
}

pub(crate) fn retry(evidence: &RetryEvidence, observed_at: SystemTime) -> RetryAdvice {
    let (server, after) = match evidence {
        RetryEvidence::Unavailable => (Err(DateStatus::Unavailable), Err(RetryStatus::Unavailable)),
        RetryEvidence::Fields { retry_after, date } => {
            let server = match date {
                RetryField::Missing => Err(DateStatus::Missing),
                RetryField::Multiple => Err(DateStatus::Ambiguous),
                RetryField::One(value) => date::parse(ows(value.as_bytes()), observed_at)
                    .and_then(|date| date.instant)
                    .ok_or(DateStatus::Invalid),
            };
            (server, parse_after(retry_after, observed_at))
        }
    };
    let earliest = after
        .ok()
        .and_then(|after| earliest(after, observed_at, server.ok()));
    RetryAdvice {
        observed: observed_at,
        server,
        after,
        earliest,
    }
}

fn parse_after(field: &RetryField, observed: SystemTime) -> Result<After, RetryStatus> {
    let raw = match field {
        RetryField::Missing => return Err(RetryStatus::Missing),
        RetryField::Multiple => return Err(RetryStatus::Ambiguous),
        RetryField::One(value) => ows(value.as_bytes()),
    };
    // RFC 9110 §10.2.3: 1*DIGIT. Check every byte even if the numeric prefix overflows.
    if !raw.is_empty() && raw.iter().all(u8::is_ascii_digit) {
        let delay = raw.iter().try_fold(0_u64, |n, b| {
            n.checked_mul(10)?
                .checked_add(u64::from(b.checked_sub(b'0')?))
        });
        return Ok(After::Seconds(delay));
    }
    date::parse(raw, observed)
        .map(|date| After::Date(date.instant))
        .ok_or(RetryStatus::Invalid)
}

fn earliest(after: After, observed: SystemTime, server: Option<SystemTime>) -> Option<SystemTime> {
    // Design §4.4. The server clock can lengthen an absolute wait, never shorten one.
    // Decimal delays always start at receipt, even with a valid Date.
    let delay = match after {
        After::Seconds(seconds) => Duration::from_secs(seconds?),
        After::Date(time) => {
            let base = server.map_or(observed, |date| date.min(observed));
            time?.duration_since(base).unwrap_or_default()
        }
    };
    let instant = observed.checked_add(delay)?;
    // The local clock and adjusted deadline must fit the UTC resume grammar (design §10.1).
    date::civil(observed)?;
    date::civil(instant)?;
    Some(instant)
}
