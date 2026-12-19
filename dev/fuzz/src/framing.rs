//! Decoder-visible fields only. RFC 9110 §§8.6, 9.3, 10.2.3 and 15, RFC 9112 §§6.1–6.3,
//! RFC 6585 §4 and the stricter single-field and refusal policies in design §4.5.

use std::time::Duration;

use certwright::{Clock, DateStatus, Method, NonceStatus, Receipt, RetryAdvice, RetryStatus};

use crate::{
    DIRECTORY, Field, Frozen, limits, measured, parts, protocol, sample,
    transport::{self, ResponseFields, RetryEvidence},
};

// A lossless projection of the two private framing enums. Keep the distinction between a
// local refusal and a mandatory discard even when the input contains no usable retry value.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Frame {
    Bodyless,
    Stream,
    Fixed(usize),
    Oversize,
    Local,
    Discard,
}

// Optional method/status tag. Preserve every original untagged field sequence as GET 200.
fn context(input: &[u8]) -> (Method, u16, &[u8]) {
    let legacy = (Method::Get, 200, input);
    let Some((tag, fields)) = input.split_at_checked(5) else {
        return legacy;
    };
    let method = match tag[0] {
        b'G' => Method::Get,
        b'H' => Method::Head,
        _ => return legacy,
    };
    let status = match &tag[1..] {
        b"200\0" => 200,
        b"204\0" => 204,
        b"304\0" => 304,
        b"429\0" => 429,
        b"503\0" => 503,
        _ => return legacy,
    };
    (method, status, fields)
}

fn field(part: &[u8]) -> Option<Field<'_>> {
    let (&kind, value) = part.split_first()?;
    let name = match kind {
        b'L' => "Content-Length",
        b'T' => "Transfer-Encoding",
        b'C' => "Content-Encoding",
        b'A' => "Connection",
        b'U' => "Upgrade",
        b'R' => "Trailer",
        b'W' => "Retry-After",
        b'D' => "Date",
        b'N' => "Replay-Nonce",
        _ => "Other",
    };
    Some((name, value))
}

// A deliberately small oracle for projected fields. Only SP and HTAB can survive as ASCII
// whitespace. Nine digits fit both the delay range and the smallest supported usize.
fn small_decimal(raw: &[u8]) -> Option<u64> {
    let raw = raw.trim_ascii();
    if (1..=9).contains(&raw.len()) && raw.iter().all(u8::is_ascii_digit) {
        return str::from_utf8(raw).ok()?.parse().ok();
    }
    None
}

fn check_advice(fields: &[Field<'_>], frame: Frame, advice: &RetryAdvice) {
    assert_eq!(advice.observed_at(), Frozen.utc());
    assert_eq!(
        advice.status() == RetryStatus::Unavailable,
        frame == Frame::Discard
    );
    assert_eq!(
        advice.date_status() == DateStatus::Unavailable,
        frame == Frame::Discard
    );
    if frame == Frame::Discard {
        assert!(advice.source().is_none() && advice.earliest().is_none());
        assert!(advice.retry_date().is_none() && advice.server_date().is_none());
        return;
    }
    let mut delays = fields.iter().filter(|(name, _)| *name == "Retry-After");
    match (delays.next(), delays.next()) {
        (None, _) => assert_eq!(advice.status(), RetryStatus::Missing),
        (_, Some(_)) => assert_eq!(advice.status(), RetryStatus::Ambiguous),
        (Some((_, raw)), None) => {
            if let Some(seconds) = small_decimal(raw) {
                assert_eq!(advice.delay(), Some(Duration::from_secs(seconds)));
            }
        }
    }
    assert_eq!(
        advice.delay().is_some(),
        advice.status() == RetryStatus::Valid
    );
}

fn check_frame(fields: &[Field<'_>], method: Method, status: u16, frame: Frame) {
    let count = |key| fields.iter().filter(|(name, _)| *name == key).count();
    let lengths = count("Content-Length");
    let codings = count("Transfer-Encoding");
    let refused = matches!(frame, Frame::Local | Frame::Discard);
    if lengths != 0 && codings != 0 {
        assert_eq!(frame, Frame::Discard);
    } else if lengths == 2 {
        let mut pair = fields
            .iter()
            .filter(|(name, _)| *name == "Content-Length")
            .filter_map(|(_, raw)| small_decimal(raw));
        if let (Some(a), Some(b)) = (pair.next(), pair.next()) {
            assert_eq!(frame, if a == b { Frame::Local } else { Frame::Discard });
        }
    }
    if lengths > 1
        || codings > 1
        || count("Trailer") > 0
        || count("Upgrade") > 0
        || (status == 204 && lengths + codings > 0)
    {
        assert!(refused);
    }
    if !refused {
        assert_eq!(
            frame == Frame::Bodyless,
            method == Method::Head || matches!(status, 204 | 304)
        );
        if frame != Frame::Bodyless {
            assert_eq!(frame == Frame::Stream, lengths == 0);
        }
    }
}

// RFC 8555 §6.5.1, RFC 4648 sections 3.5 and 5, design §5.2. Check the URL-safe alphabet
// and zero pad bits directly, independently of the client's decoder and round trip.
fn nonce_status(fields: &[Field<'_>]) -> NonceStatus {
    let mut values = fields.iter().filter(|(name, _)| *name == "Replay-Nonce");
    let Some((_, raw)) = values.next() else {
        return NonceStatus::Missing;
    };
    if values.next().is_some() {
        return NonceStatus::Multiple;
    }
    // Called after field validation. Only SP and HTAB can remain as ASCII whitespace.
    let value = raw.trim_ascii();
    let Some(last) = value.last() else {
        return NonceStatus::Invalid;
    };
    let allowed_tail = match value.len() % 4 {
        0 => true,
        2 => b"AQgw".contains(last),
        3 => b"AEIMQUYcgkosw048".contains(last),
        _ => false,
    };
    if value.len() <= 512
        && allowed_tail
        && value
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    {
        NonceStatus::Valid
    } else {
        NonceStatus::Invalid
    }
}

fn exercise(input: &[u8]) -> Option<(Frame, RetryStatus, Option<Duration>)> {
    let (method, status, input) = context(input);
    let mut fields: Vec<_> = parts(input).filter_map(field).collect();
    let body = if status >= 400 {
        fields.push(("Content-Type", b"application/problem+json"));
        br#"{"type":"urn:test"}"#.as_slice()
    } else {
        fields.push(("Content-Type", b"application/json"));
        DIRECTORY
    };
    // Only the field parser takes the selected method. The real directory GET supplies an
    // independent check of actual receipt construction, advice retention and body admission.
    let response = sample(status, &fields, body);
    let parsed = measured(|| {
        let (projected, evidence) =
            ResponseFields::project(fields.iter().copied(), &limits()).ok()?;
        let frame = transport::classify(&projected, method, status);
        // RFC 9110 §5.5 and RFC 8555 §6.5.1. Field validation already excluded every other
        // ASCII whitespace byte. Preserve order and multiplicity through ownership transfer.
        let mut occurrences = projected.into_nonces();
        for (_, value) in fields.iter().filter(|(name, _)| *name == "Replay-Nonce") {
            assert!(
                occurrences
                    .next()
                    .is_some_and(|v| v.as_slice() == value.trim_ascii())
            );
        }
        assert!(occurrences.next().is_none());
        let evidence = if frame == Frame::Discard {
            RetryEvidence::Unavailable
        } else {
            evidence
        };
        Some((frame, protocol::retry(&evidence, Frozen.utc())))
    });
    let Some((frame, direct)) = parsed else {
        assert!(response.receipt().is_none() && response.outcome.is_err() && response.reads == 0);
        return None;
    };
    check_frame(&fields, method, status, frame);
    let receipt = response.receipt().unwrap();
    assert_eq!(receipt.status(), status);
    if let Receipt::Headers(head) = receipt {
        assert_eq!(head.nonce_status(), nonce_status(&fields));
    }
    let refused = matches!(frame, Frame::Local | Frame::Discard);
    assert_eq!(matches!(receipt, Receipt::FramingRefused(_)), refused);
    if refused
        || matches!(status, 204 | 304)
        || matches!(frame, Frame::Oversize | Frame::Fixed(65_537..))
    {
        assert!(response.outcome.is_err() && response.reads == 0);
    }
    if frame == Frame::Stream && !fields.iter().any(|(name, _)| *name == "Content-Encoding") {
        assert_eq!(response.reads, 1);
    }
    if response.outcome.is_ok() {
        assert_eq!((status, response.reads), (200, 1));
    }
    let advice = receipt.advice();
    check_advice(&fields, frame, advice);
    assert_eq!(direct.delay(), advice.delay());
    assert_eq!(direct.server_date(), advice.server_date());
    Some((frame, advice.status(), advice.delay()))
}

/// Check GET and HEAD framing, independent retry evidence and public directory GET receipts.
///
/// # Panics
///
/// Reports inconsistent framing, retry or nonce semantics, or a forbidden read.
pub fn framing(input: &[u8]) {
    exercise(input);
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::{Frame::*, Method, RetryStatus, context, exercise};

    #[test]
    fn canonical_nonce_tails_and_occurrences_match_the_public_receipt() {
        // RFC 4648 §5, design §5.2. Vary every permitted field octet after each group length.
        for len in [0, 1, 2, 3, 510, 511, 512] {
            for last in (0x21..=0x7e).chain(0x80..=0xff) {
                let mut input = vec![b'N'];
                input.resize(len + 1, b'A');
                input.push(last);
                assert!(exercise(&input).is_some());
            }
        }
        for input in [
            b"N".as_slice(),
            b"N\t AA \t",
            b"NAQ\0NAQ",
            b"N\0NAQ",
            b"G429\0W18\0N-_8",
            b"H200\0N-_9\0L1",
        ] {
            assert!(exercise(input).is_some());
        }
    }

    #[test]
    fn method_and_status_select_actual_framing() {
        // RFC 9110 §8.6, RFC 9112 §§6.1 and 6.3. Status prohibitions precede HEAD metadata.
        let cases: &[&[u8]] = &[b"", b"L 007\t", b"T\tChUnKeD ", b"L18446744073709551616"];
        let body = [Stream, Fixed(7), Stream, Oversize];
        let metadata = [Bodyless; 4];
        let no_content = [Bodyless, Local, Local, Local];
        for (tag, method, status, expected) in [
            (b"G200", Method::Get, 200, body),
            (b"H200", Method::Head, 200, metadata),
            (b"G204", Method::Get, 204, no_content),
            (b"H204", Method::Head, 204, no_content),
            (b"G304", Method::Get, 304, metadata),
            (b"H304", Method::Head, 304, metadata),
            (b"G429", Method::Get, 429, body),
            (b"H429", Method::Head, 429, metadata),
            (b"G503", Method::Get, 503, body),
            (b"H503", Method::Head, 503, metadata),
        ] {
            for (&fields, frame) in cases.iter().zip(expected) {
                let input = [tag.as_slice(), b"\0W17\0", fields].concat();
                let (selected, code, _) = context(&input);
                assert_eq!((selected, code), (method, status));
                assert_eq!(
                    exercise(&input),
                    Some((frame, RetryStatus::Valid, Some(Duration::from_secs(17))))
                );
            }
        }
        assert_eq!(
            exercise(b"L0"),
            Some((Fixed(0), RetryStatus::Missing, None))
        );
    }

    #[test]
    fn refusal_precedence_controls_real_retry_receipts() {
        // RFC 9112 §6.3 step 5 and design §4.5. Equality does not depend on fitting usize.
        let local: &[&[u8]] = &[
            b"L2\0L02",
            b"L0, 00",
            b"L18446744073709551616,018446744073709551616",
            b"Tchunked\0Tchunked",
            b"Tgzip, chunked",
            b"Tchunked;a=1",
            b"RDate",
            b"Uh2c",
            b"Aclose, UpGrAdE",
        ];
        let discard: &[&[u8]] = &[
            b"L2\0L3",
            b"L1, 01, 2",
            b"L1,",
            b"L+2",
            b"L18446744073709551616,18446744073709551617",
            b"L1\0Tchunked",
            b"Tchunked\0L1",
            b"RDate\0L1\0L2",
            b"L1\0L01\0Tchunked",
        ];
        let retained = (Local, RetryStatus::Valid, Some(Duration::from_secs(17)));
        let dropped = (Discard, RetryStatus::Unavailable, None);
        for tag in [
            b"G200", b"H200", b"G204", b"H204", b"G304", b"H304", b"G429", b"H429", b"G503",
            b"H503",
        ] {
            for (cases, expected) in [(local, retained), (discard, dropped)] {
                for &fields in cases {
                    let input = [tag.as_slice(), b"\0W17\0", fields].concat();
                    assert_eq!(exercise(&input), Some(expected));
                }
            }
        }
    }

    #[test]
    fn declared_lengths_at_the_grant_boundary_remain_metadata() {
        // Design §§4.3 and 4.5. An over-grant length suppresses the GET read without refusal.
        for n in [65_535, 65_536, 65_537] {
            // Complete the hypothetical GET too. An in-range positive control
            // distinguishes a mistaken refusal from a shorter test payload.
            let mut data = crate::DIRECTORY.to_vec();
            data.resize(n, b' ');
            let length = n.to_string();
            let reply = crate::sample(
                200,
                &[
                    ("Content-Length", length.as_bytes()),
                    ("Content-Type", b"application/json"),
                ],
                &data,
            );
            assert_eq!(reply.outcome.is_ok(), n <= 65_536);
            assert_eq!(reply.reads, usize::from(n <= 65_536));
            for (method, frame) in [('G', Fixed(n)), ('H', Bodyless)] {
                let input = format!("{method}200\0L{n}\0W17");
                assert_eq!(
                    exercise(input.as_bytes()),
                    Some((frame, RetryStatus::Valid, Some(Duration::from_secs(17))))
                );
            }
        }
    }

    #[test]
    fn independently_invalid_or_missing_advice_differs_from_discard() {
        // RFC 9110 §§5.6.7 and 10.2.3. The server clock can lengthen the wait (design §4.4).
        for (input, status, seconds) in [
            (b"G429\0L1,1".as_slice(), RetryStatus::Missing, None),
            (b"H503\0L1,1\0W0", RetryStatus::Valid, Some(0)),
            (b"G503\0L1,1\0W-1", RetryStatus::Invalid, None),
            (b"H429\0L1,1\0W7\0W7", RetryStatus::Ambiguous, None),
            (
                b"G429\0L1,1\0W18446744073709551616",
                RetryStatus::Overflow,
                None,
            ),
            (
                b"H503\0L1,1\0DThu, 17 Dec 2026 23:59:50 GMT\0WFri, 18 Dec 2026 00:01:00 GMT",
                RetryStatus::Valid,
                Some(70),
            ),
        ] {
            assert_eq!(
                exercise(input),
                Some((Local, status, seconds.map(Duration::from_secs)))
            );
        }
        assert_eq!(exercise(b"G503\0W17\0L1\r"), None);
    }
}
