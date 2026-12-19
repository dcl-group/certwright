use std::time::Duration;

use crate::{AdapterError, Limits, Method};

use super::{Framing, Refusal, ResponseFields, RetryEvidence, RetryField};

fn limits() -> Limits {
    Limits::new(Duration::from_secs(2), Duration::from_secs(5)).unwrap()
}

fn projected(fields: &[(&str, &[u8])]) -> ResponseFields {
    ResponseFields::project(fields.iter().copied(), &limits())
        .unwrap()
        .0
}

#[test]
fn nonce_and_cache_control_preserve_each_occurrence_without_formatting_values() {
    // RFC 8555 sections 6.5.1 and 7.2. Projection does not combine or validate field values.
    let fields = projected(&[
        ("Replay-Nonce", b"private-marker"),
        ("replay-nonce", b"second"),
        ("Cache-Control", b"private"),
        ("cache-control", b"no-store"),
    ]);
    assert!(
        fields
            .values("replay-nonce")
            .eq([b"private-marker".as_slice(), b"second"])
    );
    assert!(
        fields
            .values("cache-control")
            .eq([b"private".as_slice(), b"no-store"])
    );
    assert!(!format!("{fields:?}").contains("private-marker"));
}

#[test]
fn nonce_ows_is_charged_but_not_retained() {
    // RFC 9110 §5.5 and RFC 8555 §6.5.1. Charge the complete decoded occurrence.
    let padded = format!("{}\tAA\t ", " ".repeat(8192));
    let occurrences = [("REPLAY-Nonce", padded.as_bytes())];
    let size = "REPLAY-Nonce".len() + padded.len() + 2;
    let short = limits().with_header_bytes(size - 1).unwrap();
    assert!(matches!(
        ResponseFields::project(occurrences, &short),
        Err(AdapterError::InvalidResponse)
    ));
    let exact = limits().with_header_bytes(size).unwrap();
    let (fields, _) = ResponseFields::project(occurrences, &exact).unwrap();
    assert!(fields.values("replay-nonce").eq([b"AA".as_slice()]));
}

#[test]
fn validate_only_the_decoder_visible_fields() {
    let cl = ("CONTENT-length", b"2".as_slice());
    let te = ("Transfer-Encoding", b" \tChuNKeD\t".as_slice());
    for fields in [[cl, te], [te, cl]] {
        assert_eq!(
            projected(&fields).framing(Method::Get, 200),
            Err(Refusal::DiscardFields)
        );
    }
    assert_eq!(
        projected(&[te]).framing(Method::Get, 200),
        Ok(Framing::Stream)
    );
    assert_eq!(
        projected(&[cl]).framing(Method::Get, 200),
        Ok(Framing::Fixed(2))
    );
    assert_eq!(
        projected(&[cl, cl]).framing(Method::Get, 429),
        Err(Refusal::Local)
    );
    assert_eq!(
        projected(&[cl, ("content-Length", b"3")]).framing(Method::Get, 503),
        Err(Refusal::DiscardFields)
    );
    for raw in ["", "2, 2", "+2", "2 0", "0x2", "-0", "2.0"] {
        assert!(
            projected(&[("Content-Length", raw.as_bytes())])
                .framing(Method::Get, 200)
                .is_err()
        );
    }
    for raw in [
        "",
        "chunked, chunked",
        "gzip, chunked",
        "gzip",
        "chunked;a=2",
        "\"chunked\"",
    ] {
        assert!(
            projected(&[("Transfer-Encoding", raw.as_bytes())])
                .framing(Method::Get, 200)
                .is_err()
        );
    }
    for fields in [
        vec![te, te],
        vec![te, ("Trailer", b"Date")],
        vec![("Connection", b"close, UpGrAdE")],
        vec![("Upgrade", b"h2c")],
    ] {
        assert_eq!(
            projected(&fields).framing(Method::Get, 200),
            Err(Refusal::Local)
        );
    }
}

#[test]
fn hypothetical_get_lengths_are_never_body_grants() {
    let oversized = "9".repeat(256);
    let cl = ("Content-Length", oversized.as_bytes());
    assert_eq!(
        projected(&[cl]).framing(Method::Get, 200),
        Ok(Framing::Oversize)
    );
    for field in [
        cl,
        ("Content-Length", b"0".as_slice()),
        ("Transfer-Encoding", b"chunked".as_slice()),
    ] {
        let fields = projected(&[field]);
        for method in [Method::Head, Method::Get] {
            assert!(fields.framing(method, 204).is_err());
            assert_eq!(fields.framing(method, 304), Ok(Framing::Bodyless));
        }
        assert_eq!(fields.framing(Method::Head, 200), Ok(Framing::Bodyless));
    }
    assert_eq!(
        projected(&[]).framing(Method::Get, 204),
        Ok(Framing::Bodyless)
    );
}

#[test]
fn projection_checks_every_occurrence_and_drops_unknown_fields() {
    for count in [255_usize, 256, 257] {
        let input = std::iter::repeat_n(("ignored", b"SECRET".as_slice()), count);
        let result = ResponseFields::project(input, &limits());
        assert_eq!(result.is_ok(), count <= 256);
    }
    let small = limits().with_header_bytes(12).unwrap();
    for size in [8, 9, 10] {
        let raw = vec![b'X'; size];
        let result = ResponseFields::project([("x", raw.as_slice())], &small);
        assert_eq!(result.is_ok(), size <= 9);
    }
    let fields = projected(&[("Other", b"SECRET"), ("Link", b"SECRET-URI")]);
    assert!(fields.values("other").next().is_none());
    assert_eq!(fields.values("LINK").next(), Some(b"SECRET-URI".as_slice()));
    assert!(!format!("{fields:?}").contains("SECRET"));
    for (name, value) in [
        ("", "v"),
        ("x y", "v"),
        ("x:", "v"),
        ("x", "bad\r\n"),
        ("x", "bad\0"),
        ("x", "bad\x7f"),
    ] {
        assert!(matches!(
            ResponseFields::project([(name, value.as_bytes())], &limits()),
            Err(AdapterError::InvalidResponse)
        ));
    }
}

#[test]
fn retry_evidence_is_separate_and_retains_multiplicity() {
    let (fields, evidence) = ResponseFields::project(
        [
            ("Retry-After", b"0".as_slice()),
            ("Date", b"first"),
            ("date", b"second"),
        ],
        &limits(),
    )
    .unwrap();
    assert!(fields.values("retry-after").next().is_none());
    assert!(fields.values("date").next().is_none());
    assert!(matches!(
        evidence,
        RetryEvidence::Fields { retry_after: RetryField::One(value), date: RetryField::Multiple }
            if value.as_bytes() == b"0"
    ));
    let (_, evidence) = ResponseFields::project(
        [("RETRY-AFTER", b"1".as_slice()), ("retry-after", b"1")],
        &limits(),
    )
    .unwrap();
    assert!(matches!(
        evidence,
        RetryEvidence::Fields {
            retry_after: RetryField::Multiple,
            date: RetryField::Missing
        }
    ));
}

#[test]
fn equal_length_lists_preserve_only_independent_delay_evidence() {
    for values in ["1,1", "1, 01", "0,00", "01,1,1"] {
        assert_eq!(
            projected(&[("Content-Length", values.as_bytes())]).framing(Method::Get, 429),
            Err(Refusal::Local)
        );
    }
    for values in ["1,x", "1,2", "1,1,2", "1,"] {
        assert_eq!(
            projected(&[("Content-Length", values.as_bytes())]).framing(Method::Get, 503),
            Err(Refusal::DiscardFields)
        );
    }
    assert_eq!(
        projected(&[("Content-Length", b"000")]).framing(Method::Get, 200),
        Ok(Framing::Fixed(0))
    );
}
