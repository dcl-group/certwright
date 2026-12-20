//! RFC 9773 §§4.1–4.2. Check original octets on a varied DER template and exact
//! UTC instants on a generated body. No signatures, clock reads or requests.

use std::{
    sync::OnceLock,
    time::{Duration, UNIX_EPOCH},
};

use certwright::{AriIdentifier, AriInputError, FailureKind, Limits, Target};
use serde_json::Value;

use crate::{
    csr::{sequence, tlv},
    documents::exact,
    limits, measured,
    parser::renewal::{RenewalInfo, parse_renewal},
    protocol::{DisplayReference, timestamp},
};

mod issuer;

// Design §§4.3 and 9.1. Use one extra input byte for the certificate refusal.
// Exercise a lower caller body limit independently of the certificate size.
const DER_CAP: usize = 1_048_576;
const BODY_CAP: usize = 65_536;

/// Exercise raw DER and JSON, a generated certificate and a generated renewal window.
///
/// # Panics
///
/// Signals a change in byte preservation, time conversion, shape or bounds.
pub fn ari(input: &[u8]) {
    if input.len() > DER_CAP + 1 {
        return;
    }
    let raw = identify(input);
    if input.len() > DER_CAP {
        assert_eq!(raw.unwrap_err(), AriInputError::TooLarge);
    }

    let policy = limits().with_body_bytes(BODY_CAP).unwrap();
    let result = body(input, &policy);
    if input.len() > BODY_CAP {
        assert_eq!(result.unwrap_err(), FailureKind::InvalidResponse);
    }
    generated_der(input);
    generated_window(input, &policy);
}

// RFC 4648 §§3.5 and 5. Decode independently of the client, including zero pad bits.
pub(crate) fn octets(text: &str) -> Vec<u8> {
    let (mut value, mut bits) = (0_u16, 0);
    let mut output = Vec::new();
    for b in text.bytes() {
        let digit = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'-' => 62,
            b'_' => 63,
            _ => panic!("unexpected identifier alphabet"),
        };
        value = (value << 6) | u16::from(digit);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            output.push(u8::try_from(value >> bits).unwrap());
            value &= (1 << bits) - 1;
        }
    }
    assert!(bits != 6 && value == 0);
    output
}

fn identify(der: &[u8]) -> Result<Option<AriIdentifier>, AriInputError> {
    let result = measured(|| AriIdentifier::from_leaf_der(der))?;
    if let Some(id) = &result {
        assert!(id.as_str().len() <= 114);
        let (key, serial) = id.as_str().split_once('.').unwrap();
        let key = octets(key);
        let serial = octets(serial);
        assert!((1..=64).contains(&key.len()));
        assert!((1..=20).contains(&serial.len()) && serial[0] < 128);
        assert!(serial[0] != 0 || (serial.len() > 1 && serial[1] >= 128));
        assert!(der.windows(key.len()).any(|bytes| bytes == key));
        assert!(der.windows(serial.len()).any(|bytes| bytes == serial));
    }
    Ok(result)
}

// RFC 9773 Appendix A. Only the checked-in public example supplies fixed offsets.
fn template() -> &'static [u8] {
    static DER: OnceLock<Vec<u8>> = OnceLock::new();
    DER.get_or_init(|| {
        let data: Value =
            serde_json::from_slice(include_bytes!("../../../docs/vectors/classic.json")).unwrap();
        octets(data["ari"]["certificateDer"].as_str().unwrap())
    })
}

fn certificate(serial: &[u8], fields: &[u8]) -> Vec<u8> {
    // RFC 5280 §§4.1 and 4.2.1.1. Retain the template's names, SPKI and opaque
    // signature while changing the serial and the contents of the AKI SEQUENCE.
    let der = template();
    let aki = sequence([tlv(6, [0x55, 0x1d, 0x23]), tlv(4, tlv(0x30, fields))]);
    let tbs = sequence([
        der[7..12].to_vec(),
        tlv(2, serial),
        der[19..205].to_vec(),
        tlv(0xa3, sequence([aki])),
    ]);
    sequence([tbs, der[242..].to_vec()])
}

fn generated_der(input: &[u8]) {
    let a = input.first().copied().unwrap_or_default();
    let b = input.get(1).copied().unwrap_or_default();
    let mut key = vec![a; usize::from(a % 64) + 1];
    let mut serial = vec![b; usize::from(b % 20) + 1];
    for (out, byte) in key.iter_mut().chain(&mut serial).zip(input.iter().skip(2)) {
        *out = *byte;
    }
    if b & 128 != 0 && serial.len() > 1 {
        serial[0] = 0;
        serial[1] |= 128;
    } else {
        serial[0] = (serial[0] % 127) + 1;
    }
    let field = tlv(0x80, &key);
    let id = identify(&certificate(&serial, &field)).unwrap().unwrap();
    let (left, right) = id.as_str().split_once('.').unwrap();
    assert!(octets(left) == key && octets(right) == serial);
    issuer::check(&serial, &key, &id, b);

    // Noncanonical serial or duplicate key. The surrounding lengths stay valid.
    if a & 128 == 0 {
        assert!(identify(&certificate(&serial, &field.repeat(2))).is_err());
    } else {
        let negative = [b"\x80".as_slice(), &serial].concat();
        assert!(identify(&certificate(&negative, &field)).is_err());
    }
}

fn body(input: &[u8], policy: &Limits) -> Result<RenewalInfo, FailureKind> {
    let info = measured(|| parse_renewal(input, policy))?;
    assert!(input.len() <= policy.body_bytes() && info.start() < info.end());
    // Compare the projection only after the measured parser accepted the entire
    // document. Serde's value tree cannot detect duplicates. Test those separately.
    let fields: Value = serde_json::from_slice(input).unwrap();
    let window = fields["suggestedWindow"].as_object().unwrap();
    assert_eq!(
        info.start(),
        timestamp(window["start"].as_str().unwrap()).unwrap()
    );
    assert_eq!(
        info.end(),
        timestamp(window["end"].as_str().unwrap()).unwrap()
    );
    let explanation = fields.get("explanationURL").map(|v| v.as_str().unwrap());
    exact(
        info.explanation_url().map(DisplayReference::as_str),
        explanation,
    );
    if let Some(reference) = info.explanation_url() {
        let text = reference.as_str();
        assert!(text.len() <= policy.url_bytes());
        exact(
            reference.display_url(),
            Target::parse(text, policy).is_ok().then_some(text),
        );
    }
    Ok(info)
}

fn generated_window(input: &[u8], policy: &Limits) {
    // RFC 3339 §§4.2 and 5.6. Use the same offset as the local time of day.
    // The first instant is always in the first second of the Unix epoch.
    let hours = input.first().copied().unwrap_or_default() % 24;
    let minutes = input.get(1).copied().unwrap_or_default() % 60;
    let ms = input.get(2).copied().unwrap_or_default();
    let zone = format!("{hours:02}:{minutes:02}");
    let start = format!("1970-01-01t{zone}:00.{ms:03}+{zone}");
    let text = str::from_utf8(&input[..input.len().min(128)]).unwrap_or("inert");
    let explanation = serde_json::to_string(text).unwrap();
    let wire = format!(
        r#"{{"explanationURL":{explanation},"suggestedWindow":{{"start":"{start}","end":"1970-01-01T00:00:01Z"}}}}"#
    );
    let info = body(wire.as_bytes(), policy).unwrap();
    assert_eq!(
        info.start(),
        UNIX_EPOCH
            .checked_add(Duration::from_millis(u64::from(ms)))
            .unwrap()
    );
    assert_eq!(
        info.end(),
        UNIX_EPOCH.checked_add(Duration::from_secs(1)).unwrap()
    );
}

#[cfg(test)]
mod tests;
