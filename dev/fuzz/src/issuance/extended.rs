//! MTC draft 09 §9.2, Trust Anchor IDs draft 08 §§7–7.4 and design §§8.1 and 11.3.
//! Exercise the public strict-format download with an explicitly selected synthetic profile.

use certwright::{
    DnsNames, Formats, KeyAlgorithm, Limits, MtcCapability, OrderInput, OrderSnapshot, Outcome,
    Primary, Scope,
};
use serde_json::{json, to_vec};

use crate::{
    account::{
        MAX_INPUT,
        wire::{Session, run},
    },
    measured, properties,
};

use super::{CERTIFICATE, NAMES, Reply, chain, document};

// ACME Profiles draft 03 §§3–4. This operator decision and directory belong only to this script.
const PROFILE: &str = "fixture";
pub(crate) const DIRECTORY: &[u8] = br#"{"newNonce":"https://ca.example/n","newAccount":"https://ca.example/a","newOrder":"https://ca.example/o","meta":{"profiles":{"fixture":"synthetic"}}}"#;
// Trust Anchor IDs draft 08 §§7.3–7.4. Independent of the client's wire constants.
pub(super) const MEDIA: &str = "application/pem-certificate-chain-with-properties";
const LABEL: &str = "CERTIFICATE PROPERTIES";

pub(crate) fn selected(replies: &[Reply<'_>]) -> bool {
    replies.iter().any(|r| r.formats == Formats::MtcStrict)
}

pub(crate) fn capability(scope: &Scope, limits: &Limits) -> MtcCapability {
    MtcCapability::new(
        scope,
        PROFILE,
        KeyAlgorithm::P256,
        Formats::MtcStrict,
        limits,
    )
    .unwrap()
}

pub(super) fn valid_order() -> Vec<u8> {
    let mut order = document("valid");
    order["certificate"] = json!(CERTIFICATE);
    order["profile"] = json!(PROFILE);
    to_vec(&order).unwrap()
}

pub(super) fn create(s: &Session<'_>) -> Outcome<OrderSnapshot> {
    let limits = s.client.limits();
    let names = DnsNames::parse(NAMES, limits).unwrap();
    let directory = s.client.cached_directory().unwrap().unwrap();
    let profile = directory.select_profile(PROFILE, limits).unwrap();
    let input = OrderInput::new(names)
        .with_mtc(profile, &capability(s.client.scope(), limits))
        .unwrap();
    measured(|| run(s.client.new_order(&s.op(3, 2), &s.account, input)))
}

pub(super) fn compare(primary: &Primary) {
    // The common download check already compared exact bytes, including every line ending.
    // Rebuild one list and all certificate blocks with no gaps, normalizing only line endings.
    let properties = primary.properties().expect("missing property list");
    properties::compare(properties);
    let mut encoded = chain::block(LABEL, properties.as_bytes(), "\n");
    for der in primary.certificates() {
        assert!(der.starts_with(&[0x30]));
        encoded.push_str(&chain::pem(der, "\n"));
    }
    let wire = str::from_utf8(primary.pem())
        .unwrap()
        .replace("\r\n", "\n")
        .replace('\r', "\n");
    assert!(wire == encoded, "different extended representation");
}

/// Check raw strict PEM, wrapped binary properties and a generated two-certificate response.
///
/// # Panics
///
/// Signals a change in syntax, wire order, property or certificate bytes, or bounds.
pub fn extended(input: &[u8]) {
    if input.len() > MAX_INPUT + 1 {
        return;
    }
    let _ = chain::with_properties(input);

    let pick = input.first().copied().unwrap_or_default();
    let eol = |v: u8| ["\n", "\r", "\r\n"][usize::from(v % 3)];
    let leaf = chain::envelope(&[1], &input[..input.len().min(128)], None);
    let first = chain::pem(&leaf, eol(pick));

    // RFC 7468 §3. Leave space for the label lines, LF wrapping and the synthetic leaf.
    // Preserve malformed binary inputs too. A damaged list cannot fall back to ordinary PEM.
    if input.len() <= 47_000 {
        let wire = chain::block(LABEL, input, "\n") + &first;
        assert!(wire.len() <= MAX_INPUT);
        let expected = properties::parse(input);
        let result = chain::with_properties(wire.as_bytes());
        assert_eq!(result.is_ok(), expected.is_some());
        if let Ok(value) = result {
            assert_eq!(value.properties(), expected.as_ref());
            assert!(value.certificates().eq([leaf.as_slice()]));
        }
    }

    let metadata = properties::generated(input);
    let prefix = chain::block(LABEL, &metadata, eol(pick >> 2));
    let issuer = chain::envelope(&[2], &[], None);
    let last = chain::pem(&issuer, eol(pick >> 4));
    let good = format!("{prefix}{first}{last}");
    let value = chain::with_properties(good.as_bytes()).expect("generated extended chain refused");
    assert!(value.properties().unwrap().as_bytes() == metadata);
    assert!(
        value
            .certificates()
            .eq([leaf.as_slice(), issuer.as_slice()])
    );

    // Design §8.1. No single-blank-line exception, even between two certificates.
    let invalid = match pick % 6 {
        0 => format!("{prefix}{}{first}", eol(pick >> 2)),
        1 => format!("{prefix}{first}{}{last}", eol(pick)),
        2 => format!("{first}{last}"),
        3 => format!("{prefix}{prefix}{first}"),
        4 => format!("{first}{prefix}{last}"),
        _ => good.trim_end().to_owned(),
    };
    assert!(chain::with_properties(invalid.as_bytes()).is_err());
}

#[cfg(test)]
mod tests;
