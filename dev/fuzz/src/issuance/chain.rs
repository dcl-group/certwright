//! Ordinary, unverified X.509 envelopes. Compare the public download result to a
//! separate encoder, including original line endings, DER order and digest input.

use std::time::Duration;

use certwright::{
    Clock, CollectionBudget, Digest, FailureKind, Formats, MediaType, Primary, Purpose, RecordId,
};
use serde_json::{json, to_vec};

use crate::{
    Frozen,
    account::{
        MAX_INPUT,
        wire::{issuance, run},
    },
    csr::{sequence, tlv},
    measured,
};

use super::{CERTIFICATE, LOCATION, Reply, create, document, reread};

#[cfg(test)]
mod tests;

// RFC 7468 §§3 and 5.1. 1,000 full rows leave room for labels under the 64 KiB cap.
const RAW_DER: usize = 48_000;
const BEGIN: &str = "-----BEGIN CERTIFICATE-----";
const END: &str = "-----END CERTIFICATE-----";

/// Exercise a raw PEM body, a DER input wrapped as PEM and a generated two-block chain.
///
/// # Panics
///
/// Signals a change in syntax acceptance, response binding, byte preservation or bounds.
pub fn chain(input: &[u8]) {
    if input.len() > MAX_INPUT + 1 {
        return;
    }
    let _ = download(input);
    // RFC 5280 §4.1. Give the DER reader direct coverage without requiring a
    // mutation to preserve the PEM grammar, line wrapping and padding as well.
    if input.starts_with(&[0x30]) && input.len() <= RAW_DER {
        let wire = pem(input, "\n");
        if let Ok(value) = download(wire.as_bytes()) {
            assert!(value.certificates().eq([input]));
        }
    }

    // RFC 8555 §9.1, erratum 5983 and design §8.1. Direct adjacency or one
    // empty line. Each block retains its own CR, LF or CRLF line endings.
    let first = certificate(1, &input[..input.len().min(256)]);
    let second = certificate(2, &[]);
    let pick = input.first().copied().unwrap_or_default();
    let eol = |v: u8| ["\n", "\r", "\r\n"][usize::from(v % 3)];
    let gap = if pick & 16 == 0 { "" } else { "\r\n" };
    let wire = format!(
        "{}{gap}{}",
        pem(&first, eol(pick)),
        pem(&second, eol(pick >> 2))
    );
    let result = download(wire.as_bytes()).expect("generated chain refused");
    assert!(
        result
            .certificates()
            .eq([first.as_slice(), second.as_slice()])
    );
}

// RFC 5280 §4.1. A v1 certificate with synthetic algorithm 1.2.3.4, a common
// name (Appendix A.1), and opaque placeholder key and signature BIT STRINGs.
fn certificate(serial: u8, suffix: &[u8]) -> Vec<u8> {
    let algorithm = sequence([tlv(6, [42, 3, 4])]);
    let attribute = sequence([tlv(6, [85, 4, 3]), tlv(12, b"Test")]);
    let name = sequence([tlv(0x31, attribute)]);
    let validity = sequence([tlv(23, b"260101000000Z"), tlv(23, b"290101000000Z")]);
    let key = sequence([algorithm.clone(), tlv(3, [0, 1])]);
    let tbs = sequence([
        tlv(2, [serial]),
        algorithm.clone(),
        name.clone(),
        validity,
        name,
        key,
    ]);
    let bits = [b"\x00\x01".as_slice(), suffix].concat();
    sequence([tbs, algorithm, tlv(3, bits)])
}

// RFC 4648 §4 and RFC 7468 §3, Figure 3. Encode, never parse or delegate to the
// client's Base64 implementation. A final short group supplies its own padding.
fn pem(der: &[u8], eol: &str) -> String {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut result = format!("{BEGIN}{eol}");
    for row in der.chunks(48) {
        for group in row.chunks(3) {
            let mut word = [0; 4];
            word[1..=group.len()].copy_from_slice(group);
            let value = u32::from_be_bytes(word);
            for (index, shift) in [18, 12, 6, 0].into_iter().enumerate() {
                result.push(if index > group.len() {
                    '='
                } else {
                    char::from(ALPHABET[((value >> shift) & 63) as usize])
                });
            }
        }
        result.push_str(eol);
    }
    result.push_str(END);
    result.push_str(eol);
    result
}

fn download(body: &[u8]) -> Result<Primary, FailureKind> {
    // RFC 8555 §§7.1.3, 7.4 and 7.4.2, design §§7.1 and 8.3. A valid creation
    // requires reconciliation before a download handle can exist.
    let mut order = document("valid");
    order["certificate"] = json!(CERTIFICATE);
    let valid = to_vec(&order).unwrap();
    let replies = [
        Reply::new(Purpose::NewOrder, &valid),
        Reply::new(Purpose::ReadOrder, &valid),
        Reply::new(Purpose::Download, body),
    ];
    issuance(&replies, |s| {
        let initial = create(s);
        let creation = replies[0].check(&initial);
        let first = initial.unwrap().value;
        assert!(first.observation().requires_reconciliation() && first.certificate().is_none());
        let next = reread(s, &first);
        let read = replies[1].check(&next);
        let current = next.unwrap().value;
        let reference = current.certificate().unwrap();
        assert_eq!(reference.order().observed_by(), read);
        assert!(reference.url().as_str().eq(CERTIFICATE));
        let budget = CollectionBudget::new(
            RecordId::new([1; 16]).unwrap(),
            RecordId::new([2; 16]).unwrap(),
            Frozen.utc().checked_add(Duration::from_hours(1)).unwrap(),
            1,
            s.client.limits(),
        )
        .unwrap();
        let reply = measured(|| {
            run(s.client.download(
                &s.op(6, 1),
                &s.account,
                reference,
                &Formats::PemChain,
                &budget,
            ))
        });
        let id = replies[2].check(&reply);
        let accepted = reply.map_err(|failure| {
            assert_eq!(failure.kind, FailureKind::InvalidResponse);
            s.check_digest(None);
            failure.kind
        })?;
        let primary = accepted.value;
        assert_eq!(primary.observed_by(), id);
        assert_eq!(primary.order().intent().creation(), creation);
        assert!(
            primary.source().as_str() == CERTIFICATE && primary.order().url().as_str() == LOCATION
        );
        assert_eq!(primary.media_type(), MediaType::PemChain);
        assert_eq!(primary.formats(), Formats::PemChain);
        assert_eq!(primary.budget(), &budget);
        assert_eq!(primary.digest(), Digest::new([0xff; 32]));
        s.check_digest(Some(body));
        let saved = accepted
            .evidence
            .decisive_attempt()
            .unwrap()
            .issuance
            .primary()
            .unwrap();
        assert!(primary.pem() == body && saved.pem() == body);
        assert!(saved.certificates().eq(primary.certificates()));
        assert!(
            primary
                .certificates()
                .next()
                .is_some_and(|leaf| leaf == primary.leaf_der())
        );
        assert!((1..=16).contains(&primary.certificates().count()));
        compare(body, &primary);
        Ok(primary)
    })
}

fn compare(body: &[u8], primary: &Primary) {
    // Re-encode each original DER block. Normalize line endings for this comparison
    // only, after requiring exact byte equality of the original response and journal.
    let normalized = str::from_utf8(body)
        .unwrap()
        .replace("\r\n", "\n")
        .replace('\r', "\n");
    let mut rest = normalized.as_str();
    for (index, der) in primary.certificates().enumerate() {
        if index != 0 {
            rest = rest.strip_prefix('\n').unwrap_or(rest);
        }
        assert!(der.starts_with(&[0x30]));
        rest = rest
            .strip_prefix(&pem(der, "\n"))
            .expect("different certificate bytes");
    }
    assert_eq!(rest.len(), 0);
}
