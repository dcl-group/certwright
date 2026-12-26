//! Unverified X.509 envelopes. Compare the public download result to a
//! separate encoder, including original line endings, DER order and digest input.

use std::{fmt::Write as _, time::Duration};

use certwright::{
    Alternate, Clock, CollectionBudget, Digest, FailureKind, Formats, MediaType, OrderSnapshot,
    PathRef, Primary, Purpose, RecordId, Relation,
};
use serde_json::{json, to_vec};

use crate::{
    Frozen,
    account::{
        MAX_INPUT,
        wire::{Session, issuance, run},
    },
    csr::{sequence, tlv},
    measured,
};

#[cfg(feature = "mtc")]
use super::extended;
use super::{CERTIFICATE, LOCATION, Reply, create, document, reread};

#[cfg(test)]
mod tests;

// RFC 7468 §§3 and 5.1. 1,000 full rows leave room for labels under the 64 KiB cap.
const RAW_DER: usize = 48_000;
const CERT_LABEL: &str = "CERTIFICATE";

// RFC 8555 §§6.4 and 7.4.2, RFC 8288 §3, design §8.2. The two targets differ
// only in percent escape case. Ignore the self-link and the cycle back to the primary.
pub(super) const LEFT: &str = "https://CA.example:443/issuer?x=%2f";
pub(super) const RIGHT: &str = "https://CA.example:443/issuer?x=%2F";
const LINKS: &str =
    r#"<issuer?x=%2f>; rel="up ALTERNATE", <>; rel=alternate, <issuer?x=%2F>; rel=alternate"#;
// RFC 8288 §§3.1–3.3. A repeated target merges relations. A different
// anchor cannot grant a third edge even when the query differs only in case.
const EXPLICIT_LINKS: &str = concat!(
    r#"<https://CA.example:443/issuer?x=%2f>; rel=alternate; title="a, b", "#,
    r#"<issuer?x=%2f>; rel=up, <ignored>; rel=alternate; anchor="?x=%2F&x=%2f", "#,
    "<https://CA.example:443/issuer?x=%2F>; rel=alternate",
);
const JOIN: &str = "<cert?x=%2f&x=%2F>; rel=alternate, <issuer?x=%2F>; rel=alternate";

/// Exercise raw PEM and DER, then two explicit visits under one generated primary.
///
/// # Panics
///
/// Signals a change in syntax acceptance, response binding, byte preservation or bounds.
pub fn chain(input: &[u8]) {
    if input.len() > MAX_INPUT + 1 {
        return;
    }
    let raw = download(input);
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
    // RFC 8555 §7.4.2. Change the issuer and the wrapping while preserving all
    // leaf octets. On the second edge, compare a raw body with its separate
    // primary result or change just one opaque signature byte of the valid leaf.
    let good = format!("{}{}", pem(&first, "\r\n"), pem(&certificate(3, &[]), "\n"));
    let changed;
    let (trial, expected) = if input.starts_with(b"-") || pick & 128 != 0 || raw.is_ok() {
        let expected = raw.and_then(|candidate| {
            (candidate.leaf_der() == first)
                .then_some(())
                .ok_or(FailureKind::BindingMismatch)
        });
        (input, expected)
    } else {
        let mut other = first.clone();
        *other.last_mut().unwrap() ^= 1;
        changed = pem(&other, "\n");
        (changed.as_bytes(), Err(FailureKind::BindingMismatch))
    };
    let visits = Visits {
        via_alternate: pick & 32 != 0,
        good: good.as_bytes(),
        trial,
        expected,
    };
    let result = collect(wire.as_bytes(), Some(visits)).expect("generated chain refused");
    assert!(
        result
            .certificates()
            .eq([first.as_slice(), second.as_slice()])
    );
}

// RFC 5280 §4.1. A v1 certificate with synthetic algorithm 1.2.3.4, a common
// name (Appendix A.1), and opaque placeholder key and signature BIT STRINGs.
fn certificate(serial: u8, suffix: &[u8]) -> Vec<u8> {
    envelope(&[serial], suffix, None)
}

// RFC 5280 §§4.1.2.1 and 4.1.2.9. Only a v3 template can carry extensions.
pub(super) fn envelope(serial: &[u8], suffix: &[u8], extensions: Option<Vec<u8>>) -> Vec<u8> {
    let algorithm = sequence([tlv(6, [42, 3, 4])]);
    let attribute = sequence([tlv(6, [85, 4, 3]), tlv(12, b"Test")]);
    let name = sequence([tlv(0x31, attribute)]);
    let validity = sequence([tlv(23, b"260101000000Z"), tlv(23, b"290101000000Z")]);
    let key = sequence([algorithm.clone(), tlv(3, [0, 1])]);
    let tbs = sequence([
        if extensions.is_some() {
            tlv(0xa0, tlv(2, [2]))
        } else {
            Vec::new()
        },
        tlv(2, serial),
        algorithm.clone(),
        name.clone(),
        validity,
        name,
        key,
        extensions.map_or_else(Vec::new, |value| tlv(0xa3, value)),
    ]);
    let bits = [b"\x00\x01".as_slice(), suffix].concat();
    sequence([tbs, algorithm, tlv(3, bits)])
}

// RFC 4648 §4 and RFC 7468 §3, Figure 3. Encode, never parse or delegate to the
// client's Base64 implementation. A final short group supplies its own padding.
pub(super) fn pem(der: &[u8], eol: &str) -> String {
    block(CERT_LABEL, der, eol)
}

pub(super) fn block(label: &str, data: &[u8], eol: &str) -> String {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut result = format!("-----BEGIN {label}-----{eol}");
    for row in data.chunks(48) {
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
    write!(result, "-----END {label}-----{eol}").unwrap();
    result
}

fn download(body: &[u8]) -> Result<Primary, FailureKind> {
    collect(body, None)
}

struct Visits<'a> {
    via_alternate: bool,
    good: &'a [u8],
    trial: &'a [u8],
    expected: Result<(), FailureKind>,
}

// Design §8.3. After the first two settlements, precisely one full response
// allowance must remain for the last separately admitted visit.
fn grant(s: &Session<'_>, primary_len: usize, visits: Option<&Visits<'_>>) -> CollectionBudget {
    let mut limits = s.client.limits().clone();
    if let Some(paths) = visits {
        limits = limits
            .with_collection_paths(3)
            .unwrap()
            .with_collection_bytes(primary_len + paths.good.len() + MAX_INPUT)
            .unwrap();
    }
    CollectionBudget::new(
        RecordId::new([1; 16]).unwrap(),
        RecordId::new([2; 16]).unwrap(),
        Frozen.utc().checked_add(Duration::from_hours(1)).unwrap(),
        if visits.is_some() { 3 } else { 1 },
        &limits,
    )
    .unwrap()
}

// RFC 8555 §§7.1.3, 7.4 and 7.4.2. Reconcile a valid creation before
// projecting a certificate or starting a download.
pub(super) fn valid_order() -> Vec<u8> {
    let mut order = document("valid");
    order["certificate"] = json!(CERTIFICATE);
    to_vec(&order).unwrap()
}

pub(super) fn reconciled(s: &Session<'_>, replies: &[Reply<'_>]) -> OrderSnapshot {
    let initial = match replies {
        #[cfg(feature = "mtc")]
        _ if extended::selected(replies) => extended::create(s),
        _ => create(s),
    };
    let creation = replies[0].check(&initial);
    let first = initial.unwrap().value;
    assert!(first.observation().requires_reconciliation() && first.certificate().is_none());
    let next = reread(s, &first);
    let read = replies[1].check(&next);
    let current = next.unwrap().value;
    let reference = current.certificate().unwrap();
    assert_eq!(reference.order().observed_by(), read);
    assert!(reference.url().as_str().eq(CERTIFICATE));
    assert_eq!(current.reference().intent().creation(), creation);
    current
}

fn collect(body: &[u8], visits: Option<Visits<'_>>) -> Result<Primary, FailureKind> {
    collect_as(body, visits, Formats::PemChain)
}

#[cfg(feature = "mtc")]
pub(super) fn with_properties(body: &[u8]) -> Result<Primary, FailureKind> {
    collect_as(body, None, Formats::MtcStrict)
}

fn collect_as(
    body: &[u8],
    visits: Option<Visits<'_>>,
    formats: Formats,
) -> Result<Primary, FailureKind> {
    let valid = match formats {
        #[cfg(feature = "mtc")]
        Formats::MtcStrict => extended::valid_order(),
        _ => valid_order(),
    };
    let mut replies = vec![
        Reply::new(Purpose::NewOrder, &valid),
        Reply::new(Purpose::ReadOrder, &valid),
        Reply {
            formats,
            ..Reply::new(Purpose::Download, body)
        },
    ];
    if let Some(paths) = &visits {
        replies[2].link = Some(if paths.via_alternate {
            EXPLICIT_LINKS
        } else {
            LINKS
        });
        replies.push(Reply {
            alternate: Some(LEFT),
            link: Some(JOIN),
            ..Reply::new(Purpose::Download, paths.good)
        });
        replies.push(Reply {
            alternate: Some(RIGHT),
            ..Reply::new(Purpose::Download, paths.trial)
        });
    }
    issuance(&replies, |s| {
        let current = reconciled(s, &replies);
        let reference = current.certificate().unwrap();
        let creation = current.reference().intent().creation();
        let budget = grant(s, body.len(), visits.as_ref());
        let reply = measured(|| {
            run(s
                .client
                .download(&s.op(6, 1), &s.account, reference, &formats, &budget))
        });
        let id = replies[2].check(&reply);
        let accepted = reply.map_err(|failure| {
            assert_eq!(failure.kind, FailureKind::InvalidResponse);
            s.check_digest(None);
            failure.kind
        })?;
        let primary = accepted.value;
        assert_eq!(primary.observed_by(), id);
        assert_eq!(primary.metadata().observed_at(), Frozen.utc());
        assert_eq!(primary.order().intent().creation(), creation);
        assert!(
            primary.source().as_str() == CERTIFICATE && primary.order().url().as_str() == LOCATION
        );
        assert_eq!(primary.formats(), formats);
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
        assert!(saved.paths().is_empty());
        assert!(saved.certificates().eq(primary.certificates()));
        assert!(
            primary
                .certificates()
                .next()
                .is_some_and(|leaf| leaf == primary.leaf_der())
        );
        assert!((1..=16).contains(&primary.certificates().count()));
        match formats {
            #[cfg(feature = "mtc")]
            Formats::MtcStrict => {
                assert_eq!(primary.media_type(), MediaType::PemChainWithProperties);
                assert_eq!(primary.properties(), saved.properties());
                extended::compare(&primary);
            }
            _ => {
                assert_eq!(primary.media_type(), MediaType::PemChain);
                #[cfg(feature = "mtc")]
                assert!(primary.properties().is_none() && saved.properties().is_none());
                compare(body, primary.certificates());
            }
        }
        if let Some(paths) = visits {
            paths.check(s, &primary, &replies);
            assert!(primary.pem() == body);
        }
        Ok(primary)
    })
}

impl Visits<'_> {
    fn check(&self, s: &Session<'_>, primary: &Primary, replies: &[Reply<'_>]) {
        let id = primary.observed_by();
        let [left, right] = primary.paths() else {
            panic!("expected two distinct ordinary edges")
        };
        for path in [left, right] {
            assert_eq!(path.source_attempt(), id);
            assert_eq!(path.source_metadata().target(), primary.source());
            assert_eq!(path.source_digest(), primary.digest());
            assert_eq!(path.incoming_sources().unwrap(), [id]);
        }
        assert!(left.relations().contains(&Relation::Up));
        let good = visit(s, primary, left, &replies[3], 7).expect("same leaf refused");
        let [joined] = good.paths() else {
            panic!("expected one acyclic edge")
        };
        assert_eq!(joined.url(), right.url());
        assert_eq!(joined.source_attempt(), good.observed_by());
        assert_eq!(joined.source_metadata().target(), good.source());
        assert_eq!(joined.source_digest(), good.digest());
        assert_eq!(joined.primary_attempt(), id);
        assert_eq!(right.incoming_sources().unwrap(), [id, good.observed_by()]);
        let selected = if self.via_alternate { joined } else { right };
        let trial = visit(s, primary, selected, &replies[4], 8);
        assert_eq!(trial.map(|_| ()), self.expected);
        assert_eq!(joined.fetched_by().unwrap(), right.fetched_by().unwrap());
        assert_eq!(left.fetched_by().unwrap(), Some(good.observed_by()));
    }
}

fn visit(
    s: &Session<'_>,
    primary: &Primary,
    path: &PathRef,
    reply: &Reply<'_>,
    operation: u8,
) -> Result<Alternate, FailureKind> {
    crate::documents::exact(Some(path.url().as_str()), reply.alternate);
    assert!(path.relations().contains(&Relation::Alternate));
    assert_eq!(path.primary_attempt(), primary.observed_by());
    assert_eq!(path.budget(), primary.budget());
    assert_eq!(path.fetched_by().unwrap(), None);
    let result = measured(|| {
        run(s.client.download_alternate(
            &s.op(operation, 1),
            &s.account,
            path,
            &Formats::PemChain,
            primary.budget(),
        ))
    });
    let id = reply.check(&result);
    assert_ne!(id, path.source_attempt());
    let observed = result.map_err(|failed| {
        assert_eq!(path.fetched_by().unwrap(), None);
        s.check_digest(None);
        failed.kind
    })?;
    let alternate = observed.value;
    let saved = observed
        .evidence
        .decisive_attempt()
        .unwrap()
        .issuance
        .alternate()
        .unwrap();
    assert_eq!(path.fetched_by().unwrap(), Some(id));
    assert_eq!(alternate.observed_by(), id);
    assert_eq!(alternate.metadata().observed_at(), Frozen.utc());
    assert_eq!(alternate.advertised_by(), path.source_attempt());
    assert_eq!(alternate.budget(), primary.budget());
    assert_eq!(
        alternate.order().intent().creation(),
        primary.order().intent().creation()
    );
    assert_eq!(alternate.source(), path.url());
    assert_eq!(alternate.media_type(), MediaType::PemChain);
    assert_eq!(alternate.formats(), Formats::PemChain);
    assert_eq!(alternate.digest(), Digest::new([0xff; 32]));
    s.check_digest(Some(reply.body));
    assert!(alternate.leaf_der() == primary.leaf_der());
    assert!(alternate.pem() == reply.body && saved.pem() == reply.body);
    assert!(saved.paths().is_empty() && saved.certificates().eq(alternate.certificates()));
    assert_eq!(saved.advertised_by(), path.source_attempt());
    compare(reply.body, alternate.certificates());
    Ok(alternate)
}

fn compare<'a>(body: &[u8], certificates: impl Iterator<Item = &'a [u8]>) {
    // Re-encode each original DER block. Normalize line endings for this comparison
    // only, after requiring exact byte equality of the original response and journal.
    let normalized = str::from_utf8(body)
        .unwrap()
        .replace("\r\n", "\n")
        .replace('\r', "\n");
    let mut rest = normalized.as_str();
    for (index, der) in certificates.enumerate() {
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
