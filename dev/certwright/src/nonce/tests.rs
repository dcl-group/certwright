//! Synthetic field and store examples for RFC 8555 §§6.5, 7.2 and design §§4.3, 5.2.

use std::time::Duration;

use crate::{
    AccountClaim, AccountId, DirectoryUrl, KeyFingerprint, Limits, ProviderId, RegistryId, Scope,
};

use super::{Nonce, NonceStatus, Partition, Pool, Session, no_store, parse};

mod cache;
mod lifecycle;
mod races;

fn at(seconds: u64) -> Duration {
    Duration::from_secs(seconds)
}

fn pool(caps: &Limits) -> Pool {
    let store = Pool::new(caps);
    store.publish(1).unwrap();
    store
}

fn pending() -> Partition {
    Partition::Pending(KeyFingerprint::from_v1([1; 32]))
}

fn account(id: u8) -> Partition {
    let scope = Scope::new(
        ProviderId::new([2; 16]).unwrap(),
        1,
        DirectoryUrl::new("https://ca.example/directory", &limits()).unwrap(),
    );
    Partition::Account(AccountClaim::new(
        RegistryId::new([3; 16]).unwrap(),
        &scope,
        AccountId::new([id; 16]).unwrap(),
        KeyFingerprint::from_v1([1; 32]),
    ))
}

fn start(store: &Pool, partition: Partition) -> Session<'_> {
    store.begin(1, partition).unwrap()
}

fn limits() -> Limits {
    Limits::new(Duration::from_secs(1), Duration::from_secs(2)).unwrap()
}

fn nonce(raw: &[u8]) -> Nonce {
    let (status, value) = parse([raw].into_iter(), &limits());
    assert_eq!(status, NonceStatus::Valid);
    value.unwrap()
}

#[test]
fn canonical_field_keeps_its_original_wiping_allocation() {
    // Successful validation cannot run out of storage after field projection (design §5.2).
    let caps = limits();
    let raw = [b'A'; 512];
    let (fields, _) =
        crate::transport::ResponseFields::project([("Replay-Nonce", &raw[..])], &caps).unwrap();
    let address = fields.values("replay-nonce").next().unwrap().as_ptr();
    let (status, nonce) = super::from_fields(fields.into_nonces(), &caps);
    assert_eq!(status, NonceStatus::Valid);
    assert!(nonce.unwrap().0.as_ptr() == address);
}

#[test]
fn one_field_only_and_only_http_whitespace() {
    let caps = limits().with_nonce_bytes(2).unwrap();
    let inspect = |fields: &[&[u8]]| parse(fields.iter().copied(), &caps);
    assert_eq!(inspect(&[]), (NonceStatus::Missing, None));
    for first in [b"AA".as_slice(), b"?", b""] {
        assert_eq!(inspect(&[first, b"AA"]), (NonceStatus::Multiple, None));
    }
    let (status, value) = inspect(&[b"\t AA \t"]);
    assert_eq!(status, NonceStatus::Valid);
    assert!(value.unwrap().0.as_slice() == b"AA");
    for invalid in [
        b"".as_slice(),
        b" \t",
        b"AA,AA",
        b"\nAA",
        b"AA\r",
        b"AA\x0b",
        b"AAA",
    ] {
        assert_eq!(inspect(&[invalid]), (NonceStatus::Invalid, None));
    }
}

#[test]
fn canonical_octets_and_bounds_are_independent_of_dns_tokens() {
    // RFC 4648 §§3.5, 5 and RFC 8555 §6.5.1. The last symbol can carry unused bits.
    let caps = limits();
    for invalid in [
        b"A".as_slice(),
        b"AAAAA",
        b"AB",
        b"AAB",
        b"AA=",
        b"AA==",
        b"A A",
        b"A\tA",
        b"+A",
        b"/A",
        b"\xffA",
    ] {
        assert_eq!(
            parse([invalid].into_iter(), &caps),
            (NonceStatus::Invalid, None)
        );
    }
    for raw in [b"AA".as_slice(), b"-_8", b"a_a-", &[b'A'; 512]] {
        assert!(nonce(raw).0.as_slice() == raw);
    }
    for size in [513, 514, 516] {
        let over = vec![b'A'; size];
        assert_eq!(
            parse([over.as_slice()].into_iter(), &caps),
            (NonceStatus::Invalid, None)
        );
    }
    let marker = nonce(b"Y2FuYXJ5");
    assert_eq!(format!("{marker:?}"), "Nonce { .. }");
    assert!(!format!("{marker:#?}").contains("Y2FuYXJ5"));
}

#[test]
fn only_a_bare_cache_directive_counts() {
    // RFC 9111 §§5.2, 5.2.2.5 and RFC 9110 §§5.6.1–4.
    let inspect = |fields: &[&[u8]]| no_store(fields.iter().copied());
    assert!(!inspect(&[]));
    assert!(inspect(&[b"private", b"\t ,, NO-sToRe ,\t", b"max-age=0"]));
    assert!(inspect(&[br#"private="a, \"b,c\",\\", no-store, other=v"#]));
    assert!(inspect(&[b"ext=\"\t\x80\xff\", no-store"]));
    assert!(inspect(&[b"no-store=x", b"no-store"]));
    for raw in [
        b"".as_slice(),
        b"x-no-store",
        b"no-stores",
        b"foo=no-store",
        b"no-store=true",
        b"no-store=\"\"",
        b"no-store = x",
        b"no-store;",
        b"\"no-store\"",
        br#"other="a, no-store, b""#,
        br#"other="\", no-store, \""#,
        b"ext=\"unclosed, no-store",
        b"no-store, ext=\"dangling\\",
        b"x=, no-store",
        b"no-store, ext=\"\r\"",
        b"ext=\"\\\x7f\", no-store",
        b"no-store invalid",
    ] {
        assert!(!inspect(&[raw]));
    }
    assert!(!inspect(&[b"ext=\"unclosed", b"no-store"]));
}
