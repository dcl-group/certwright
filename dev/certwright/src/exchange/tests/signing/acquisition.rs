//! Unsigned newNonce errors must respect both the body grant and the eligibility rules.
//! RFC 8555 sections 6.5 and 7.2, design sections 4.3 and 5.2.

use crate::{Certainty, FailureKind, Method, NonceStatus, Receipt};

use super::{Access, Log, Mark, Reply, drive, setup};

// A valid problem remains valid with trailing JSON whitespace (RFC 8259 §2).
const LIMIT: usize = 65_536;
const BODY: &[u8] = br#"{"type":"urn:ietf:params:acme:error:badNonce","status":400}"#;
static PADDED: [u8; LIMIT + 1] = {
    let mut pad = [b' '; LIMIT + 1];
    let mut at = 0;
    while at < BODY.len() {
        pad[at] = BODY[at];
        at += 1;
    }
    pad
};

#[test]
fn exact_and_excess_get_errors_never_supply_a_replacement_or_refill_the_pool() {
    type Fields = &'static [(&'static str, &'static [u8])];
    let declared: Fields = &[("content-length", b"65536")];
    let excess: Fields = &[("content-length", b"65537")];
    for (fields, len, reads, expected) in [
        (declared, LIMIT, 1, FailureKind::Acme),
        (excess, LIMIT + 1, 0, FailureKind::InvalidResponse),
        (&[], LIMIT, 1, FailureKind::Acme),
        (&[], LIMIT + 1, 1, FailureKind::InvalidResponse),
    ] {
        let h = setup(
            Log::default(),
            vec![
                Reply::head(405, None),
                Reply {
                    status: 400,
                    extra: fields,
                    bytes: &PADDED[..len],
                    ..Reply::get(Some("AA"))
                },
                Reply::head(200, Some("AQ")),
                Reply::success("AQ", None),
            ],
        );
        let failure = h.register(1, 5).unwrap_err();
        assert_eq!(
            (failure.kind, failure.effect),
            (expected, Certainty::Unsent)
        );
        let decisive = failure.evidence.decisive_attempt().unwrap();
        assert_eq!(decisive.method, Method::Get);
        assert!(decisive.settled && decisive.headers_recorded && decisive.rejection.is_none());
        let Some(Receipt::Headers(head)) = &decisive.metadata else {
            panic!("expected an accepted response head");
        };
        assert_eq!(head.nonce_status(), NonceStatus::Valid);
        assert_eq!(failure.problem.is_some(), expected == FailureKind::Acme);
        assert_eq!(h.log.count(Mark::Body), reads);
        assert_eq!(h.log.count(Mark::Debit), 2);
        assert_eq!(h.log.count(Mark::Sign), 0);
        assert_eq!(h.log.count(Mark::Reject), 0);
        assert_eq!(h.log.count(Mark::Release), 1);
        let lookup = Access::Lookup {
            payload: br#"{"onlyReturnExisting":true}"#,
        };
        let success = drive(h.submit(2, 2, lookup)).unwrap();
        assert_eq!(success.evidence.attempts.len(), 2);
        assert_eq!(h.log.count(Mark::Debit), 4);
        assert_eq!(h.log.count(Mark::Sign), 1);
    }
}

// Design sections 6.3 and 4.1. A registration authorizes its unsigned child independently.
// Neither may transfer its request after the accepted registration metadata changes.
#[test]
fn the_observation_guard_reaches_a_registration_and_its_own_nonce_child() {
    use super::{StopAt, registration};
    use crate::{Purpose, ReleaseKind};
    use std::pin::pin;

    for purpose in [Purpose::NewNonce, Purpose::NewAccount] {
        for cut in [StopAt::BeforeRecord, StopAt::AfterRecord] {
            let post = purpose == Purpose::NewAccount;
            let h = setup(
                Log {
                    pause_dispatch: Some((purpose, cut)),
                    ..Log::default()
                },
                if post {
                    vec![Reply::head(200, Some("AA"))]
                } else {
                    Vec::new()
                },
            );
            let mut work = pin!(h.submit(
                1,
                3,
                Access::Register {
                    external: None,
                    encode: &registration,
                }
            ));
            assert!(super::super::poll(work.as_mut()).is_pending());
            let replacement = h
                .client
                .install_fixture(
                    br#"{
                "newNonce":"https://ca.example/nonce","newAccount":"https://ca.example/account",
                "newOrder":"https://ca.example/order","meta":{"externalAccountRequired":true}
            }"#,
                )
                .unwrap();
            assert_eq!(
                h.directory.endpoint_revision(),
                replacement.endpoint_revision()
            );
            h.log.control.release();
            let failure = drive(work).unwrap_err();
            assert_eq!(
                (failure.kind, failure.effect),
                (FailureKind::BindingMismatch, Certainty::Unsent)
            );
            let debited = cut == StopAt::AfterRecord;
            let count = usize::from(post) + usize::from(debited);
            assert_eq!(h.log.count(Mark::Debit), count);
            assert_eq!(h.log.count(Mark::Settle), count);
            assert_eq!(h.log.count(Mark::Head), usize::from(post));
            assert_eq!(h.log.count(Mark::Sign), usize::from(post));
            assert_eq!(h.log.count(Mark::Write), 0);
            let [parent, child] = failure.evidence.attempts.as_slice() else {
                panic!("expected parent and nonce child")
            };
            assert!(child.pin.is_none());
            assert_eq!(child.parent, Some(parent.id));
            let kind = if post && debited {
                ReleaseKind::Settled
            } else {
                ReleaseKind::Fenced
            };
            assert_eq!(parent.pin.as_ref().unwrap().released, Some(kind));
        }
    }
}
