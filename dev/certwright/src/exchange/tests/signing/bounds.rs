//! Success and problem limits are independent of request size (design §4.3).

use std::{sync::atomic::Ordering::SeqCst, time::Duration};

use crate::{Certainty, FailureKind, Stage, nonce::Partition};

use super::{Log, Mark, Reply, setup};

#[test]
fn the_smaller_signed_response_grant_controls_reads_delivery_and_cache_insertion() {
    for status in [200, 201] {
        for fixed in [false, true] {
            for (cap, allowance) in [(1, 2), (2, 1), (2, 2), (2, 3), (3, 2), (2048, 4096)] {
                let reply = Reply {
                    status,
                    extra: if fixed {
                        &[("Content-Length", b"2")]
                    } else {
                        &[]
                    },
                    ..Reply::success("AA", Some("AQ"))
                };
                let h = setup(
                    Log {
                        response_budget: Some((cap, allowance)),
                        ..Log::default()
                    },
                    vec![Reply::head(200, Some("AA")), reply],
                );
                let fits = cap.min(allowance) >= 2;
                let result = h.register(1, 2);
                if fits {
                    let result = result.unwrap();
                    let a = result.evidence.decisive_attempt().unwrap();
                    assert_eq!((a.stage, a.body_bytes), (Stage::Validated, Some(2)));
                } else {
                    let failure = result.unwrap_err();
                    assert_eq!(failure.kind, FailureKind::InvalidResponse);
                    assert_eq!(failure.effect, Certainty::Unknown);
                    let a = failure.evidence.decisive_attempt().unwrap();
                    assert!(a.headers_recorded && a.settled);
                    assert_eq!((a.stage, a.body_bytes), (Stage::Headers, None));
                }
                assert_eq!(h.log.count(Mark::Body), usize::from(!fixed || fits));
                assert_eq!(h.log.decoded.load(SeqCst), usize::from(fits));
                let partition = Partition::Pending(h.claim.fingerprint());
                let revision = h.directory.endpoint_revision();
                let mut next = h.client.nonces.begin(revision, partition).unwrap();
                assert_eq!(next.checkout(Duration::ZERO).unwrap(), fits);
            }
        }
    }
}
