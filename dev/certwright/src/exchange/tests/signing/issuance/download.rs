//! RFC 8555 §§7.4.2 and 9.1. Primary grants include nonce requests (design §8.3).

use std::time::{Duration, SystemTime};

use crate::{CollectionBudget, FailureKind, Formats, Limits, MediaType, Method, Purpose, RecordId};

use super::{Mark, Reply, drive, isolated, op, order, registered, script};

const VALID: &[u8] = br#"{
    "identifiers":[{"type":"dns","value":"First.example"}],"status":"valid",
    "authorizations":["https://ca.example/a"],"finalize":"https://ca.example/f",
    "expires":"2040-01-01T00:00:00Z","certificate":"https://ca.example/crt"}"#;

// Same illustrative envelope as the local RFC 5280 syntax tests. No signature or trust claim.
const PEM: &[u8] = concat!(
    "-----BEGIN CERTIFICATE-----\r\n",
    "MF4wUgICAIAwBAYCeAEwDDEKMAgGA1UEAwwBQTAeFw01MDAxMDEwMDAwMDBaFw00\n",
    "OTEyMzEyMzU5NTlaMAwxCjAIBgNVBAMMAUEwCjAEBgJ4AQMCAAEwBAYCeAEDAgD/\n",
    "-----END CERTIFICATE-----\r\n",
)
.as_bytes();

fn grant(attempts: u32, bytes: usize) -> CollectionBudget {
    let limits = Limits::new(Duration::from_secs(2), Duration::from_secs(3))
        .unwrap()
        .with_collection_bytes(bytes)
        .unwrap();
    CollectionBudget::new(
        RecordId::new([1; 16]).unwrap(),
        RecordId::new([2; 16]).unwrap(),
        SystemTime::UNIX_EPOCH
            .checked_add(Duration::from_secs(60))
            .unwrap(),
        attempts,
        &limits,
    )
    .unwrap()
}

fn located() -> Reply {
    Reply {
        bytes: VALID,
        ..Reply::success("Ag", None)
    }
}

#[test]
fn keep_the_exact_primary_with_two_child_debits_and_no_implicit_refetch() {
    let h = isolated(script(
        VALID,
        [
            located(),
            Reply::head(405, None),
            Reply {
                allowance: Some(PEM.len()),
                ..Reply::get(Some("Aw"))
            },
            Reply {
                bytes: PEM,
                allowance: Some(PEM.len()),
                extra: &[("Link", br#"</other>; rel="alternate""#)],
                ..Reply::success("Aw", Some("BA"))
            },
        ],
    ));
    registered(&h, |account, tag| {
        let initial = order(&h, account, tag);
        assert!(initial.certificate().is_none());
        let valid = drive(
            h.client
                .read_order(&op(&h, tag, 3), account, initial.reference()),
        )
        .unwrap()
        .value;
        let reference = valid.certificate().unwrap();
        let budget = grant(5, PEM.len());
        let result = drive(h.client.download(
            &op(&h, tag, 4),
            account,
            reference,
            &Formats::PemChain,
            &budget,
        ))
        .unwrap();
        let [primary, head, get] = &result.evidence.attempts[..] else {
            panic!("primary plus two nonce attempts")
        };
        assert_eq!(
            (primary.purpose, primary.body_grant),
            (Purpose::Download, Some(PEM.len()))
        );
        assert_eq!(
            (head.method, head.body_grant, head.body_bytes),
            (Method::Head, Some(0), Some(0))
        );
        assert_eq!(
            (get.method, get.body_grant, get.body_bytes),
            (Method::Get, Some(PEM.len()), Some(0))
        );
        assert_eq!(primary.body_bytes, Some(PEM.len()));
        let value = result.value;
        assert_eq!(value.pem(), PEM);
        assert_eq!(value.media_type(), MediaType::PemChain);
        assert_eq!(value.formats(), Formats::PemChain);
        assert_eq!(value.source(), reference.url());
        assert_eq!(value.budget(), &budget);
        assert_eq!(value.observed_by().attempt(), primary.id);
        assert_eq!(value.leaf_der().len(), 96);
        assert_eq!(value.certificates().count(), 1);
        assert_eq!(value.metadata().info().links().len(), 1);
        assert_eq!(primary.issuance.primary().unwrap().digest(), value.digest());
        let duplicate = drive(h.client.download(
            &op(&h, tag, 5),
            account,
            reference,
            &Formats::PemChain,
            &budget,
        ))
        .unwrap_err();
        assert_eq!(duplicate.kind, FailureKind::PolicyDenied);
        assert_eq!(h.log.count(Mark::Write), 4);
    });
}

#[test]
fn a_head_can_exhaust_shared_http_credit_before_any_path_is_touched() {
    let h = isolated(script(VALID, [located(), Reply::head(200, Some("Aw"))]));
    registered(&h, |account, tag| {
        let parent = order(&h, account, tag);
        let valid = drive(
            h.client
                .read_order(&op(&h, tag, 3), account, parent.reference()),
        )
        .unwrap()
        .value;
        for i in [4, 5, 6] {
            let allowance = if i == 6 {
                grant(2, 1024)
            } else {
                grant(1, 1024)
            };
            let error = drive(h.client.download(
                &op(&h, tag, i),
                account,
                valid.certificate().unwrap(),
                &Formats::PemChain,
                &allowance,
            ))
            .unwrap_err();
            assert_eq!(
                error.kind,
                if i == 6 {
                    FailureKind::PolicyDenied
                } else {
                    FailureKind::BudgetExhausted
                }
            );
            assert_eq!(
                error
                    .evidence
                    .attempts
                    .iter()
                    .filter(|a| a.dispatched())
                    .count(),
                usize::from(i == 4)
            );
        }
        assert_eq!(h.log.count(Mark::Write), 3);
    });
}

#[test]
fn partial_or_invalid_primary_consumption_cannot_replenish_a_grant() {
    for (status, lost, bytes) in [
        (200, true, PEM),
        (202, false, PEM),
        (200, false, b"wrong".as_slice()),
    ] {
        let h = isolated(script(
            VALID,
            [
                located(),
                Reply::head(200, Some("Aw")),
                Reply {
                    status,
                    lost,
                    bytes,
                    allowance: Some(bytes.len()),
                    ..Reply::success("Aw", None)
                },
            ],
        ));
        registered(&h, |account, tag| {
            let parent = order(&h, account, tag);
            let valid = drive(
                h.client
                    .read_order(&op(&h, tag, 3), account, parent.reference()),
            )
            .unwrap()
            .value;
            let budget = grant(5, bytes.len());
            let fetch = |step| {
                drive(h.client.download(
                    &op(&h, tag, step),
                    account,
                    valid.certificate().unwrap(),
                    &Formats::PemChain,
                    &budget,
                ))
            };
            let first = fetch(4).unwrap_err();
            let attempt = first.evidence.decisive_attempt().unwrap();
            assert!(attempt.settled && attempt.issuance.primary().is_none());
            assert_eq!(attempt.body_grant, Some(bytes.len()));
            assert_eq!(fetch(5).unwrap_err().kind, FailureKind::BudgetExhausted);
            assert_eq!(h.log.count(Mark::Write), 4);
        });
    }
}
