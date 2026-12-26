//! Effective rules for every incoming edge (RFC 8555 §7.4.2 and MTC draft 09 §9.1).

#[path = "mixed_index.rs"]
mod mixed_index;

use certwright::{Digest, KeyFingerprint, MtcIdentity, MtcProof, MtcVerification};

use super::{
    EXTENDED, FLEXIBLE, FailureKind, Formats, LATER, MtcPath, NOW, OPTIONAL, ORDINARY, Relaxed,
    Reply, SIDE, at, body, get, grant, masked, mtc, pending, primary, queue,
};

// MTC draft 09 §§5.1–5.2, 7.2 and 8.2.1. Synthetic external decisions for comparison only.
fn identity(authority: u8, log: u16, index: u64, hash: u8, tbs: u8, key: u8) -> MtcIdentity {
    MtcIdentity::new(
        &[0x81, 0xfd, 0x59, authority],
        log,
        index,
        Digest::new([hash; 32]),
        Digest::new([tbs; 32]),
        KeyFingerprint::from_v1([key; 32]),
    )
    .unwrap()
}

#[test]
fn agreement_requires_the_same_authenticated_issuer_log_entry_contents_key_and_fetch() {
    mtc(Formats::MtcFlexible, 8, |p, account, capability| {
        let original = body();
        let budget = grant(p, 2, 8192, 2);
        let main = primary(p, account, &capability, &budget, &original, OPTIONAL);
        let path = &main.paths()[0];
        let second_body = body();
        queue(
            p,
            LATER,
            "BQ",
            FLEXIBLE,
            &Reply::json(200, &second_body).media(ORDINARY),
        );
        let MtcPath::Complete(second) = get(p, account, path, None).unwrap().value else {
            panic!("expected an additional path")
        };
        let expected = identity(100, 8, 2, 9, 10, 11);
        let root = MtcVerification::new(
            main.observed_by(),
            main.digest(),
            MtcProof::Standalone,
            expected.clone(),
        );
        let report = |evidence| {
            MtcVerification::new(
                second.observed_by(),
                second.digest(),
                MtcProof::LandmarkRelative,
                evidence,
            )
        };
        let other = report(expected.clone());
        masked(&root);
        masked(other.identity());
        assert_eq!(main.compare_mtc(&root, &second, &other), Ok(()));
        // A second standalone path is allowed. Only its verifier can classify it.
        let standalone = MtcVerification::new(
            second.observed_by(),
            second.digest(),
            MtcProof::Standalone,
            expected.clone(),
        );
        assert!(main.compare_mtc(&root, &second, &standalone).is_ok());
        let wrong_primary = MtcVerification::new(
            main.observed_by(),
            main.digest(),
            MtcProof::LandmarkRelative,
            expected.clone(),
        );
        assert!(main.compare_mtc(&wrong_primary, &second, &other).is_err());
        for changed in [
            report(identity(101, 8, 2, 9, 10, 11)),
            report(identity(100, 7, 2, 9, 10, 11)),
            report(identity(100, 8, 1, 9, 10, 11)),
            report(identity(100, 8, 2, 8, 10, 11)),
            report(identity(100, 8, 2, 9, 11, 11)),
            report(identity(100, 8, 2, 9, 10, 12)),
            MtcVerification::new(
                root.observed_by(),
                second.digest(),
                other.proof(),
                expected.clone(),
            ),
            MtcVerification::new(second.observed_by(), root.digest(), other.proof(), expected),
        ] {
            assert_eq!(
                main.compare_mtc(&root, &second, &changed),
                Err(FailureKind::BindingMismatch)
            );
        }
        assert!(main.pem() == original.as_bytes());
    });
}

#[test]
fn an_ordinary_edge_from_an_optional_source_uses_that_sources_leaf() {
    mtc(Formats::MtcFlexible, 9, |p, account, capability| {
        let original = body();
        let second = body();
        let budget = grant(p, 3, 8192, 3);
        let main = primary(p, account, &capability, &budget, &original, OPTIONAL);
        queue(
            p,
            LATER,
            "BQ",
            FLEXIBLE,
            &Reply::json(200, &second)
                .media(ORDINARY)
                .field("Link", "</side>; rel=alternate")
                .nonce("Bg"),
        );
        let MtcPath::Complete(branch) = get(p, account, &main.paths()[0], None).unwrap().value
        else {
            panic!("expected a second path")
        };
        assert!(main.leaf_der() != branch.leaf_der());
        queue(
            p,
            SIDE,
            "Bg",
            FLEXIBLE,
            &Reply::json(200, &second).media(ORDINARY),
        );
        let MtcPath::Complete(third) = get(p, account, &branch.paths()[0], None).unwrap().value
        else {
            panic!("ordinary leaf match")
        };
        assert!(branch.leaf_der() == third.leaf_der());
        assert_eq!(third.primary_attempt(), main.observed_by());
        assert_eq!(third.advertised_by(), branch.observed_by());
    });
}

#[test]
fn contradictory_ordinary_sources_cannot_authorize_even_the_first_fetch() {
    mtc(Formats::MtcFlexible, 8, |p, account, capability| {
        let original = body();
        let budget = grant(p, 3, 8192, 3);
        let links = format!("{OPTIONAL}, <{SIDE}>; rel=alternate");
        let main = primary(p, account, &capability, &budget, &original, &links);
        let [later, first] = main.paths() else {
            panic!("two paths")
        };
        queue(
            p,
            LATER,
            "BQ",
            FLEXIBLE,
            &Reply::json(200, &body())
                .media(ORDINARY)
                .field("Link", "</side>; rel=\"alternate acme-optional-alternate\"")
                .nonce("Bg"),
        );
        let MtcPath::Complete(branch) = get(p, account, later, None).unwrap().value else {
            panic!("second source")
        };
        assert!(main.leaf_der() != branch.leaf_der());
        for path in [first, &branch.paths()[0]] {
            assert_eq!(path.incoming_sources().unwrap().len(), 2);
            assert!(path.fetched_by().unwrap().is_none());
            let failure = get(p, account, path, None).unwrap_err();
            assert_eq!(failure.kind, FailureKind::BindingMismatch);
            assert!(failure.evidence.attempts.is_empty());
        }
        assert!(main.pem() == original.as_bytes());
    });
}

#[test]
fn merged_relations_never_allow_a_202_or_a_different_leaf() {
    for status in [200, 202] {
        mtc(Formats::MtcFlexible, 8, |p, account, capability| {
            let original = body();
            let links = format!("{OPTIONAL}, <{LATER}>; rel=alternate");
            let budget = grant(p, 2, 8192, 2);
            let main = primary(p, account, &capability, &budget, &original, &links);
            let [path] = main.paths() else {
                panic!("one target")
            };
            assert!(!path.optional_only().unwrap());
            queue(
                p,
                LATER,
                "BQ",
                FLEXIBLE,
                &Reply::json(status, &body()).media(ORDINARY),
            );
            let failed = get(p, account, path, None).unwrap_err();
            let expected = if status == 200 {
                FailureKind::BindingMismatch
            } else {
                FailureKind::InvalidResponse
            };
            assert_eq!(failed.kind, expected);
            assert!(path.pending().unwrap().is_none());
            assert!(path.fetched_by().unwrap().is_none());
            assert!(main.pem() == original.as_bytes());
        });
    }
}

#[test]
fn a_new_ordinary_constraint_cannot_reuse_an_incompatible_completed_leaf() {
    mtc(Formats::MtcFlexible, 11, |p, account, capability| {
        let original = body();
        let budget = grant(p, 3, 8192, 5);
        let main = primary(
            p,
            account,
            &capability,
            &budget,
            &original,
            &format!("{OPTIONAL}, <{SIDE}>; rel=alternate"),
        );
        let path = &main.paths()[0];
        queue(
            p,
            LATER,
            "BQ",
            FLEXIBLE,
            &Reply::json(200, &body()).media(ORDINARY).nonce("Bg"),
        );
        let MtcPath::Complete(other) = get(p, account, path, None).unwrap().value else {
            panic!("second")
        };
        queue(
            p,
            SIDE,
            "Bg",
            FLEXIBLE,
            &Reply::json(200, &original)
                .media(ORDINARY)
                .field("Link", "</later?q=%2f>; rel=alternate"),
        );
        assert_eq!(
            get(p, account, &main.paths()[1], None).unwrap_err().kind,
            FailureKind::BindingMismatch
        );
        assert_eq!(path.fetched_by().unwrap(), Some(other.observed_by()));
        assert_eq!(path.incoming_sources().unwrap(), [main.observed_by()]);
        // The rejected publication charged the request but produced no completed path.
        // With spare credit, an explicitly admitted corrected response can still succeed.
        p.nonce("Bw");
        queue(
            p,
            SIDE,
            "Bw",
            FLEXIBLE,
            &Reply::json(200, &original).media(ORDINARY),
        );
        let corrected = get(p, account, &main.paths()[1], None).unwrap();
        assert!(matches!(corrected.value, MtcPath::Complete(_)));
        assert!(main.pem() == original.as_bytes());
    });
}

#[test]
fn damaged_or_parameterized_properties_never_fall_back_to_ordinary_pem() {
    for media in [
        EXTENDED,
        "application/pem-certificate-chain-with-properties; charset=utf-8",
    ] {
        mtc(Formats::MtcFlexible, 8, |p, account, capability| {
            let original = body();
            let budget = grant(p, 2, 8192, 2);
            let main = primary(p, account, &capability, &budget, &original, OPTIONAL);
            let path = &main.paths()[0];
            let encoded = if media == EXTENDED {
                format!(
                    "-----BEGIN CERTIFICATE PROPERTIES-----\nAAE=\n-----END CERTIFICATE PROPERTIES-----\n{original}"
                )
            } else {
                format!("{}{original}", super::EMPTY)
            };
            queue(
                p,
                LATER,
                "BQ",
                FLEXIBLE,
                &Reply::json(200, &encoded).media(media),
            );
            assert_eq!(
                get(p, account, path, None).unwrap_err().kind,
                FailureKind::InvalidResponse
            );
            assert!(path.fetched_by().unwrap().is_none());
            assert!(main.pem() == original.as_bytes());
        });
    }
}

#[test]
fn absolute_advice_can_outlive_the_collection_and_never_renews_a_grant() {
    mtc(Formats::MtcFlexible, 8, |p, account, capability| {
        let original = body();
        let budget = grant(p, 2, 8192, 2);
        let main = primary(p, account, &capability, &budget, &original, OPTIONAL);
        let path = &main.paths()[0];
        queue(
            p,
            LATER,
            "BQ",
            FLEXIBLE,
            &Reply::json(202, "").field("Retry-After", "Tue, 01 Jan 2030 02:00:00 GMT"),
        );
        let response = pending(p, account, path, None);
        let timer = response.schedule();
        assert_eq!(timer.next_poll(), Some(at(7200)));
        assert_eq!(timer.approve(at(7200)).unwrap_err(), FailureKind::Deadline);
        p.utc.store(NOW + 3600, Relaxed);
        assert_eq!(
            get(p, account, path, None).unwrap_err().kind,
            FailureKind::Deadline
        );
        assert!(main.pem() == original.as_bytes());
    });
}
