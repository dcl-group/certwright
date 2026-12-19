//! Public consumer checks for design §§3.2, 4.3 and 12.4.
#![cfg(test)]

use std::{error::Error, time::Duration};

use certwright::{
    AccountId, AttemptId, CorrelationToken, Deferral, FailureKind, JournalId, Limits, LimitsError,
    OperationId, PinId, ProviderId, RecordId, RegistryId, Stage,
};

const MARKER: &[u8; 16] = b"opaque-marker-42";
const SECOND: Duration = Duration::from_secs(1);
const TICK: Duration = Duration::from_nanos(1);

fn limits() -> Limits {
    Limits::new(SECOND, Duration::from_secs(5)).unwrap()
}

fn check_error(error: &dyn Error) {
    let text = format!("{error} {error:?} {error:#?}");
    assert!(!text.contains("opaque-marker-42"));
    assert!(error.source().is_none());
}

#[test]
fn local_ids_are_checked_separate_and_redacted() {
    macro_rules! check {
        ($id:ident) => {{
            check_error(&$id::new([0; 16]).unwrap_err());
            let id = $id::new(*MARKER).unwrap();
            assert_eq!(id.as_bytes(), MARKER);
            assert_ne!(id, $id::new([u8::MAX; 16]).unwrap());
            assert_eq!(format!("{id:?}"), concat!(stringify!($id), " { .. }"));
            assert_eq!(format!("{id:#?}"), format!("{id:?}"));
        }};
    }

    check!(ProviderId);
    check!(OperationId);
    check!(AttemptId);
    check!(JournalId);
    check!(RegistryId);
    check!(AccountId);
    check!(PinId);
    check!(RecordId);

    let attempt = AttemptId::new([1; 16]).unwrap();
    let left = JournalId::new([2; 16]).unwrap();
    let right = JournalId::new([3; 16]).unwrap();
    assert_ne!((left, attempt), (right, attempt));
}

#[test]
fn correlation_has_exact_ascii_syntax_and_no_routine_output() {
    const ALLOWED: &str = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._:-";
    for byte in 0..=127 {
        let character = char::from(byte);
        assert_eq!(
            CorrelationToken::new(&character.to_string()).is_ok(),
            ALLOWED.contains(character)
        );
    }
    for length in [1, 63, 64] {
        let input = "a".repeat(length);
        assert_eq!(CorrelationToken::new(&input).unwrap().as_str(), input);
    }
    for input in ["", "café", "opaque-marker-42\r\n", &"a".repeat(65)] {
        check_error(&CorrelationToken::new(input).unwrap_err());
    }
    let token = CorrelationToken::new("opaque-marker-42").unwrap();
    assert_eq!(token.as_str().as_bytes(), MARKER);
    assert_eq!(format!("{token:#?}"), "CorrelationToken { .. }");
    assert!(!format!("{:?}", Some(token)).contains("opaque-marker-42"));
}

#[test]
fn deferral_bounds_and_nested_redaction() {
    let max = Duration::from_secs(u64::from(u32::MAX));
    for delay in [TICK, Duration::from_secs(987_654), max] {
        let deferral = Deferral::new(delay).unwrap();
        assert_eq!(deferral.delay(), delay);
        let kind = FailureKind::Deferred(deferral);
        check_error(&kind);
        assert_eq!(kind.to_string(), "ACME operation deferred");
        assert_eq!(format!("{kind:?}"), "Deferred(Deferral { .. })");
    }
    for delay in [
        Duration::ZERO,
        max.checked_add(TICK).unwrap(),
        Duration::MAX,
    ] {
        check_error(&Deferral::new(delay).unwrap_err());
    }
}

#[test]
fn timeout_and_concurrency_policy_are_explicit() {
    let max = Duration::from_secs(u64::from(u32::MAX));
    for (connect, exchange) in [(TICK, TICK), (SECOND, max), (max, max)] {
        let configured = Limits::new(connect, exchange).unwrap();
        assert_eq!(configured.connect_timeout(), connect);
        assert_eq!(configured.exchange_timeout(), exchange);
    }
    for (connect, exchange) in [
        (Duration::ZERO, SECOND),
        (SECOND, Duration::ZERO),
        (SECOND, TICK),
        (SECOND, max.checked_add(TICK).unwrap()),
        (Duration::MAX, Duration::MAX),
    ] {
        assert_eq!(Limits::new(connect, exchange), Err(LimitsError::Timeout));
    }
    assert_eq!(limits().concurrency(), 4);
    for slots in [1, 4, 63, 64] {
        assert_eq!(
            limits().with_concurrency(slots).unwrap().concurrency(),
            slots
        );
    }
    for slots in [0, 65, usize::MAX] {
        assert_eq!(
            limits().with_concurrency(slots),
            Err(LimitsError::Concurrency)
        );
    }
}

#[test]
fn every_active_ceiling_can_only_decrease() {
    // Independent cap values from design §4.3.
    macro_rules! ceiling {
        ($read:ident, $set:ident, $maximum:literal) => {{
            let maximum: usize = $maximum;
            let below = maximum.checked_sub(1).unwrap();
            let above = maximum.checked_add(1).unwrap();
            assert_eq!(limits().$read(), maximum);
            assert_eq!(limits().$set(maximum).unwrap(), limits());
            assert_eq!(limits().$set(1).unwrap().$read(), 1);
            let lowered = limits().$set(below).unwrap();
            assert_eq!(lowered.$read(), below);
            assert_eq!(lowered.$set(maximum), Err(LimitsError::Ceiling));
            for value in [0, above, usize::MAX] {
                assert_eq!(limits().$set(value), Err(LimitsError::Ceiling));
            }
        }};
    }

    ceiling!(directory_url_bytes, with_directory_url_bytes, 512);
    ceiling!(directory_body_bytes, with_directory_body_bytes, 65_536);
    ceiling!(url_bytes, with_url_bytes, 8_192);
    ceiling!(request_body_bytes, with_request_body_bytes, 1_048_576);
    ceiling!(body_bytes, with_body_bytes, 1_048_576);
    ceiling!(csr_bytes, with_csr_bytes, 524_288);
    ceiling!(identifiers, with_identifiers, 128);
    ceiling!(order_resume_bytes, with_order_resume_bytes, 1_179_648);
    ceiling!(authorizations, with_authorizations, 128);
    ceiling!(challenges, with_challenges, 32);
    ceiling!(token_bytes, with_token_bytes, 256);
    ceiling!(orders_per_page, with_orders_per_page, 256);
    ceiling!(listing_pages, with_listing_pages, 32);
    ceiling!(listing_candidates, with_listing_candidates, 1_024);
    ceiling!(certificates, with_certificates, 16);
    ceiling!(collection_bytes, with_collection_bytes, 8_388_608);
    ceiling!(collection_paths, with_collection_paths, 16);
    ceiling!(eab_id_bytes, with_eab_id_bytes, 1_024);
    ceiling!(nonce_bytes, with_nonce_bytes, 512);
    ceiling!(partition_nonces, with_partition_nonces, 8);
    ceiling!(cached_nonces, with_cached_nonces, 64);
    ceiling!(nonce_error_bytes, with_nonce_error_bytes, 65_536);
    ceiling!(header_bytes, with_header_bytes, 65_536);
    ceiling!(links, with_links, 32);
    ceiling!(addresses, with_addresses, 32);
    ceiling!(connect_attempts, with_connect_attempts, 4);
    ceiling!(informational_responses, with_informational_responses, 4);
    ceiling!(header_fields, with_header_fields, 256);
    ceiling!(pre_ack_read_bytes, with_pre_ack_read_bytes, 8_192);
    ceiling!(resume_bytes, with_resume_bytes, 1_048_576);
    ceiling!(contacts, with_contacts, 16);
    ceiling!(contact_bytes, with_contact_bytes, 2_048);
    ceiling!(profiles, with_profiles, 128);
    ceiling!(profile_name_bytes, with_profile_name_bytes, 256);
    ceiling!(
        profile_descriptor_bytes,
        with_profile_descriptor_bytes,
        4_096
    );
    ceiling!(caa_identities, with_caa_identities, 128);
    ceiling!(problem_type_bytes, with_problem_type_bytes, 2_048);
    ceiling!(problem_title_bytes, with_problem_title_bytes, 1_024);
    ceiling!(problem_detail_bytes, with_problem_detail_bytes, 4_096);
    ceiling!(problem_instance_bytes, with_problem_instance_bytes, 8_192);
    ceiling!(subproblems, with_subproblems, 64);
    ceiling!(json_depth, with_json_depth, 32);
    ceiling!(json_values, with_json_values, 32_768);
    ceiling!(json_members, with_json_members, 1_024);
    ceiling!(json_key_bytes, with_json_key_bytes, 1_024);
    ceiling!(json_total_key_bytes, with_json_total_key_bytes, 131_072);
}

#[test]
fn cumulative_plaintext_and_tls_credit_respect_the_grant() {
    // Design §4.3 gives separate pre-acknowledgment, directory and generic budgets.
    for (grant, plaintext, tls) in [
        (None, 65_536, 393_216),
        (Some(1), 131_073, 524_290),
        (Some(32_768), 163_840, 589_824),
        (Some(65_536), 196_608, 655_360),
        (Some(1_048_576), 1_179_648, 2_621_440),
    ] {
        assert_eq!(limits().plaintext_bytes(grant), Ok(plaintext));
        assert_eq!(limits().tls_bytes(grant), Ok(tls));
    }
    for grant in [0, 1_048_577, usize::MAX] {
        assert_eq!(
            limits().plaintext_bytes(Some(grant)),
            Err(LimitsError::BodyGrant)
        );
        assert_eq!(limits().tls_bytes(Some(grant)), Err(LimitsError::BodyGrant));
    }
    let small = limits()
        .with_header_bytes(7)
        .unwrap()
        .with_body_bytes(5)
        .unwrap()
        .with_directory_body_bytes(3)
        .unwrap();
    assert_eq!(small.tls_bytes(None), Ok(262_158));
    assert_eq!(small.plaintext_bytes(Some(3)), Ok(65_546));
    assert_eq!(small.tls_bytes(Some(5)), Ok(393_240));
    assert_eq!(small.tls_bytes(Some(6)), Err(LimitsError::BodyGrant));
}

#[test]
fn nonce_age_is_a_positive_nonrenewable_ceiling() {
    // The local five-minute residence limit is independent of any CA expiration.
    let five = Duration::from_secs(300);
    assert_eq!(limits().nonce_lifetime(), five);
    let same = limits().with_nonce_lifetime(five).unwrap();
    let reduced = same.with_nonce_lifetime(TICK).unwrap();
    assert_eq!(reduced.nonce_lifetime(), TICK);
    assert_eq!(
        reduced.with_nonce_lifetime(SECOND),
        Err(LimitsError::Ceiling)
    );
    for invalid in [
        Duration::ZERO,
        five.checked_add(TICK).unwrap(),
        Duration::MAX,
    ] {
        assert_eq!(
            limits().with_nonce_lifetime(invalid),
            Err(LimitsError::Ceiling)
        );
    }
}

#[test]
fn signed_work_is_distinct_from_dispatch_and_from_store_failure() {
    // Design §3.2. A checked signature only establishes that signing succeeded.
    assert_ne!(Stage::Signed, Stage::Dispatched);
    let errors = [
        FailureKind::KeyConflict,
        FailureKind::Registry,
        FailureKind::Signer,
        FailureKind::Crypto,
    ];
    for kind in errors {
        check_error(&kind);
        assert!(kind.to_string().len() <= 64);
        assert_eq!(
            errors
                .iter()
                .filter(|other| other.to_string() == kind.to_string())
                .count(),
            1
        );
    }
}
