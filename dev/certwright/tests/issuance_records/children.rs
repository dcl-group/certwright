//! RFC 8555 §§7.1.3–7.1.4, 7.4.2, 7.5.1 and 8.4. Design §§3.1, 7.2–7.3 and 10.1.
//! A parent is a pinned observation. The caller supplies independent child associations.

use certwright::{
    AuthorizationRecord, AuthorizationRecordFields, CertificateRecord, ChallengeRecord, DnsName,
    Purpose, RecordVersion, ResumeError,
};
use serde_json::{json, to_vec};

use super::{AUTH, CERT, CHALLENGE, Context, Resource, id, observed, target, version};

#[test]
fn authorization_url_and_canonical_name_are_separate_membership_checks() {
    let cx = Context::new();
    let apex = DnsName::parse("leaf.example").unwrap();
    let wildcard = cx.authorization.name();
    let create = |url: &str, name: &DnsName, status: &str| {
        AuthorizationRecord::new(
            version(7),
            &cx.order,
            &target(url),
            AuthorizationRecordFields {
                name,
                status,
                expires: None,
            },
            observed(),
            &cx.routes,
            &cx.limits,
        )
    };
    let restore = |document: &[u8], name: &DnsName| {
        AuthorizationRecord::decode(
            document,
            version(7),
            &cx.order,
            &target(AUTH),
            name,
            &cx.routes,
            &cx.limits,
        )
    };
    assert!(create(AUTH, wildcard, "valid").is_err());
    assert!(create("https://ca.example/a/1", wildcard, "pending").is_err());
    assert!(
        create(
            AUTH,
            &DnsName::parse("unrequested.example").unwrap(),
            "pending"
        )
        .is_err()
    );

    let auth = Resource::Authorization;
    let bytes = auth.document();
    assert!(restore(bytes.as_bytes(), &apex).is_err());
    for (field, value) in [
        ("base", json!("Leaf.example")),
        ("base", json!("*.leaf.example")),
        ("base", json!("leaf.example.")),
        ("wildcard", json!(false)),
        ("wildcard", json!(1)),
        ("wildcard", json!("true")),
        // The second URL is also an order member. It cannot replace this trusted URL.
        ("url", json!("https://ca.example/a/2")),
    ] {
        assert!(restore(&auth.changed(field, value), wildcard).is_err());
    }
    let bytes = create(AUTH, &apex, "pending").unwrap().encode().unwrap();
    let restored = restore(bytes.as_bytes(), &apex).unwrap();
    assert!(!restored.wildcard());
    assert_eq!(restored.name(), &apex);
    assert!(restored.expires().is_none());
    assert!(restore(bytes.as_bytes(), wildcard).is_err());
    let alien = target("https://ca.example/a/3");
    let bytes = auth.changed("url", json!(alien.as_str()));
    assert_eq!(
        AuthorizationRecord::decode(
            &bytes,
            version(7),
            &cx.order,
            &alien,
            wildcard,
            &cx.routes,
            &cx.limits,
        )
        .unwrap_err(),
        ResumeError::BindingMismatch
    );
}

#[test]
fn challenge_needs_a_trusted_dns_url_and_two_distinct_route_grants() {
    let cx = Context::new();
    let remote = target("https://challenge.example/c?x=%2F");
    let kind = Resource::Challenge;
    let bytes = kind.changed("url", json!(remote.as_str()));
    let routes = |purpose| cx.routes.clone().with_origin(purpose, &remote).unwrap();
    for policy in [routes(Purpose::ReadChallenge), routes(Purpose::Acknowledge)] {
        assert_eq!(
            ChallengeRecord::new(
                version(8),
                &cx.authorization,
                &remote,
                "pending",
                observed(),
                &policy,
                &cx.limits,
            )
            .unwrap_err(),
            ResumeError::PolicyDenied
        );
        assert_eq!(
            ChallengeRecord::decode(
                &bytes,
                version(8),
                &cx.authorization,
                &remote,
                &policy,
                &cx.limits,
            )
            .unwrap_err(),
            ResumeError::PolicyDenied
        );
    }
    let both = routes(Purpose::ReadChallenge)
        .with_origin(Purpose::Acknowledge, &remote)
        .unwrap();
    let restored = ChallengeRecord::decode(
        &bytes,
        version(8),
        &cx.authorization,
        &remote,
        &both,
        &cx.limits,
    )
    .unwrap();
    assert_eq!(restored.url(), &remote);
    let alias = target("https://challenge.example/c?x=%2f");
    assert_eq!(
        ChallengeRecord::decode(
            &bytes,
            version(8),
            &cx.authorization,
            &alias,
            &both,
            &cx.limits,
        )
        .unwrap_err(),
        ResumeError::BindingMismatch
    );
    for value in ["dns-02", "DNS-01", "dns-01 ", "http-01", "tls-alpn-01"] {
        assert_eq!(
            cx.decode(kind, &kind.changed("type", json!(value)))
                .unwrap_err(),
            ResumeError::Unsupported
        );
    }
}

#[test]
fn valid_order_and_exact_classic_format_are_required_for_the_issuance() {
    let cx = Context::new();
    let kind = Resource::Certificate;
    let bytes = kind.document();
    for status in [
        "pending",
        "ready",
        "processing",
        "invalid",
        "VALID",
        "unknown",
    ] {
        let saved = Resource::Order.changed("status", json!(status));
        // A nonvalid order can retain an observed URL. It never grants download rights.
        let parent = cx.restore_order(&saved, &cx.trusted).unwrap();
        assert!(
            CertificateRecord::new(
                version(9),
                &parent,
                &target(CERT),
                id(10),
                observed(),
                &cx.routes,
                &cx.limits,
            )
            .is_err()
        );
        assert!(
            CertificateRecord::decode(
                bytes.as_bytes(),
                version(9),
                &parent,
                &target(CERT),
                id(10),
                &cx.routes,
                &cx.limits,
            )
            .is_err()
        );
    }
    let other = target("https://ca.example/c/A");
    assert!(
        CertificateRecord::new(
            version(9),
            &cx.order,
            &other,
            id(10),
            observed(),
            &cx.routes,
            &cx.limits,
        )
        .is_err()
    );
    assert!(
        CertificateRecord::decode(
            &kind.changed("url", json!(other.as_str())),
            version(9),
            &cx.order,
            &other,
            id(10),
            &cx.routes,
            &cx.limits,
        )
        .is_err()
    );
    assert!(
        CertificateRecord::decode(
            bytes.as_bytes(),
            version(9),
            &cx.order,
            &target(CERT),
            id(11),
            &cx.routes,
            &cx.limits,
        )
        .is_err()
    );
    let pem = "application/pem-certificate-chain";
    for formats in [
        json!([]),
        json!([pem, pem]),
        json!(pem),
        json!([pem, "another"]),
        json!(["Application/pem-certificate-chain"]),
        json!([format!("{pem};charset=utf-8")]),
        json!([null]),
        json!(["application/octet-stream"]),
    ] {
        assert!(cx.decode(kind, &kind.changed("formats", formats)).is_err());
    }
}

#[test]
fn no_descendant_can_reuse_an_ancestor_record_id_or_stale_parent_revision() {
    let cx = Context::new();
    for ancestor in [1, 3, 7] {
        let reused = RecordVersion::new(id(ancestor), 0);
        assert_eq!(
            ChallengeRecord::new(
                reused,
                &cx.authorization,
                &target(CHALLENGE),
                "valid",
                observed(),
                &cx.routes,
                &cx.limits,
            )
            .unwrap_err(),
            ResumeError::VersionMismatch
        );
        if ancestor != 7 {
            assert_eq!(
                CertificateRecord::new(
                    reused,
                    &cx.order,
                    &target(CERT),
                    id(10),
                    observed(),
                    &cx.routes,
                    &cx.limits,
                )
                .unwrap_err(),
                ResumeError::VersionMismatch
            );
            assert_eq!(
                AuthorizationRecord::new(
                    reused,
                    &cx.order,
                    &target(AUTH),
                    AuthorizationRecordFields {
                        name: cx.authorization.name(),
                        status: "pending",
                        expires: None,
                    },
                    observed(),
                    &cx.routes,
                    &cx.limits,
                )
                .unwrap_err(),
                ResumeError::VersionMismatch
            );
        }
    }

    let mut fields = Resource::Authorization.fields();
    fields.insert("revision".to_owned(), json!(0));
    let stale = AuthorizationRecord::decode(
        &to_vec(&fields).unwrap(),
        RecordVersion::new(id(7), 0),
        &cx.order,
        &target(AUTH),
        cx.authorization.name(),
        &cx.routes,
        &cx.limits,
    )
    .unwrap();
    assert_eq!(
        ChallengeRecord::decode(
            Resource::Challenge.document().as_bytes(),
            version(8),
            &stale,
            &target(CHALLENGE),
            &cx.routes,
            &cx.limits,
        )
        .unwrap_err(),
        ResumeError::VersionMismatch
    );
}
