//! ACME Profiles draft 03 §4, MTC draft 09 §9.2 and design §§10.1 and 11.1.
//! Only the authenticated parent can supply the expected dialect and selection.

use certwright::{
    AccountRecord, AuthorizationRecord, AuthorizationRecordFields, CertificateRecord,
    ChallengeRecord, Formats, KeyAlgorithm, MtcCapability, OrderIntent, OrderRecord,
    OrderReference, ProvisionalOrderRecord, RecordDialect, Target,
};

use serde_json::{Value, from_slice, json, to_vec};

use super::{Context, at, version};

fn changed(bytes: &[u8], key: &str, value: &Value) -> Vec<u8> {
    let mut doc: Value = from_slice(bytes).unwrap();
    if value.is_null() {
        doc.as_object_mut().unwrap().remove(key).unwrap();
    } else {
        doc[key] = value.clone();
    }
    to_vec(&doc).unwrap()
}

fn switched(bytes: &[u8]) -> Vec<u8> {
    changed(bytes, "dialect", &json!("classic"))
}

#[test]
fn a_shared_account_uses_separately_selected_records_and_incompatible_decoders() {
    let cx = Context::new(Formats::MtcFlexible);
    let account = &cx.account;
    let classic = AccountRecord::new(
        version(18),
        account.reference(),
        at(0),
        "valid",
        None,
        &cx.routing,
        &cx.limits,
    )
    .unwrap();
    let mtc_bytes = account.encode().unwrap();
    let classic_bytes = classic.encode().unwrap();
    assert!(
        AccountRecord::decode(
            mtc_bytes.as_bytes(),
            account.version(),
            account.reference(),
            &cx.routing,
            &cx.limits
        )
        .is_err()
    );
    assert!(
        AccountRecord::decode_mtc(
            classic_bytes.as_bytes(),
            classic.version(),
            account.reference(),
            &cx.routing,
            &cx.limits
        )
        .is_err()
    );
    assert!(
        OrderRecord::new(
            version(19),
            &classic,
            cx.order.reference(),
            at(1),
            &cx.routing,
            &cx.limits
        )
        .is_err()
    );
    assert_eq!(classic.dialect(), RecordDialect::Classic);
    let restored = AccountRecord::decode_mtc(
        mtc_bytes.as_bytes(),
        account.version(),
        account.reference(),
        &cx.routing,
        &cx.limits,
    )
    .unwrap();
    assert_eq!(restored.dialect(), RecordDialect::Mtc09Tai08);
    assert!(restored.encode().unwrap().as_bytes() == mtc_bytes.as_bytes());
}

#[test]
fn provisional_and_complete_records_require_the_original_profile_algorithm_and_policy() {
    let cx = Context::new(Formats::MtcFlexible);
    let reference = cx.order.reference();
    let (routes, limits) = (&cx.routing, &cx.limits);
    let provisional =
        OrderReference::from_trusted(reference.intent().clone(), reference.url(), routes, limits)
            .unwrap();
    let located = ProvisionalOrderRecord::new(
        version(21),
        &cx.account,
        &provisional,
        at(1),
        routes,
        limits,
    )
    .unwrap();
    let decode_location = |bytes: &[u8], trusted: &OrderReference| {
        ProvisionalOrderRecord::decode(
            bytes,
            located.version(),
            &cx.account,
            trusted,
            routes,
            limits,
        )
    };
    let decode_order = |bytes: &[u8], trusted: &OrderReference| {
        OrderRecord::decode(
            bytes,
            cx.order.version(),
            &cx.account,
            trusted,
            routes,
            limits,
        )
    };
    let location = located.encode().unwrap();
    let order = cx.order.encode().unwrap();
    assert!(decode_location(location.as_bytes(), &provisional).is_ok());
    assert!(decode_order(order.as_bytes(), &provisional).is_ok());
    for (field, value) in [
        ("dialect", json!("mtc-08+tai-08")),
        ("dialect", json!("classic")),
        ("mtc_algorithm", json!("ML-DSA-65")),
        ("mtc_algorithm", Value::Null),
        ("requested_profile", json!("other")),
        ("mtc_formats", json!(["application/pem-certificate-chain"])),
        ("mtc_formats", Value::Null),
        (
            "mtc_formats",
            json!([
                "application/pem-certificate-chain",
                "application/pem-certificate-chain-with-properties"
            ]),
        ),
    ] {
        assert!(
            decode_location(&changed(location.as_bytes(), field, &value), &provisional).is_err()
        );
        assert!(decode_order(&changed(order.as_bytes(), field, &value), &provisional).is_err());
    }
    let intent = reference.intent();
    let classic = OrderIntent::from_trusted(
        intent.account(),
        intent.operation(),
        intent.creation(),
        intent.names().clone(),
        intent.requested_profile(),
        limits,
    )
    .unwrap();
    let wrong = MtcCapability::new(
        routes.scope(),
        "test",
        KeyAlgorithm::MlDsa44,
        Formats::MtcStrict,
        limits,
    )
    .unwrap();
    for selection in [classic.clone(), classic.with_mtc(&wrong).unwrap()] {
        let trusted =
            OrderReference::from_trusted(selection, reference.url(), routes, limits).unwrap();
        assert!(decode_location(location.as_bytes(), &trusted).is_err());
        assert!(decode_order(order.as_bytes(), &trusted).is_err());
    }
}

#[test]
fn child_envelopes_keep_the_parent_dialect_and_the_exact_media_order() {
    let cx = Context::new(Formats::MtcFlexible);
    let (routes, limits) = (&cx.routing, &cx.limits);
    let reference = cx.order.reference();
    let url = &reference.details().unwrap().authorizations()[0];
    let name = reference.intent().names().iter().next().unwrap();
    let fields = AuthorizationRecordFields {
        name,
        status: "valid",
        expires: Some(at(100)),
    };
    let auth = AuthorizationRecord::new(version(12), &cx.order, url, fields, at(3), routes, limits)
        .unwrap();
    let bytes = auth.encode().unwrap();
    let restore_auth = |raw: &[u8]| {
        AuthorizationRecord::decode(raw, auth.version(), &cx.order, url, name, routes, limits)
    };
    let parent = restore_auth(bytes.as_bytes()).unwrap();
    assert!(restore_auth(&switched(bytes.as_bytes())).is_err());
    let challenge = Target::parse("https://ca.example/dns", limits).unwrap();
    let dns = ChallengeRecord::new(
        version(13),
        &parent,
        &challenge,
        "valid",
        at(4),
        routes,
        limits,
    )
    .unwrap();
    let raw = dns.encode().unwrap();
    let restore_dns = |raw: &[u8]| {
        ChallengeRecord::decode(raw, dns.version(), &parent, &challenge, routes, limits)
    };
    assert!(restore_dns(raw.as_bytes()).is_ok());
    assert!(restore_dns(&switched(raw.as_bytes())).is_err());
    let certificate = &cx.parent;
    let record = certificate.encode().unwrap();
    let restore = |raw: &[u8]| {
        CertificateRecord::decode(
            raw,
            certificate.version(),
            &cx.order,
            certificate.url(),
            certificate.issuance(),
            routes,
            limits,
        )
    };
    let recovered = restore(record.as_bytes()).unwrap();
    assert_eq!(recovered.policy(), Formats::MtcFlexible);
    assert_eq!(
        recovered.formats().join(", "),
        Formats::MtcFlexible.accept()
    );
    assert!(restore(&switched(record.as_bytes())).is_err());
    let mut formats = certificate.formats().to_vec();
    formats.reverse();
    assert!(restore(&changed(record.as_bytes(), "formats", &json!(formats))).is_err());
    assert!(
        restore(&changed(
            record.as_bytes(),
            "formats",
            &json!([Formats::MtcStrict.accept()])
        ))
        .is_err()
    );
}
