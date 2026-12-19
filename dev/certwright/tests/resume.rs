//! Public v1 account record checks (design §§6.2, 10.1 and 12.3). No network or key access.
#![cfg(test)]

use std::{
    error::Error,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use certwright::{
    AccountClaim, AccountId, AccountRecord, AccountReference, DirectoryUrl, EncodedRecord,
    ExternalAssociation, KeyFingerprint, Limits, ProviderId, RecordId, RecordVersion, RegistryId,
    ResumeError, RoutingPolicy, Scope, Target,
};

#[path = "resume/bindings.rs"]
mod bindings;
#[path = "resume/bounds.rs"]
mod bounds;
#[path = "resume/syntax.rs"]
mod syntax;
#[path = "resume/time.rs"]
mod time;

// Independent compact projection, design §10.1 and RFC 8555 §§6.4 and 7.1.2.
// RFC 4648 §§3.5 and 5, RFC 7515 §2. The ID, scope and digest are repeated 0xff, 0xfb and
// 0xf9 bytes, respectively. Test the URL-safe alphabet and partial final sextets.
const FIELDS: [(&str, &str); 14] = [
    ("schema", "1"),
    ("kind", r#""account""#),
    ("id", r#""_____________________w""#),
    ("revision", "0"),
    ("scope", r#""-_v7-_v7-_v7-_v7-_v7-w""#),
    ("generation", "9"),
    ("directory", r#""https://CA.example:443/directory?x=%2f""#),
    ("dialect", r#""classic""#),
    ("observed_at", r#""1970-01-01T00:00:00Z""#),
    ("url", r#""https://CA.example:443/account%41?x=%2F&x=%2f""#),
    ("fingerprint_version", "1"),
    (
        "fingerprint",
        r#""-fn5-fn5-fn5-fn5-fn5-fn5-fn5-fn5-fn5-fn5-fk""#,
    ),
    ("orders", r#""https://ca.example/orders?""#),
    ("status", r#""valid""#),
];

fn object(fields: &[(&str, &str)]) -> String {
    let pairs = fields
        .iter()
        .map(|(key, value)| format!(r#""{key}":{value}"#))
        .collect::<Vec<_>>()
        .join(",");
    format!("{{{pairs}}}")
}

fn changed(key: &str, literal: &str) -> String {
    let mut fields = FIELDS;
    fields.iter_mut().find(|f| f.0 == key).unwrap().1 = literal;
    object(&fields)
}

fn limits() -> Limits {
    Limits::new(Duration::from_secs(2), Duration::from_secs(10)).unwrap()
}

fn reference(routing: &RoutingPolicy, url: &Target, digest: u8) -> AccountReference {
    let claim = AccountClaim::new(
        RegistryId::new([1; 16]).unwrap(),
        routing.scope(),
        AccountId::new([2; 16]).unwrap(),
        KeyFingerprint::from_v1([digest; 32]),
    );
    AccountReference::from_trusted(routing, &claim, url, &limits()).unwrap()
}

struct Context {
    limits: Limits,
    routing: RoutingPolicy,
    trusted: AccountReference,
    version: RecordVersion,
    orders: Option<Target>,
}

impl Context {
    fn new() -> Self {
        let limits = limits();
        let directory =
            DirectoryUrl::new("https://CA.example:443/directory?x=%2f", &limits).unwrap();
        let scope = Scope::new(ProviderId::new([0xfb; 16]).unwrap(), 9, directory);
        let routing = RoutingPolicy::new(scope);
        let account =
            Target::parse("https://CA.example:443/account%41?x=%2F&x=%2f", &limits).unwrap();
        let trusted = reference(&routing, &account, 0xf9);
        let orders = Some(Target::parse("https://ca.example/orders?", &limits).unwrap());
        let version = RecordVersion::new(RecordId::new([0xff; 16]).unwrap(), 0);
        Self {
            limits,
            routing,
            trusted,
            version,
            orders,
        }
    }

    fn project(&self, time: SystemTime, status: &str) -> Result<AccountRecord, ResumeError> {
        AccountRecord::new(
            self.version,
            &self.trusted,
            time,
            status,
            self.orders.as_ref(),
            &self.routing,
            &self.limits,
        )
    }

    fn restore(&self, bytes: impl AsRef<[u8]>) -> Result<AccountRecord, ResumeError> {
        AccountRecord::decode(
            bytes.as_ref(),
            self.version,
            &self.trusted,
            &self.routing,
            &self.limits,
        )
    }
}

#[test]
fn independent_document_matches_the_exact_compact_projection() {
    let context = Context::new();
    let expected = object(&FIELDS);
    let local = context.project(UNIX_EPOCH, "valid").unwrap();
    let encoded: EncodedRecord = local.encode().unwrap();
    assert!(encoded.as_bytes() == expected.as_bytes());
    let decoded = context.restore(expected).unwrap();
    assert_eq!(decoded.version(), context.version);
    assert!(decoded.version().id().as_bytes().eq(&[0xff; 16]));
    assert_eq!(decoded.version().revision(), 0);
    assert_eq!(decoded.reference().scope(), context.routing.scope());
    assert_eq!(decoded.reference().claim(), context.trusted.claim());
    assert_eq!(decoded.reference().url(), context.trusted.url());
    assert_eq!(decoded.orders(), context.orders.as_ref());
    assert_eq!(decoded.observed_at(), UNIX_EPOCH);
    assert!(decoded.status().eq("valid"));
    assert!(decoded.encode().unwrap().as_bytes() == encoded.as_bytes());
}

#[test]
fn external_association_comes_only_from_the_independent_reference() {
    // RFC 8555 §7.3.4 and design §10.1. A v1 account has no reflected or attested proof.
    let mut context = Context::new();
    let plain = context.trusted.clone();
    context.trusted = plain.with_verified_external_association();
    let encoded = context
        .project(UNIX_EPOCH, "valid")
        .unwrap()
        .encode()
        .unwrap();
    assert!(encoded.as_bytes() == object(&FIELDS).as_bytes());
    let restored = context.restore(&encoded).unwrap();
    assert_eq!(
        restored.reference().association(),
        ExternalAssociation::Attested
    );
    context.trusted = plain;
    let restored = context.restore(&encoded).unwrap();
    assert_eq!(
        restored.reference().association(),
        ExternalAssociation::Unproven
    );
}

#[test]
fn absent_listing_and_unknown_or_disabled_status_remain_inert() {
    // RFC 8555 §7.1.2 and the local omission exception in design §6.2.
    let mut context = Context::new();
    context.orders = None;
    for status in [
        "valid",
        "deactivated",
        "revoked",
        " Unknown ",
        "e\u{301}",
        "é",
        "🔒/\"\\",
        " \u{200d}\u{2028}\u{2029} ",
    ] {
        let local = context.project(UNIX_EPOCH, status).unwrap();
        let bytes = local.encode().unwrap();
        let expected = changed("status", &serde_json::to_string(status).unwrap())
            .replace(r#","orders":"https://ca.example/orders?""#, "");
        assert!(bytes.as_bytes() == expected.as_bytes());
        let restored = context.restore(&bytes).unwrap();
        assert!(restored.status().eq(status));
        assert!(restored.orders().is_none());
    }
}

#[test]
fn routine_output_and_error_chains_exclude_input_data() {
    // Design §§12.3–12.4. Exercise both ordinary and alternate formatting.
    let mut context = Context::new();
    context.version = RecordVersion::new(context.version.id(), 8_912_345);
    let saved = context.project(UNIX_EPOCH, "private-marker").unwrap();
    let result = saved.encode();
    let bytes = result.as_ref().unwrap();
    // Compare the entire rendering. Decimal byte arrays would evade a text marker scan.
    assert!(format!("{bytes:?}").eq("EncodedRecord { .. }"));
    assert!(format!("{bytes:#?}").eq("EncodedRecord { .. }"));
    assert!(format!("{result:?}").eq("Ok(EncodedRecord { .. })"));
    assert!(format!("{result:#?}").eq("Ok(\n    EncodedRecord { .. },\n)"));
    assert!(bytes.as_ref() == bytes.as_bytes());
    let version = saved.version();
    let output = format!("{saved:?} {saved:#?} {version:?} {version:#?} {bytes:?} {bytes:#?}");
    for marker in [
        "private-marker",
        "8912345",
        "1970",
        "UNIX_EPOCH",
        "https:",
        "example",
        "account%41",
        "orders?",
        "-fn5",
        "_____",
        "-_v7",
        "255, 255",
        "249, 249",
    ] {
        assert!(!output.contains(marker));
    }
    let context = Context::new();
    for document in [
        changed("schema", r#""private-marker""#),
        changed("kind", r#""private-marker""#),
        changed("id", r#""private-marker""#),
        changed("url", r#""https://ca.example/private-marker""#),
        changed("orders", r#""https://other.example/private-marker""#),
        changed("observed_at", r#""private-marker""#),
        changed("status", r#""private-marker\n""#),
    ] {
        let error = context.restore(document).unwrap_err();
        let message = format!("{error} {error:?} {error:#?}");
        assert!(message.len() < 160);
        assert!(!message.contains("private-marker"));
        assert!(!message.contains("example"));
        assert!(error.source().is_none());
    }
}
