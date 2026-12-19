//! Public, synthetic resume v1 projections (design §§3.1, 7, 8.1 and 10.1).
//! The expected documents are independent of the client encoder and of the CA wire DTOs.
#![cfg(test)]

use std::{
    fmt::Debug,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use certwright::{
    AccountClaim, AccountId, AccountRecord, AccountReference, AttemptId, AuthorizationRecord,
    AuthorizationRecordFields, CertificateRecord, ChallengeRecord, DirectoryUrl, DnsName, DnsNames,
    EncodedRecord, JournalId, KeyFingerprint, Limits, ObservationId, OperationId, OrderIntent,
    OrderRecord, OrderReference, OrderStatus, ProviderId, ProvisionalOrderRecord, RecordId,
    RecordVersion, RegistryId, ResumeError, RoutingPolicy, Scope, Target,
};
use serde_json::{Map, Value};

#[path = "issuance_records/bounds.rs"]
mod bounds;
#[path = "issuance_records/children.rs"]
mod children;
#[cfg(feature = "aws-lc-rs")]
#[path = "support/ari.rs"]
mod envelope;
#[path = "issuance_records/large.rs"]
mod large;
#[path = "issuance_records/orders.rs"]
mod orders;
#[path = "issuance_records/routes.rs"]
mod routes;
#[path = "issuance_records/syntax.rs"]
mod syntax;

const DIRECTORY: &str = "https://CA.example:443/d?x=%2f";
const LOCATION: &str = "https://CA.example:443/o/%61?x=%2f&x=%2F";
const AUTH: &str = "https://ca.example/a/1?";
const CHALLENGE: &str = "https://ca.example/ch/%41";
const CERT: &str = "https://ca.example/c/%41";
const PROFILE: &str = "Prøfile\"\\";

// RFC 4648 §§3.5 and 5, RFC 7515 §2. Sixteen repeated octets indexed by byte value.
// The all-zero ID is reserved. Every local ID and revision comes from the test inventory.
const IDS: [&str; 11] = [
    "AAAAAAAAAAAAAAAAAAAAAA",
    "AQEBAQEBAQEBAQEBAQEBAQ",
    "AgICAgICAgICAgICAgICAg",
    "AwMDAwMDAwMDAwMDAwMDAw",
    "BAQEBAQEBAQEBAQEBAQEBA",
    "BQUFBQUFBQUFBQUFBQUFBQ",
    "BgYGBgYGBgYGBgYGBgYGBg",
    "BwcHBwcHBwcHBwcHBwcHBw",
    "CAgICAgICAgICAgICAgICA",
    "CQkJCQkJCQkJCQkJCQkJCQ",
    "CgoKCgoKCgoKCgoKCgoKCg",
];

// RFC 8555 §§6.4, 7.1.3 and 7.4, ACME Profiles draft 03 §4, design §10.1.
// RFC 8259 §7 requires escaping the quote and backslash but permits literal Unicode.
const REQUEST: &str = concat!(
    r#""intent":"BAQEBAQEBAQEBAQEBAQEBA","creation_journal":"BgYGBgYGBgYGBgYGBgYGBg","#,
    r#""creation_attempt":"BQUFBQUFBQUFBQUFBQUFBQ","#,
    r#""url":"https://CA.example:443/o/%61?x=%2f&x=%2F","#,
    r#""expected_names":["leaf.example","*.leaf.example"],"requested_profile":"Prøfile\"\\""#
);
const DETAILS: &str = concat!(
    r#""status":"valid","finalize":"https://ca.example/f?x=%41","#,
    r#""authorizations":["https://ca.example/a/1?","https://ca.example/a/2"],"#,
    r#""selected_profile":"Prøfile\"\\","expires":"2030-01-01T00:00:00Z","#,
    r#""not_before":"1969-12-31T23:59:59.9999999Z","not_after":"1970-01-01T00:00:00.0000001Z","#,
    r#""certificate":"https://ca.example/c/%41""#
);

// RFC 8555 §§7.1.4, 7.4.2, 7.5.1 and 8.4. No token, TXT or representation bytes.
const AUTH_FIELDS: &str = concat!(
    r#""url":"https://ca.example/a/1?","base":"leaf.example","wildcard":true,"#,
    r#""status":"valid","expires":"1970-01-01T00:00:01Z""#
);
const CHALLENGE_FIELDS: &str =
    r#""url":"https://ca.example/ch/%41","type":"dns-01","status":"pending""#;
const CERT_FIELDS: &str = concat!(
    r#""url":"https://ca.example/c/%41","formats":["application/pem-certificate-chain"],"#,
    r#""issuance":"CgoKCgoKCgoKCgoKCgoKCg""#
);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Resource {
    Provisional,
    Order,
    Authorization,
    Challenge,
    Certificate,
}

const ALL: [Resource; 5] = [
    Resource::Provisional,
    Resource::Order,
    Resource::Authorization,
    Resource::Challenge,
    Resource::Certificate,
];

impl Resource {
    // Parse only the independent, valid test document. Hostile literals are spliced
    // directly into bytes so a test helper cannot round numbers or discard duplicate keys.
    fn fields(self) -> Map<String, Value> {
        serde_json::from_str(&self.document()).unwrap()
    }

    fn changed(self, name: &str, value: Value) -> Vec<u8> {
        let mut fields = self.fields();
        assert!(fields.insert(name.to_owned(), value).is_some());
        serde_json::to_vec(&fields).unwrap()
    }

    fn document(self) -> String {
        let (kind, id, parent, fields) = match self {
            Self::Provisional => ("provisional_order", 1, 3, REQUEST.to_owned()),
            Self::Order => ("order", 1, 3, format!("{REQUEST},{DETAILS}")),
            Self::Authorization => ("authorization", 7, 1, AUTH_FIELDS.to_owned()),
            Self::Challenge => ("challenge", 8, 7, CHALLENGE_FIELDS.to_owned()),
            Self::Certificate => ("certificate", 9, 1, CERT_FIELDS.to_owned()),
        };
        format!(
            concat!(
                r#"{{"schema":1,"kind":"{}","id":"{}","revision":18446744073709551615,"#,
                r#""scope":"AgICAgICAgICAgICAgICAg","generation":18446744073709551615,"#,
                r#""directory":"https://CA.example:443/d?x=%2f","dialect":"classic","#,
                r#""observed_at":"1970-01-01T00:00:00.123Z","parent_id":"{}","#,
                r#""parent_revision":18446744073709551615,{}}}"#
            ),
            kind, IDS[id], IDS[parent], fields,
        )
    }
}

fn limits() -> Limits {
    Limits::new(Duration::from_secs(2), Duration::from_secs(5)).unwrap()
}

fn observed() -> SystemTime {
    UNIX_EPOCH.checked_add(Duration::from_millis(123)).unwrap()
}

fn id(byte: u8) -> RecordId {
    RecordId::new([byte; 16]).unwrap()
}

fn version(byte: u8) -> RecordVersion {
    RecordVersion::new(id(byte), u64::MAX)
}

fn target(url: &str) -> Target {
    Target::parse(url, &limits()).unwrap()
}

fn routing(directory: &str, generation: u64) -> RoutingPolicy {
    RoutingPolicy::new(Scope::new(
        ProviderId::new([2; 16]).unwrap(),
        generation,
        DirectoryUrl::new(directory, &limits()).unwrap(),
    ))
}

fn account(
    routing: &RoutingPolicy,
    version: RecordVersion,
    url: &str,
    digest: u8,
) -> AccountRecord {
    let claim = AccountClaim::new(
        RegistryId::new([11; 16]).unwrap(),
        routing.scope(),
        AccountId::new([12; 16]).unwrap(),
        KeyFingerprint::from_v1([digest; 32]),
    );
    let reference =
        AccountReference::from_trusted(routing, &claim, &target(url), &limits()).unwrap();
    AccountRecord::new(
        version,
        &reference,
        UNIX_EPOCH,
        "valid",
        None,
        routing,
        &limits(),
    )
    .unwrap()
}

fn reference(
    parent: &AccountRecord,
    names: DnsNames,
    requested: Option<&str>,
    url: &str,
    routes: &RoutingPolicy,
) -> OrderReference {
    let creation = ObservationId::new(
        JournalId::new([6; 16]).unwrap(),
        AttemptId::new([5; 16]).unwrap(),
    );
    let intent = OrderIntent::from_trusted(
        parent.reference(),
        OperationId::new([4; 16]).unwrap(),
        creation,
        names,
        requested,
        &limits(),
    )
    .unwrap();
    OrderReference::from_trusted(intent, &target(url), routes, &limits()).unwrap()
}

struct Context {
    limits: Limits,
    routes: RoutingPolicy,
    account: AccountRecord,
    trusted: OrderReference,
    order: OrderRecord,
    authorization: AuthorizationRecord,
}

impl Context {
    fn new() -> Self {
        let limits = limits();
        let routes = routing(DIRECTORY, u64::MAX);
        let account = account(&routes, version(3), "https://ca.example/account", 13);
        let names = DnsNames::parse(["Leaf.Example", "*.leaf.example"], &limits).unwrap();
        let trusted = reference(&account, names, Some(PROFILE), LOCATION, &routes);
        let order = OrderRecord::decode(
            Resource::Order.document().as_bytes(),
            version(1),
            &account,
            &trusted,
            &routes,
            &limits,
        )
        .unwrap();
        let authorization = AuthorizationRecord::decode(
            Resource::Authorization.document().as_bytes(),
            version(7),
            &order,
            &target(AUTH),
            &DnsName::parse("*.leaf.example").unwrap(),
            &routes,
            &limits,
        )
        .unwrap();
        Self {
            limits,
            routes,
            account,
            trusted,
            order,
            authorization,
        }
    }

    fn restore_order(
        &self,
        bytes: &[u8],
        trusted: &OrderReference,
    ) -> Result<OrderRecord, ResumeError> {
        OrderRecord::decode(
            bytes,
            version(1),
            &self.account,
            trusted,
            &self.routes,
            &self.limits,
        )
    }

    fn decode(&self, resource: Resource, bytes: &[u8]) -> Result<EncodedRecord, ResumeError> {
        let (routes, limits) = (&self.routes, &self.limits);
        match resource {
            Resource::Provisional => ProvisionalOrderRecord::decode(
                bytes,
                version(1),
                &self.account,
                &self.trusted,
                routes,
                limits,
            )?
            .encode(),
            Resource::Order => self.restore_order(bytes, &self.trusted)?.encode(),
            Resource::Authorization => AuthorizationRecord::decode(
                bytes,
                version(7),
                &self.order,
                &target(AUTH),
                self.authorization.name(),
                routes,
                limits,
            )?
            .encode(),
            Resource::Challenge => ChallengeRecord::decode(
                bytes,
                version(8),
                &self.authorization,
                &target(CHALLENGE),
                routes,
                limits,
            )?
            .encode(),
            Resource::Certificate => CertificateRecord::decode(
                bytes,
                version(9),
                &self.order,
                &target(CERT),
                id(10),
                routes,
                limits,
            )?
            .encode(),
        }
    }

    fn project(&self, resource: Resource, at: SystemTime) -> Result<EncodedRecord, ResumeError> {
        let (routes, limits) = (&self.routes, &self.limits);
        match resource {
            Resource::Provisional => ProvisionalOrderRecord::new(
                version(1),
                &self.account,
                &self.trusted,
                at,
                routes,
                limits,
            )?
            .encode(),
            Resource::Order => OrderRecord::new(
                version(1),
                &self.account,
                self.order.reference(),
                at,
                routes,
                limits,
            )?
            .encode(),
            Resource::Authorization => AuthorizationRecord::new(
                version(7),
                &self.order,
                &target(AUTH),
                AuthorizationRecordFields {
                    name: self.authorization.name(),
                    status: "valid",
                    expires: UNIX_EPOCH.checked_add(Duration::from_secs(1)),
                },
                at,
                routes,
                limits,
            )?
            .encode(),
            Resource::Challenge => ChallengeRecord::new(
                version(8),
                &self.authorization,
                &target(CHALLENGE),
                "pending",
                at,
                routes,
                limits,
            )?
            .encode(),
            Resource::Certificate => CertificateRecord::new(
                version(9),
                &self.order,
                &target(CERT),
                id(10),
                at,
                routes,
                limits,
            )?
            .encode(),
        }
    }
}

#[test]
fn independent_compact_documents_round_trip_all_five_kinds() {
    let cx = Context::new();
    for kind in ALL {
        let expected = kind.document();
        let encoded = cx.project(kind, observed()).unwrap();
        assert!(encoded.as_bytes() == expected.as_bytes(), "{kind:?}");
        let restored = cx.decode(kind, expected.as_bytes()).unwrap();
        assert!(restored.as_bytes() == expected.as_bytes(), "{kind:?}");
        let mut spaced = format!(" \t{expected}\r\n");
        spaced = spaced
            .replace("ø", r"\u00f8")
            .replace("observed_at", r"observed_\u0061t");
        let restored = cx.decode(kind, spaced.as_bytes()).unwrap();
        assert!(restored.as_bytes() == expected.as_bytes(), "{kind:?}");
    }
}

fn redacted(value: &impl Debug, label: &str) {
    let expected = format!("{label} {{ .. }}");
    assert!(format!("{value:?}").eq(&expected));
    assert!(format!("{value:#?}").eq(&expected));
}

#[test]
fn exact_observations_and_redacted_formatting_survive_restore() {
    let cx = Context::new();
    let p = ProvisionalOrderRecord::decode(
        Resource::Provisional.document().as_bytes(),
        version(1),
        &cx.account,
        &cx.trusted,
        &cx.routes,
        &cx.limits,
    )
    .unwrap();
    assert_eq!(p.version(), version(1));
    assert_eq!(p.parent(), version(3));
    assert_eq!(p.observed_at(), observed());
    assert!(p.reference().details().is_none());
    let o = &cx.order;
    assert_eq!(o.version(), p.version());
    assert_eq!(o.parent(), p.parent());
    assert_eq!(o.observed_at(), p.observed_at());
    assert_eq!(o.reference().url(), p.reference().url());
    assert_eq!(
        o.reference().intent().creation(),
        cx.trusted.intent().creation()
    );
    assert_eq!(
        o.reference().intent().operation(),
        cx.trusted.intent().operation()
    );
    assert_eq!(
        o.reference().intent().account().claim(),
        cx.account.reference().claim()
    );
    let details = o.reference().details().unwrap();
    assert_eq!(details.status(), &OrderStatus::Valid);
    assert_eq!(details.selected_profile(), Some(PROFILE));
    assert_eq!(
        details.not_before(),
        UNIX_EPOCH.checked_sub(Duration::from_nanos(100))
    );
    assert_eq!(
        details.not_after(),
        UNIX_EPOCH.checked_add(Duration::from_nanos(100))
    );
    let a = &cx.authorization;
    assert_eq!(a.version(), version(7));
    assert_eq!(a.parent(), o.version());
    assert_eq!(a.observed_at(), observed());
    assert_eq!(a.url(), &target(AUTH));
    assert!(a.base().eq("leaf.example") && a.wildcard());
    assert!(a.status().eq("valid"));
    assert_eq!(a.expires(), UNIX_EPOCH.checked_add(Duration::from_secs(1)));
    let ch = ChallengeRecord::decode(
        Resource::Challenge.document().as_bytes(),
        version(8),
        a,
        &target(CHALLENGE),
        &cx.routes,
        &cx.limits,
    )
    .unwrap();
    assert_eq!(ch.version(), version(8));
    assert_eq!(ch.parent(), a.version());
    assert_eq!(ch.observed_at(), observed());
    assert_eq!(ch.url(), &target(CHALLENGE));
    assert!(ch.challenge_type().eq("dns-01") && ch.status().eq("pending"));
    let cert = CertificateRecord::decode(
        Resource::Certificate.document().as_bytes(),
        version(9),
        o,
        &target(CERT),
        id(10),
        &cx.routes,
        &cx.limits,
    )
    .unwrap();
    assert_eq!(cert.version(), version(9));
    assert_eq!(cert.parent(), o.version());
    assert_eq!(cert.observed_at(), observed());
    assert_eq!(cert.url(), &target(CERT));
    assert_eq!(cert.formats(), &["application/pem-certificate-chain"]);
    assert_eq!(cert.issuance(), id(10));

    redacted(&p, "ProvisionalOrderRecord");
    redacted(o, "OrderRecord");
    redacted(a, "AuthorizationRecord");
    redacted(&ch, "ChallengeRecord");
    redacted(&cert, "CertificateRecord");
    redacted(
        &AuthorizationRecordFields {
            name: a.name(),
            status: "private-marker",
            expires: a.expires(),
        },
        "AuthorizationRecordFields",
    );
    for resource in ALL {
        redacted(&cx.project(resource, observed()).unwrap(), "EncodedRecord");
    }
}
