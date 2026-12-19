//! Public account, contact and protected-record properties. These tests supply
//! their own trusted record coordinates and never authenticate a store.

use std::time::{Duration, UNIX_EPOCH};

use certwright::{
    AccountClaim, AccountId, AccountRecord, AccountReference, AccountSnapshot, AccountStatus,
    ContactUpdate, Contacts, DirectoryUrl, ExternalAssociation, KeyFingerprint, Limits,
    ListingCapability, ObservedContacts, ProviderId, RecordId, RecordVersion, RegistryId,
    ResumeError, RoutingPolicy, Scope, Target,
};
use iri_string::types::UriStr;
use serde_json::{Value, json};

use crate::{limits, measured};

pub(crate) mod wire;

// Design §§6.2 and 10.1. Preserve all URI bytes, including case and the empty query.
const DIRECTORY: &str = "https://CA.example:443/directory?x=%2f";
const ACCOUNT: &str = "https://CA.example:443/account%41?x=%2F&x=%2f";
const ORDERS: &str = "https://ca.example/orders?";
pub(crate) const MAX_INPUT: usize = 65_536;

/// Check contacts, v1 records and received accounts with a generated example of each representation.
pub fn account(input: &[u8]) {
    if input.len() <= MAX_INPUT + 1 {
        check(input);
    }
}

// Return the disposition of the original account body for deterministic boundary checks.
fn check(input: &[u8]) -> bool {
    let ctx = Store::new();
    let received = measured(|| {
        if let Ok(value) = str::from_utf8(input) {
            contacts(value, &ctx.limits);
        }
        ctx.restore(input);
        ctx.generate(input);

        // RFC 8555 §§7.3 and 7.3.4. Independently of the server fields, the caller
        // can require proof of association before treating a valid account as usable.
        let body = example(input);
        let bytes = serde_json::to_vec(&body).unwrap();
        let require_association = input.first().is_some_and(|choice| choice & 128 != 0);
        let created = wire::register(&ctx, 201, &bytes, require_association)
            .expect("generated account refused");
        ctx.compare(&created, &body);
        wire::register(&ctx, 200, input, false)
    });
    let Some(snapshot) = received else {
        return false;
    };
    // As in the directory target, build the separate oracle tree only after acceptance
    // under the client's structural budget, outside the decoder allocation interval.
    let source: Value = serde_json::from_slice(input).unwrap();
    ctx.compare(&snapshot, &source);
    true
}

fn status_text(input: &[u8]) -> Option<&str> {
    str::from_utf8(input)
        .ok()
        .filter(|s| (1..=256).contains(&s.len()) && !s.chars().any(char::is_control))
}

// RFC 8555 §§7.1.2 and 7.1.6, design §6.2. Vary each field independently. Missing
// or unusable listing metadata does not invalidate an otherwise complete account.
fn example(input: &[u8]) -> Value {
    let choice = input.first().copied().unwrap_or_default();
    let status = match choice & 3 {
        0 => "valid",
        1 => "deactivated",
        2 => "revoked",
        _ => status_text(input).unwrap_or("Future"),
    };
    let mut body = json!({"status": status, "termsOfServiceAgreed": choice & 64 != 0});
    match (choice >> 2) & 3 {
        0 => {}
        1 => body["orders"] = json!(ORDERS),
        2 => body["orders"] = json!("https://other.example/orders"),
        _ => body["orders"] = Value::Null,
    }
    let mail = "MAILTO:a%3Fb@unit.example";
    match (choice >> 4) & 3 {
        0 => {}
        1 => body["contact"] = json!([]),
        2 => body["contact"] = json!([mail]),
        _ => body["contact"] = json!([mail, "urn:example:inert", mail]),
    }
    body
}

fn contacts(value: &str, policy: &Limits) {
    // RFC 8555 §7.3 and RFC 6068 §2. Opaque octets survive a successful submission
    // unchanged. The URI grammar is shared, so this is a projection check only.
    let entries: Vec<_> = value.split('\0').take(17).collect();
    let Ok(list) = Contacts::new(&entries, policy) else {
        return;
    };
    assert!((1..=16).contains(&entries.len()));
    assert!(list.as_slice().eq(&entries));
    for entry in list.as_slice() {
        let uri = UriStr::new(entry).unwrap();
        assert!(uri.scheme_str().eq_ignore_ascii_case("mailto"));
        assert!(uri.query_str().is_none() && uri.fragment_str().is_none());
        assert_eq!(uri.path_str().bytes().filter(|&b| b == b'@').count(), 1);
        assert!(entry.len() <= 2_048);
    }
    let update = ContactUpdate::replace(list).unwrap();
    assert!(update.contacts().as_slice().eq(&entries));
}

struct Store {
    limits: Limits,
    routes: RoutingPolicy,
    reference: AccountReference,
    id: RecordId,
}

impl Store {
    fn new() -> Self {
        let limits = limits().with_resume_bytes(MAX_INPUT).unwrap();
        let directory = DirectoryUrl::new(DIRECTORY, &limits).unwrap();
        let scope = Scope::new(ProviderId::new([0xfb; 16]).unwrap(), 9, directory);
        let claim = AccountClaim::new(
            RegistryId::new([1; 16]).unwrap(),
            &scope,
            AccountId::new([2; 16]).unwrap(),
            KeyFingerprint::from_v1([0xf9; 32]),
        );
        let routes = RoutingPolicy::new(scope);
        let url = Target::parse(ACCOUNT, &limits).unwrap();
        Self {
            reference: AccountReference::from_trusted(&routes, &claim, &url, &limits).unwrap(),
            id: RecordId::new([0xff; 16]).unwrap(),
            limits,
            routes,
        }
    }

    fn decode(&self, bytes: &[u8], revision: u64) -> Result<AccountRecord, ResumeError> {
        AccountRecord::decode(
            bytes,
            RecordVersion::new(self.id, revision),
            &self.reference,
            &self.routes,
            &self.limits,
        )
    }

    fn restore(&self, bytes: &[u8]) {
        let Ok(record) = self.decode(bytes, 0) else {
            return;
        };
        assert!(bytes.len() <= MAX_INPUT);
        assert_eq!(
            record.reference().association(),
            ExternalAssociation::Unproven
        );
        assert_eq!(record.reference().claim(), self.reference.claim());
        assert!(record.reference().url().as_str().eq(ACCOUNT));
        assert_eq!(
            self.decode(bytes, 1).unwrap_err(),
            ResumeError::VersionMismatch
        );
        let first = record.encode().unwrap();
        let second = self.decode(first.as_bytes(), 0).unwrap();
        assert_eq!(record.observed_at(), second.observed_at());
        assert_eq!(record.orders(), second.orders());
        assert!(record.status().eq(second.status()));
        assert!(first.as_bytes().eq(second.encode().unwrap().as_bytes()));
        // RFC 8259 §4. Compare accepted fields against a separate map. This cannot
        // detect duplicate keys on its own. UTC strings can lose trailing zeroes.
        let mut original: Value = serde_json::from_slice(bytes).unwrap();
        let mut canonical: Value = serde_json::from_slice(first.as_bytes()).unwrap();
        for object in [&mut original, &mut canonical] {
            assert!(
                object
                    .as_object_mut()
                    .unwrap()
                    .remove("observed_at")
                    .unwrap()
                    .is_string()
            );
        }
        assert!(original.eq(&canonical));
    }

    fn generate(&self, input: &[u8]) {
        // Use the first UTC day of 1970, so no calendar library is needed by the oracle.
        let mut octets = [0; 8];
        let n = input.len().min(octets.len());
        octets[..n].copy_from_slice(&input[..n]);
        let revision = u64::from_be_bytes(octets);
        let seconds = revision % 86_400;
        let time = UNIX_EPOCH + Duration::from_secs(seconds);
        let status = status_text(input).unwrap_or("valid");
        let version = RecordVersion::new(self.id, revision);
        let orders = (revision & 1 == 0).then(|| Target::parse(ORDERS, &self.limits).unwrap());
        let record = AccountRecord::new(
            version,
            &self.reference,
            time,
            status,
            orders.as_ref(),
            &self.routes,
            &self.limits,
        )
        .unwrap();
        let encoded = record.encode().unwrap();
        let actual: Value = serde_json::from_slice(encoded.as_bytes()).unwrap();
        let timestamp = format!(
            "1970-01-01T{:02}:{:02}:{:02}Z",
            seconds / 3600,
            seconds / 60 % 60,
            seconds % 60
        );
        let expected = projection(
            revision,
            &timestamp,
            status,
            orders.is_some().then_some(ORDERS),
        );
        assert!(actual.eq(&expected));
        let restored = self.decode(encoded.as_bytes(), revision).unwrap();
        assert_eq!(restored.observed_at(), time);
        assert!(restored.status().eq(status));
        assert_eq!(restored.orders(), orders.as_ref());
        assert_eq!(restored.version(), version);
        assert!(self.decode(encoded.as_bytes(), revision ^ 1).is_err());
    }

    fn compare(&self, snapshot: &AccountSnapshot, source: &Value) {
        // RFC 8555 §§7.1.2, 7.1.6 and 7.3. Never render remote text on failure.
        let fields = source.as_object().unwrap();
        assert!(!fields.contains_key("onlyReturnExisting"));
        assert!(
            fields
                .get("termsOfServiceAgreed")
                .is_none_or(Value::is_boolean)
        );
        let status = fields["status"].as_str().unwrap();
        assert!((1..=256).contains(&status.len()) && !status.chars().any(char::is_control));
        let expected = match status {
            "valid" => AccountStatus::Valid,
            "deactivated" => AccountStatus::Deactivated,
            "revoked" => AccountStatus::Revoked,
            other => AccountStatus::Unknown(other.to_owned()),
        };
        assert_eq!(snapshot.status(), &expected);
        self.compare_contacts(fields.get("contact"), snapshot.contacts());
        // RFC 8555 §7.3.4. Check only the flattened shape. This operation never
        // supplies a credential and no reflected data can establish an association.
        if let Some(binding) = fields.get("externalAccountBinding") {
            let object = binding.as_object().unwrap();
            assert_eq!(object.len(), 3);
            for key in ["protected", "payload", "signature"] {
                assert!(
                    object
                        .get(key)
                        .and_then(Value::as_str)
                        .is_some_and(|s| !s.is_empty())
                );
            }
        }

        // Under this policy only the directory origin is approved for listing. The
        // generated URL is known valid independently of the shared URL parser.
        let listing = fields.get("orders");
        let url = listing.and_then(Value::as_str).filter(|url| {
            *url == ORDERS
                || Target::parse(url, &self.limits).is_ok_and(|target| {
                    target.host().eq_ignore_ascii_case("ca.example") && target.port() == 443
                })
        });
        match snapshot.listing() {
            ListingCapability::Missing => assert!(listing.is_none()),
            ListingCapability::Malformed => assert!(listing.is_some() && url.is_none()),
            ListingCapability::Available(target) => {
                assert!(url == Some(target.as_str()) && target.as_str().len() <= 8_192);
            }
            _ => panic!("unexpected listing projection"),
        }
        // Design §10.1. A listing defect drops only the unusable URL from storage.
        let version = RecordVersion::new(self.id, 0);
        let saved = snapshot
            .record(version, &self.routes, &self.limits)
            .unwrap();
        assert!(saved.status().eq(status));
        assert!(saved.orders().map(Target::as_str).eq(&url));
        assert_eq!(saved.observed_at(), snapshot.observed_at());
        let actual: Value = serde_json::from_slice(saved.encode().unwrap().as_bytes()).unwrap();
        // Frozen clock instant from docs/vectors/http.json. The complete comparison
        // excludes contacts, server extensions and claims of consent or association.
        assert!(actual.eq(&projection(0, "2026-12-18T00:00:00Z", status, url)));
    }

    fn compare_contacts(&self, source: Option<&Value>, observed: Option<&ObservedContacts>) {
        assert_eq!(source.is_some(), observed.is_some());
        let Some(observed) = observed else { return };
        let values = source.and_then(Value::as_array).unwrap();
        assert!(values.len() <= 16);
        assert_eq!(values.len(), observed.as_slice().len());
        for (value, uri) in values.iter().zip(observed.as_slice()) {
            assert!(value.as_str() == Some(uri.as_str()) && uri.len() <= 2_048);
            let parsed = UriStr::new(uri).unwrap();
            // Only mailto observations can also be submitted by the caller.
            assert_eq!(
                Contacts::new(&[uri], &self.limits).is_ok(),
                parsed.scheme_str().eq_ignore_ascii_case("mailto")
            );
        }
    }
}

// Design §10.1 and RFC 4648 §§3.5 and 5. IDs and digest here match the independently
// fixed unpadded spellings in the public account record suite.
fn projection(revision: u64, timestamp: &str, status: &str, orders: Option<&str>) -> Value {
    let mut expected = json!({
        "schema": 1, "kind": "account", "id": "_____________________w",
        "revision": revision, "scope": "-_v7-_v7-_v7-_v7-_v7-w",
        "generation": 9, "directory": DIRECTORY, "dialect": "classic",
        "observed_at": timestamp, "url": ACCOUNT, "fingerprint_version": 1,
        "fingerprint": "-fn5-fn5-fn5-fn5-fn5-fn5-fn5-fn5-fn5-fn5-fk",
        "status": status,
    });
    if let Some(url) = orders {
        expected["orders"] = json!(url);
    }
    expected
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::{MAX_INPUT, Store, account, check};

    #[test]
    fn generated_accounts_cover_each_field_and_association_policy() {
        // RFC 8555 §§7.1.2 and 7.3. Success is mandatory for each generated example.
        for choice in 0..=u8::MAX {
            account(&[choice]);
        }
    }

    #[test]
    fn received_accounts_distinguish_server_fields_from_caller_input() {
        // RFC 8555 §§7.1.2, 7.3 and 7.3.4. The three opaque strings supply no
        // external association proof for an existing account.
        for body in [
            br#"{"status":"valid"}"#.as_slice(),
            br#"{"status":"revoked","orders":null,"contact":[]}"#,
            br#"{"status":"deactivated","orders":"https://other.example/orders"}"#,
            br#"{"status":"Future ","orders":"/list","termsOfServiceAgreed":false}"#,
            br#"{"st\u0061tus":"\u0076alid","contact":["MAILTO:a%3fb@unit.example",
                "urn:example:inert","MAILTO:a%3fb@unit.example"],"termsOfServiceAgreed":true,
                "orders":"https:\/\/CA.example:443\/list%41?x=%2f&x=%2F",
                "externalAccountBinding":{"protected":"YQ","payload":"Yg","signature":"Yw"},
                "extension":{"url":"https://other.example/","status":"revoked"}}"#,
        ] {
            assert!(check(body));
        }
        for body in [
            b"{}".as_slice(),
            br#"{"status":""}"#,
            br#"{"status":"valid","onlyReturnExisting":false}"#,
            br#"{"status":"valid","contact":null}"#,
            br#"{"status":"valid","termsOfServiceAgreed":"true"}"#,
            br#"{"status":"valid","externalAccountBinding":{}}"#,
            br#"{"status":"valid","st\u0061tus":"valid"}"#,
        ] {
            assert!(!check(body));
        }
    }

    #[test]
    fn account_response_limits_apply_after_decoding() {
        // Design §§4.3 and 6.2. An escaped é consumes two UTF-8 bytes.
        for (tail, accepted) in [("a", true), ("ab", true), ("abc", false)] {
            let body = format!(r#"{{"status":"{}{tail}"}}"#, r"\u00e9".repeat(127));
            assert_eq!(check(body.as_bytes()), accepted);
        }
        for (size, count, accepted) in [
            (2_047, 15, true),
            (2_048, 16, true),
            (2_049, 16, false),
            (2_048, 17, false),
        ] {
            let contact = format!("{:x<size$}", "urn:example:");
            let body = json!({"status": "valid", "contact": vec![contact; count]});
            assert_eq!(check(&serde_json::to_vec(&body).unwrap()), accepted);
        }
        // Design §6.2. A listing over the URL limit still leaves a usable account.
        for size in [8_191, 8_192, 8_193] {
            let listing = format!("{:x<size$}", "https://ca.example/");
            let body = json!({"status": "valid", "orders": listing});
            assert!(check(&serde_json::to_vec(&body).unwrap()));
        }
        let mut body = br#"{"status":"valid"}"#.to_vec();
        for size in [MAX_INPUT - 1, MAX_INPUT, MAX_INPUT + 1] {
            body.resize(size, b' ');
            assert_eq!(check(&body), size <= MAX_INPUT);
        }
    }

    #[test]
    fn projections_span_both_integer_endpoints_and_the_contact_limits() {
        for input in [
            Vec::new(),
            vec![0xff; 8],
            b"mailto:q%3F@unit.example".to_vec(),
            b"MAILTO:a@unit.example\0mailto:b@unit.example".to_vec(),
            vec![b'a'; 256],
            vec![b'a'; 257],
            vec![b'a'; MAX_INPUT + 1],
            vec!["mailto:a@unit.example"; 16].join("\0").into_bytes(),
            vec!["mailto:a@unit.example"; 17].join("\0").into_bytes(),
        ] {
            account(&input);
        }
    }

    #[test]
    fn a_checked_input_remains_exact_under_escaping_and_whitespace() {
        // Design §10.1 and RFC 8259 §7. Include an unknown status and a pre-epoch instant.
        let raw = br#"{"schema":1,"kind":"account","id":"_____________________w","revision":0,
            "scope":"-_v7-_v7-_v7-_v7-_v7-w","generation":9,
            "directory":"https://CA.example:443/directory?x=%2f","dialect":"classic",
            "observed_at":"1969-12-31T23:59:59.5000Z",
            "url":"https://CA.example:443/account%41?x=%2F&x=%2f","fingerprint_version":1,
            "fingerprint":"-fn5-fn5-fn5-fn5-fn5-fn5-fn5-fn5-fn5-fn5-fk","status":"\u0076\\x\""}"#;
        let mut exact = raw.to_vec();
        exact.resize(MAX_INPUT, b' ');
        Store::new().decode(&exact, 0).unwrap();
        account(&exact);
        exact.push(b' ');
        assert!(Store::new().decode(&exact, 0).is_err());
        account(&exact);
    }
}
