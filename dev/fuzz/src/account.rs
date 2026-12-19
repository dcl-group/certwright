//! Public contact and protected-record properties. No synthetic health check can
//! authenticate a store. These tests supply their own trusted record coordinates.

use std::time::{Duration, UNIX_EPOCH};

use certwright::{
    AccountClaim, AccountId, AccountRecord, AccountReference, ContactUpdate, Contacts,
    DirectoryUrl, ExternalAssociation, KeyFingerprint, Limits, ProviderId, RecordId, RecordVersion,
    RegistryId, ResumeError, RoutingPolicy, Scope, Target,
};
use iri_string::types::UriStr;
use serde_json::{Value, json};

use crate::{limits, measured};

// Design §§6.2 and 10.1. Preserve all URI bytes, including case and the empty query.
const DIRECTORY: &str = "https://CA.example:443/directory?x=%2f";
const ACCOUNT: &str = "https://CA.example:443/account%41?x=%2F&x=%2f";
const ORDERS: &str = "https://ca.example/orders?";
const MAX_INPUT: usize = 65_536;

/// Check exact contact and v1 spelling, then generate a fresh valid projection for every input.
pub fn account(input: &[u8]) {
    if input.len() > MAX_INPUT + 1 {
        return;
    }
    let ctx = Store::new();
    measured(|| {
        if let Ok(value) = str::from_utf8(input) {
            contacts(value, &ctx.limits);
        }
        ctx.restore(input);
        ctx.generate(input);
    });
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
        let status = str::from_utf8(input)
            .ok()
            .filter(|s| (1..=256).contains(&s.len()) && !s.chars().any(char::is_control))
            .unwrap_or("valid");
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
        // Published alphabet, RFC 4648 §§3.5 and 5. IDs and digest here match the
        // independently fixed unpadded spellings in the public account record suite.
        let mut expected = json!({
            "schema": 1, "kind": "account", "id": "_____________________w",
            "revision": revision, "scope": "-_v7-_v7-_v7-_v7-_v7-w",
            "generation": 9, "directory": DIRECTORY, "dialect": "classic",
            "observed_at": format!("1970-01-01T{:02}:{:02}:{:02}Z",
                seconds / 3600, seconds / 60 % 60, seconds % 60),
            "url": ACCOUNT, "fingerprint_version": 1,
            "fingerprint": "-fn5-fn5-fn5-fn5-fn5-fn5-fn5-fn5-fn5-fn5-fk",
            "status": status,
        });
        if orders.is_some() {
            expected["orders"] = json!(ORDERS);
        }
        assert!(actual.eq(&expected));
        let restored = self.decode(encoded.as_bytes(), revision).unwrap();
        assert_eq!(restored.observed_at(), time);
        assert!(restored.status().eq(status));
        assert_eq!(restored.orders(), orders.as_ref());
        assert_eq!(restored.version(), version);
        assert!(self.decode(encoded.as_bytes(), revision ^ 1).is_err());
    }
}

#[cfg(test)]
mod tests {
    use super::{MAX_INPUT, Store, account};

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
