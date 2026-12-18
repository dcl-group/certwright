//! Identical discovery vectors for injected and loopback transports (RFC 8555 §7.1.1,
//! RFC 9773 §4.1 and design §6.1).

use certwright::{DirectorySnapshot, FailureKind, Outcome, Stage};

pub struct Case {
    pub id: u8,
    pub body: Vec<u8>,
    revision: u64,
    revoke: bool,
    renewal: bool,
    valid: bool,
}

impl Case {
    pub fn check(&self, result: Outcome<DirectorySnapshot>, cached: &DirectorySnapshot) {
        assert_eq!(cached.endpoint_revision(), self.revision);
        if self.valid {
            let success = result.unwrap();
            assert!(std::ptr::eq(success.value.data(), cached.data()));
            assert_eq!(success.evidence.attempts.len(), 1);
            let data = cached.data();
            assert_eq!(data.revoke_cert().is_some(), self.revoke);
            assert_eq!(data.renewal_info().is_some(), self.renewal);
            assert_eq!(data.profiles()[0].name(), "é".repeat(128));
        } else {
            let failure = result.unwrap_err();
            assert_eq!(failure.kind, FailureKind::InvalidResponse);
            assert_eq!(failure.stage, Stage::BodyComplete);
            assert!(failure.evidence.decisive_attempt().unwrap().settled);
        }
    }
}

pub fn cases(origin: &str) -> Vec<Case> {
    let endpoints =
        format!(r#""newNonce":"{origin}/n","newAccount":"{origin}/a","newOrder":"{origin}/o""#);
    let revoke = format!(r#","revokeCert":"{origin}/r""#);
    let renewal = format!(r#","renewalInfo":"{origin}/ari/""#);
    let mut cases = Vec::new();
    for (id, revision, rev, ari, query, extra_byte) in [
        (1, 1, false, false, false, false),
        (2, 2, true, false, false, false),
        (3, 2, true, true, true, false),
        (4, 3, true, true, false, false),
        (5, 3, false, true, false, true),
        (6, 4, false, true, false, false),
        (7, 5, false, false, false, false),
    ] {
        let name = r"\u00e9".repeat(128) + if extra_byte { "x" } else { "" };
        let mut fields = endpoints.clone();
        if rev {
            fields.push_str(&revoke);
        }
        if query {
            fields.push_str(&renewal.replace("/ari/", "/ari/?"));
        } else if ari {
            fields.push_str(&renewal);
        }
        let doc = format!(r#"{{{fields},"meta":{{"profiles":{{"{name}":"legacy"}}}}}}"#);
        cases.push(Case {
            id,
            body: doc.into_bytes(),
            revision,
            revoke: rev,
            renewal: ari,
            valid: !query && !extra_byte,
        });
    }
    cases
}
