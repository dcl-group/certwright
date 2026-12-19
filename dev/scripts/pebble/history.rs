//! A public download is only a candidate. The host checks both issues independently
//! against the original keys, DNS sets and authenticated management root (design §9).

use std::{
    fs,
    io::{ErrorKind, Read},
    time::{Duration, Instant, UNIX_EPOCH},
};

use certwright::{
    Account, AccountReference, AwsLcCrypto, Crypto, DirectorySnapshot, DnsNames, IsolatedRegistry,
    IssuanceRecord, Predecessor, Primary, Purpose, RevocationOnly, RevocationOutcome,
    RevocationReason,
};
use serde_json::{Value, json};

use super::{Case, CheckedSigner, Context, WAIT, fixture, pause};

pub(super) struct Verified {
    primary: Primary,
    record: IssuanceRecord,
    pub(super) binding: Predecessor,
    serial: u64,
}

async fn decision(id: u8) -> Value {
    assert!(matches!(id, 5 | 6));
    let deadline = Instant::now().checked_add(WAIT).unwrap();
    fs::write(format!("/work/verify-{id}"), []).unwrap();
    loop {
        match fs::File::open(format!("/work/approval-{id}")) {
            Ok(file) => {
                let mut bytes = Vec::new();
                file.take(4096).read_to_end(&mut bytes).unwrap();
                assert!(bytes.len() < 4096);
                return serde_json::from_slice(&bytes).unwrap();
            }
            Err(error) if error.kind() == ErrorKind::NotFound => {
                pause(deadline, Duration::from_millis(100)).await;
            }
            Err(error) => panic!("independent verification unavailable ({:?})", error.kind()),
        }
    }
}

pub(super) async fn verify(
    c: &Context,
    case: Case,
    primary: Primary,
    root: &[u8],
    issuer: &AccountReference,
) -> Verified {
    let intent = primary.order().intent();
    assert!(intent.account().scope() == issuer.scope() && issuer.scope() == c.client.scope());
    assert!(intent.account().claim() == issuer.claim() && issuer.claim() == &c.claim);
    assert_eq!(intent.account().url(), issuer.url());
    let names = DnsNames::parse(case.names.iter().copied(), c.client.limits()).unwrap();
    assert_eq!(intent.names(), &names);
    let receipt = decision(case.id).await;
    let der = primary.leaf_der();
    let digest = AwsLcCrypto.sha256(der).unwrap();
    assert!(receipt["case"] == case.id && receipt["leaf"] == json!(digest.as_bytes()));
    assert!(receipt["chain"].eq(&json!(primary.digest().as_bytes())));
    assert!(receipt["root"].eq(&json!(AwsLcCrypto.sha256(root).unwrap().as_bytes())));
    let serial = receipt["serial"].as_u64().unwrap();
    fixture::check_status(serial, primary.pem(), false);
    let expires = UNIX_EPOCH
        .checked_add(Duration::from_secs(receipt["expires"].as_u64().unwrap()))
        .unwrap();
    // Only the approved original primary can establish issuance history. Never use
    // the digest of the PEM representation in place of its first DER certificate.
    let record = IssuanceRecord::from_trusted_classic(issuer, primary.budget().issuance(), digest);
    let binding = Predecessor::from_trusted(
        &record,
        der,
        names,
        expires,
        &AwsLcCrypto,
        c.client.limits(),
    )
    .unwrap()
    .unwrap();
    assert!(receipt["identifier"].eq(binding.identifier().as_str()));
    c.ledger.lock().unwrap().verified(&binding);
    Verified {
        primary,
        record,
        binding,
        serial,
    }
}

impl Verified {
    pub(super) async fn renewal(&self, c: &Context, directory: &DirectorySnapshot) {
        // RFC 9773 §§4.1–4.3. The caller budgets one GET and separately elects
        // to replace early for the test. The six-hour advice is not a global hold.
        let approval = self.binding.approve().unwrap();
        let (window, _) = c.check(
            c.client.renewal_info(&c.op(), directory, &approval).await,
            Purpose::RenewalInfo,
        );
        // Pebble v2.10.3 core/types.go RenewalInfoSimple, 90-day default profile.
        let expires = self.binding.expires();
        let day = Duration::from_hours(24);
        assert_eq!(
            window.start(),
            expires.checked_sub(day.checked_mul(31).unwrap()).unwrap()
        );
        assert_eq!(
            window.end(),
            expires.checked_sub(day.checked_mul(29).unwrap()).unwrap()
        );
        assert!(window.explanation_url().is_none());
    }

    pub(super) async fn supersede(
        &self,
        c: &Context,
        replacement: &Self,
        account: &Account<'_, CheckedSigner, IsolatedRegistry, RevocationOnly>,
    ) {
        assert_ne!(self.record.issuance(), replacement.record.issuance());
        assert_ne!(self.record.digest(), replacement.record.digest());
        assert!(self.serial.ne(&replacement.serial));
        assert_ne!(
            self.primary.order().url(),
            replacement.primary.order().url()
        );
        assert_eq!(self.binding.names(), replacement.binding.names());
        // The replacement already passed the independent host and management checks.
        // Withdraw all copies before authorizing a separate issuing-account operation.
        self.binding.withdraw();
        assert!(
            replacement
                .primary
                .order()
                .intent()
                .predecessor()
                .unwrap()
                .is_withdrawn()
        );
        fixture::check_status(self.serial, self.primary.pem(), false);
        c.ledger.lock().unwrap().commit_replacement(&self.primary);
        // RFC 8555 §7.6 and RFC 5280 §5.3.1. Select the superseded original only.
        let (outcome, _) = c.check(
            c.client
                .revoke(
                    &c.op(),
                    account,
                    &self.record,
                    self.primary.leaf_der(),
                    Some(RevocationReason::Superseded),
                )
                .await,
            Purpose::RevokeCert,
        );
        assert_eq!(outcome, RevocationOutcome::Revoked);
        fixture::check_status(self.serial, self.primary.pem(), true);
        fixture::check_status(replacement.serial, replacement.primary.pem(), false);
        c.ledger.lock().unwrap().observed_revocation();
    }
}
