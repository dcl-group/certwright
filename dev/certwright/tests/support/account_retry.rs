//! Public account operations after an independently verified EAB registration.
//! RFC 8555 §§6.2–6.5, 7.3.1 and 7.3.2 and design §5.2.

use crate::{
    Account, AccountIdentity, AccountLookup, AccountOrigin, AccountStatus, AwsLcSigner, Certainty,
    Confirmed, ContactUpdate, CorrelationToken, Evidence, ExternalAssociation, IsolatedRegistry,
    Method, Purpose, Rejection,
};
use certwright_mock::{MockServer, Step};

use super::{ACCOUNT, Host, NONCE, REGISTERED, operation, step};

pub(super) struct Fixture<'a> {
    pub(super) client: &'a Host,
    pub(super) peer: &'a MockServer,
    pub(super) point: &'a [u8],
    pub(super) identity: &'a AccountIdentity<'a, AwsLcSigner, IsolatedRegistry>,
    pub(super) active: &'a Confirmed,
}

impl Fixture<'_> {
    fn kid(&self) -> &str {
        self.active.as_unconfirmed().reference().url().as_str()
    }

    fn kid_script(&self, payload: &[u8], echoed: &[u8], change: bool) {
        // The independent verifier checks the protected URL, payload and KID on both POSTs.
        // This partition cannot take any nonce returned to a JWK request.
        let fresh = "HTTP/1.1 200 OK\r\nCache-Control: no-store\r\nReplay-Nonce: CQ\r\n\r\n";
        self.peer
            .enqueue(
                step(self.peer, "HEAD", NONCE, fresh, &[])
                    .issue_nonce("CQ")
                    .unwrap(),
            )
            .unwrap();
        let post = |nonce: &str, header: &str, body: &[u8]| {
            step(self.peer, "POST", "/acct/%61?ref=%2F", header, body)
                .expect_kid(self.kid(), self.point, self.kid(), nonce, payload)
                .unwrap()
        };
        reject(self.peer, "CQ", "Cg", post);
        let accepted = post("Cg", &success("", echoed), echoed);
        self.peer
            .enqueue(if change { accepted.effect() } else { accepted })
            .unwrap();
    }

    pub(super) async fn update_contacts(&self) {
        self.kid_script(
            br#"{"contact":[]}"#,
            br#"{"status":"valid","contact":[]}"#,
            true,
        );
        let tag = CorrelationToken::new("durable-update").unwrap();
        let mut op = operation(self.client, &tag, 3);
        op.attempt_limit = 3;
        let account = Account::new(self.identity, self.active);
        let response = self
            .client
            .update_contacts(&op, &account, ContactUpdate::clear(self.client.scope()))
            .await
            .unwrap();
        check_retry(&response.evidence, Purpose::UpdateContacts);
        assert_eq!(response.value.origin(), AccountOrigin::Updated);
        assert!(response.value.usable().is_some());
        assert_eq!(response.value.contacts().unwrap().as_slice().len(), 0);
    }

    pub(super) async fn lookup(&self, url: &str) {
        let post = |nonce: &str, header: &str, body: &[u8]| {
            step(self.peer, "POST", ACCOUNT, header, body)
                .expect_jwk(url, self.point, nonce, br#"{"onlyReturnExisting":true}"#)
                .unwrap()
        };
        reject(self.peer, "Bw", "CA", post);
        // Leave an unused JWK nonce in the pool. The following KID read still needs HEAD.
        let location = format!("Location: {}\r\nReplay-Nonce: Cw\r\n", self.kid());
        self.peer
            .enqueue(
                post("CA", &success(&location, REGISTERED), REGISTERED)
                    .issue_nonce("Cw")
                    .unwrap(),
            )
            .unwrap();

        let tag = CorrelationToken::new("durable-lookup").unwrap();
        let mut op = operation(self.client, &tag, 3);
        op.attempt_limit = 2;
        let reply = self
            .client
            .lookup_account(&op, self.identity)
            .await
            .unwrap();
        check_retry(&reply.evidence, Purpose::NewAccount);
        let AccountLookup::Found(hit) = reply.value else {
            panic!("expected a lookup result after a single verified retry")
        };
        assert_eq!(hit.origin(), AccountOrigin::Lookup);
        assert_eq!(hit.status(), &AccountStatus::Valid);
        assert!(hit.reference().reference().url().as_str().eq(self.kid()));
        // The lookup does not prove that the registration credential was used.
        assert_eq!(
            hit.reference().reference().association(),
            ExternalAssociation::Unproven
        );
        assert!(hit.usable().is_none());
    }

    pub(super) async fn read(&self) {
        self.kid_script(b"", REGISTERED, false);
        let tag = CorrelationToken::new("durable-read").unwrap();
        let mut op = operation(self.client, &tag, 4);
        op.attempt_limit = 3;
        let saved = self.active.as_unconfirmed();
        let account = Account::new(self.identity, saved);
        let reply = self.client.read_account(&op, &account).await.unwrap();
        check_retry(&reply.evidence, Purpose::ReadAccount);
        assert_eq!(reply.value.origin(), AccountOrigin::Read);
        assert_eq!(reply.value.status(), &AccountStatus::Valid);
        assert_eq!(
            reply.value.reference().reference().url(),
            saved.reference().url()
        );
        assert_eq!(
            reply.value.reference().reference().association(),
            ExternalAssociation::Reflected
        );
        assert!(reply.value.usable().is_some());
    }
}

fn reject(
    peer: &MockServer,
    current: &str,
    next: &str,
    post: impl FnOnce(&str, &str, &[u8]) -> Step,
) {
    let problem = br#"{"type":"urn:ietf:params:acme:error:badNonce","status":400}"#;
    let rejection = format!(
        "HTTP/1.1 400 Bad Request\r\nContent-Type: application/problem+json\r\nReplay-Nonce: {next}\r\nContent-Length: {}\r\n\r\n",
        problem.len()
    );
    peer.enqueue(
        post(current, &rejection, problem)
            .issue_nonce(next)
            .unwrap(),
    )
    .unwrap();
}

fn success(location: &str, body: &[u8]) -> String {
    format!(
        "HTTP/1.1 200 OK\r\n{location}Content-Type: application/json\r\nContent-Length: {}\r\n\r\n",
        body.len()
    )
}

fn check_retry(evidence: &Evidence, purpose: Purpose) {
    for row in &evidence.attempts {
        assert!(row.dispatched() && row.handed_off() && row.headers_recorded && row.settled);
        assert!(row.pin.is_none());
    }
    let (first, second) = match evidence.attempts.as_slice() {
        [first, second] if purpose == Purpose::NewAccount => (first, second),
        [first, child, second] if purpose != Purpose::NewAccount => {
            assert_eq!(child.parent, Some(first.id));
            assert_ne!(child.id, first.id);
            assert_ne!(child.id, second.id);
            assert_eq!(child.method, Method::Head);
            assert_eq!(child.purpose, Purpose::NewNonce);
            assert!(child.retry_of.is_none());
            assert_eq!(child.status, Some(200));
            assert_eq!(child.effect, Certainty::NotApplicable);
            (first, second)
        }
        _ => panic!("unexpected number of attempts for this nonce partition"),
    };
    for row in [first, second] {
        assert!(row.parent.is_none());
        assert_eq!(row.method, Method::Post);
        assert_eq!(row.purpose, purpose);
    }
    assert_eq!(first.status, Some(400));
    assert!(first.retry_of.is_none() && first.problem.is_some());
    let rejected = first.rejection.unwrap();
    assert_eq!(rejected.reason, Rejection::BadNonce);
    assert!(rejected.acknowledged);
    assert_ne!(first.id, second.id);
    assert_eq!(second.retry_of, Some(first.id));
    assert_eq!(second.status, Some(200));
    assert!(second.rejection.is_none() && second.problem.is_none());
    if purpose == Purpose::UpdateContacts {
        assert_eq!(first.effect, Certainty::Rejected);
        assert_eq!(second.effect, Certainty::Confirmed);
    } else {
        assert_eq!(first.effect, Certainty::NotApplicable);
        assert_eq!(second.effect, Certainty::NotApplicable);
    }
    assert_eq!(evidence.decisive, Some(second.id));
}
