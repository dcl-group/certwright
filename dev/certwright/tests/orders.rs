//! Public order operations against an independent TLS peer (design §§3.2, 7 and 10.3).
#![cfg(test)]
#![cfg(feature = "https")]

use std::time::{Duration, UNIX_EPOCH};

use certwright::{
    Certainty, DnsName, DnsNames, ObservationId, Observed, OrderInput, OrderOrigin, OrderSnapshot,
    OrderStatus, Purpose, Stage,
};

#[path = "orders/alternates.rs"]
mod alternates;
#[path = "orders/collection.rs"]
mod collection;
#[path = "orders/creation.rs"]
mod creation;
#[path = "orders/dns.rs"]
mod dns;
#[path = "orders/download.rs"]
mod download;
#[path = "orders/finalize.rs"]
mod finalize;
#[path = "orders/ledger.rs"]
mod ledger;
#[path = "orders/listing.rs"]
mod listing;
#[cfg(feature = "mtc")]
#[path = "orders/mtc.rs"]
mod mtc;
#[cfg(feature = "mtc")]
#[path = "../examples/mtc/fixture.rs"]
mod mtc_fixture;
#[path = "orders/peer.rs"]
mod peer;
#[path = "orders/pki.rs"]
mod pki;
#[path = "orders/preflight.rs"]
mod preflight;
#[path = "orders/read.rs"]
mod read;
#[path = "orders/records.rs"]
mod records;
#[path = "orders/renewal.rs"]
mod renewal;

use peer::{ACCOUNT, Bound, EXPIRY, NEW_ORDER, PROFILE, Peer, Reply, both, cold, head, post};

// RFC 8555 §§6.4, 7.1.3 and 7.4. Match the exact origin-form and protected URL separately.
const ORDER: &str = "/order/%41?v=%2f&v=%2F";
const FINALIZE: &str = "/issue/%61?ref=%2F&ref=%2f";
const APEX: &str = "/authz/apex?x=%2F";
const WILDCARD: &str = "/authz/wildcard?x=%2f";
const CERTIFICATE: &str = "/chain/%41?leaf=%2F";

// RFC 8555 §7.4 and ACME Profiles draft 03 §4. Expected payloads are independent wire literals.
const CREATE: &str =
    r#"{"identifiers":[{"type":"dns","value":"leaf.test"},{"type":"dns","value":"*.leaf.test"}]}"#;
const PROFILED: &str = r#"{"identifiers":[{"type":"dns","value":"leaf.test"},{"type":"dns","value":"*.leaf.test"}],"profile":"private-\"TLS\\β"}"#;
const ECHO: &str = r#","profile":"private-\"TLS\\β""#;

impl Peer {
    fn input(&self) -> OrderInput {
        OrderInput::new(
            DnsNames::parse(["Leaf.TEST", "*.LEAF.test"], self.client.limits()).unwrap(),
        )
    }

    fn profiled(&self) -> OrderInput {
        let directory = self.client.cached_directory().unwrap().unwrap();
        let selection = directory
            .select_profile(PROFILE, self.client.limits())
            .unwrap();
        self.input().with_profile(selection)
    }

    // RFC 8555 §7.1.3 and RFC 3339 §5.6. Echo the same names in the opposite order and case.
    fn order(&self, status: &str, extra: &str) -> String {
        let origin = self.server.origin();
        let certificate = if status == "valid" {
            format!(r#","certificate":"{origin}{CERTIFICATE}""#)
        } else {
            String::new()
        };
        format!(
            r#"{{
                "status":"{status}",
                "identifiers":[{{"type":"dns","value":"*.LEAF.test"}},{{"type":"dns","value":"LEAF.TEST"}}],
                "expires":"2030-01-02T03:00:00+03:00",
                "notBefore":"2030-01-01T00:00:00Z",
                "notAfter":"2030-02-01T00:00:00Z",
                "authorizations":["{origin}{APEX}","{origin}{WILDCARD}"],
                "finalize":"{origin}{FINALIZE}"{certificate}{extra}
            }}"#
        )
    }

    // Same listener, distinct origin. No step authorizes a request there.
    fn denied_certificate(&self) -> String {
        let original = self.url(CERTIFICATE);
        let denied = original.replacen("localhost", "127.0.0.1", 1);
        assert!(!original.eq(&denied));
        denied
    }

    // The first KID operation starts cold despite the validated registration nonce.
    fn created(&self, account: &Bound<'_>, status: &str) -> OrderSnapshot {
        let body = self.order(status, "");
        self.nonce("Aw");
        self.queue(self.kid(NEW_ORDER, "Aw", CREATE, &located(&body)).effect());
        let created = self
            .run(self.client.new_order(&self.op(), account, self.input()))
            .unwrap();
        cold(&created.evidence);
        self.check_order(&created, OrderOrigin::Created);
        assert!(created.value.status().as_str().eq(status));
        created.value
    }

    fn profiled_order(&self, account: &Bound<'_>, status: &str) -> OrderSnapshot {
        let body = self.order(status, ECHO);
        self.nonce("Aw");
        self.queue(
            self.kid(NEW_ORDER, "Aw", PROFILED, &located(&body).nonce("BA"))
                .effect(),
        );
        let created = self
            .run(self.client.new_order(&self.op(), account, self.profiled()))
            .unwrap();
        cold(&created.evidence);
        self.check_order(&created, OrderOrigin::Created);
        assert!(created.value.status().as_str().eq(status));
        assert!(
            created
                .value
                .reference()
                .intent()
                .requested_profile()
                .is_some_and(|s| s == PROFILE)
        );
        assert!(
            created
                .value
                .observation()
                .details()
                .selected_profile()
                .is_some_and(|s| s == PROFILE)
        );
        created.value
    }

    fn check_order(&self, observed: &Observed<OrderSnapshot>, origin: OrderOrigin) {
        let (purpose, path, status, effect) = match origin {
            OrderOrigin::Created => (Purpose::NewOrder, NEW_ORDER, 201, Certainty::Confirmed),
            OrderOrigin::Read => (Purpose::ReadOrder, ORDER, 200, Certainty::NotApplicable),
            OrderOrigin::Finalized => (Purpose::Finalize, FINALIZE, 200, Certainty::Confirmed),
            _ => panic!("unexpected order origin"),
        };
        let row = post(&observed.evidence, purpose, status, effect);
        assert_eq!(row.stage, Stage::Validated);
        assert!(head(row).target().as_str().eq(&self.url(path)));
        let snapshot = &observed.value;
        let observation = snapshot.observation();
        let reference = snapshot.reference();
        let intent = reference.intent();
        let id = ObservationId::new(observed.evidence.journal.unwrap(), row.id);
        assert_eq!(observation.observed_by(), id);
        assert_eq!(observation.observed_at(), head(row).observed_at());
        assert_eq!(observation.origin(), origin);
        assert_ne!(observation.revision(), 0);
        assert_eq!(row.issuance.creation(), Some(intent.creation()));
        assert_eq!(row.issuance.order().unwrap().observed_by(), id);
        assert_eq!(
            row.issuance.order().unwrap().details(),
            observation.details()
        );
        assert_eq!(reference.details(), Some(observation.details()));
        if origin == OrderOrigin::Created {
            assert_eq!(intent.creation(), id);
            assert_eq!(intent.operation(), observed.evidence.operation);
            assert!(
                head(row)
                    .info()
                    .location()
                    .is_some_and(|url| url == self.url(ORDER))
            );
        } else {
            assert_ne!(intent.creation(), id);
            assert_ne!(intent.operation(), observed.evidence.operation);
        }
        assert!(reference.url().as_str().eq(&self.url(ORDER)));
        assert!(intent.account().url().as_str().eq(&self.url(ACCOUNT)));
        assert_eq!(intent.account().claim(), &self.claim);
        assert!(
            snapshot
                .identifiers()
                .iter()
                .map(DnsName::as_str)
                .eq(["leaf.test", "*.leaf.test"])
        );
        assert!(
            observation
                .details()
                .finalize()
                .as_str()
                .eq(&self.url(FINALIZE))
        );
    }
}

fn located(body: &str) -> Reply<'_> {
    Reply::json(201, body).field("Location", ORDER)
}

// RFC 8555 §§6.3, 7.1.3 and 7.4. No automatic authorization work, implicit poll or CSR.
#[test]
fn explicit_profile_and_independent_empty_read_bind_the_same_order() {
    both(6, &[3, 5], |p, account| {
        let pending = p.profiled_order(account, "pending");
        assert_eq!(pending.status(), &OrderStatus::Pending);
        assert!(pending.ready().is_none() && pending.certificate().is_none());
        let prior = pending.observation();
        assert_eq!(
            prior.details().expires(),
            UNIX_EPOCH.checked_add(Duration::from_secs(EXPIRY))
        );
        assert_eq!(prior.details().not_before(), Some(prior.observed_at()));
        assert_eq!(
            prior.details().not_after(),
            prior
                .observed_at()
                .checked_add(Duration::from_hours(31 * 24))
        );
        let [first, second] = pending.authorizations() else {
            panic!("expected two scoped authorizations")
        };
        assert!(
            first.url().as_str().eq(&p.url(APEX)) && second.url().as_str().eq(&p.url(WILDCARD))
        );
        assert_eq!(first.order().observed_by(), prior.observed_by());
        assert_eq!(second.order().observed_by(), prior.observed_by());

        let reordered = p.order("ready", ECHO).replace(
            &format!(r#""{}","{}""#, p.url(APEX), p.url(WILDCARD)),
            &format!(r#""{}","{}""#, p.url(WILDCARD), p.url(APEX)),
        );
        p.queue(p.kid(ORDER, "BA", "", &Reply::json(200, &reordered)));
        let read = p
            .run(p.client.read_order(&p.op(), account, pending.reference()))
            .unwrap();
        assert_eq!(read.evidence.attempts.len(), 1);
        p.check_order(&read, OrderOrigin::Read);
        assert_eq!(read.value.status(), &OrderStatus::Ready);
        let ready = read.value.ready().unwrap();
        assert!(ready.observation().revision() > prior.revision());
        assert_eq!(
            read.value.reference().intent().creation(),
            prior.observed_by()
        );
        assert!(
            ready
                .observation()
                .details()
                .selected_profile()
                .is_some_and(|name| name == PROFILE)
        );
        assert!(
            read.value.authorizations()[0]
                .url()
                .as_str()
                .eq(&p.url(WILDCARD))
        );
        assert_eq!(pending.status(), &OrderStatus::Pending);
    });
}
