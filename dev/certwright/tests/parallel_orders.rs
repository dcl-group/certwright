//! Parallel classical issuance under one account (RFC 8555 §§6.2–5, 7.1 and 7.4).
//! Design §§4, 5, 7, 10 and 15. Every grant, peer script and clock is local to one case.
#![cfg(test)]
#![cfg(feature = "https")]

use std::pin::pin;

use aws_lc_rs::signature::EcdsaKeyPair;
use certwright::{
    Certainty, CollectionBudget, DnsNames, Failure, FailureKind, Formats, Observed, OrderInput,
    OrderOrigin, OrderSnapshot, OrderStatus, Purpose, RecordId, Registry, ReleaseKind, Stage,
};
use certwright_mock::{Barrier, Step};

#[path = "parallel_orders/authorization.rs"]
mod authorization;
#[path = "parallel_orders/journal.rs"]
mod journal;
#[path = "parallel_orders/membership.rs"]
mod membership;
#[path = "parallel_orders/peer.rs"]
mod peer;
#[path = "orders/pki.rs"]
mod pki;

use peer::{ACCOUNT, Bound, CHAIN, CREATE, Peer, both};
use pki::{NAMES, chain, leaf, payload, pem, signed};

// RFC 8555 §§7.1.3–4 and 7.4. One overlapping identifier, one shared membership URL.
// Keep the two exact query spellings distinct throughout creation, submission and polling.
const SHARED: &str = "/authorization/apex?name=%2F";
const FIRST: Script = Script {
    names: NAMES,
    members: [SHARED, "/authorization/wildcard"],
    order: "/order/%41?id=%2f&id=%2F",
    finalize: "/finalize/%41?key=%2f",
    chain: CHAIN,
};
const SECOND: Script = Script {
    names: &["leaf.test", "bravo.test"],
    members: [SHARED, "/authorization/bravo"],
    order: "/order/%42?id=%2F&id=%2f",
    finalize: "/finalize/%42?key=%2F",
    chain: "/chain/%42?leaf=%2f",
};
const DISJOINT: Script = Script {
    names: &["alpha.test", "bravo.test"],
    members: ["/authorization/alpha", "/authorization/bravo"],
    ..SECOND
};

struct Script {
    names: &'static [&'static str],
    members: [&'static str; 2],
    order: &'static str,
    finalize: &'static str,
    chain: &'static str,
}

impl Script {
    fn identifiers(&self) -> String {
        let [a, b] = self.names else {
            panic!("expected two names")
        };
        format!(r#"[{{"type":"dns","value":"{a}"}},{{"type":"dns","value":"{b}"}}]"#)
    }

    fn body(&self, p: &Peer, status: &str) -> String {
        let certificate = if status == "valid" {
            format!(r#","certificate":"{}""#, p.url(self.chain))
        } else {
            String::new()
        };
        format!(
            r#"{{"status":"{status}","expires":"2030-01-02T00:00:00Z","identifiers":{},"authorizations":["{}","{}"],"finalize":"{}"{certificate}}}"#,
            self.identifiers(),
            p.url(self.members[0]),
            p.url(self.members[1]),
            p.url(self.finalize)
        )
    }

    fn create(&self, p: &Peer, nonce: &str, next: Option<&str>) -> OrderInput {
        self.create_as(p, nonce, next, "ready")
    }

    fn create_as(&self, p: &Peer, nonce: &str, next: Option<&str>, status: &str) -> OrderInput {
        p.nonce(nonce);
        let input = format!(r#"{{"identifiers":{}}}"#, self.identifiers());
        p.enqueue(
            p.post(
                CREATE,
                nonce,
                &input,
                &self.body(p, status),
                next,
                Some(self.order),
            )
            .effect(),
        );
        OrderInput::new(DnsNames::parse(self.names.iter().copied(), p.client.limits()).unwrap())
    }

    fn submission(
        &self,
        p: &Peer,
        nonce: &str,
        der: &[u8],
        status: &str,
        next: Option<&str>,
    ) -> Step {
        let response = self.body(p, status);
        p.post(self.finalize, nonce, &payload(der), &response, next, None)
            .effect()
    }

    fn check(
        &self,
        p: &Peer,
        result: &Observed<OrderSnapshot>,
        origin: OrderOrigin,
        status: &OrderStatus,
    ) {
        let order = &result.value;
        let observed = order.observation();
        let intent = order.reference().intent();
        let row = result.evidence.decisive_attempt().unwrap();
        let (purpose, effect) = match origin {
            OrderOrigin::Created => {
                assert_eq!(intent.operation(), result.evidence.operation);
                assert_eq!(intent.creation(), observed.observed_by());
                (Purpose::NewOrder, Certainty::Confirmed)
            }
            OrderOrigin::Finalized => {
                assert_eq!(
                    row.pin.as_ref().unwrap().released,
                    Some(ReleaseKind::Settled)
                );
                (Purpose::Finalize, Certainty::Confirmed)
            }
            OrderOrigin::Read => (Purpose::ReadOrder, Certainty::NotApplicable),
            _ => panic!("unexpected order origin"),
        };
        assert_eq!(
            (row.purpose, row.effect, row.stage),
            (purpose, effect, Stage::Validated)
        );
        assert_eq!(row.issuance.creation(), Some(intent.creation()));
        assert_eq!(observed.observed_by().attempt(), row.id);
        assert_eq!(observed.origin(), origin);
        assert_eq!(order.status(), status);
        assert_eq!(intent.account().claim(), &p.claim);
        assert!(intent.account().url().as_str().eq(&p.url(ACCOUNT)));
        assert!(order.reference().url().as_str().eq(&p.url(self.order)));
        assert!(
            observed
                .details()
                .finalize()
                .as_str()
                .eq(&p.url(self.finalize))
        );
        assert!(
            order
                .identifiers()
                .iter()
                .map(certwright::DnsName::as_str)
                .eq(self.names.iter().copied())
        );
        assert!(
            order
                .authorizations()
                .iter()
                .map(|a| a.url().as_str())
                .eq(self.members.map(|path| p.url(path)))
        );
        if *status == OrderStatus::Valid {
            let certificate = order.certificate().unwrap();
            assert!(certificate.url().as_str().eq(&p.url(self.chain)));
            assert_eq!(certificate.order().observed_by(), observed.observed_by());
        }
    }
}

// Both cold parents have a committed debit and head before either can publish its 201.
// The second still needs its own HEAD. It cannot borrow the first unvalidated reply's nonce.
fn create_pair(p: &Peer, account: &Bound<'_>, other: &Script) -> [OrderSnapshot; 2] {
    let a = p.op(2);
    let b = p.op(2);
    let mut first = pin!(
        p.client
            .new_order(&a, account, FIRST.create(p, "Aw", Some("BQ")))
    );
    let mut second = pin!(p.client.new_order(&b, account, other.create(p, "BA", None)));
    p.park(&p.gates.headers, first.as_mut());
    p.park(&p.gates.headers, second.as_mut());
    p.log().pending(&[a.operation, b.operation]);
    let right = p.run(&b, second).unwrap();
    p.log().pending(&[a.operation]);
    let left = p.run(&a, first).unwrap();
    FIRST.check(p, &left, OrderOrigin::Created, &OrderStatus::Ready);
    other.check(p, &right, OrderOrigin::Created, &OrderStatus::Ready);
    assert_ne!(left.evidence.operation, right.evidence.operation);
    assert_ne!(
        left.value.reference().intent().creation(),
        right.value.reference().intent().creation()
    );
    p.log().totals(7, 1, 0, 0);
    [left.value, right.value]
}

fn local(failure: &Failure, kind: FailureKind) {
    assert_eq!(
        (failure.kind, failure.stage, failure.effect),
        (kind, Stage::Local, Certainty::Unsent)
    );
    assert!(failure.evidence.attempts.is_empty());
}

fn blocked(p: &Peer, account: &Bound<'_>, order: &OrderSnapshot, der: &[u8], kind: FailureKind) {
    let op = p.op(1);
    let ready = order.ready().unwrap();
    let failure = p
        .run(&op, p.client.finalize_csr(&op, account, &ready, der))
        .unwrap_err();
    local(&failure, kind);
}

// RFC 8555 §§6.3 and 7.4.2. A separate one-credit grant must fetch only the surviving primary.
fn finish(
    p: &Peer,
    account: &Bound<'_>,
    processing: &OrderSnapshot,
    key: &EcdsaKeyPair,
    nonce: &str,
) {
    p.enqueue(p.post(
        FIRST.order,
        nonce,
        "",
        &FIRST.body(p, "valid"),
        Some("Cg"),
        None,
    ));
    let op = p.op(1);
    let issued = p
        .run(
            &op,
            p.client.read_order(&op, account, processing.reference()),
        )
        .unwrap();
    FIRST.check(p, &issued, OrderOrigin::Read, &OrderStatus::Valid);
    assert_eq!(
        issued.value.reference().intent().creation(),
        processing.reference().intent().creation()
    );
    let certificate = issued.value.certificate().unwrap();
    let grant = CollectionBudget::new(
        RecordId::new([5; 16]).unwrap(),
        RecordId::new([6; 16]).unwrap(),
        certificate.order().details().expires().unwrap(),
        1,
        p.client.limits(),
    )
    .unwrap();
    let [end, ca] = chain(key);
    let body = pem(&end) + &pem(&ca);
    p.enqueue(p.post(CHAIN, "Cg", "", &body, None, None));
    let op = p.op(1);
    let primary = p
        .run(
            &op,
            p.client
                .download(&op, account, certificate, &Formats::PemChain, &grant),
        )
        .unwrap();
    assert!(primary.value.pem() == body.as_bytes() && primary.value.source() == certificate.url());
    let row = primary.evidence.decisive_attempt().unwrap();
    assert_eq!(
        (row.purpose, row.effect, row.body_bytes),
        (
            Purpose::Download,
            Certainty::NotApplicable,
            Some(body.len())
        )
    );
}

#[test]
fn independent_submission_keeps_its_pin_and_nonce_after_the_other_order_issues() {
    both(12, &[3, 5, 7, 9, 10], |p, account, wrong| {
        parallel(p, account, wrong, false);
        p.log().totals(12, 3, 0, 0);
    });
}

#[test]
fn a_truncated_submission_fences_only_its_order_and_keeps_its_pin() {
    both(14, &[3, 5, 7, 9, 12], |p, account, wrong| {
        parallel(p, account, wrong, true);
        p.log().totals(14, 2, 1, 1);
    });
}

// One signer and journal, two different caller-approved keys. Hold the first signed
// request just before its debit while the peer accepts the second submission.
fn parallel(p: &Peer, account: &Bound<'_>, wrong: &Bound<'_>, lose_reply: bool) {
    let [first, second] = create_pair(p, account, &DISJOINT);
    let key = leaf();
    let left = signed(&key, FIRST.names);
    let other_key = leaf();
    let right = signed(&other_key, DISJOINT.names);
    blocked(p, account, &first, &right, FailureKind::InvalidInput);
    blocked(p, account, &second, &left, FailureKind::InvalidInput);
    blocked(p, wrong, &first, &left, FailureKind::BindingMismatch);

    let a = p.op(1);
    let ready = first.ready().unwrap();
    let mut held = pin!(p.client.finalize_csr(&a, account, &ready, &left));
    p.park(&p.gates.dispatch, held.as_mut());
    p.nonce("Bg");
    let step = DISJOINT.submission(p, "Bg", &right, "valid", Some("Bw"));
    p.enqueue(if lose_reply {
        step.disconnect_at(Barrier::AfterBody(9)).unwrap()
    } else {
        step
    });
    let b = p.op(2);
    let right_ready = second.ready().unwrap();
    let mut submission = pin!(p.client.finalize_csr(&b, account, &right_ready, &right));
    p.park(&p.gates.headers, submission.as_mut());
    p.log().pending(&[b.operation]);
    let first_pin = p.log().pin_for(a.operation);
    let second_pin = p.log().pin_for(b.operation);
    p.drive(p.inventory.revalidate_pin(&first_pin)).unwrap();
    p.drive(p.inventory.revalidate_pin(&second_pin)).unwrap();
    let other = p.run(&b, submission);
    let nonce = if lose_reply {
        reconcile(p, account, &second, &right, &other.unwrap_err());
        "CQ"
    } else {
        let issued = other.unwrap();
        DISJOINT.check(p, &issued, OrderOrigin::Finalized, &OrderStatus::Valid);
        assert!(second.ready().is_none());
        "Bw"
    };
    p.drive(p.inventory.revalidate_pin(&first_pin)).unwrap();
    assert!(first.ready().is_some());
    p.enqueue(FIRST.submission(p, "BQ", &left, "processing", None));
    let submitted = p.run(&a, held).unwrap();
    FIRST.check(
        p,
        &submitted,
        OrderOrigin::Finalized,
        &OrderStatus::Processing,
    );
    assert_eq!(
        submitted.value.reference().intent().creation(),
        first.reference().intent().creation()
    );
    finish(p, account, &submitted.value, &key, nonce);
    if lose_reply {
        p.drive(p.inventory.revalidate_pin(&second_pin)).unwrap();
    }
}

// Design §§5.5 and 10.3. Keep the uncertain pin while the fresh operation is fenced.
fn reconcile(p: &Peer, account: &Bound<'_>, second: &OrderSnapshot, right: &[u8], lost: &Failure) {
    assert_eq!(
        (lost.kind, lost.stage, lost.effect),
        (
            FailureKind::InvalidResponse,
            Stage::Headers,
            Certainty::Unknown
        )
    );
    let row = lost.evidence.decisive_attempt().unwrap();
    assert!(row.body_bytes.is_none() && row.pin.as_ref().unwrap().released.is_none());
    // The truncated response's nonce must not be cached. A ready reread cannot
    // exclude a delayed effect or authorize even the identical submission.
    p.nonce("CA");
    p.enqueue(p.post(
        DISJOINT.order,
        "CA",
        "",
        &DISJOINT.body(p, "ready"),
        Some("CQ"),
        None,
    ));
    let op = p.op(2);
    let fresh = p
        .run(&op, p.client.read_order(&op, account, second.reference()))
        .unwrap();
    DISJOINT.check(p, &fresh, OrderOrigin::Read, &OrderStatus::Ready);
    let op = p.op(1);
    let refusal = p
        .run(
            &op,
            p.client
                .finalize_csr(&op, account, &fresh.value.ready().unwrap(), right),
        )
        .unwrap_err();
    assert_eq!(
        (refusal.kind, refusal.stage, refusal.effect),
        (
            FailureKind::PolicyDenied,
            Stage::Allocated,
            Certainty::Unsent
        )
    );
    let fenced = refusal.evidence.decisive_attempt().unwrap();
    assert_eq!(
        fenced.pin.as_ref().unwrap().released,
        Some(ReleaseKind::Fenced)
    );
}
