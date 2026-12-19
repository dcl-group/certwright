//! Capture response times and parent associations without saving live permissions (design §10.1).

use std::{sync::atomic::Ordering, time::Duration};

use certwright::{
    AccountRecord, AuthorizationRecord, CertificateRecord, ChallengeRecord, OrderRecord,
    OrderSnapshot, RecordId, RecordVersion, ResumeError,
};

use super::{
    ORDER, Peer, Reply, both,
    dns::{ORDINARY, STAR},
    download::issued,
    peer::{NOW, masked},
    pki::leaf,
};

pub(super) fn version(byte: u8, revision: u64) -> RecordVersion {
    RecordVersion::new(RecordId::new([byte; 16]).unwrap(), revision)
}

impl Peer {
    pub(super) fn project(&self, order: &OrderSnapshot) -> OrderRecord {
        let limits = self.client.limits();
        let routes = &self.routes;
        let obs = order.observation();
        let account = AccountRecord::new(
            version(90, 5),
            order.reference().intent().account(),
            obs.observed_at(),
            "valid",
            None,
            routes,
            limits,
        )
        .unwrap();
        let revision = version(91, obs.revision());
        let record =
            OrderRecord::from_observation(revision, &account, obs, routes, limits).unwrap();
        assert_eq!(record.observed_at(), obs.observed_at());
        let bytes = record.encode().unwrap();
        masked(&bytes);
        let recovered = OrderRecord::decode(
            bytes.as_bytes(),
            revision,
            &account,
            order.reference(),
            routes,
            limits,
        )
        .unwrap();
        assert_eq!(
            record.reference().details(),
            recovered.reference().details()
        );
        assert_eq!(recovered.encode().unwrap().as_bytes(), bytes.as_bytes());
        record
    }
}

// RFC 8555 §§7.1.4 and 7.1.5. Two identical observations can have different attempt IDs even
// at the same UTC instant. A newer challenge response has its own status and receipt time.
#[test]
fn challenge_projection_checks_parent_attempts_and_excludes_the_actual_token_and_problem() {
    both(9, &[3, 5], |p, account| {
        let order = p.profiled_order(account, "pending");
        let parent = p.project(&order);
        let (routes, limits) = (&p.routes, p.client.limits());
        let project = |revision, snapshot| {
            AuthorizationRecord::from_snapshot(
                version(92, revision),
                &parent,
                snapshot,
                routes,
                limits,
            )
            .unwrap()
        };
        let observed = ORDINARY.observe(p, account, &order, "pending", ("BA", "BQ"));
        let previous = project(7, &observed);
        let repeated = ORDINARY.observe(p, account, &order, "pending", ("BQ", "Bg"));
        let current = project(8, &repeated);
        assert_eq!(previous.observed_at(), current.observed_at());
        let wildcard = STAR.observe(p, account, &order, "pending", ("Bg", "Bw"));
        let other =
            AuthorizationRecord::from_snapshot(version(93, 1), &parent, &wildcard, routes, limits)
                .unwrap();
        assert_eq!(current.base(), other.base());
        assert!(!current.wildcard() && other.wildcard());
        let selected = repeated.challenge().unwrap();
        let save = |parent, reference| {
            ChallengeRecord::from_reference(version(94, 1), parent, reference, routes, limits)
        };
        for wrong in [&previous, &other] {
            assert_eq!(
                save(wrong, selected).unwrap_err(),
                ResumeError::BindingMismatch
            );
        }
        let initial = save(&current, selected).unwrap();
        assert_eq!(initial.observed_at(), current.observed_at());
        assert!(initial.status().eq("pending"));

        p.utc.store(NOW + 1, Ordering::Relaxed);
        let body = ORDINARY.challenge_body(p, "processing");
        let path = selected
            .url()
            .as_str()
            .strip_prefix(&p.server.origin())
            .unwrap();
        p.queue(p.kid(path, "Bw", "", &Reply::json(200, &body)));
        let direct = p
            .run(p.client.read_challenge(&p.op(), account, selected))
            .unwrap()
            .value;
        let updated = ChallengeRecord::from_reference(
            version(94, 2),
            &current,
            direct.reference(),
            routes,
            limits,
        )
        .unwrap();
        assert_eq!(updated.observed_at(), direct.observation().observed_at());
        assert_eq!(
            updated
                .observed_at()
                .duration_since(initial.observed_at())
                .unwrap(),
            Duration::from_secs(1)
        );
        assert!(updated.status().eq("processing"));
        let bytes = updated.encode().unwrap();
        let text = std::str::from_utf8(bytes.as_bytes()).unwrap();
        for marker in [
            "token",
            ORDINARY.token,
            "remote-recheck",
            "detail",
            "problem",
        ] {
            assert!(!text.contains(marker));
        }
        let restored = ChallengeRecord::decode(
            bytes.as_bytes(),
            updated.version(),
            &current,
            selected.url(),
            routes,
            limits,
        )
        .unwrap();
        assert_eq!(restored.parent(), current.version());
        assert_eq!(restored.encode().unwrap().as_bytes(), bytes.as_bytes());
        masked(&restored);
    });
}

#[test]
fn identical_order_representations_do_not_make_live_parent_revisions_interchangeable() {
    both(7, &[3, 5], |p, account| {
        let created = p.profiled_order(account, "pending");
        let previous = p.project(&created);
        let response = p.order("pending", super::ECHO);
        p.queue(p.kid(ORDER, "BA", "", &Reply::json(200, &response).nonce("BQ")));
        let read = p
            .run(p.client.read_order(&p.op(), account, created.reference()))
            .unwrap()
            .value;
        let current = p.project(&read);
        let auth = ORDINARY.observe(p, account, &read, "pending", ("BQ", "Bg"));
        let save = |parent| {
            AuthorizationRecord::from_snapshot(
                version(92, 1),
                parent,
                &auth,
                &p.routes,
                p.client.limits(),
            )
        };
        assert_eq!(previous.observed_at(), current.observed_at());
        assert_eq!(
            previous.reference().details(),
            current.reference().details()
        );
        assert_eq!(save(&previous).unwrap_err(), ResumeError::BindingMismatch);
        let saved = save(&current).unwrap();
        assert_eq!(saved.parent(), current.version());
        assert_eq!(saved.name(), auth.observation().name());
    });
}

#[test]
fn certificate_projection_preserves_the_observed_source_and_pinned_issuance() {
    both(9, &[3, 5, 7], |p, account| {
        let (routes, limits) = (&p.routes, p.client.limits());
        let valid = issued(p, account, &leaf());
        let reference = valid.certificate().unwrap();
        let revision = version(95, 4);
        let issuance = RecordId::new([96; 16]).unwrap();
        let save = |parent| {
            CertificateRecord::from_reference(revision, parent, reference, issuance, routes, limits)
        };
        let parent = p.project(&valid);
        let certificate = save(&parent).unwrap();
        let bytes = certificate.encode().unwrap();
        let restored = CertificateRecord::decode(
            bytes.as_bytes(),
            revision,
            &parent,
            reference.url(),
            issuance,
            routes,
            limits,
        )
        .unwrap();
        assert_eq!(restored.url(), reference.url());
        assert_eq!(restored.issuance(), issuance);
        assert_eq!(restored.observed_at(), parent.observed_at());
        assert_eq!(restored.encode().unwrap().as_bytes(), bytes.as_bytes());
        p.nonce("BQ");
        p.queue(p.kid(ORDER, "BQ", "", &Reply::json(200, &p.order("valid", ""))));
        let read = p
            .run(p.client.read_order(&p.op(), account, valid.reference()))
            .unwrap()
            .value;
        assert_eq!(
            save(&p.project(&read)).unwrap_err(),
            ResumeError::BindingMismatch
        );
    });
}
