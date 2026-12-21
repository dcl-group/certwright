//! Two pending DNS-01 authorizations share one caller-owned TXT set (design §§7.2–7.4).

use std::{collections::BTreeSet, future::ready};

use aws_lc_rs::digest::{SHA256, digest};
use base64ct::{Base64UrlUnpadded, Encoding};
use certwright::{
    AuthorizationRef, AuthorizationSnapshot, AuthorizationStatus, Certainty, ChallengeSnapshot,
    ChallengeStatus, Dns01Material, DnsApproval, FailureKind, ObservationId, Observed, OrderOrigin,
    OrderSnapshot, OrderStatus, Purpose, Relation, Stage,
};

use super::{
    APEX, Bound, CERTIFICATE, ECHO, FINALIZE, ORDER, PROFILE, Peer, Reply, WILDCARD, both, head,
    peer::{delay, local, masked},
    pki::{NAMES, leaf, payload, signed},
    post,
};

// RFC 8555 §§7.1.4, 7.5.1 and 8.4. Only the base name is returned. The wildcard flag
// distinguishes the siblings. Treat each synthetic token as literal ASCII.
const OWNER: &str = "_acme-challenge.leaf.test";

#[derive(Clone, Copy)]
pub(super) struct Choice {
    authorization: &'static str,
    challenge: &'static str,
    pub(super) token: &'static str,
    wildcard: bool,
}

pub(super) const ORDINARY: Choice = Choice {
    authorization: APEX,
    challenge: "/dns/%61?ref=%2F&ref=%2f",
    token: "private-apex-token_12345X",
    wildcard: false,
};
pub(super) const STAR: Choice = Choice {
    authorization: WILDCARD,
    challenge: "/dns/%62?ref=%2f&ref=%2F",
    token: "private-wild-token_1234Z",
    wildcard: true,
};

// RFC 7638 §3, RFC 7518 §§6.2.1.2–3 and RFC 8555 §§8.1 and 8.4 (erratum 7565).
// Start with the independently provisioned point, including both fixed-width coordinates.
// Never use the client's JWK, SPKI fingerprint, thumbprint or DNS encoder as the oracle.
fn expected_txt(point: &[u8], token: &str) -> String {
    fn encode(input: &[u8]) -> String {
        let mut out = [0; 43];
        Base64UrlUnpadded::encode(input, &mut out)
            .unwrap()
            .to_owned()
    }
    let [4, coordinates @ ..] = point else {
        panic!("expected an uncompressed point")
    };
    assert_eq!(coordinates.len(), 64);
    let (x, y) = coordinates.split_at(32);
    let jwk = format!(
        r#"{{"crv":"P-256","kty":"EC","x":"{}","y":"{}"}}"#,
        encode(x),
        encode(y)
    );
    let thumbprint = encode(digest(&SHA256, jwk.as_bytes()).as_ref());
    let authorization = format!("{token}.{thumbprint}");
    encode(digest(&SHA256, authorization.as_bytes()).as_ref())
}

impl Choice {
    fn member<'a>(self, p: &Peer, order: &'a OrderSnapshot) -> &'a AuthorizationRef {
        order
            .authorizations()
            .iter()
            .find(|reference| reference.url().as_str() == p.url(self.authorization))
            .unwrap()
    }

    // RFC 8555 §§7.1.5, 8.2 and 8.4 (erratum 5732). An embedded error while processing
    // remains diagnostic. Only a separate authorization observation establishes success.
    pub(super) fn challenge_body(self, p: &Peer, status: &str) -> String {
        let url = p.url(self.challenge);
        let token = self.token;
        let extra = match status {
            "valid" => r#","validated":"2030-01-01T00:00:00Z""#,
            "processing" => {
                r#","error":{"type":"urn:ietf:params:acme:error:dns","detail":"remote-recheck"}"#
            }
            _ => "",
        };
        format!(r#"{{"type":"dns-01","url":"{url}","status":"{status}","token":"{token}"{extra}}}"#)
    }

    // RFC 8555 §7.1.4, erratum 6364. Explicit false is allowed on the non-wildcard.
    fn authorization_body(self, p: &Peer, status: &str, challenge: &str) -> String {
        let other = if status == "pending" && !self.wildcard {
            format!(
                r#"{{"type":"http-01","url":"{}","status":"pending","token":"private-unused-token_123"}},"#,
                p.url("/unused")
            )
        } else {
            String::new()
        };
        let wildcard = self.wildcard;
        format!(
            r#"{{
            "identifier":{{"type":"dns","value":"LEAF.TEST"}},"wildcard":{wildcard},
            "status":"{status}","expires":"2030-01-03T00:00:00Z",
            "challenges":[{other}{challenge}]
        }}"#
        )
    }

    pub(super) fn observe(
        self,
        p: &Peer,
        account: &Bound<'_>,
        order: &OrderSnapshot,
        status: &str,
        (input, output): (&str, &'static str),
    ) -> AuthorizationSnapshot {
        let challenge = self.challenge_body(p, status);
        let body = self.authorization_body(p, status, &challenge);
        let reply = Reply::json(200, &body).nonce(output);
        p.queue(p.kid(self.authorization, input, "", &reply));
        let member = self.member(p, order);
        let read = p
            .run(p.client.read_authorization(&p.op(), account, member))
            .unwrap();
        assert_eq!(read.evidence.attempts.len(), 1);
        let row = post(
            &read.evidence,
            Purpose::ReadAuthorization,
            200,
            Certainty::NotApplicable,
        );
        assert_eq!(row.stage, Stage::Validated);
        let facts = read.value.observation();
        let id = ObservationId::new(read.evidence.journal.unwrap(), row.id);
        assert_eq!(row.issuance.authorization().unwrap().observed_by(), id);
        assert_eq!(facts.observed_by(), id);
        assert_eq!(facts.creation(), order.reference().intent().creation());
        assert_eq!(facts.url(), member.url());
        assert_eq!(facts.observed_at(), head(row).observed_at());
        assert!(facts.name().base().eq("leaf.test"));
        assert_eq!(facts.name().is_wildcard(), self.wildcard);
        assert!(facts.status().as_str().eq(status));
        if status == "pending" {
            let selected = read.value.challenge().unwrap();
            assert!(selected.url().as_str().eq(&p.url(self.challenge)));
            assert_eq!(selected.authorization_observation().observed_by(), id);
            assert_eq!(selected.details().status(), &ChallengeStatus::Pending);
        } else {
            assert_eq!(read.value.status(), &AuthorizationStatus::Valid);
            assert!(facts.expires().unwrap() > facts.observed_at());
            assert!(read.value.challenge().is_none());
        }
        read.value
    }

    fn material(
        self,
        p: &Peer,
        order: &OrderSnapshot,
        auth: &AuthorizationSnapshot,
    ) -> Dns01Material {
        let local = p
            .run(ready(p.client.dns01(&p.op(), p.account_key(), order, auth)))
            .unwrap();
        assert!(local.evidence.attempts.is_empty() && local.evidence.journal.is_none());
        let material = local.value;
        assert!(material.owner().eq(OWNER));
        assert!(material.value().eq(&expected_txt(&p.point, self.token)));
        assert_eq!(material.challenge().url(), auth.challenge().unwrap().url());
        let debug = format!("{material:#?}");
        assert!(!debug.contains(self.token) && !debug.contains(material.value()));
        material
    }

    fn response<'a>(self, body: &'a str, next: &'static str) -> Reply<'a> {
        Reply::json(200, body)
            .field("Link", &format!(r#"<{}>; rel="up""#, self.authorization))
            .field("Retry-After", "0")
            .nonce(next)
    }

    fn checked(
        self,
        p: &Peer,
        observed: &Observed<ChallengeSnapshot>,
        parent: ObservationId,
        purpose: Purpose,
        effect: Certainty,
    ) {
        let row = post(&observed.evidence, purpose, 200, effect);
        assert_eq!(observed.evidence.attempts.len(), 1);
        assert_eq!(row.stage, Stage::Validated);
        delay(row, 0);
        let [up] = head(row).info().links() else {
            panic!("expected one parent relation")
        };
        assert_eq!(up.relations(), &[Relation::Up]);
        assert!(up.target().eq(&p.url(self.authorization)));
        let facts = observed.value.observation();
        let id = ObservationId::new(observed.evidence.journal.unwrap(), row.id);
        assert_eq!(row.issuance.challenge().unwrap().observed_by(), id);
        assert_eq!(facts.observed_by(), id);
        assert_eq!(facts.observed_at(), head(row).observed_at());
        assert_eq!(facts.authorization(), parent);
        assert!(facts.details().url().as_str().eq(&p.url(self.challenge)));
        assert!(facts.details().challenge_type().eq("dns-01"));
        assert_eq!(
            observed
                .value
                .reference()
                .authorization_observation()
                .observed_by(),
            parent
        );
    }

    // RFC 8555 §§6.3 and 7.5.1. The peer must distinguish two literal braces from zero bytes.
    fn acknowledge(
        self,
        p: &Peer,
        account: &Bound<'_>,
        auth: &AuthorizationSnapshot,
        approval: DnsApproval,
        (input, output): (&str, &'static str),
    ) -> ChallengeSnapshot {
        let status = if self.wildcard { "valid" } else { "processing" };
        let body = self.challenge_body(p, status);
        p.queue(
            p.kid(self.challenge, input, "{}", &self.response(&body, output))
                .effect(),
        );
        let ack = p
            .run(p.client.acknowledge(&p.op(), account, approval))
            .unwrap();
        self.checked(
            p,
            &ack,
            auth.observation().observed_by(),
            Purpose::Acknowledge,
            Certainty::Confirmed,
        );
        assert!(ack.value.status().as_str().eq(status));
        if self.wildcard {
            assert!(ack.value.observation().details().validated().is_some());
        } else {
            assert!(
                ack.value
                    .error()
                    .unwrap()
                    .detail()
                    .is_some_and(|s| s == "remote-recheck")
            );
            assert!(ack.evidence.decisive_attempt().unwrap().problem.is_none());
        }
        ack.value
    }

    fn read_challenge(
        self,
        p: &Peer,
        account: &Bound<'_>,
        ack: &ChallengeSnapshot,
        (input, output): (&str, &'static str),
    ) {
        let body = self.challenge_body(p, "valid");
        p.queue(p.kid(self.challenge, input, "", &self.response(&body, output)));
        let read = p
            .run(p.client.read_challenge(&p.op(), account, ack.reference()))
            .unwrap();
        self.checked(
            p,
            &read,
            ack.observation().authorization(),
            Purpose::ReadChallenge,
            Certainty::NotApplicable,
        );
        assert_eq!(read.value.status(), &ChallengeStatus::Valid);
        assert_eq!(
            read.value.observation().details().validated(),
            Some(read.value.observation().observed_at())
        );
        assert!(read.value.error().is_none());
    }
}

// Design §7.3. Simulate independent propagation checks and remove only the completed value.
// No DNS lookup, publication or implicit acknowledgment is performed by the client.
#[test]
fn apex_and_wildcard_share_a_txt_set_through_distinct_signed_challenges_and_issuance() {
    both(17, &[3, 5, 8, 9, 15], |p, account| {
        let pending = p.profiled_order(account, "pending");
        let apex = ORDINARY.observe(p, account, &pending, "pending", ("BA", "BQ"));
        let wildcard = STAR.observe(p, account, &pending, "pending", ("BQ", "Bg"));
        let ordinary = ORDINARY.material(p, &pending, &apex);
        let star = STAR.material(p, &pending, &wildcard);
        assert!(ordinary.owner().eq(star.owner()) && ordinary.value() != star.value());
        let apex_value = expected_txt(&p.point, ORDINARY.token);
        let star_value = expected_txt(&p.point, STAR.token);
        let mut published = BTreeSet::from([apex_value.as_str(), star_value.as_str()]);
        assert_eq!(published.len(), 2);

        let other = ORDINARY.material(p, &pending, &apex);
        assert_eq!(
            other.approve(OWNER, &star_value).unwrap_err(),
            FailureKind::BindingMismatch
        );
        let first = ordinary
            .approve(OWNER, published.get(apex_value.as_str()).unwrap())
            .unwrap();
        let second = star
            .approve(OWNER, published.get(star_value.as_str()).unwrap())
            .unwrap();
        masked(&first);
        masked(&second);
        let processing = ORDINARY.acknowledge(p, account, &apex, first, ("Bg", "Bw"));
        let accepted = STAR.acknowledge(p, account, &wildcard, second, ("Bw", "CA"));
        ORDINARY.read_challenge(p, account, &processing, ("CA", "CQ"));
        STAR.read_challenge(p, account, &accepted, ("CQ", "Cg"));
        assert_eq!(published.len(), 2);
        assert_eq!(apex.status(), &AuthorizationStatus::Pending);
        assert_eq!(wildcard.status(), &AuthorizationStatus::Pending);

        ORDINARY.observe(p, account, &pending, "valid", ("Cg", "Cw"));
        assert!(published.remove(apex_value.as_str()) && published.contains(star_value.as_str()));
        STAR.observe(p, account, &pending, "valid", ("Cw", "DA"));
        assert!(published.remove(star_value.as_str()) && published.is_empty());
        let stale = p
            .run(ready(p.client.dns01(
                &p.op(),
                p.account_key(),
                &pending,
                &wildcard,
            )))
            .unwrap_err();
        local(
            &stale,
            FailureKind::BindingMismatch,
            Certainty::NotApplicable,
        );

        let body = p.order("ready", ECHO);
        p.queue(p.kid(ORDER, "DA", "", &Reply::json(200, &body).nonce("DQ")));
        let read = p
            .run(p.client.read_order(&p.op(), account, pending.reference()))
            .unwrap();
        p.check_order(&read, OrderOrigin::Read);
        let current = read.value.ready().unwrap();
        let key = leaf();
        let der = signed(&key, NAMES);
        let body = p.order("processing", ECHO);
        let reply = Reply::json(200, &body)
            .field("Retry-After", "0")
            .nonce("Dg");
        p.queue(p.kid(FINALIZE, "DQ", &payload(&der), &reply).effect());
        let submitted = p
            .run(p.client.finalize_csr(&p.op(), account, &current, &der))
            .unwrap();
        p.check_order(&submitted, OrderOrigin::Finalized);
        assert_eq!(submitted.value.status(), &OrderStatus::Processing);
        delay(submitted.evidence.decisive_attempt().unwrap(), 0);

        let issued = p.order("valid", ECHO);
        p.queue(p.kid(ORDER, "Dg", "", &Reply::json(200, &issued).nonce("Dw")));
        let final_read = p
            .run(
                p.client
                    .read_order(&p.op(), account, submitted.value.reference()),
            )
            .unwrap();
        p.check_order(&final_read, OrderOrigin::Read);
        let valid = final_read.value;
        assert_eq!(valid.status(), &OrderStatus::Valid);
        assert_eq!(
            valid.reference().intent().creation(),
            pending.observation().observed_by()
        );
        assert!(
            valid
                .observation()
                .details()
                .selected_profile()
                .is_some_and(|s| s == PROFILE)
        );
        assert!(
            valid
                .certificate()
                .unwrap()
                .url()
                .as_str()
                .eq(&p.url(CERTIFICATE))
        );
        super::download::primary(p, account, &valid, &key, "Dw");
    });
}

// RFC 8555 §§7.1.4 and 7.5.1. Do not select another type, accept two DNS-01 choices
// or authorize names outside this order.
#[test]
fn an_unusable_or_out_of_scope_authorization_never_triggers_a_challenge() {
    for (from, to, kind) in [
        ("dns-01", "http-01", FailureKind::Unsupported),
        ("http-01", "dns-01", FailureKind::InvalidResponse),
        ("LEAF.TEST", "*.leaf.test", FailureKind::InvalidResponse),
        ("LEAF.TEST", "other.test", FailureKind::BindingMismatch),
    ] {
        both(6, &[3, 5], |p, account| {
            let pending = p.profiled_order(account, "pending");
            let member = ORDINARY.member(p, &pending);
            let dns = ORDINARY.challenge_body(p, "pending");
            let body = ORDINARY
                .authorization_body(p, "pending", &dns)
                .replace(from, to);
            p.queue(p.kid(APEX, "BA", "", &Reply::json(200, &body).nonce("BQ")));
            let failed = p
                .run(p.client.read_authorization(&p.op(), account, member))
                .unwrap_err();
            let row = post(
                &failed.evidence,
                Purpose::ReadAuthorization,
                200,
                Certainty::NotApplicable,
            );
            assert_eq!((failed.kind, failed.stage), (kind, Stage::BodyComplete));
            if from == "LEAF.TEST" {
                assert!(row.issuance.authorization().is_none());
            } else {
                let facts = row.issuance.authorization().unwrap();
                assert_eq!(facts.status(), &AuthorizationStatus::Pending);
                assert_eq!(facts.url(), member.url());
                assert!(facts.expires().is_some() && !facts.name().is_wildcard());
            }
        });
    }
}

// Design §7.3. An acknowledgment must still be bound to the current token and parent at use.
// A conflicting direct read invalidates an already prepared approval before another signature.
#[test]
fn a_different_token_or_up_relation_withdraws_prepared_approval() {
    for change_token in [false, true] {
        both(7, &[3, 5], |p, account| {
            let pending = p.profiled_order(account, "pending");
            let apex = ORDINARY.observe(p, account, &pending, "pending", ("BA", "BQ"));
            let approval = ORDINARY
                .material(p, &pending, &apex)
                .approve(OWNER, &expected_txt(&p.point, ORDINARY.token))
                .unwrap();
            let mut challenge = ORDINARY.challenge_body(p, "pending");
            let parent = if change_token {
                challenge = challenge.replace(ORDINARY.token, STAR.token);
                ORDINARY
            } else {
                p.expect_conflict(apex.observation().observed_by());
                STAR
            };
            p.queue(p.kid(
                ORDINARY.challenge,
                "BQ",
                "",
                &parent.response(&challenge, "Bg"),
            ));
            let failed = p
                .run(
                    p.client
                        .read_challenge(&p.op(), account, apex.challenge().unwrap()),
                )
                .unwrap_err();
            post(
                &failed.evidence,
                Purpose::ReadChallenge,
                200,
                Certainty::NotApplicable,
            );
            assert_eq!(failed.kind, FailureKind::BindingMismatch);
            let before = p.identities();
            let stale = p
                .run(p.client.acknowledge(&p.op(), account, approval))
                .unwrap_err();
            local(&stale, FailureKind::BindingMismatch, Certainty::Unsent);
            assert_eq!(p.identities(), before);
        });
    }
}

// RFC 8555 §7.1.6 and design §§7.2 and 7.4. A ready order cannot override the known
// pending, unknown, terminal or locally expired state of a listed authorization.
#[test]
fn an_ineligible_authorization_prevents_submission_even_after_a_ready_read() {
    for (status, kind) in [
        ("pending", FailureKind::PolicyDenied),
        ("other", FailureKind::PolicyDenied),
        ("invalid", FailureKind::BindingMismatch),
        ("valid", FailureKind::Deadline),
    ] {
        both(7, &[3, 5], |p, account| {
            let pending = p.profiled_order(account, "pending");
            let challenge = STAR.challenge_body(p, status);
            let mut body = STAR.authorization_body(p, status, &challenge);
            if status == "valid" {
                body = body.replace("2030-01-03T00:00:00Z", "2030-01-01T00:00:00Z");
            }
            p.queue(p.kid(WILDCARD, "BA", "", &Reply::json(200, &body).nonce("BQ")));
            let read = p
                .run(
                    p.client
                        .read_authorization(&p.op(), account, STAR.member(p, &pending)),
                )
                .unwrap();
            post(
                &read.evidence,
                Purpose::ReadAuthorization,
                200,
                Certainty::NotApplicable,
            );
            assert!(read.value.status().as_str().eq(status));

            let refreshed = p.order("ready", ECHO);
            p.queue(p.kid(ORDER, "BQ", "", &Reply::json(200, &refreshed).nonce("Bg")));
            let order = p
                .run(p.client.read_order(&p.op(), account, pending.reference()))
                .unwrap();
            p.check_order(&order, OrderOrigin::Read);
            let current = order.value.ready().unwrap();
            let key = leaf();
            let der = signed(&key, NAMES);
            let before = p.identities();
            let denied = p
                .run(p.client.finalize_csr(&p.op(), account, &current, &der))
                .unwrap_err();
            local(&denied, kind, Certainty::Unsent);
            assert_eq!(p.identities(), before);
        });
    }
}

// Design §10.3. Reconcile a lost acknowledgment with both reads. Even renewed propagation
// approval cannot rule out delayed acceptance of the original request in a volatile journal.
#[test]
fn an_interrupted_acknowledgment_is_not_repeated_after_two_pending_reads() {
    both(10, &[3, 5, 7], |p, account| {
        let pending = p.profiled_order(account, "pending");
        let apex = ORDINARY.observe(p, account, &pending, "pending", ("BA", "BQ"));
        let value = expected_txt(&p.point, ORDINARY.token);
        let approval = ORDINARY
            .material(p, &pending, &apex)
            .approve(OWNER, &value)
            .unwrap();
        let body = ORDINARY.challenge_body(p, "processing");
        p.queue(
            p.kid(
                ORDINARY.challenge,
                "BQ",
                "{}",
                &ORDINARY.response(&body, "Bg"),
            )
            .effect()
            .disconnect_at(certwright_mock::Barrier::AfterHead)
            .unwrap(),
        );
        let lost = p
            .run(p.client.acknowledge(&p.op(), account, approval))
            .unwrap_err();
        post(
            &lost.evidence,
            Purpose::Acknowledge,
            200,
            Certainty::Unknown,
        );
        assert_eq!(
            (lost.stage, lost.effect),
            (Stage::Headers, Certainty::Unknown)
        );

        let body = ORDINARY.challenge_body(p, "pending");
        p.nonce("Bw");
        p.queue(p.kid(
            ORDINARY.challenge,
            "Bw",
            "",
            &ORDINARY.response(&body, "CA"),
        ));
        let direct = p
            .run(
                p.client
                    .read_challenge(&p.op(), account, apex.challenge().unwrap()),
            )
            .unwrap();
        super::cold(&direct.evidence);
        post(
            &direct.evidence,
            Purpose::ReadChallenge,
            200,
            Certainty::NotApplicable,
        );
        assert_eq!(direct.value.status(), &ChallengeStatus::Pending);
        let refreshed = ORDINARY.observe(p, account, &pending, "pending", ("CA", "CQ"));
        let fresh = ORDINARY
            .material(p, &pending, &refreshed)
            .approve(OWNER, &value)
            .unwrap();
        let denied = p
            .run(p.client.acknowledge(&p.op(), account, fresh))
            .unwrap_err();
        assert_eq!(
            (denied.kind, denied.stage, denied.effect),
            (
                FailureKind::PolicyDenied,
                Stage::Allocated,
                Certainty::Unsent
            )
        );
        assert_ne!(lost.evidence.operation, denied.evidence.operation);
        assert!(!denied.evidence.decisive_attempt().unwrap().dispatched());
    });
}

// RFC 8555 §§7.1 and 7.5.1. A conflicting up or Location is known before any body.
// A later disconnect cannot make the propagation proof from that selection current again.
#[test]
fn an_unusable_challenge_head_withdraws_approval_even_if_the_body_never_arrives() {
    for (field, value, kind) in [
        ("Link", "</other>; rel=up", FailureKind::BindingMismatch),
        (
            "Link",
            r#"</other>; rel="up index""#,
            FailureKind::InvalidResponse,
        ),
        ("Location", "/different", FailureKind::BindingMismatch),
    ] {
        both(9, &[3, 5], |p, account| {
            let order = p.profiled_order(account, "pending");
            let auth = ORDINARY.observe(p, account, &order, "pending", ("BA", "BQ"));
            let selected = auth.challenge().unwrap();
            let value_before = expected_txt(&p.point, ORDINARY.token);
            let approval = ORDINARY
                .material(p, &order, &auth)
                .approve(OWNER, &value_before)
                .unwrap();
            let body = ORDINARY.challenge_body(p, "pending");
            p.expect_conflict(auth.observation().observed_by());
            let response = Reply::json(200, &body).field(field, value).nonce("Bg");
            p.queue(
                p.kid(ORDINARY.challenge, "BQ", "", &response)
                    .disconnect_at(certwright_mock::Barrier::AfterHead)
                    .unwrap(),
            );
            let failed = p
                .run(p.client.read_challenge(&p.op(), account, selected))
                .unwrap_err();
            let row = post(
                &failed.evidence,
                Purpose::ReadChallenge,
                200,
                Certainty::NotApplicable,
            );
            assert_eq!(row.stage, Stage::Headers);
            assert!(row.body_bytes.is_none() && row.issuance.challenge().is_none());
            let stale = p.client.dns01(&p.op(), p.account_key(), &order, &auth);
            assert!(matches!(stale, Err(error) if error.kind == FailureKind::BindingMismatch));
            assert_eq!(failed.kind, kind);
            let before = p.identities();
            let stop = p
                .run(p.client.acknowledge(&p.op(), account, approval))
                .unwrap_err();
            local(&stop, FailureKind::BindingMismatch, Certainty::Unsent);
            assert_eq!(p.identities(), before);

            p.nonce("Bw");
            let auth_body = ORDINARY.authorization_body(p, "pending", &body);
            p.queue(p.kid(APEX, "Bw", "", &Reply::json(200, &auth_body)));
            let fresh = p
                .run(
                    p.client
                        .read_authorization(&p.op(), account, ORDINARY.member(p, &order)),
                )
                .unwrap();
            assert!(
                ORDINARY
                    .material(p, &order, &fresh.value)
                    .value()
                    .eq(&value_before)
            );
            assert_ne!(
                auth.observation().observed_by(),
                fresh.value.observation().observed_by()
            );
        });
    }
}

// A conflict on the 200 head cannot prove that the issuer skipped validation. The
// caller must still reconcile the effect under design §§7.3 and 10.3.
#[test]
fn an_acknowledgment_with_a_different_parent_keeps_its_trigger_debit() {
    both(9, &[3, 5, 7], |p, account| {
        let pending = p.profiled_order(account, "pending");
        let auth = ORDINARY.observe(p, account, &pending, "pending", ("BA", "BQ"));
        let txt = expected_txt(&p.point, ORDINARY.token);
        let approval = ORDINARY
            .material(p, &pending, &auth)
            .approve(OWNER, &txt)
            .unwrap();
        let body = ORDINARY.challenge_body(p, "processing");
        p.expect_conflict(auth.observation().observed_by());
        p.queue(
            p.kid(ORDINARY.challenge, "BQ", "{}", &STAR.response(&body, "Bg"))
                .effect(),
        );
        let lost = p
            .run(p.client.acknowledge(&p.op(), account, approval))
            .unwrap_err();
        let row = post(
            &lost.evidence,
            Purpose::Acknowledge,
            200,
            Certainty::Unknown,
        );
        assert!(row.body_bytes.is_none() && row.rejection.is_none());
        assert_eq!(
            (lost.kind, lost.stage, lost.effect),
            (
                FailureKind::BindingMismatch,
                Stage::Headers,
                Certainty::Unknown
            )
        );
        let stale = p
            .run(
                p.client
                    .read_challenge(&p.op(), account, auth.challenge().unwrap()),
            )
            .unwrap_err();
        local(
            &stale,
            FailureKind::BindingMismatch,
            Certainty::NotApplicable,
        );

        p.nonce("Bw");
        let challenge = ORDINARY.challenge_body(p, "pending");
        let body = ORDINARY.authorization_body(p, "pending", &challenge);
        p.queue(p.kid(APEX, "Bw", "", &Reply::json(200, &body).nonce("CA")));
        let current = p
            .run(
                p.client
                    .read_authorization(&p.op(), account, ORDINARY.member(p, &pending)),
            )
            .unwrap();
        let fresh = ORDINARY
            .material(p, &pending, &current.value)
            .approve(OWNER, &txt)
            .unwrap();
        let denied = p
            .run(p.client.acknowledge(&p.op(), account, fresh))
            .unwrap_err();
        assert_eq!(
            (denied.kind, denied.stage, denied.effect),
            (
                FailureKind::PolicyDenied,
                Stage::Allocated,
                Certainty::Unsent
            )
        );
    });
}

// RFC 8555 §7.1.6 and design §7.2. The two DNS-01 values have independent
// propagation decisions, but every required authorization must remain eligible.
#[test]
fn a_terminal_sibling_stops_dns_material_approval_and_submission_on_this_order() {
    for status in ["invalid", "expired", "deactivated", "revoked", "pending"] {
        both(8, &[3, 5], |p, account| {
            let order = p.profiled_order(account, "pending");
            let wildcard = STAR.observe(p, account, &order, "pending", ("BA", "BQ"));
            let held = STAR.material(p, &order, &wildcard);
            let value = held.value().to_owned();
            let approval = STAR
                .material(p, &order, &wildcard)
                .approve(OWNER, &value)
                .unwrap();
            let challenge = ORDINARY.challenge_body(p, "invalid");
            let body = ORDINARY.authorization_body(p, status, &challenge);
            p.queue(p.kid(APEX, "BQ", "", &Reply::json(200, &body).nonce("Bg")));
            let apex = p
                .run(
                    p.client
                        .read_authorization(&p.op(), account, ORDINARY.member(p, &order)),
                )
                .unwrap();
            assert_eq!(apex.value.status().as_str(), status);

            let key = p.account_key();
            let before = p.identities();
            let blocked = p.client.dns01(&p.op(), key, &order, &wildcard).unwrap_err();
            local(
                &blocked,
                FailureKind::BindingMismatch,
                Certainty::NotApplicable,
            );
            assert_eq!(
                held.approve(OWNER, &value).unwrap_err(),
                FailureKind::BindingMismatch
            );
            let blocked = p
                .run(p.client.acknowledge(&p.op(), account, approval))
                .unwrap_err();
            local(&blocked, FailureKind::BindingMismatch, Certainty::Unsent);
            assert_eq!(before, p.identities());

            // The original reference remains usable for a separately admitted order read.
            let failed = p.order("invalid", ECHO);
            p.queue(p.kid(ORDER, "Bg", "", &Reply::json(200, &failed)));
            let latest = p
                .run(p.client.read_order(&p.op(), account, order.reference()))
                .unwrap();
            p.check_order(&latest, OrderOrigin::Read);
            assert_eq!(latest.value.status(), &OrderStatus::Invalid);
        });
    }
}

// RFC 8555 §§7.1.5–6. A separate pending authorization does not erase the first
// observation. Its terminal challenge, even before an order refresh, stops new work.
#[test]
fn an_invalid_direct_challenge_withdraws_an_earlier_sibling_approval() {
    both(8, &[3, 5], |p, account| {
        let order = p.profiled_order(account, "pending");
        let wildcard = STAR.observe(p, account, &order, "pending", ("BA", "BQ"));
        let held = STAR.material(p, &order, &wildcard);
        let apex = ORDINARY.observe(p, account, &order, "pending", ("BQ", "Bg"));
        let approval = held
            .approve(OWNER, &expected_txt(&p.point, STAR.token))
            .unwrap();
        let body = ORDINARY.challenge_body(p, "invalid");
        p.queue(p.kid(
            ORDINARY.challenge,
            "Bg",
            "",
            &ORDINARY.response(&body, "Bw"),
        ));
        let failed = p
            .run(
                p.client
                    .read_challenge(&p.op(), account, apex.challenge().unwrap()),
            )
            .unwrap();
        assert_eq!(failed.value.status(), &ChallengeStatus::Invalid);
        let before = p.identities();
        let blocked = p
            .run(p.client.acknowledge(&p.op(), account, approval))
            .unwrap_err();
        local(&blocked, FailureKind::BindingMismatch, Certainty::Unsent);
        assert_eq!(p.identities(), before);
    });
}

#[path = "dns/diagnostics.rs"]
mod diagnostics;
#[path = "dns/eligibility.rs"]
mod eligibility;
#[path = "dns/handoff.rs"]
mod handoff;
#[path = "dns/inspection.rs"]
mod inspection;
#[path = "dns/selection.rs"]
mod selection;
