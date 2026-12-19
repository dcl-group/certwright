//! Supervisor-side challenge history and a single-use propagation gate. The original
//! account and exact challenge URL own the trigger across workers (design §§7.3 and 10.3).

use aws_lc_rs::digest::{SHA256, digest};
use base64ct::{Base64UrlUnpadded, Encoding};
use certwright::{ObservationId, Target};
use zeroize::Zeroizing;

use super::{Call, Exchange, Fact, TRIGGER, fixture::Bindings, peer, pipe::Channel};

// RFC 7638 §§3 and 3.2 and RFC 8555 §§8.1 and 8.4. Independent of the client's
// thumbprint and DNS-01 codecs. Preserve both 32-byte coordinates and the literal token.
fn encoded(bytes: &[u8]) -> Zeroizing<String> {
    let mut buffer = Zeroizing::new([0; 43]);
    let value = Base64UrlUnpadded::encode(bytes, buffer.as_mut_slice()).unwrap();
    Zeroizing::new(value.to_owned())
}

fn expected_txt(point: &[u8]) -> Zeroizing<String> {
    let [4, coordinates @ ..] = point else {
        panic!("expected uncompressed P-256")
    };
    assert_eq!(coordinates.len(), 64);
    let (x, y) = coordinates.split_at(32);
    let jwk = Zeroizing::new(format!(
        r#"{{"crv":"P-256","kty":"EC","x":"{}","y":"{}"}}"#,
        encoded(x).as_str(),
        encoded(y).as_str()
    ));
    let thumbprint = encoded(digest(&SHA256, jwk.as_bytes()).as_ref());
    let input = Zeroizing::new(format!("{}.{}", peer::TOKEN, thumbprint.as_str()));
    encoded(digest(&SHA256, input.as_bytes()).as_ref())
}

struct Selection {
    source: Exchange,
    authorization: Target,
    challenge: Target,
    processing: bool,
}

struct Trigger {
    account: Target,
    challenge: Target,
    authorized_by: ObservationId,
    owner: ObservationId,
    dispatched: bool,
}

#[derive(Default)]
pub(super) struct Validation {
    selected: Option<Selection>,
    pub withdrawn: Option<ObservationId>,
    direct: Option<(Exchange, bool)>,
    // In-memory scheduling grant. Forget it on dispatch, refusal or a changed observation.
    approval: Option<(Exchange, ObservationId)>,
    trigger: Option<Trigger>,
}

impl Validation {
    pub fn withdraw(&mut self, channel: &mut Channel) {
        let source = self.selected.take().unwrap().source.observation();
        channel.check_observation(source);
        assert!(self.withdrawn.replace(source).is_none());
        self.approval = None;
    }

    pub fn selected_by(&self) -> Option<Exchange> {
        self.selected.as_ref().map(|selection| selection.source)
    }

    pub fn authorization(
        &mut self,
        channel: &mut Channel,
        bindings: &Bindings,
        x: Exchange,
        processing: bool,
    ) {
        channel.expect(Fact::Authorization(x, processing));
        let authorization = channel.target(bindings);
        let challenge = channel.target(bindings);
        assert_eq!(authorization, bindings.target(peer::AUTHORIZATION));
        assert_eq!(challenge, bindings.target(peer::CHALLENGE));
        if let Some(withdrawn) = self.withdrawn.take() {
            assert!(self.selected.is_none() && self.approval.is_none());
            assert_ne!(x.observation(), withdrawn);
            assert_eq!(x.1, Call::Authorization);
        }
        if x.1 == Call::RecheckAuthorization {
            assert_eq!(
                self.direct,
                Some((Exchange(x.0, Call::Challenge), processing))
            );
        }
        self.selected = Some(Selection {
            source: x,
            authorization,
            challenge,
            processing,
        });
        self.approval = None;
        channel.reply(true);
    }

    pub fn challenge(&mut self, channel: &mut Channel, x: Exchange, processing: bool) {
        channel.expect(Fact::Challenge(x, processing));
        assert_eq!(
            self.selected.as_ref().unwrap().source,
            Exchange(x.0, Call::Authorization)
        );
        self.direct = Some((x, processing));
        self.approval = None;
        channel.reply(true);
    }

    pub fn propagation(&mut self, channel: &mut Channel, x: Exchange, point: &[u8]) -> bool {
        channel.expect(Fact::Propagation(x));
        let active = self.selected.as_ref().unwrap();
        channel.check(active.source.id().as_bytes());
        // RFC 8555 §8.4. Compare against the simulated DNS answer and return the
        // independently computed bytes for the worker's one-operation approval.
        let owner = "_acme-challenge.restart.test";
        let txt = expected_txt(point);
        channel.check(owner.as_bytes());
        channel.check(txt.as_bytes());
        // After a possible write, an authorization alone is insufficient. The challenge
        // read must belong to this fresh worker, and the next selection must agree.
        let checked = !active.processing
            && active.source.0 == x.0
            && (self.trigger.is_none()
                || (self.direct == Some((Exchange(x.0, Call::Challenge), false))
                    && active.source.1 == Call::RecheckAuthorization));
        assert!(self.approval.is_none());
        if checked {
            self.approval = Some((x, active.source.observation()));
        }
        channel.reply(checked);
        if checked {
            channel.send_text(owner);
            channel.send_text(&txt);
        }
        checked
    }

    pub fn eligible(&self, channel: &mut Channel, x: Exchange, account: &Target) -> bool {
        let active = self.selected.as_ref().unwrap();
        channel.check(active.source.id().as_bytes());
        channel.check(active.authorization.as_str().as_bytes());
        channel.check(active.challenge.as_str().as_bytes());
        assert_eq!(active.source.0, x.0);
        if x.1 == Call::Challenge {
            return active.source.1 == Call::Authorization;
        }
        let propagated = self.approval == Some((x, active.source.observation()));
        if let Some(trigger) = &self.trigger {
            assert_eq!(&trigger.account, account);
            assert_eq!(trigger.challenge, active.challenge);
            if trigger.dispatched || trigger.owner != x.observation() {
                return false;
            }
        }
        propagated && !active.processing
    }

    pub fn claim(&mut self, x: Exchange, account: &Target) {
        let active = self.selected.as_ref().unwrap();
        assert_eq!(self.approval, Some((x, active.source.observation())));
        assert!(self.trigger.is_none());
        self.trigger = Some(Trigger {
            account: account.clone(),
            challenge: active.challenge.clone(),
            authorized_by: active.source.observation(),
            owner: x.observation(),
            dispatched: false,
        });
    }

    pub fn dispatch(&mut self, x: Exchange) {
        let owner = self.trigger.as_mut().unwrap();
        assert_eq!(owner.owner, x.observation());
        assert_eq!(self.approval.take(), Some((x, owner.authorized_by)));
        assert!(!owner.dispatched);
        owner.dispatched = true;
    }

    pub fn refused(&mut self, x: Exchange) {
        if self.approval.is_some_and(|(granted, _)| granted == x) {
            // A new propagation check really did succeed. The earlier unresolved
            // dispatch, independent of the operation ID, still owns this challenge.
            assert!(self.trigger.as_ref().unwrap().dispatched);
            self.approval = None;
        }
    }

    pub fn assert_trigger(&self, bindings: &Bindings) {
        let owner = self.trigger.as_ref().unwrap();
        assert_eq!(&owner.account, bindings.account.url());
        assert_eq!(owner.challenge, bindings.target(peer::CHALLENGE));
        assert_eq!(
            owner.authorized_by,
            Exchange(1, Call::Authorization).observation()
        );
        assert_eq!(owner.owner, TRIGGER.observation());
        assert!(owner.dispatched && self.approval.is_none());
    }
}
