//! Authoritative state in the supervisor, independent of the worker and peer.
//! One immutable provider, active account and order intent. All calls are serial. Each
//! transition finishes before the corresponding worker receives a decision.

use std::{
    collections::{BTreeMap, BTreeSet},
    time::{Duration, UNIX_EPOCH},
};

use certwright::{
    Digest, DnsName, KeyFingerprint, ObservationId, OrderReference, OrderStatus, PinId,
    ReleaseKind, Target,
};
use zeroize::Zeroizing;

use super::{
    BUDGET, CREATION, Call, Exchange, Fact, Head, SUBMISSION, SUCCESSOR,
    fixture::{Bindings, ORIGINAL, authorization_expiry, expiry},
    journal_id, peer,
    pipe::Channel,
    primary::Collection,
    validation::Validation,
};

#[path = "retry.rs"]
mod retry;

#[derive(Clone, Eq, PartialEq)]
pub(super) struct OrderRow {
    pub source: ObservationId,
    status: OrderStatus,
    revision: u64,
    order: Target,
    finalize: Target,
    authorization: Target,
}

struct Pin {
    id: PinId,
    digest: Digest,
    leaf: KeyFingerprint,
}

// Independent of the latest observation. A reread must never clear or replace this owner.
struct Owner {
    exchange: Exchange,
    view: OrderRow,
    csr: Zeroizing<Vec<u8>>,
    phase: Phase,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Phase {
    Admitted,
    InFlight,
    Reserved(Option<Exchange>),
    Confirmed,
}

pub(super) struct Ledger {
    pub bindings: Bindings,
    pub facts: Vec<Fact>,
    pub utc: u64,
    pub hold_until: u64,
    pub location: Option<OrderReference>,
    pub quarantine: Option<ObservationId>,
    pub suspended: Option<ObservationId>,
    pub latest: Option<OrderRow>,
    pub validation: Validation,
    pub collection: Option<Collection>,
    pub failed_names: BTreeSet<(ObservationId, DnsName)>,
    approved: BTreeSet<Exchange>,
    reserved: BTreeMap<Exchange, Pin>,
    owner: Option<Owner>,
}

impl Ledger {
    pub fn new(bindings: Bindings) -> Self {
        Self {
            bindings,
            facts: Vec::new(),
            utc: 1_800_000_000,
            hold_until: 0,
            location: None,
            quarantine: None,
            suspended: None,
            latest: None,
            validation: Validation::default(),
            collection: None,
            failed_names: BTreeSet::new(),
            approved: BTreeSet::new(),
            reserved: BTreeMap::new(),
            owner: None,
        }
    }

    pub fn debits(&self) -> impl Iterator<Item = Exchange> + '_ {
        self.facts.iter().filter_map(|fact| match fact {
            Fact::Debit(x, _) => Some(*x),
            _ => None,
        })
    }

    pub fn settled(&self, x: Exchange) -> bool {
        self.facts
            .iter()
            .any(|f| matches!(f, Fact::Settle(seen, ..) if *seen == x))
    }

    pub fn approved_location(&self) -> Option<&OrderReference> {
        self.location.as_ref().filter(|known| {
            self.quarantine.is_none()
                && self
                    .debits()
                    .any(|x| x.observation() == known.intent().creation())
        })
    }

    // Keep the last complete observation for comparison even when it has no authority.
    pub fn current(&self) -> Option<&OrderRow> {
        self.latest
            .as_ref()
            .filter(|_| self.suspended.is_none() && self.quarantine.is_none())
    }

    pub fn approve_read(&mut self, x: Exchange) {
        assert!(matches!(
            x.1,
            Call::Read
                | Call::Authorization
                | Call::Challenge
                | Call::RecheckAuthorization
                | Call::Inspect
        ));
        assert!(self.approved_location().is_some() && self.settled(Exchange(x.0, Call::Refresh)));
        assert!(x.1 == Call::Read || self.current().is_some());
        assert!(self.approved.insert(x));
    }

    pub fn commit(&mut self, channel: &mut Channel, fact: Fact) {
        channel.expect(fact);
        self.facts.push(fact);
        channel.reply(true);
    }

    pub fn allocate(&mut self, channel: &mut Channel, x: Exchange) -> bool {
        let allowed = self.record_allocation(channel, x);
        channel.reply(allowed);
        allowed
    }

    fn check_allocation(&self, channel: &mut Channel, x: Exchange) {
        channel.expect(Fact::Allocate(x));
        if x.submission() {
            let csr = x.csr();
            let view = self.current().unwrap();
            channel.check(journal_id().as_bytes());
            channel.check(x.operation().as_bytes());
            channel.check(view.order.as_str().as_bytes());
            channel.check(view.finalize.as_str().as_bytes());
            channel.check(&view.revision.to_be_bytes());
            channel.check(csr.digest().as_bytes());
            channel.check(csr.leaf().as_bytes());
            if x == SUCCESSOR {
                channel.check(SUBMISSION.id().as_bytes());
            } else {
                channel.check(&[]);
            }
        }
    }

    fn record_allocation(&mut self, channel: &mut Channel, x: Exchange) -> bool {
        self.check_allocation(channel, x);
        let fact = Fact::Allocate(x);
        let allowed = self.utc >= self.hold_until
            && !self.facts.contains(&fact)
            && (x != SUCCESSOR || self.assign_successor());
        if allowed {
            self.facts.push(fact);
        }
        allowed
    }

    fn pin(&mut self, channel: &mut Channel, x: Exchange) {
        channel.expect(Fact::Pin(x));
        let csr = x.csr();
        assert!(self.facts.contains(&Fact::Allocate(x)));
        assert!(!self.facts.contains(&Fact::Fenced(x)));
        assert_ne!(csr.leaf(), self.bindings.account.claim().fingerprint());
        let pin = Pin {
            id: x.pin(),
            digest: csr.digest(),
            leaf: csr.leaf(),
        };
        assert!(self.reserved.insert(x, pin).is_none());
        self.facts.push(Fact::Pin(x));
    }

    fn check_pin(&self, x: Exchange) {
        let pin = self.reserved.get(&x).unwrap();
        let csr = x.csr();
        assert_eq!(pin.id, x.pin());
        assert_eq!(pin.digest, csr.digest());
        assert_eq!(pin.leaf, csr.leaf());
    }

    fn check_ready(&self, channel: &mut Channel, x: Exchange) -> &OrderRow {
        self.check_pin(x);
        let view = self.latest.as_ref().unwrap();
        assert_eq!(view.status, OrderStatus::Ready);
        channel.check_observation(view.source);
        channel.check(&view.revision.to_be_bytes());
        channel.check(view.order.as_str().as_bytes());
        channel.check(view.finalize.as_str().as_bytes());
        channel.check(&x.csr().der());
        assert_eq!(self.approved_location().unwrap().url(), &view.order);
        assert!(
            UNIX_EPOCH
                .checked_add(Duration::from_secs(self.utc))
                .unwrap()
                < expiry()
        );
        view
    }

    // Recheck the same resource and account prerequisites at debit. No approved read can
    // borrow a different intent, survive quarantine or transfer ownership to a new CSR.
    fn eligible(&self, channel: &mut Channel, x: Exchange) -> bool {
        assert!(self.facts.contains(&Fact::Allocate(x)));
        assert!(!self.debits().any(|seen| seen == x));
        assert!(!self.facts.contains(&Fact::Fenced(x)));
        let spent = self
            .debits()
            .filter(|other| other.operation() == x.operation())
            .count();
        assert!(u32::try_from(spent).unwrap() < BUDGET);
        assert!(self.utc >= self.hold_until);
        if !matches!(x.1, Call::Discover | Call::Nonce | Call::Refresh) {
            assert!(self.settled(Exchange(x.0, Call::Refresh)));
        }
        match x.1 {
            Call::Discover => true,
            Call::Refresh => self.settled(Exchange(x.0, Call::Discover)),
            Call::Nonce => self
                .facts
                .contains(&Fact::Admit(Exchange(x.0, Call::Refresh))),
            Call::Create => !self.debits().any(|seen| seen.1 == Call::Create),
            Call::Unapproved | Call::Read => {
                let known = self.location.as_ref().unwrap();
                channel.check_observation(known.intent().creation());
                channel.check(known.url().as_str().as_bytes());
                self.approved.contains(&x) && self.approved_location().is_some()
            }
            Call::Submit | Call::OtherLeaf | Call::Retry | Call::Approved => {
                let view = self.check_ready(channel, x);
                self.current().is_some()
                    && self.owner.as_ref().map_or_else(
                        || x == SUBMISSION || self.approved.contains(&x),
                        |owner| {
                            let authorized = match owner.phase {
                                Phase::Admitted => owner.exchange == x,
                                Phase::Reserved(Some(next)) => {
                                    owner.exchange == SUBMISSION && x == next
                                }
                                _ => false,
                            };
                            authorized
                                && owner.view == *view
                                && owner.csr.as_slice() == x.csr().der()
                        },
                    )
            }
            Call::Authorization
            | Call::RecheckAuthorization
            | Call::Challenge
            | Call::UnapprovedAck
            | Call::Acknowledge => {
                let order = self.current().unwrap();
                assert_eq!(order.status, OrderStatus::Pending);
                assert_eq!(&order.order, self.approved_location().unwrap().url());
                channel.check(order.source.attempt().as_bytes());
                let now = UNIX_EPOCH
                    .checked_add(Duration::from_secs(self.utc))
                    .unwrap();
                assert!(now < expiry() && now < authorization_expiry());
                if matches!(x.1, Call::Authorization | Call::RecheckAuthorization) {
                    channel.check(order.authorization.as_str().as_bytes());
                    self.approved.contains(&x)
                } else {
                    let allowed = self
                        .validation
                        .eligible(channel, x, self.bindings.account.url());
                    allowed && (x.1 != Call::Challenge || self.approved.contains(&x))
                }
            }
            Call::Inspect => {
                let order = self.current().unwrap();
                assert_eq!(order.status, OrderStatus::Invalid);
                assert_eq!(order.source, Exchange(x.0, Call::Read).observation());
                assert_eq!(&order.order, self.approved_location().unwrap().url());
                channel.check_observation(order.source);
                channel.check(&order.revision.to_be_bytes());
                channel.check(order.order.as_str().as_bytes());
                channel.check(order.authorization.as_str().as_bytes());
                self.approved.contains(&x)
            }
            Call::Download => {
                let order = self.current().unwrap();
                assert_eq!(order.status, OrderStatus::Valid);
                assert_eq!(order.source, Exchange(x.0, Call::Read).observation());
                channel.check_observation(order.source);
                let now = UNIX_EPOCH
                    .checked_add(Duration::from_secs(self.utc))
                    .unwrap();
                self.collection.as_ref().unwrap().available(channel, now)
            }
            Call::Resume | Call::Material => panic!("a local operation cannot be admitted"),
        }
    }

    fn admit(&mut self, channel: &mut Channel, x: Exchange) -> bool {
        let fact = Fact::Admit(x);
        channel.expect(fact);
        let granted = self.eligible(channel, x);
        if granted {
            if x == SUCCESSOR {
                let owner = self.owner.as_mut().unwrap();
                assert_eq!(owner.phase, Phase::Reserved(Some(x)));
                owner.exchange = x;
                owner.phase = Phase::Admitted;
            } else if x.submission() {
                assert!(self.owner.is_none());
                self.owner = Some(Owner {
                    exchange: x,
                    view: self.latest.clone().unwrap(),
                    csr: Zeroizing::new(x.csr().der()),
                    phase: Phase::Admitted,
                });
            }
            if matches!(x.1, Call::Acknowledge | Call::UnapprovedAck) {
                self.validation.claim(x, self.bindings.account.url());
            }
            self.facts.push(fact);
        }
        granted
    }

    pub fn prepare(&mut self, channel: &mut Channel, x: Exchange) -> bool {
        assert!(self.allocate(channel, x));
        if x.submission() {
            self.pin(channel, x);
            channel.reply(true);
        }
        let granted = self.admit(channel, x);
        channel.reply(granted);
        if !granted {
            assert!(!self.debits().any(|seen| seen == x));
            self.commit(channel, Fact::Fenced(x));
            if matches!(x.1, Call::Acknowledge | Call::UnapprovedAck) {
                self.validation.refused(x);
            }
            if x.submission() {
                channel.expect(Fact::Release(x, ReleaseKind::Fenced));
                assert!(self.owner.as_ref().is_none_or(|owner| owner.exchange != x));
                self.release(x, ReleaseKind::Fenced);
                channel.reply(true);
            }
        }
        granted
    }

    pub fn check_budget(&self, channel: &mut Channel, x: Exchange) {
        channel.expect(Fact::Budget(x));
        assert!(self.facts.contains(&Fact::Admit(x)));
        assert!(self.eligible(channel, x));
        channel.reply(true);
    }

    pub fn debit(&mut self, channel: &mut Channel, x: Exchange) {
        let fact = Fact::Debit(x, x.grant());
        channel.expect(fact);
        assert!(self.facts.contains(&Fact::Admit(x)));
        assert!(self.eligible(channel, x));
        if x.submission() {
            let owner = self.owner.as_mut().unwrap();
            assert_eq!(owner.exchange, x);
            assert_eq!(owner.phase, Phase::Admitted);
            owner.phase = Phase::InFlight;
        }
        if matches!(x.1, Call::Acknowledge | Call::UnapprovedAck) {
            self.validation.dispatch(x);
        }
        if x.1 == Call::Download {
            self.collection.as_mut().unwrap().reserve(x);
        }
        self.facts.push(fact);
    }

    pub fn headers(&mut self, channel: &mut Channel, x: Exchange, status: u16, head: Head) {
        let fact = Fact::Headers(x, status, head);
        channel.expect(fact);
        match head {
            Head::Ordinary => {}
            Head::Located => {
                assert_eq!(x, CREATION);
                assert!(self.location.is_none());
                let target = channel.target(&self.bindings);
                self.location = Some(self.bindings.located(&target));
            }
            Head::OrderConflict => {
                let creation = self.approved_location().unwrap().intent().creation();
                channel.check_observation(creation);
                channel.check(self.bindings.target(peer::OTHER_ORDER).as_str().as_bytes());
                // Design §16.15. Only a read approved after suspension can reconcile.
                self.approved.clear();
                self.suspended = Some(creation);
            }
            Head::ParentConflict => {
                self.validation.withdraw(channel);
                channel.check(self.bindings.target(peer::OTHER_PARENT).as_str().as_bytes());
            }
        }
        self.facts.push(fact);
        // The supervisor can now cut the worker before acknowledging this commit.
    }

    pub fn quarantine(&mut self, channel: &mut Channel, observing: Exchange) {
        let fact = Fact::Quarantine(observing, CREATION);
        channel.expect(fact);
        let creation = self.approved_location().unwrap().intent().creation();
        assert_ne!(observing.observation(), creation);
        channel.check_observation(creation);
        channel.check(observing.id().as_bytes());
        assert!(self.debits().any(|x| x == observing));
        assert!(!self.settled(observing));
        if let Some(suspended) = self.suspended.take() {
            assert_eq!(creation, suspended);
        }
        self.quarantine = Some(creation);
        self.facts.push(fact);
        // The supervisor can now cut the worker before acknowledging this commit.
    }

    // In this fixture, one creation and DNS name count once even across a lost commit reply.
    pub fn inspect(&mut self, channel: &mut Channel, fact: Fact) {
        channel.expect(fact);
        let view = self.current().unwrap();
        assert_eq!(view.status, OrderStatus::Invalid);
        let creation = self.approved_location().unwrap().intent().creation();
        let name = self.bindings.names.iter().next().unwrap();
        channel.check_observation(creation);
        channel.check(view.authorization.as_str().as_bytes());
        channel.check(name.as_str().as_bytes());
        channel.check(b"invalid");
        // RFC 8555 §6.7. Only the exact checked challenge failure supplies a charge.
        channel.check(b"urn:ietf:params:acme:error:incorrectResponse");
        self.failed_names.insert((creation, name.clone()));
        self.facts.push(fact);
    }

    pub fn save(&mut self, channel: &mut Channel, x: Exchange, status: OrderStatus) {
        // Each fresh client publishes its first local revision. The observing attempt
        // distinguishes the new snapshot from an earlier worker's revision 1.
        let fact = Fact::Save(x, 1);
        channel.expect(fact);
        channel.check(status.as_str().as_bytes());
        assert!(self.settled(x));
        let view = OrderRow {
            source: x.observation(),
            status,
            revision: 1,
            order: channel.target(&self.bindings),
            finalize: channel.target(&self.bindings),
            authorization: channel.target(&self.bindings),
        };
        assert_eq!(&view.order, self.approved_location().unwrap().url());
        assert_eq!(view.finalize, self.bindings.target(peer::FINALIZE));
        assert_eq!(
            view.authorization,
            self.bindings.target(peer::AUTHORIZATION)
        );
        if let Some(prior) = &self.latest {
            assert_ne!(prior.source, view.source);
            assert_eq!(prior.order, view.order);
            assert_eq!(prior.finalize, view.finalize);
            assert_eq!(prior.authorization, view.authorization);
        }
        if let Some(suspended) = self.suspended.take() {
            assert_eq!(x.1, Call::Read);
            assert!(self.approved.contains(&x));
            assert_eq!(
                suspended,
                self.approved_location().unwrap().intent().creation()
            );
        }
        self.latest = Some(view);
        self.facts.push(fact);
        channel.reply(true);
    }

    pub fn assert_owner(&self, x: Exchange) {
        let owner = self.owner.as_ref().unwrap();
        assert_eq!(owner.phase, Phase::InFlight);
        assert_eq!(owner.exchange, x);
        assert_eq!(owner.view.source, CREATION.observation());
        assert_eq!(&owner.view.order, self.approved_location().unwrap().url());
        assert!(owner.csr.as_slice() == ORIGINAL.der());
        assert_eq!(self.reserved.len(), 1);
        self.check_pin(x);
        assert!(!self.settled(x));
        assert!(!self.facts.contains(&Fact::Release(x, ReleaseKind::Settled)));
        assert!(!self.facts.contains(&Fact::Release(x, ReleaseKind::Fenced)));
    }
}
