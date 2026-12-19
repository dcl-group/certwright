//! Match each transaction to the caller's schedule and each debit to the independent peer.

use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair};
use certwright::{AwsLcSigner, Certainty, FailureKind, Method, Signer};
use certwright_mock::{Barrier, MockServer, TlsVersion};

use super::{
    CREATION, Call, Exchange, Expected, Fact, GRANT, Head, Run, SUBMISSION, TRIGGER, WAIT,
    fixture::Bindings,
    ledger::Ledger,
    peer,
    pipe::{self, Channel},
};

pub(super) struct Supervisor {
    peer: MockServer,
    version: TlsVersion,
    signer: AwsLcSigner,
    ledger: Ledger,
    workers: u8,
}

impl Supervisor {
    pub fn new(version: TlsVersion) -> Self {
        // RFC 7518 §3.4. One dedicated ephemeral ES256 signer for this entire scenario.
        let key = EcdsaKeyPair::generate(&ECDSA_P256_SHA256_FIXED_SIGNING).unwrap();
        let signer = AwsLcSigner::new(key).unwrap();
        let peer = MockServer::start_with(version).unwrap();
        let bindings = Bindings::new(peer.addr().port(), signer.public().unwrap());
        Self {
            peer,
            version,
            signer,
            ledger: Ledger::new(bindings),
            workers: 0,
        }
    }

    pub fn run(&mut self, run: Run) {
        self.workers = self.workers.checked_add(1).unwrap();
        let worker = self.workers;
        pipe::run(run, |channel| self.supervise(channel, run, worker));
        // Release only after kill and wait. A normal worker exit cannot count as a cut.
        if let Some((call, at)) = run.pause() {
            let id = self.peer.journal().connections;
            self.peer.release(id, at).unwrap();
            peer::done(&self.peer, id, run, Exchange(worker, call));
        }
        self.ledger.utc = self.ledger.utc.checked_add(1).unwrap();
        // An unobserved reply could hide a hold (design §10.2). Use synthetic UTC.
        if run.interrupted() && self.ledger.debits().any(|x| self.status(x).is_none()) {
            self.ledger.hold_until = self.ledger.utc.checked_add(60).unwrap();
        }
    }

    fn supervise(&mut self, channel: &mut Channel, run: Run, worker: u8) {
        channel.start(
            run,
            worker,
            self.ledger.utc,
            &self.peer,
            self.signer.public().unwrap(),
        );
        let here = |call| Exchange(worker, call);
        if run == Run::Held {
            assert!(!self.ledger.allocate(channel, here(Call::Discover)));
            channel.finish();
            return;
        }
        self.send(channel, run, here(Call::Discover));
        self.send(channel, run, here(Call::Refresh));
        if worker == 1 {
            self.send(channel, run, CREATION);
            if matches!(run, Run::Submit | Run::SubmitHead | Run::SubmitLocationCut) {
                self.ledger.save(channel, CREATION, false);
                self.send(channel, run, SUBMISSION);
            } else if run.pending_order() {
                self.ledger.save(channel, CREATION, true);
                self.validate(channel, run, worker);
            }
        } else {
            self.recover(channel, run, worker);
        }
        if !run.interrupted() {
            channel.finish();
        } else if run.pause().is_none() && !run.quarantine_cut() {
            channel.expect(Fact::Cut);
        }
    }

    fn recover(&mut self, channel: &mut Channel, run: Run, worker: u8) {
        let here = |call| Exchange(worker, call);
        let suspended = self.ledger.suspended;
        // Original IDs are refused before allocation. Fresh intents reach the observer
        // with otherwise valid authority and credit. The retained order governs admission.
        assert!(!self.ledger.allocate(channel, CREATION));
        assert!(!self.ledger.prepare(channel, here(Call::Create)));
        let known = self.ledger.approved_location();
        assert_eq!(known.is_none(), run == Run::Blocked);
        channel.restore(known);
        if run == Run::Blocked {
            return;
        }
        let read = here(Call::Read);
        self.ledger.approve_read(read);
        if matches!(run, Run::Preloaded | Run::PreloadedLocation) {
            // The old approval must fail at admission after either kind of conflict.
            if run == Run::Preloaded {
                self.run(Run::Conflict);
                self.assert_quarantined();
            } else {
                self.run(Run::ReadLocationCut);
                assert!(self.ledger.approved_location().is_some());
            }
            assert!(!self.ledger.prepare(channel, read));
            return;
        }
        if matches!(run, Run::Resolve | Run::Reread) {
            assert!(!self.ledger.prepare(channel, here(Call::Unapproved)));
        }
        self.send(channel, run, read);
        if run == Run::ReadLocationCut {
            return;
        }
        if run == Run::Conflict || run.quarantine_cut() {
            self.assert_quarantined();
            return;
        }
        // Even settlement cannot make the prior view current before the fresh save.
        assert_eq!(self.ledger.suspended, suspended);
        self.ledger.save(channel, read, run.pending_order());
        if run.pending_order() {
            self.validate(channel, run, worker);
        }
        if run == Run::Reread {
            assert!(!self.ledger.allocate(channel, SUBMISSION));
            for call in [Call::Submit, Call::OtherLeaf] {
                assert!(!self.ledger.prepare(channel, here(call)));
                self.ledger.assert_owner();
            }
        }
    }

    fn propagation(&mut self, channel: &mut Channel, x: Exchange) -> bool {
        let point = self.signer.public().unwrap().public_key().key_bytes();
        self.ledger.validation.propagation(channel, x, point)
    }

    fn validate(&mut self, channel: &mut Channel, run: Run, worker: u8) {
        let here = |call| Exchange(worker, call);
        let auth = here(Call::Authorization);
        let withdrawn = self.ledger.validation.withdrawn;
        self.ledger.approve_read(auth);
        self.send(channel, run, auth);
        assert_eq!(self.ledger.validation.withdrawn, withdrawn);
        self.ledger
            .validation
            .authorization(channel, &self.ledger.bindings, auth, false);
        if worker == 1 {
            assert!(self.propagation(channel, TRIGGER));
            assert!(!self.ledger.prepare(channel, here(Call::UnapprovedAck)));
            self.send(channel, run, TRIGGER);
            return;
        }
        let next = here(Call::Acknowledge);
        assert!(!self.propagation(channel, next));
        let challenge = here(Call::Challenge);
        self.ledger.approve_read(challenge);
        self.send(channel, run, challenge);
        let processing = run == Run::ReconcileProcessing;
        self.ledger
            .validation
            .challenge(channel, challenge, processing);
        let refresh = here(Call::RecheckAuthorization);
        self.ledger.approve_read(refresh);
        self.send(channel, run, refresh);
        self.ledger
            .validation
            .authorization(channel, &self.ledger.bindings, refresh, processing);
        if !processing {
            assert!(self.propagation(channel, next));
            assert!(!self.ledger.allocate(channel, TRIGGER));
            assert!(!self.ledger.prepare(channel, next));
        }
    }

    fn send(&mut self, channel: &mut Channel, run: Run, x: Exchange) {
        assert!(self.ledger.prepare(channel, x));
        if x.1 == Call::Refresh {
            let nonce = Exchange(x.0, Call::Nonce);
            assert!(self.ledger.prepare(channel, nonce));
            self.exchange(channel, run, nonce);
        }
        if x.route().0 == Method::Post {
            channel.expect(Fact::Sign);
            self.ledger.facts.push(Fact::Sign);
            channel.sign(&self.signer);
        }
        self.exchange(channel, run, x);
    }

    fn exchange(&mut self, channel: &mut Channel, run: Run, x: Exchange) {
        let point = self.signer.public().unwrap().public_key().key_bytes();
        let id = peer::enqueue(&self.peer, point, run, x);
        assert_eq!(self.peer.journal().connections.checked_add(1), Some(id));
        self.ledger.debit(channel, x);
        let (method, purpose, _) = x.route();
        self.ledger.commit(channel, Fact::Handoff(method, purpose));
        self.ledger.commit(channel, Fact::Resolve);
        let pause = run.pause().filter(|(cut, _)| *cut == x.1);
        let head = run.head(x.1);
        // Keep the worker blocked inside observe until pipe::run kills and joins it.
        // Older AfterHead cases still wait for the worker to enter the body adapter.
        let lose_reply =
            pause.is_some() && matches!(head, Head::OrderConflict | Head::ParentConflict);
        if pause != Some((x.1, Barrier::AfterEffect)) {
            self.ledger.headers(channel, x, head);
            if !lose_reply {
                channel.reply(true);
            }
        }
        if let Some((_, at)) = pause {
            self.peer.wait_paused(id, at, WAIT).unwrap();
            let wire = self.peer.journal();
            let event = wire.events.last().unwrap();
            assert_eq!(event.id, id);
            assert_eq!(event.paused, Some(at));
            assert!(event.request);
            assert_eq!(event.effect, matches!(x, CREATION | SUBMISSION | TRIGGER));
            assert_eq!(event.body_bytes, 0);
            assert_eq!(event.response_bytes == 0, at == Barrier::AfterEffect);
            if at == Barrier::AfterHead && !lose_reply {
                // Receipt acknowledged and the adapter entered, but neither a body byte
                // from the peer nor permission to poll the underlying HTTPS body.
                channel.expect(Fact::Body);
            }
            return;
        }
        if method != Method::Head {
            self.ledger.commit(channel, Fact::Body);
        }
        let event = peer::done(&self.peer, id, run, x);
        let (effect, failure) = match (x.1, run) {
            (Call::Read, Run::Conflict | Run::QuarantineCut | Run::LocationQuarantineCut) => {
                self.ledger.quarantine(channel, x);
                if run.quarantine_cut() {
                    return;
                }
                channel.reply(true);
                (Certainty::NotApplicable, Some(FailureKind::BindingMismatch))
            }
            (Call::Create, Run::Truncated | Run::Missing) => {
                (Certainty::Unknown, Some(FailureKind::InvalidResponse))
            }
            (Call::Create, _) => (Certainty::Confirmed, None),
            _ => (Certainty::NotApplicable, None),
        };
        let bytes = (!(x == CREATION && run == Run::Truncated)).then_some(event.body_bytes);
        self.ledger
            .commit(channel, Fact::Settle(x, effect, bytes, failure));
    }

    fn status(&self, x: Exchange) -> Option<u16> {
        self.ledger.facts.iter().find_map(|fact| match fact {
            Fact::Headers(seen, status, _) if *seen == x => Some(*status),
            _ => None,
        })
    }

    pub fn check_recovery_floor(&mut self) {
        let restart = self.ledger.utc;
        let before = self.peer.journal();
        let entries = self.ledger.facts.len();
        assert_eq!(self.ledger.hold_until, restart.checked_add(60).unwrap());
        for tick in [restart, restart.checked_add(59).unwrap()] {
            self.ledger.utc = tick;
            self.run(Run::Held);
            assert_eq!(self.peer.journal(), before);
            assert_eq!(self.ledger.facts.len(), entries);
            assert!(
                self.ledger
                    .debits()
                    .any(|x| self.status(x).is_none() && !self.ledger.settled(x))
            );
        }
        assert_eq!(self.ledger.utc, self.ledger.hold_until);
    }

    pub fn assert_creation(&self, location: bool, settled: bool) {
        let head = if location {
            Head::Located
        } else {
            Head::Ordinary
        };
        assert!(
            self.ledger
                .facts
                .contains(&Fact::Headers(CREATION, 201, head))
        );
        assert_eq!(self.ledger.approved_location().is_some(), location);
        assert_eq!(self.ledger.settled(CREATION), settled);
        assert!(self.ledger.latest.is_none() && self.ledger.quarantine.is_none());
        let wire = self.peer.journal();
        assert_eq!((wire.requests, wire.effects), (4, 1));
        assert_eq!(self.ledger.debits().count(), 4);
        assert_eq!(
            self.count(|f| matches!(f, Fact::Body)),
            if settled { 3 } else { 2 }
        );
    }

    pub fn assert_quarantined(&self) {
        assert_eq!(self.ledger.quarantine, Some(CREATION.observation()));
        assert!(self.ledger.suspended.is_none());
        assert!(self.ledger.approved_location().is_none());
        assert_eq!(
            self.ledger.location.as_ref().unwrap().intent().creation(),
            CREATION.observation()
        );
        assert!(self.ledger.latest.is_none());
        assert_eq!(
            self.count(|f| matches!(f, Fact::Quarantine(_, CREATION))),
            1
        );
    }

    pub fn assert_suspended(&self, observing: Exchange, prior: Exchange) {
        assert!(
            self.ledger
                .facts
                .contains(&Fact::Headers(observing, 200, Head::OrderConflict))
        );
        assert!(!self.ledger.settled(observing));
        assert_eq!(self.ledger.suspended, Some(CREATION.observation()));
        assert_eq!(
            self.ledger.latest.as_ref().unwrap().source,
            prior.observation()
        );
        assert!(self.ledger.current().is_none() && self.ledger.quarantine.is_none());
        self.ledger
            .bindings
            .check_reference(self.ledger.approved_location().unwrap());
        assert_eq!(self.count(|f| matches!(f, Fact::Quarantine(..))), 0);
    }

    pub fn assert_current(&self, source: Exchange) {
        assert_eq!(self.ledger.current().unwrap().source, source.observation());
        assert!(self.ledger.settled(source));
    }

    pub fn assert_withdrawn(&self) {
        assert!(
            self.ledger
                .facts
                .contains(&Fact::Headers(TRIGGER, 200, Head::ParentConflict))
        );
        let validation = &self.ledger.validation;
        assert_eq!(
            validation.withdrawn,
            Some(Exchange(1, Call::Authorization).observation())
        );
        assert!(validation.selected_by().is_none());
        self.assert_current(CREATION);
    }

    pub fn assert_trigger(&self, rounds: usize) {
        self.ledger.validation.assert_trigger(&self.ledger.bindings);
        if rounds > 0 {
            assert!(self.ledger.validation.withdrawn.is_none());
            assert_eq!(
                self.ledger.validation.selected_by(),
                Some(Exchange(self.workers, Call::RecheckAuthorization))
            );
        }
        assert!(!self.ledger.settled(TRIGGER));
        assert_eq!(
            self.count(|f| matches!(f, Fact::Admit(Exchange(_, Call::Acknowledge)))),
            1
        );
        assert_eq!(
            self.count(|f| matches!(f, Fact::Fenced(Exchange(_, Call::Acknowledge)))),
            usize::from(rounds > 0)
        );
        assert_eq!(self.count(|f| matches!(f, Fact::Pin(_))), 0);
        let wire = self.peer.journal();
        assert_eq!(
            wire.requests,
            rounds.checked_mul(7).unwrap().checked_add(6).unwrap()
        );
        assert_eq!(wire.effects, 2);
    }

    pub fn assert_owner(&self, reads: usize) {
        self.ledger.assert_owner();
        if reads > 0 {
            self.assert_current(Exchange(self.workers, Call::Read));
        }
        let latest = self.ledger.latest.as_ref().unwrap();
        assert_eq!(latest.source == CREATION.observation(), reads == 0);
        let contenders = reads.checked_mul(2).unwrap();
        assert_eq!(
            self.count(|f| matches!(f, Fact::Pin(_))),
            contenders.checked_add(1).unwrap()
        );
        assert_eq!(self.count(|f| matches!(f, Fact::Release(_))), contenders);
        assert_eq!(
            self.count(|f| matches!(f, Fact::Save(..))),
            reads.checked_add(1).unwrap()
        );
        let wire = self.peer.journal();
        assert_eq!(
            wire.requests,
            reads.checked_mul(4).unwrap().checked_add(5).unwrap()
        );
        assert_eq!(wire.effects, 2);
    }

    fn count(&self, select: fn(&Fact) -> bool) -> usize {
        self.ledger.facts.iter().copied().filter(select).count()
    }

    pub fn finish(self, expected: Expected) {
        let Expected {
            order_calls,
            requests,
            effects,
            refused,
            unsettled,
        } = expected;
        let wire = self.peer.journal();
        assert_eq!(
            (
                wire.connections,
                wire.requests,
                wire.effects,
                wire.exhausted
            ),
            (requests, requests, effects, 0)
        );
        assert_eq!(
            self.count(|f| matches!(f, Fact::Allocate(_))),
            requests.checked_add(refused).unwrap()
        );
        assert_eq!(self.count(|f| matches!(f, Fact::Fenced(_))), refused);
        assert_eq!(self.count(|f| matches!(f, Fact::Admit(_))), requests);
        assert_eq!(self.count(|f| matches!(f, Fact::Handoff(..))), requests);
        assert_eq!(self.count(|f| matches!(f, Fact::Resolve)), requests);
        let debits: Vec<_> = self.ledger.debits().collect();
        assert_eq!(debits.len(), requests);
        assert_eq!(wire.events.len(), requests);
        let posts = debits
            .iter()
            .filter(|x| x.route().0 == Method::Post)
            .count();
        assert_eq!(self.count(|f| matches!(f, Fact::Sign)), posts);
        let actual: Vec<_> = debits
            .iter()
            .map(|x| x.1)
            .filter(|call| !matches!(call, Call::Discover | Call::Nonce | Call::Refresh))
            .collect();
        assert_eq!(actual, order_calls);
        let open: Vec<_> = debits
            .iter()
            .filter(|x| !self.ledger.settled(**x))
            .map(|x| x.1)
            .collect();
        assert_eq!(open, unsettled);
        assert_eq!(
            self.count(|f| matches!(f, Fact::Settle(..))),
            requests.checked_sub(unsettled.len()).unwrap()
        );
        for (event, x) in wire.events.iter().zip(debits) {
            assert_eq!(event.purpose.to_be_bytes(), [x.0, x.1 as u8]);
            assert_eq!(event.tls, Some(self.version));
            assert!(event.request && event.sni_present && event.request_bytes > 0);
            assert_eq!(event.resumed, Some(false));
            assert_eq!(event.effect, matches!(x, CREATION | SUBMISSION | TRIGGER));
            assert_eq!(self.status(x), event.status);
            if !self.ledger.settled(x) {
                assert!(self.ledger.facts.contains(&Fact::Debit(x, GRANT)));
                if self.ledger.facts.contains(&Fact::Quarantine(x, CREATION)) {
                    assert_eq!(x.1, Call::Read);
                    assert!(event.body_bytes > 0);
                } else {
                    if x.1 == Call::Read {
                        assert!(self.ledger.facts.contains(&Fact::Headers(
                            x,
                            200,
                            Head::OrderConflict
                        )));
                    }
                    assert_eq!(event.body_bytes, 0);
                }
            }
        }
        assert_eq!(self.peer.shutdown().unwrap(), wire);
    }
}
