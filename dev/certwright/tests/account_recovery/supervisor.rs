//! One live authority. A worker can neither choose its next exchange nor recover a lost
//! permission. The supervisor compares every event with its plan before acknowledging it.

use std::{
    env,
    io::BufReader,
    process::{Child, Command, Stdio},
    sync::mpsc,
    thread,
};

use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair};
use certwright::{AwsLcSigner, Certainty, Method, Signer};
use certwright_mock::{Barrier, Journal, MockServer, TlsVersion};
use zeroize::Zeroizing;

use super::{
    CHILD, Call, Exchange, Expected, Fact, GRANT, Location, Run, WAIT,
    peer::{self, Remote},
    pipe::{Channel, Role},
};

struct Worker(Child);

impl Drop for Worker {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

pub(super) struct Supervisor {
    peer: MockServer,
    version: TlsVersion,
    signer: AwsLcSigner,
    journal: Vec<Fact>,
    record: Zeroizing<Vec<u8>>,
    remote: Remote,
    utc: u64,
    hold_until: u64,
}

impl Supervisor {
    pub fn new(version: TlsVersion) -> Self {
        // RFC 7518 §3.4. The same dedicated ES256 key serves all workers in this scenario.
        let key = EcdsaKeyPair::generate(&ECDSA_P256_SHA256_FIXED_SIGNING).unwrap();
        Self {
            peer: MockServer::start_with(version).unwrap(),
            version,
            signer: AwsLcSigner::new(key).unwrap(),
            journal: Vec::new(),
            record: Zeroizing::new(Vec::new()),
            remote: Remote::Empty,
            utc: 1_000,
            hold_until: 0,
        }
    }

    fn role(&self) -> Role {
        // The two checked heads alone establish the conflict, even before settlement
        // or the worker's later report. Keep the original enrollment and its pin.
        let located = self.journal.contains(&Fact::Headers(
            Call::Register.primary(),
            201,
            Location::Original,
        ));
        if located
            && self.journal.contains(&Fact::Headers(
                Call::Lookup.primary(),
                200,
                Location::Different,
            ))
        {
            Role::Quarantined
        } else if self.journal.iter().any(|e| matches!(e, Fact::Confirm(_))) {
            Role::Active
        } else if located {
            Role::Located
        } else if self.journal.contains(&Fact::Pin) {
            Role::Pending
        } else {
            Role::Fresh
        }
    }

    fn eligible(&self, exchange: Exchange) -> bool {
        if self.utc < self.hold_until
            || self.role() == Role::Quarantined
            || self.journal.contains(&Fact::Allocate(exchange))
        {
            return false;
        }
        if exchange.registration() {
            return !self
                .journal
                .contains(&Fact::Debit(Call::Register.primary(), GRANT));
        }
        // A fresh operation ID is not a new approval for the same contact replacement.
        // Only the original update and the separately approved read get distinct grants.
        if let Exchange::Primary(
            call @ (Call::Update | Call::RepeatUpdate | Call::Read | Call::UnapprovedRead),
        ) = exchange
        {
            return self.role() == Role::Active && self.journal.contains(&Fact::Approved(call));
        }
        true
    }

    // Caller preflight consumes no authority. The observer repeats this check at allocation.
    fn check(&self, channel: &mut Channel<'_>, call: Call) {
        channel.expect(Fact::Check(call));
        channel.reply(self.eligible(call.primary()));
    }

    fn allocate(&mut self, channel: &mut Channel<'_>, exchange: Exchange) -> bool {
        let allocation = Fact::Allocate(exchange);
        channel.expect(allocation);
        let allowed = self.eligible(exchange);
        if allowed {
            self.journal.push(allocation);
        }
        channel.reply(allowed);
        allowed
    }

    fn commit(&mut self, channel: &mut Channel<'_>, fact: Fact) {
        channel.expect(fact);
        if matches!(fact, Fact::Confirm(_)) {
            assert!(self.record.is_empty());
            self.record = channel.save();
            assert!(!self.record.is_empty());
        }
        if matches!(fact, Fact::Admit(_) | Fact::Debit(..) | Fact::Pin) {
            assert!(
                !self.journal.contains(&fact),
                "repeated transaction {fact:?}"
            );
        }
        self.journal.push(fact);
        channel.reply(true);
    }

    fn deny_replay(&mut self, channel: &mut Channel<'_>, run: Run) {
        // Reject both the original intent and a new ID for the same unconfirmed claim.
        // Neither the absence of a reply nor a released pin clears the enrollment debit.
        assert!(
            self.journal
                .contains(&Fact::Debit(Call::Register.primary(), GRANT))
        );
        for call in run.probes() {
            assert!(!self.allocate(channel, call.primary()));
        }
    }

    fn prepare(&mut self, channel: &mut Channel<'_>, exchange: Exchange) {
        assert!(self.allocate(channel, exchange));
        if exchange == Call::Register.primary() {
            assert_eq!(self.role(), Role::Fresh);
            self.commit(channel, Fact::Pin);
        }
        self.commit(channel, Fact::Admit(exchange));
    }

    fn exchange(&mut self, channel: &mut Channel<'_>, run: Run, exchange: Exchange) {
        let point = self.signer.public().unwrap().public_key().key_bytes();
        let id = peer::enqueue(&self.peer, point, run, exchange, self.remote);
        assert!(self.utc >= self.hold_until);
        assert_eq!(self.peer.journal().connections.checked_add(1), Some(id));
        self.commit(channel, Fact::Debit(exchange, exchange.grant()));
        let (method, purpose, _) = exchange.route();
        self.commit(channel, Fact::Handoff(method, purpose));
        self.commit(channel, Fact::Resolve);
        let registration = exchange == Call::Register.primary();
        if let Some((cut, at @ (Barrier::BeforeEffect | Barrier::AfterEffect))) = run.pause()
            && cut == exchange
        {
            self.peer.wait_paused(id, at, WAIT).unwrap();
            let wire = self.peer.journal();
            let event = wire.events.last().unwrap();
            let requests = if registration { 3 } else { 5 };
            let effects = if registration || at == Barrier::BeforeEffect {
                1
            } else {
                2
            };
            assert_eq!(
                (wire.connections, wire.requests, wire.effects),
                (requests, requests, effects)
            );
            assert_eq!(
                (event.id, event.purpose),
                (id, u16::from(exchange.number()))
            );
            assert_eq!(event.paused, Some(at));
            assert!(event.request);
            assert_eq!(event.effect, at == Barrier::AfterEffect);
            assert_eq!((event.response_bytes, event.body_bytes), (0, 0));
            return;
        }
        let status = match exchange {
            Exchange::Primary(Call::Register) if run == Run::Queued => None,
            Exchange::Primary(Call::Register) => Some(201),
            Exchange::Primary(Call::EarlyLookup) => Some(400),
            _ => Some(200),
        };
        // A checked conflicting Location stops the read immediately after acknowledgment.
        let conflict = exchange == Call::Lookup.primary() && run == Run::Conflict;
        if let Some(code) = status {
            let location = match exchange {
                Exchange::Primary(Call::Lookup) if run == Run::Conflict => Location::Different,
                Exchange::Primary(Call::Register | Call::Lookup) => Location::Original,
                _ => Location::Missing,
            };
            self.commit(channel, Fact::Headers(exchange, code, location));
            if conflict {
                assert_eq!(self.role(), Role::Quarantined);
            }
            if run.pause() == Some((exchange, Barrier::AfterHead)) {
                // The observer has replied. The wrapper has entered the read adapter,
                // but the supervisor withholds permission to poll the actual HTTPS body.
                self.peer.wait_paused(id, Barrier::AfterHead, WAIT).unwrap();
                channel.expect(Fact::Body);
                return;
            }
            if method != Method::Head && !conflict {
                self.commit(channel, Fact::Body);
            }
        }
        let event = peer::check(&self.peer, id, run, exchange, &mut self.remote);
        assert_eq!(event.id, id);
        assert_eq!(event.status, status);
        let interrupted = registration && matches!(run, Run::Queued | Run::Truncated);
        let effect = if interrupted || exchange == Call::Update.primary() {
            Certainty::Unknown
        } else if registration {
            Certainty::Confirmed
        } else {
            Certainty::NotApplicable
        };
        let bytes = (!interrupted && !conflict).then_some(event.body_bytes);
        self.commit(channel, Fact::Settle(exchange, effect, bytes));
        if registration && !interrupted {
            self.commit(channel, Fact::Release);
        }
    }

    fn signed(&mut self, channel: &mut Channel<'_>, run: Run, call: Call) {
        // The parent is admitted first, but the nonce child dispatches and settles first.
        self.prepare(channel, call.primary());
        self.prepare(channel, call.nonce());
        self.exchange(channel, run, call.nonce());
        self.commit(channel, Fact::Sign);
        channel.sign(&self.signer);
        self.exchange(channel, run, call.primary());
    }

    fn supervise(&mut self, channel: &mut Channel<'_>, run: Run) {
        channel.start(
            run,
            self.role(),
            &self.peer,
            self.utc,
            self.signer.public().unwrap(),
            &self.record,
        );
        if run == Run::Read {
            for call in [Call::Update, Call::RepeatUpdate, Call::Read] {
                self.check(channel, call);
            }
        } else if run == Run::Quarantined {
            self.check(channel, Call::EarlyLookup);
        }
        let directory = run.directory().primary();
        if matches!(run, Run::Held | Run::Quarantined) {
            assert!(!self.allocate(channel, directory));
            channel.finished();
            return;
        }
        self.prepare(channel, directory);
        self.exchange(channel, run, directory);
        match run {
            Run::Miss => {
                assert_eq!(self.remote, Remote::Queued);
                self.signed(channel, run, Call::EarlyLookup);
                self.commit(channel, Fact::Absent);
                self.deny_replay(channel, run);
            }
            Run::Lookup | Run::Conflict => {
                assert_eq!(self.remote, Remote::Registered);
                self.deny_replay(channel, run);
                self.signed(channel, run, Call::Lookup);
                self.commit(
                    channel,
                    if run == Run::Conflict {
                        Fact::Conflict
                    } else {
                        Fact::Confirm(Call::Lookup)
                    },
                );
            }
            Run::Read => {
                assert_eq!(self.remote, Remote::Updated);
                // Approval for one read cannot be borrowed by another operation.
                assert!(!self.allocate(channel, Call::UnapprovedRead.primary()));
                self.signed(channel, run, Call::Read);
                self.commit(channel, Fact::Refreshed);
                // Exercise both IDs with a valid confirmation, even after reconciliation.
                for call in [Call::Update, Call::RepeatUpdate] {
                    assert!(!self.allocate(channel, call.primary()));
                }
            }
            _ => {
                assert_eq!(self.remote, Remote::Empty);
                self.signed(channel, run, Call::Register);
                if matches!(run, Run::Update | Run::LostUpdate | Run::DelayedUpdate) {
                    self.commit(channel, Fact::Confirm(Call::Register));
                    self.journal.push(Fact::Approved(Call::Update));
                    self.signed(channel, run, Call::Update);
                }
            }
        }
        if !run.interrupted() {
            channel.finished();
        } else if run.pause().is_none() {
            // Withhold the reply. The worker cannot run any cleanup or commit a snapshot.
            channel.expect(Fact::Cut);
        }
    }

    pub fn run(&mut self, run: Run) {
        let mut worker = Worker(
            Command::new(env::current_exe().unwrap())
                .args([
                    "--exact",
                    "account_worker",
                    "--nocapture",
                    "--test-threads=1",
                ])
                .env(CHILD, "1")
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .spawn()
                .unwrap(),
        );
        let mut input = worker.0.stdin.take().unwrap();
        let output = worker.0.stdout.take().unwrap();
        let mut channel = Channel {
            input: BufReader::new(output),
            output: &mut input,
        };
        thread::scope(|scope| {
            let (done, ready) = mpsc::sync_channel(1);
            let host = &mut *self;
            let handler = scope.spawn(move || {
                host.supervise(&mut channel, run);
                let _ = done.send(());
            });
            let boundary = ready.recv_timeout(WAIT);
            if boundary.is_err() || run.interrupted() {
                assert!(
                    worker.0.try_wait().unwrap().is_none(),
                    "worker exited before the cut"
                );
                worker.0.kill().unwrap();
            }
            let status = worker.0.wait().unwrap();
            handler.join().unwrap();
            assert_eq!(boundary, Ok(()), "worker deadline at {run:?}");
            // A panic or an early, ordinary exit cannot masquerade as our hard stop.
            #[cfg(unix)]
            assert_eq!(status.code().is_none(), run.interrupted());
            assert_eq!(
                status.success(),
                !run.interrupted(),
                "worker exit at {run:?}"
            );
        });
        // A verified update can remain queued even after the worker has been reaped.
        if let Some((exchange, at)) = run.pause()
            && at != Barrier::BeforeEffect
        {
            let id = self.peer.journal().connections;
            self.peer.release(id, at).unwrap();
            peer::check(&self.peer, id, run, exchange, &mut self.remote);
        }
        // Design §10.2. Recover from the retained dispatch and missing header receipt,
        // independently of the peer's knowledge or the inventory's current role.
        self.utc = self.utc.checked_add(1).unwrap();
        if run.interrupted() && self.debits().any(|exchange| !self.has_headers(exchange)) {
            self.hold_until = self.hold_until.max(self.utc.checked_add(60).unwrap());
        }
    }

    fn debits(&self) -> impl Iterator<Item = Exchange> {
        self.journal.iter().filter_map(|fact| match fact {
            Fact::Debit(exchange, _) => Some(*exchange),
            _ => None,
        })
    }

    fn has_headers(&self, exchange: Exchange) -> bool {
        self.journal
            .iter()
            .any(|fact| matches!(fact, Fact::Headers(seen, ..) if *seen == exchange))
    }

    pub fn assert_blocked(&mut self, run: Run) {
        assert!(matches!(run, Run::Held | Run::Quarantined));
        assert_eq!(self.utc < self.hold_until, run == Run::Held);
        assert_eq!(self.role() == Role::Quarantined, run == Run::Quarantined);
        let before = self.peer.journal();
        let journal = self.journal.clone();
        assert!(!journal.contains(&Fact::Allocate(run.directory().primary())));
        self.run(run);
        assert_eq!(self.journal, journal);
        assert_eq!(self.peer.journal(), before);
    }

    pub fn check_recovery_floor(&mut self) {
        let restart = self.utc;
        assert_eq!(self.hold_until, restart.checked_add(60).unwrap());
        self.assert_blocked(Run::Held);
        self.utc = restart.checked_add(59).unwrap();
        self.assert_blocked(Run::Held);
        // Each worker advances the trusted test clock by one second. The next one
        // must be admitted at equality, without another tick or a wall-clock sleep.
        assert_eq!(self.utc, self.hold_until);
        assert!(self.eligible(Call::Rediscover.primary()));
    }

    pub fn assert_pending(&self, role: Role, released: bool) {
        assert_eq!(self.role(), role);
        assert!(self.record.is_empty());
        assert!(self.journal.contains(&Fact::Pin));
        assert_eq!(self.journal.contains(&Fact::Release), released);
        assert!(
            self.journal
                .contains(&Fact::Debit(Call::Register.primary(), GRANT))
        );
        assert_eq!(self.peer.journal().effects, 1);
    }

    pub fn accept_queued_registration(&mut self) {
        assert_eq!(self.remote, Remote::Queued);
        assert!(self.journal.contains(&Fact::Absent));
        assert_eq!(self.peer.journal().requests, 6);
        self.remote = Remote::Registered;
    }

    pub fn assert_queued_update(&self) {
        let wire = self.peer.journal();
        assert_eq!((wire.connections, wire.requests, wire.effects), (5, 5, 1));
        let event = wire.events.last().unwrap();
        assert_eq!(event.id, 5);
        assert!(event.request && !event.effect);
        assert_eq!(event.paused, Some(Barrier::BeforeEffect));
        assert_eq!((event.response_bytes, event.body_bytes), (0, 0));
        assert_eq!(self.remote, Remote::Registered);
        assert!(!self.has_headers(Call::Update.primary()));
        assert!(!self.eligible(Call::Update.primary()));
        assert!(!self.eligible(Call::RepeatUpdate.primary()));
    }

    pub fn accept_queued_update(&mut self) {
        self.assert_queued_update();
        assert_eq!(self.utc, self.hold_until);
        self.peer.release(5, Barrier::BeforeEffect).unwrap();
        peer::check(
            &self.peer,
            5,
            Run::DelayedUpdate,
            Call::Update.primary(),
            &mut self.remote,
        );
    }

    pub fn assert_unconfirmed_update(&self) {
        assert_eq!(self.role(), Role::Active);
        assert_eq!(self.peer.journal().requests, 5);
        assert!(self.journal.iter().any(|f| matches!(
            f,
            Fact::Settle(Exchange::Primary(Call::Update), Certainty::Unknown, Some(_))
        )));
        assert!(!self.journal.contains(&Fact::Refreshed));
    }

    pub fn approve_read(&mut self) {
        assert_eq!(self.role(), Role::Active);
        assert!(self.utc >= self.hold_until);
        assert!(self.journal.contains(&Fact::Approved(Call::Update)));
        assert!(
            self.journal
                .contains(&Fact::Debit(Call::Update.primary(), GRANT))
        );
        assert!(!self.eligible(Call::Read.primary()));
        self.journal.push(Fact::Approved(Call::Read));
        assert!(self.eligible(Call::Read.primary()));
    }

    pub fn assert_lost_update(&self) {
        self.assert_totals(
            &self.peer.journal(),
            Expected {
                requests: 5,
                effects: 2,
                settlements: 4,
                missing_headers: Some(Call::Update),
                unsettled: Some(Call::Update),
                posts: &[Call::Register, Call::Update],
            },
        );
        assert!(self.journal.contains(&Fact::Confirm(Call::Register)));
        assert!(self.journal.contains(&Fact::Approved(Call::Update)));
        assert!(
            self.journal
                .contains(&Fact::Debit(Call::Update.primary(), GRANT))
        );
        assert!(!self.journal.contains(&Fact::Approved(Call::Read)));
        assert!(!self.eligible(Call::Update.primary()));
        assert!(!self.eligible(Call::RepeatUpdate.primary()));
        assert_eq!(self.remote, Remote::Updated);
    }

    pub fn finish(self, expected: Expected) {
        let wire = self.peer.journal();
        self.assert_totals(&wire, expected);
        assert_eq!(self.peer.shutdown().unwrap(), wire);
    }

    fn assert_totals(&self, wire: &Journal, expected: Expected) {
        let Expected {
            requests,
            effects,
            settlements,
            missing_headers,
            unsettled,
            posts,
        } = expected;
        let conflict = self.journal.contains(&Fact::Conflict);
        assert_eq!(
            self.role(),
            if conflict {
                Role::Quarantined
            } else {
                Role::Active
            }
        );
        assert_eq!(self.record.is_empty(), conflict);
        let debits: Vec<_> = self.debits().collect();
        for &exchange in &debits {
            assert_eq!(
                !self.has_headers(exchange),
                Some(exchange) == missing_headers.map(Call::primary),
                "header acknowledgment for {exchange:?}"
            );
            let settled = self
                .journal
                .iter()
                .any(|fact| matches!(fact, Fact::Settle(seen, ..) if *seen == exchange));
            assert_eq!(
                !settled,
                Some(exchange) == unsettled.map(Call::primary),
                "settlement for {exchange:?}"
            );
        }
        assert_eq!(
            (
                wire.connections,
                wire.requests,
                wire.effects,
                wire.exhausted
            ),
            (requests, requests, effects, 0)
        );
        let count = |select: fn(&Fact) -> bool| self.journal.iter().copied().filter(select).count();
        assert_eq!(count(|e| matches!(e, Fact::Allocate(_))), requests);
        assert_eq!(count(|e| matches!(e, Fact::Admit(_))), requests);
        assert_eq!(count(|e| matches!(e, Fact::Debit(..))), requests);
        assert_eq!(count(|e| matches!(e, Fact::Handoff(..))), requests);
        assert_eq!(count(|e| matches!(e, Fact::Resolve)), requests);
        assert_eq!(
            count(|e| matches!(e, Fact::Headers(..))),
            requests
                .checked_sub(usize::from(missing_headers.is_some()))
                .unwrap()
        );
        assert_eq!(count(|e| matches!(e, Fact::Settle(..))), settlements);
        assert_eq!(
            count(|e| matches!(e, Fact::Refreshed)),
            usize::from(posts.contains(&Call::Read))
        );
        assert_eq!(
            count(|e| matches!(e, Fact::Confirm(_))),
            usize::from(!conflict)
        );
        assert_eq!(count(|e| matches!(e, Fact::Pin)), 1);
        assert_eq!(debits.iter().filter(|e| e.registration()).count(), 1);
        assert_eq!(count(|e| matches!(e, Fact::Sign)), posts.len());
        assert_eq!(
            count(|e| matches!(e, Fact::Handoff(Method::Head, _))),
            posts.len()
        );
        let submitted: Vec<_> = debits
            .iter()
            .filter_map(|exchange| match exchange {
                Exchange::Primary(call) if exchange.route().0 == Method::Post => Some(*call),
                _ => None,
            })
            .collect();
        assert_eq!(submitted, posts);
        assert_eq!(wire.events.len(), requests);
        for (event, exchange) in wire.events.iter().zip(debits) {
            assert!(event.request && event.sni_present);
            assert_eq!(event.tls, Some(self.version));
            assert_eq!(event.resumed, Some(false));
            assert_eq!(event.purpose, u16::from(exchange.number()));
            assert_eq!(
                event.effect,
                matches!(exchange, Exchange::Primary(Call::Register | Call::Update))
            );
        }
    }
}
