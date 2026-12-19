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
use certwright_mock::{Barrier, MockServer, TlsVersion};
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
        if self.journal.iter().any(|e| matches!(e, Fact::Confirm(_))) {
            Role::Active
        } else if self.journal.contains(&Fact::Headers(
            Call::Register.primary(),
            201,
            Location::Original,
        )) {
            Role::Located
        } else if self.journal.contains(&Fact::Pin) {
            Role::Pending
        } else {
            Role::Fresh
        }
    }

    fn allocate(&mut self, channel: &mut Channel<'_>, exchange: Exchange) -> bool {
        let allocation = Fact::Allocate(exchange);
        channel.expect(allocation);
        let enrollment_debited = self
            .journal
            .contains(&Fact::Debit(Call::Register.primary(), GRANT));
        let allowed = self.utc >= self.hold_until
            && !self.journal.contains(&allocation)
            && (!exchange.registration() || !enrollment_debited);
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
        let registration = exchange == Call::Register.primary();
        if registration && run == Run::Lost {
            self.peer
                .wait_paused(id, Barrier::AfterEffect, WAIT)
                .unwrap();
            let wire = self.peer.journal();
            assert_eq!(wire.effects, 1);
            assert_eq!(wire.events.last().unwrap().response_bytes, 0);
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
            if registration && run == Run::Headers {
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
        let directory = run.directory().primary();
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
                self.signed(channel, run, Call::Read);
                self.commit(channel, Fact::Refreshed);
            }
            _ => {
                assert_eq!(self.remote, Remote::Empty);
                self.signed(channel, run, Call::Register);
                if run == Run::Update {
                    self.commit(channel, Fact::Confirm(Call::Register));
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
        if let Some(at) = run.pause() {
            let id = self.peer.journal().connections;
            self.peer.release(id, at).unwrap();
            peer::check(
                &self.peer,
                id,
                run,
                Call::Register.primary(),
                &mut self.remote,
            );
        }
        // Design §10.2. A lost head could conceal a hold. Apply the fixture's positive
        // recovery floor, then advance trusted test time before authorizing any new work.
        if run.interrupted() && self.role() == Role::Pending {
            self.hold_until = self.utc.checked_add(60).unwrap();
        }
        self.utc = self.utc.checked_add(1).unwrap().max(self.hold_until);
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

    pub fn assert_unconfirmed_update(&self) {
        assert_eq!(self.role(), Role::Active);
        assert_eq!(self.peer.journal().requests, 5);
        assert!(self.journal.iter().any(|f| matches!(
            f,
            Fact::Settle(Exchange::Primary(Call::Update), Certainty::Unknown, Some(_))
        )));
        assert!(!self.journal.contains(&Fact::Refreshed));
    }

    pub fn finish(self, expected: Expected) {
        let Expected {
            requests,
            effects,
            settlements,
            posts,
        } = expected;
        let conflict = self.journal.contains(&Fact::Conflict);
        assert_eq!(
            self.role(),
            if conflict {
                Role::Located
            } else {
                Role::Active
            }
        );
        assert_eq!(self.record.is_empty(), conflict);
        let wire = self.peer.shutdown().unwrap();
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
        assert_eq!(count(|e| matches!(e, Fact::Settle(..))), settlements);
        assert_eq!(
            count(|e| matches!(e, Fact::Confirm(_))),
            usize::from(!conflict)
        );
        assert_eq!(count(|e| matches!(e, Fact::Pin)), 1);
        assert_eq!(count(|e| matches!(e, Fact::Sign)), posts.len());
        assert_eq!(
            count(|e| matches!(e, Fact::Handoff(Method::Head, _))),
            posts.len()
        );
        let submitted: Vec<_> = self
            .journal
            .iter()
            .filter_map(|fact| match fact {
                Fact::Debit(exchange @ Exchange::Primary(call), _)
                    if exchange.route().0 == Method::Post =>
                {
                    Some(*call)
                }
                _ => None,
            })
            .collect();
        assert_eq!(submitted, posts);
        let debits = self.journal.iter().filter_map(|fact| match fact {
            Fact::Debit(exchange, _) => Some(exchange),
            _ => None,
        });
        for (event, exchange) in wire.events.iter().zip(debits) {
            assert!(event.request && event.sni_present);
            assert_eq!(event.tls, Some(self.version));
            assert_eq!(event.resumed, Some(false));
            assert_eq!(event.purpose, u16::from(exchange.number()));
        }
    }
}
