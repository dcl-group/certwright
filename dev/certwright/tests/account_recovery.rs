//! A single supervisor survives the loss of each account worker (design §§6.2–6.3 and 10.2–3).
//!
//! The supervisor retains the dedicated key, journal, inventory and independent HTTPS peer.
//! It acknowledges each transaction over inherited pipes before the worker can proceed.
//! The journal is a serial, in-memory projection for one fixed set of synthetic bindings.
//! It survives worker death only. It cannot certify power loss, tamper resistance, concurrent
//! writers, recovery after supervisor loss or nonblocking production storage.
#![cfg(test)]
#![cfg(feature = "https")]

#[path = "account_recovery/adapters.rs"]
mod adapters;
#[path = "account_recovery/peer.rs"]
mod peer;
#[path = "account_recovery/pipe.rs"]
mod pipe;
#[path = "account_recovery/supervisor.rs"]
mod supervisor;
#[path = "account_recovery/worker.rs"]
mod worker;

use std::time::Duration;

use certwright::{AttemptId, Certainty, JournalId, Method, OperationId, Purpose};
use certwright_mock::{Barrier, TlsVersion};

use pipe::Role;
use supervisor::Supervisor;

const WAIT: Duration = Duration::from_secs(20);
const VERSIONS: [TlsVersion; 2] = [TlsVersion::Tls12, TlsVersion::Tls13];
const CHILD: &str = "CERTWRIGHT_ACCOUNT_RECOVERY_WORKER";
const GRANT: usize = 4096;

// Each call has a distinct intent, except the deliberate replay probes. Each
// signed call has exactly one auxiliary HEAD. Reserve disjoint ID ranges within this journal.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
enum Call {
    Discover = 1,
    Register,
    Update,
    InterimDirectory,
    EarlyLookup,
    Rediscover,
    Lookup,
    Resume,
    Read,
    Reoffer,
    ReofferAfterMiss,
    RepeatUpdate,
    UnapprovedRead,
}

impl Call {
    fn operation(self) -> OperationId {
        OperationId::new([self as u8; 16]).unwrap()
    }

    fn from_operation(id: OperationId) -> Self {
        [
            Self::Discover,
            Self::Register,
            Self::Update,
            Self::InterimDirectory,
            Self::EarlyLookup,
            Self::Rediscover,
            Self::Lookup,
            Self::Read,
            Self::Reoffer,
            Self::ReofferAfterMiss,
            Self::RepeatUpdate,
            Self::UnapprovedRead,
        ]
        .into_iter()
        .find(|c| c.operation() == id)
        .expect("unapproved network intent")
    }

    fn budget(self) -> u32 {
        match self {
            Self::Discover | Self::InterimDirectory | Self::Rediscover | Self::Resume => 1,
            // Deliberately leave two credits after HEAD and POST. Exhaustion must not
            // be the reason an automatic retry or a follow-up read did not happen.
            _ => 4,
        }
    }

    fn primary(self) -> Exchange {
        Exchange::Primary(self)
    }

    fn nonce(self) -> Exchange {
        Exchange::Nonce(self)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Exchange {
    Primary(Call),
    Nonce(Call),
}

impl Exchange {
    fn number(self) -> u8 {
        match self {
            Self::Primary(call) => call as u8,
            Self::Nonce(call) => call as u8 | 0x80,
        }
    }

    fn id(self) -> AttemptId {
        AttemptId::new([self.number(); 16]).unwrap()
    }

    fn route(self) -> (Method, Purpose, &'static str) {
        match self {
            Self::Nonce(_) => (Method::Head, Purpose::NewNonce, peer::NONCE),
            Self::Primary(Call::Discover | Call::InterimDirectory | Call::Rediscover) => {
                (Method::Get, Purpose::Directory, peer::DIR)
            }
            Self::Primary(Call::Read | Call::UnapprovedRead) => {
                (Method::Post, Purpose::ReadAccount, peer::ACCOUNT)
            }
            Self::Primary(Call::Update | Call::RepeatUpdate) => {
                (Method::Post, Purpose::UpdateContacts, peer::ACCOUNT)
            }
            Self::Primary(Call::Resume) => panic!("a local resume cannot send"),
            Self::Primary(_) => (Method::Post, Purpose::NewAccount, peer::ENROLL),
        }
    }

    fn grant(self) -> usize {
        if matches!(self, Self::Nonce(_)) {
            0
        } else {
            GRANT
        }
    }

    fn registration(self) -> bool {
        matches!(
            self,
            Self::Primary(Call::Register | Call::Reoffer | Call::ReofferAfterMiss)
        )
    }
}

fn journal_id() -> JournalId {
    JournalId::new([73; 16]).unwrap()
}

// The two checked Location spellings on this peer. Neither carries read authority.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Location {
    Missing,
    Original,
    Different,
}

// Only bounded categories and scenario-local aliases belong in this projection.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Fact {
    // The supervisor alone records approval for the fixed replacement or empty KID read.
    Approved(Call),
    Check(Call),
    Allocate(Exchange),
    Pin,
    Admit(Exchange),
    Sign,
    Debit(Exchange, usize),
    Handoff(Method, Purpose),
    Resolve,
    Headers(Exchange, u16, Location),
    Body,
    Settle(Exchange, Certainty, Option<usize>),
    Release,
    Confirm(Call),
    Absent,
    Conflict,
    Refreshed,
    Cut,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
enum Run {
    Lost,
    Headers,
    Truncated,
    Uncommitted,
    Queued,
    Update,
    LostUpdate,
    DelayedUpdate,
    Held,
    Miss,
    Lookup,
    Conflict,
    Quarantined,
    Read,
}

impl Run {
    fn directory(self) -> Call {
        match self {
            Self::Miss | Self::Quarantined => Call::InterimDirectory,
            Self::Held | Self::Lookup | Self::Conflict | Self::Read => Call::Rediscover,
            _ => Call::Discover,
        }
    }

    fn interrupted(self) -> bool {
        self.directory() == Call::Discover
    }

    fn pause(self) -> Option<(Exchange, Barrier)> {
        match self {
            Self::Lost => Some((Call::Register.primary(), Barrier::AfterEffect)),
            Self::LostUpdate => Some((Call::Update.primary(), Barrier::AfterEffect)),
            Self::DelayedUpdate => Some((Call::Update.primary(), Barrier::BeforeEffect)),
            Self::Headers => Some((Call::Register.primary(), Barrier::AfterHead)),
            _ => None,
        }
    }

    fn probes(self) -> [Call; 2] {
        let fresh = if self == Self::Miss {
            Call::ReofferAfterMiss
        } else {
            Call::Reoffer
        };
        [Call::Register, fresh]
    }
}

#[derive(Clone, Copy)]
struct Expected {
    requests: usize,
    effects: usize,
    settlements: usize,
    missing_headers: Option<Call>,
    unsettled: Option<Call>,
    posts: &'static [Call],
}

const LOOKUP_TOTALS: Expected = Expected {
    requests: 6,
    effects: 1,
    settlements: 6,
    missing_headers: None,
    unsettled: None,
    posts: &[Call::Register, Call::Lookup],
};

const UPDATE_TOTALS: Expected = Expected {
    requests: 8,
    effects: 2,
    settlements: 8,
    missing_headers: None,
    unsettled: None,
    posts: &[Call::Register, Call::Update, Call::Read],
};

#[test]
fn account_worker() {
    worker::entry();
}

#[test]
fn losing_the_worker_after_one_effect_allows_only_original_key_lookup() {
    for version in VERSIONS {
        let mut host = Supervisor::new(version);
        host.run(Run::Lost);
        host.assert_pending(Role::Pending, false);
        host.check_recovery_floor();
        host.run(Run::Lookup);
        host.finish(Expected {
            settlements: 5,
            missing_headers: Some(Call::Register),
            unsettled: Some(Call::Register),
            ..LOOKUP_TOTALS
        });
    }
}

#[test]
fn interrupted_delivery_and_uncommitted_success_recover_by_comparing_location() {
    for version in VERSIONS {
        for cut in [Run::Headers, Run::Truncated, Run::Uncommitted] {
            let mut host = Supervisor::new(version);
            host.run(cut);
            host.assert_pending(Role::Located, cut == Run::Uncommitted);
            host.run(Run::Lookup);
            host.finish(Expected {
                settlements: if cut == Run::Headers { 5 } else { 6 },
                unsettled: (cut == Run::Headers).then_some(Call::Register),
                ..LOOKUP_TOTALS
            });
        }
    }
}

#[test]
fn a_miss_before_acceptance_cannot_authorize_another_registration() {
    for version in VERSIONS {
        let mut host = Supervisor::new(version);
        host.run(Run::Queued);
        host.assert_pending(Role::Pending, false);
        host.check_recovery_floor();
        host.run(Run::Miss);
        host.assert_pending(Role::Pending, false);
        host.accept_queued_registration();
        host.run(Run::Lookup);
        host.finish(Expected {
            requests: 9,
            effects: 1,
            settlements: 9,
            missing_headers: Some(Call::Register),
            unsettled: None,
            posts: &[Call::Register, Call::EarlyLookup, Call::Lookup],
        });
    }
}

#[test]
fn a_conflicting_lookup_cannot_replace_the_interrupted_location() {
    for version in VERSIONS {
        let mut host = Supervisor::new(version);
        host.run(Run::Truncated);
        host.run(Run::Conflict);
        host.assert_pending(Role::Quarantined, false);
        host.assert_blocked(Run::Quarantined);
        host.assert_pending(Role::Quarantined, false);
        host.finish(LOOKUP_TOTALS);
    }
}

#[test]
fn an_unconfirmed_update_is_reconciled_by_one_explicit_authenticated_read() {
    for version in VERSIONS {
        let mut host = Supervisor::new(version);
        host.run(Run::Update);
        host.assert_unconfirmed_update();
        host.approve_read();
        host.run(Run::Read);
        host.finish(UPDATE_TOTALS);
    }
}

#[test]
fn losing_the_worker_after_a_contact_change_requires_a_separately_approved_read() {
    recover_update(Run::LostUpdate);
}

#[test]
fn the_peer_can_accept_the_original_contact_change_after_two_blocked_restarts() {
    recover_update(Run::DelayedUpdate);
}

fn recover_update(run: Run) {
    for version in VERSIONS {
        let mut host = Supervisor::new(version);
        host.run(run);
        if run == Run::DelayedUpdate {
            host.assert_queued_update();
            host.check_recovery_floor();
            host.accept_queued_update();
        } else {
            host.assert_lost_update();
            host.check_recovery_floor();
        }
        host.assert_lost_update();
        host.approve_read();
        host.run(Run::Read);
        host.finish(Expected {
            settlements: 7,
            missing_headers: Some(Call::Update),
            unsettled: Some(Call::Update),
            ..UPDATE_TOTALS
        });
    }
}
