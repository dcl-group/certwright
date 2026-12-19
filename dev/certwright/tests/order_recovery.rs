//! Order recovery with real process loss and a surviving supervisor (design §§7.3–4 and 10).
//!
//! The supervisor keeps the signing key separate from its journal of approvals, order evidence
//! and leaf pins. It serializes every journal transaction before acknowledging it.
//! Each child starts a new public client. The independent TLS peer outlives every child.
//! These bounded synchronous test adapters cover worker loss only. Supervisor loss, storage
//! authentication, power loss and concurrent production transactions need separate evidence.
#![cfg(test)]
#![cfg(feature = "https")]

#[path = "order_recovery/adapters.rs"]
mod adapters;
#[path = "order_recovery/dns.rs"]
mod dns;
#[path = "order_recovery/fixture.rs"]
mod fixture;
#[path = "order_recovery/journal.rs"]
mod journal;
#[path = "order_recovery/ledger.rs"]
mod ledger;
#[path = "order_recovery/peer.rs"]
mod peer;
#[path = "order_recovery/pipe.rs"]
mod pipe;
#[path = "order_recovery/supervisor.rs"]
mod supervisor;
#[path = "order_recovery/validation.rs"]
mod validation;
#[path = "order_recovery/worker.rs"]
mod worker;

use std::time::Duration;

use certwright::{
    AttemptId, Certainty, FailureKind, JournalId, Method, ObservationId, OperationId, PinId,
    Purpose,
};
use certwright_mock::{Barrier, TlsVersion};

use supervisor::Supervisor;

const WAIT: Duration = Duration::from_secs(20);
const CHILD: &str = "CERTWRIGHT_ORDER_RECOVERY_WORKER";
const VERSIONS: [TlsVersion; 2] = [TlsVersion::Tls12, TlsVersion::Tls13];
const BUDGET: u32 = 4;
const GRANT: usize = 4096;

fn journal_id() -> JournalId {
    JournalId::new([73; 16]).unwrap()
}

// Every worker has its own intent IDs, except deliberate replays of the original operations.
// No retry or nonce fallback is expected. Only the account refresh starts with a cold pool.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
#[repr(u8)]
enum Call {
    Discover = 1,
    Nonce,
    Refresh,
    Create,
    Unapproved,
    Read,
    Submit,
    OtherLeaf,
    Authorization,
    Challenge,
    RecheckAuthorization,
    UnapprovedAck,
    Acknowledge,
    Material,
    Resume,
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
struct Exchange(u8, Call);

const CREATION: Exchange = Exchange(1, Call::Create);
const SUBMISSION: Exchange = Exchange(1, Call::Submit);
const TRIGGER: Exchange = Exchange(1, Call::Acknowledge);

impl Exchange {
    fn operation(self) -> OperationId {
        let call = if self.1 == Call::Nonce {
            Call::Refresh
        } else {
            self.1
        };
        let mut bytes = [1; 16];
        bytes[..2].copy_from_slice(&[self.0, call as u8]);
        OperationId::new(bytes).unwrap()
    }

    fn id(self) -> AttemptId {
        let mut bytes = [2; 16];
        bytes[..2].copy_from_slice(&[self.0, self.1 as u8]);
        AttemptId::new(bytes).unwrap()
    }

    fn observation(self) -> ObservationId {
        ObservationId::new(journal_id(), self.id())
    }

    fn pin(self) -> PinId {
        let mut bytes = [3; 16];
        bytes[..2].copy_from_slice(&[self.0, self.1 as u8]);
        PinId::new(bytes).unwrap()
    }

    fn route(self) -> (Method, Purpose, &'static str) {
        match self.1 {
            Call::Discover => (Method::Get, Purpose::Directory, peer::DIR),
            Call::Nonce => (Method::Head, Purpose::NewNonce, peer::NONCE),
            Call::Refresh => (Method::Post, Purpose::ReadAccount, peer::ACCOUNT),
            Call::Create => (Method::Post, Purpose::NewOrder, peer::NEW),
            Call::Read | Call::Unapproved => (Method::Post, Purpose::ReadOrder, peer::ORDER),
            Call::Submit | Call::OtherLeaf => (Method::Post, Purpose::Finalize, peer::FINALIZE),
            Call::Authorization | Call::RecheckAuthorization => (
                Method::Post,
                Purpose::ReadAuthorization,
                peer::AUTHORIZATION,
            ),
            Call::Challenge => (Method::Post, Purpose::ReadChallenge, peer::CHALLENGE),
            Call::UnapprovedAck | Call::Acknowledge => {
                (Method::Post, Purpose::Acknowledge, peer::CHALLENGE)
            }
            Call::Resume | Call::Material => panic!("a local operation cannot send"),
        }
    }

    fn grant(self) -> usize {
        if self.1 == Call::Nonce { 0 } else { GRANT }
    }

    fn submission(self) -> bool {
        matches!(self.1, Call::Submit | Call::OtherLeaf)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
enum Run {
    LocatedHead,
    Truncated,
    MissingHead,
    Missing,
    Resolve,
    Preloaded,
    Conflict,
    QuarantineCut,
    Blocked,
    Submit,
    SubmitHead,
    Held,
    Reread,
    Acknowledge,
    AcknowledgeHead,
    ReconcilePending,
    ReconcileProcessing,
}

impl Run {
    fn pending_order(self) -> bool {
        matches!(
            self,
            Self::Acknowledge
                | Self::AcknowledgeHead
                | Self::ReconcilePending
                | Self::ReconcileProcessing
        )
    }

    fn pause(self) -> Option<(Exchange, Barrier)> {
        match self {
            Self::LocatedHead | Self::MissingHead => Some((CREATION, Barrier::AfterHead)),
            Self::Submit => Some((SUBMISSION, Barrier::AfterEffect)),
            Self::SubmitHead => Some((SUBMISSION, Barrier::AfterHead)),
            Self::Acknowledge => Some((TRIGGER, Barrier::AfterEffect)),
            Self::AcknowledgeHead => Some((TRIGGER, Barrier::AfterHead)),
            _ => None,
        }
    }

    fn interrupted(self) -> bool {
        self.pause().is_some()
            || matches!(
                self,
                Self::Truncated | Self::Missing | Self::Conflict | Self::QuarantineCut
            )
    }
}

// Only bounded categories and aliases cross the control channel. Confidential coordinates,
// records and signing inputs use separate length-delimited frames, never diagnostics.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Fact {
    Allocate(Exchange),
    Pin(Exchange),
    Admit(Exchange),
    Fenced(Exchange),
    Release(Exchange),
    Sign,
    Debit(Exchange, usize),
    Handoff(Method, Purpose),
    Resolve,
    Headers(Exchange, u16, bool),
    Body,
    Quarantine(Exchange, Exchange),
    Settle(Exchange, Certainty, Option<usize>, Option<FailureKind>),
    Save(Exchange, u64, bool),
    Authorization(Exchange, bool),
    Challenge(Exchange, bool),
    Propagation(Exchange),
    Load,
    Loaded,
    Cut,
    Done,
}

#[derive(Clone, Copy)]
struct Expected {
    order_calls: &'static [Call],
    requests: usize,
    effects: usize,
    refused: usize,
    unsettled: &'static [Call],
}

#[test]
fn order_worker() {
    worker::entry();
}

#[test]
fn an_acknowledged_location_survives_worker_loss_before_body_delivery() {
    for version in VERSIONS {
        for cut in [Run::LocatedHead, Run::Truncated] {
            let mut host = Supervisor::new(version);
            host.run(cut);
            host.assert_creation(true, cut == Run::Truncated);
            host.run(Run::Resolve);
            host.finish(Expected {
                order_calls: &[Call::Create, Call::Read],
                requests: 8,
                effects: 1,
                refused: 2,
                unsettled: if cut == Run::Truncated {
                    &[]
                } else {
                    &[Call::Create]
                },
            });
        }
    }
}

#[test]
fn a_missing_location_never_authorizes_a_read_or_another_creation() {
    for version in VERSIONS {
        for cut in [Run::MissingHead, Run::Missing] {
            let mut host = Supervisor::new(version);
            host.run(cut);
            host.assert_creation(false, cut == Run::Missing);
            host.run(Run::Blocked);
            host.finish(Expected {
                order_calls: &[Call::Create],
                requests: 7,
                effects: 1,
                refused: 1,
                unsettled: if cut == Run::Missing {
                    &[]
                } else {
                    &[Call::Create]
                },
            });
        }
    }
}

#[test]
fn a_conflicting_read_revokes_the_creation_even_for_a_previously_approved_worker() {
    for version in VERSIONS {
        let mut host = Supervisor::new(version);
        host.run(Run::LocatedHead);
        host.assert_creation(true, false);
        // Keep this second worker alive with a real, pre-conflict reference. Another
        // process quarantines the creation before the second worker requests admission.
        host.run(Run::Preloaded);
        host.assert_quarantined();
        host.run(Run::Blocked);
        host.finish(Expected {
            order_calls: &[Call::Create, Call::Read],
            requests: 14,
            effects: 1,
            refused: 4,
            unsettled: &[Call::Create],
        });
    }
}

#[test]
fn losing_the_quarantine_reply_cannot_restore_the_original_location() {
    for version in VERSIONS {
        let mut host = Supervisor::new(version);
        host.run(Run::LocatedHead);
        host.assert_creation(true, false);
        host.run(Run::QuarantineCut);
        host.assert_quarantined();
        host.run(Run::Blocked);
        host.finish(Expected {
            order_calls: &[Call::Create, Call::Read],
            requests: 11,
            effects: 1,
            refused: 2,
            unsettled: &[Call::Create, Call::Read],
        });
    }
}

#[test]
fn a_later_ready_read_cannot_release_an_interrupted_csr_submission() {
    for version in VERSIONS {
        for cut in [Run::Submit, Run::SubmitHead] {
            let mut host = Supervisor::new(version);
            host.run(cut);
            host.assert_owner(0);
            if cut == Run::Submit {
                host.check_recovery_floor();
            }
            for reads in 1..=2 {
                host.run(Run::Reread);
                host.assert_owner(reads);
            }
            host.finish(Expected {
                order_calls: &[Call::Create, Call::Submit, Call::Read, Call::Read],
                requests: 13,
                effects: 2,
                refused: 8,
                unsettled: &[Call::Submit],
            });
        }
    }
}

#[test]
fn an_accepted_dns01_trigger_survives_fresh_reads_and_new_propagation_evidence() {
    for version in VERSIONS {
        for cut in [Run::Acknowledge, Run::AcknowledgeHead] {
            let mut host = Supervisor::new(version);
            host.run(cut);
            host.assert_trigger(0);
            if cut == Run::Acknowledge {
                host.check_recovery_floor();
            }
            host.run(Run::ReconcilePending);
            host.assert_trigger(1);
            host.run(Run::ReconcileProcessing);
            host.assert_trigger(2);
            host.finish(Expected {
                order_calls: &[
                    Call::Create,
                    Call::Authorization,
                    Call::Acknowledge,
                    Call::Read,
                    Call::Authorization,
                    Call::Challenge,
                    Call::RecheckAuthorization,
                    Call::Read,
                    Call::Authorization,
                    Call::Challenge,
                    Call::RecheckAuthorization,
                ],
                requests: 20,
                effects: 2,
                refused: 4,
                unsettled: &[Call::Acknowledge],
            });
        }
    }
}
