//! Order recovery with real process loss and a surviving supervisor (design §§3.2, 7.3–4 and 10).
//!
//! The supervisor keeps the signing key separate from its journal of approvals, order evidence
//! and leaf pins. It serializes every journal transaction before acknowledging it.
//! Each child starts a new public client. The independent TLS peer outlives every child.
//! Only the finalization retry scripts model durable acknowledgment by this surviving parent.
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
#[path = "order_recovery/primary.rs"]
mod primary;
#[path = "order_recovery/supervisor.rs"]
mod supervisor;
#[path = "order_recovery/validation.rs"]
mod validation;
#[path = "order_recovery/worker.rs"]
mod worker;

use std::time::Duration;

use certwright::{
    AttemptId, Certainty, Durability, FailureKind, FinalizeRetry, JournalId, Method, ObservationId,
    OperationId, OrderStatus, PinId, Purpose, ReleaseKind,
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
// Only the account refresh starts with a cold pool. A retry shares its predecessor's intent.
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
    Retry,
    Approved,
    Download,
    Inspect,
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
struct Exchange(u8, Call);

const CREATION: Exchange = Exchange(1, Call::Create);
const SUBMISSION: Exchange = Exchange(1, Call::Submit);
const SUCCESSOR: Exchange = Exchange(1, Call::Retry);
const TRIGGER: Exchange = Exchange(1, Call::Acknowledge);
const FETCH: Exchange = Exchange(2, Call::Download);

impl Exchange {
    fn operation(self) -> OperationId {
        let call = match self.1 {
            Call::Nonce => Call::Refresh,
            Call::Retry => Call::Submit,
            call => call,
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
            Call::Submit | Call::OtherLeaf | Call::Retry | Call::Approved => {
                (Method::Post, Purpose::Finalize, peer::FINALIZE)
            }
            Call::Authorization | Call::RecheckAuthorization | Call::Inspect => (
                Method::Post,
                Purpose::ReadAuthorization,
                peer::AUTHORIZATION,
            ),
            Call::Challenge => (Method::Post, Purpose::ReadChallenge, peer::CHALLENGE),
            Call::UnapprovedAck | Call::Acknowledge => {
                (Method::Post, Purpose::Acknowledge, peer::CHALLENGE)
            }
            Call::Download => (Method::Post, Purpose::Download, primary::PATH),
            Call::Resume | Call::Material => panic!("a local operation cannot send"),
        }
    }

    fn grant(self) -> usize {
        if self.1 == Call::Nonce { 0 } else { GRANT }
    }

    fn submission(self) -> bool {
        matches!(
            self.1,
            Call::Submit | Call::OtherLeaf | Call::Retry | Call::Approved
        )
    }

    fn csr(self) -> &'static fixture::Csr {
        match self.1 {
            Call::Retry | Call::Approved => &fixture::ORIGINAL,
            _ => fixture::Csr::for_exchange(self),
        }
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
    PreloadedLocation,
    Conflict,
    QuarantineCut,
    LocationQuarantineCut,
    ReadLocationCut,
    Blocked,
    Submit,
    SubmitHead,
    SubmitLocationCut,
    Held,
    Reread,
    Acknowledge,
    AcknowledgeHead,
    AcknowledgeParentCut,
    ReconcilePending,
    ReconcileProcessing,
    RejectionCut,
    BeforeSettlement,
    ReservationCut,
    ReleaseCut,
    RetryCloseCut,
    AllocationCut,
    PinCut,
    TransferCut,
    DispatchCut,
    RetryEffect,
    RetryHeadCut,
    RetrySettlementCut,
    RetryReleaseCut,
    Retry,
    Volatile,
    Reapprove,
    PrimaryHead,
    PrimaryDecoded,
    PrimarySettled,
    PrimaryResume,
    InspectionHead,
    InspectionSettled,
    Inspect,
}

impl Run {
    // The parent can prove these successors never dispatched after it fences the worker.
    const UNSENT_RETRY_CUTS: [Self; 8] = [
        Self::RejectionCut,
        Self::BeforeSettlement,
        Self::ReservationCut,
        Self::ReleaseCut,
        Self::RetryCloseCut,
        Self::AllocationCut,
        Self::PinCut,
        Self::TransferCut,
    ];

    const REPLY_CUTS: [Self; 3] = [
        Self::RetryHeadCut,
        Self::RetrySettlementCut,
        Self::RetryReleaseCut,
    ];

    fn confirmed_retry(self) -> bool {
        matches!(self, Self::RetrySettlementCut | Self::RetryReleaseCut)
    }

    fn bad_nonce(self) -> bool {
        Self::UNSENT_RETRY_CUTS.contains(&self)
            || Self::REPLY_CUTS.contains(&self)
            || matches!(
                self,
                Self::DispatchCut | Self::RetryEffect | Self::Retry | Self::Volatile
            )
    }

    fn pending_order(self) -> bool {
        matches!(
            self,
            Self::Acknowledge
                | Self::AcknowledgeHead
                | Self::AcknowledgeParentCut
                | Self::ReconcilePending
                | Self::ReconcileProcessing
        )
    }

    fn primary(self) -> bool {
        matches!(
            self,
            Self::PrimaryHead | Self::PrimaryDecoded | Self::PrimarySettled | Self::PrimaryResume
        )
    }

    fn status(self) -> OrderStatus {
        if self.pending_order() {
            OrderStatus::Pending
        } else if matches!(
            self,
            Self::InspectionHead | Self::InspectionSettled | Self::Inspect
        ) {
            OrderStatus::Invalid
        } else if self.primary() {
            OrderStatus::Valid
        } else {
            OrderStatus::Ready
        }
    }

    fn pause(self) -> Option<(Call, Barrier)> {
        match self {
            Self::LocatedHead | Self::MissingHead => Some((Call::Create, Barrier::AfterHead)),
            Self::ReadLocationCut => Some((Call::Read, Barrier::AfterHead)),
            Self::PrimaryHead => Some((Call::Download, Barrier::AfterHead)),
            Self::InspectionHead => Some((Call::Inspect, Barrier::AfterHead)),
            Self::Submit => Some((Call::Submit, Barrier::AfterEffect)),
            Self::RetryEffect => Some((Call::Retry, Barrier::AfterEffect)),
            Self::RetryHeadCut => Some((Call::Retry, Barrier::AfterHead)),
            Self::SubmitHead | Self::SubmitLocationCut => Some((Call::Submit, Barrier::AfterHead)),
            Self::Acknowledge => Some((Call::Acknowledge, Barrier::AfterEffect)),
            Self::AcknowledgeHead | Self::AcknowledgeParentCut => {
                Some((Call::Acknowledge, Barrier::AfterHead))
            }
            _ => None,
        }
    }

    fn head(self, call: Call) -> Head {
        match (call, self) {
            (Call::Create, Self::Missing | Self::MissingHead) => Head::Ordinary,
            (Call::Create, _) => Head::Located,
            (Call::Read, Self::ReadLocationCut | Self::LocationQuarantineCut)
            | (Call::Submit, Self::SubmitLocationCut) => Head::OrderConflict,
            (Call::Acknowledge, Self::AcknowledgeParentCut) => Head::ParentConflict,
            _ => Head::Ordinary,
        }
    }

    fn quarantine_cut(self) -> bool {
        matches!(self, Self::QuarantineCut | Self::LocationQuarantineCut)
    }

    fn interrupted(self) -> bool {
        self.pause().is_some()
            || self.quarantine_cut()
            || (self.bad_nonce() && !matches!(self, Self::Retry | Self::Volatile))
            || matches!(
                self,
                Self::Truncated
                    | Self::Missing
                    | Self::Conflict
                    | Self::PrimaryDecoded
                    | Self::PrimarySettled
                    | Self::InspectionSettled
            )
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Head {
    Ordinary,
    Located,
    OrderConflict,
    ParentConflict,
}

// Only bounded categories and aliases cross the control channel. Confidential coordinates,
// records and signing inputs use separate length-delimited frames, never diagnostics.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Fact {
    Open(Durability),
    Allocate(Exchange),
    Pin(Exchange),
    Admit(Exchange),
    Fenced(Exchange),
    Release(Exchange, ReleaseKind),
    Sign,
    Debit(Exchange, usize),
    Handoff(Method, Purpose),
    Resolve,
    Headers(Exchange, u16, Head),
    Body,
    Quarantine(Exchange, Exchange),
    BadNonce(Exchange),
    Settle(
        Exchange,
        Certainty,
        Option<usize>,
        Option<FailureKind>,
        FinalizeRetry,
    ),
    CloseRetry(Exchange),
    Approve(Exchange, Exchange),
    Save(Exchange, u64),
    Certificate(Exchange),
    Budget(Exchange),
    Artifact(Exchange),
    ProbeDownload,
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
    workers: u8,
    hard_stops: u8,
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
                workers: 2,
                hard_stops: 1,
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
                workers: 2,
                hard_stops: 1,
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
            workers: 4,
            hard_stops: 2,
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
        for cut in [Run::QuarantineCut, Run::LocationQuarantineCut] {
            let mut host = Supervisor::new(version);
            host.run(Run::LocatedHead);
            host.assert_creation(true, false);
            // Either different identifiers or a different Location with a complete
            // order confirms the conflict. Lose the reply to that second transaction.
            host.run(cut);
            host.assert_quarantined();
            host.run(Run::Blocked);
            host.finish(Expected {
                workers: 3,
                hard_stops: 2,
                order_calls: &[Call::Create, Call::Read],
                requests: 11,
                effects: 1,
                refused: 2,
                unsettled: &[Call::Create, Call::Read],
            });
        }
    }
}

#[test]
fn losing_the_order_header_reply_requires_fresh_permission_to_read_the_original_order() {
    for version in VERSIONS {
        let mut host = Supervisor::new(version);
        host.run(Run::LocatedHead);
        host.run(Run::Resolve);
        // The creation, ready observation and conflicting read are distinct. Withdraw
        // even an unused read approval granted before the conflicting head (§16.15).
        host.run(Run::PreloadedLocation);
        host.assert_suspended(Exchange(4, Call::Read), Exchange(2, Call::Read));
        host.run(Run::Resolve);
        host.assert_current(Exchange(5, Call::Read));
        host.finish(Expected {
            workers: 5,
            hard_stops: 2,
            order_calls: &[Call::Create, Call::Read, Call::Read, Call::Read],
            requests: 19,
            effects: 1,
            refused: 7,
            unsettled: &[Call::Create, Call::Read],
        });
    }
}

#[test]
fn a_later_ready_read_cannot_release_an_interrupted_csr_submission() {
    for version in VERSIONS {
        for cut in [Run::Submit, Run::SubmitHead, Run::SubmitLocationCut] {
            let mut host = Supervisor::new(version);
            host.run(cut);
            host.assert_owner(0);
            if cut == Run::Submit {
                host.check_recovery_floor();
            } else if cut == Run::SubmitLocationCut {
                host.assert_suspended(SUBMISSION, CREATION);
            }
            for reads in 1..=2 {
                host.run(Run::Reread);
                host.assert_owner(reads);
            }
            host.finish(Expected {
                workers: if cut == Run::Submit { 5 } else { 3 },
                hard_stops: 1,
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
fn a_live_finalization_retries_bad_nonce_only_with_durable_acknowledgment() {
    for version in VERSIONS {
        for run in [Run::Retry, Run::Volatile] {
            let mut host = Supervisor::new(version);
            host.run(run);
            let retry = run == Run::Retry;
            host.finish(Expected {
                workers: 1,
                hard_stops: 0,
                order_calls: if retry {
                    &[Call::Create, Call::Submit, Call::Retry]
                } else {
                    &[Call::Create, Call::Submit]
                },
                requests: if retry { 6 } else { 5 },
                effects: if retry { 2 } else { 1 },
                refused: 0,
                unsettled: &[],
            });
        }
    }
}

#[test]
fn worker_loss_after_bad_nonce_requires_cleanup_and_a_new_finalization_decision() {
    for version in VERSIONS {
        for cut in Run::UNSENT_RETRY_CUTS {
            let mut host = Supervisor::new(version);
            host.recover_retry(cut);
            host.finish_at(
                Expected {
                    workers: 3,
                    hard_stops: 1,
                    order_calls: &[
                        Call::Create,
                        Call::Submit,
                        Call::Read,
                        Call::Read,
                        Call::Approved,
                    ],
                    requests: 14,
                    effects: 2,
                    refused: if matches!(cut, Run::AllocationCut | Run::PinCut | Run::TransferCut) {
                        9
                    } else {
                        8
                    },
                    unsettled: &[],
                },
                Some(cut),
            );
        }
    }
}

#[test]
fn a_dispatched_bad_nonce_successor_keeps_its_own_fence_after_worker_loss() {
    for version in VERSIONS {
        for cut in [Run::DispatchCut, Run::RetryEffect] {
            let mut host = Supervisor::new(version);
            host.recover_retry(cut);
            let delivered = cut == Run::RetryEffect;
            host.finish_at(
                Expected {
                    workers: 5,
                    hard_stops: 1,
                    order_calls: &[
                        Call::Create,
                        Call::Submit,
                        Call::Retry,
                        Call::Read,
                        Call::Read,
                    ],
                    requests: if delivered { 14 } else { 13 },
                    effects: if delivered { 2 } else { 1 },
                    refused: 8,
                    unsettled: &[Call::Retry],
                },
                Some(cut),
            );
        }
    }
}

#[test]
fn losing_the_successor_reply_preserves_the_committed_outcome_and_pin_state() {
    for version in VERSIONS {
        for cut in Run::REPLY_CUTS {
            let mut host = Supervisor::new(version);
            host.recover_retry(cut);
            host.finish_at(
                Expected {
                    workers: 3,
                    hard_stops: 1,
                    order_calls: &[
                        Call::Create,
                        Call::Submit,
                        Call::Retry,
                        Call::Read,
                        Call::Read,
                    ],
                    requests: 14,
                    effects: 2,
                    refused: 8,
                    unsettled: if cut == Run::RetryHeadCut {
                        &[Call::Retry]
                    } else {
                        &[]
                    },
                },
                Some(cut),
            );
        }
    }
}

#[test]
fn an_accepted_dns01_trigger_survives_fresh_reads_and_new_propagation_evidence() {
    for version in VERSIONS {
        for cut in [
            Run::Acknowledge,
            Run::AcknowledgeHead,
            Run::AcknowledgeParentCut,
        ] {
            let mut host = Supervisor::new(version);
            host.run(cut);
            host.assert_trigger(0);
            if cut == Run::Acknowledge {
                host.check_recovery_floor();
            } else if cut == Run::AcknowledgeParentCut {
                host.assert_withdrawn();
            }
            host.run(Run::ReconcilePending);
            host.assert_trigger(1);
            host.run(Run::ReconcileProcessing);
            host.assert_trigger(2);
            host.finish(Expected {
                workers: if cut == Run::Acknowledge { 5 } else { 3 },
                hard_stops: 1,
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

// Each worker restores the original creation and confirms its account before a new read.
// The supervisor retains the HTTP costs and one failure for this creation and name.
#[test]
fn inspection_after_worker_loss_preserves_each_debit_and_one_failed_name() {
    for version in VERSIONS {
        let mut host = Supervisor::new(version);
        host.run(Run::AcknowledgeHead);
        host.assert_trigger(0);
        host.run(Run::InspectionHead);
        host.assert_inspections(0);
        host.run(Run::InspectionSettled);
        host.assert_inspections(1);
        host.run(Run::Inspect);
        host.assert_inspections(2);
        host.finish(Expected {
            workers: 4,
            hard_stops: 3,
            order_calls: &[
                Call::Create,
                Call::Authorization,
                Call::Acknowledge,
                Call::Read,
                Call::Inspect,
                Call::Read,
                Call::Inspect,
                Call::Read,
                Call::Inspect,
            ],
            requests: 21,
            effects: 2,
            refused: 4,
            unsettled: &[Call::Acknowledge, Call::Inspect],
        });
    }
}
