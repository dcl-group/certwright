//! Finalization recovery in the one surviving supervisor (design §§5.5 and 10.1).
//! An exchange alias identifies one checked binding in this fixed journal, account and order.
//! The child checks the public proof. After its death only the parent's committed rows remain.
//! No nonce, JWS or live client permission is part of that record.

use certwright::{Certainty, FailureKind, FinalizeRetry, ReleaseKind};

use crate::{
    CREATION, Call, Exchange, Fact, Run, SUBMISSION, SUCCESSOR, fixture::ORIGINAL, peer,
    pipe::Channel,
};

use super::{Ledger, Phase};

fn refusal(bytes: Option<usize>, decision: FinalizeRetry) -> Fact {
    Fact::Settle(
        SUBMISSION,
        Certainty::Rejected,
        bytes,
        Some(FailureKind::Acme),
        decision,
    )
}

impl Ledger {
    // Each early return leaves the child blocked waiting for this transaction's reply.
    // The rejection is independent of the later decision whether to reserve a successor.
    pub(crate) fn retry(&mut self, channel: &mut Channel, run: Run) -> bool {
        self.assert_owner(SUBMISSION);
        let rejected = Fact::BadNonce(SUBMISSION);
        channel.expect(rejected);
        self.facts.push(rejected);
        if run == Run::RejectionCut {
            return false;
        }
        channel.reply(true);

        let decision = if run == Run::Volatile {
            FinalizeRetry::NoReservation
        } else {
            FinalizeRetry::Reserve
        };
        let observed = Some(peer::BAD_NONCE.len());
        channel.expect(refusal(observed, decision));
        if run == Run::BeforeSettlement {
            return false;
        }
        self.settle_refusal(observed, decision);
        if run == Run::ReservationCut {
            return false;
        }
        channel.reply(true);
        channel.expect(Fact::Release(SUBMISSION, ReleaseKind::Settled));
        self.release(SUBMISSION, ReleaseKind::Settled);
        if run == Run::ReleaseCut {
            return false;
        }
        channel.reply(true);
        if decision == FinalizeRetry::NoReservation {
            return false;
        }

        if run == Run::RetryCloseCut {
            // A conclusive denial before allocation makes the live wrapper close the
            // unused reservation. The parent withholds the reply to that closure.
            self.check_allocation(channel, SUCCESSOR);
            channel.reply(false);
            channel.expect(Fact::CloseRetry(SUBMISSION));
            channel.check_observation(SUBMISSION.observation());
            assert!(self.close_retry(SUBMISSION));
            return false;
        }
        assert!(self.record_allocation(channel, SUCCESSOR));
        if run == Run::AllocationCut {
            return false;
        }
        channel.reply(true);
        self.pin(channel, SUCCESSOR);
        if run == Run::PinCut {
            return false;
        }
        channel.reply(true);
        assert!(self.admit(channel, SUCCESSOR));
        if run == Run::TransferCut {
            return false;
        }
        channel.reply(true);
        if run == Run::Retry {
            // Repeat the exact registry message after transfer, before the next signature.
            let committed = self.facts.clone();
            channel.expect(Fact::Release(SUBMISSION, ReleaseKind::Settled));
            self.release(SUBMISSION, ReleaseKind::Settled);
            assert_eq!(self.facts, committed);
            assert_eq!(self.owner.as_ref().unwrap().exchange, SUCCESSOR);
            self.check_pin(SUCCESSOR);
            channel.reply(true);
        }
        true
    }

    fn settle_refusal(&mut self, bytes: Option<usize>, decision: FinalizeRetry) {
        let settlement = refusal(bytes, decision);
        assert!(self.facts.contains(&Fact::BadNonce(SUBMISSION)));
        if self.settled(SUBMISSION) {
            assert!(self.facts.contains(&settlement));
            return;
        }
        self.assert_owner(SUBMISSION);
        if decision == FinalizeRetry::Reserve {
            self.owner.as_mut().unwrap().phase = Phase::Reserved(None);
        }
        self.facts.push(settlement);
    }

    pub(super) fn assign_successor(&mut self) -> bool {
        let Some(owner) = &self.owner else {
            return false;
        };
        if owner.exchange != SUBMISSION
            || owner.phase != Phase::Reserved(None)
            || !self
                .facts
                .contains(&Fact::Release(SUBMISSION, ReleaseKind::Settled))
            || self.current() != Some(&owner.view)
        {
            return false;
        }
        assert_eq!(SUBMISSION.operation(), SUCCESSOR.operation());
        assert_ne!(SUBMISSION.id(), SUCCESSOR.id());
        assert_ne!(SUBMISSION.pin(), SUCCESSOR.pin());
        assert!(owner.csr.as_slice() == SUCCESSOR.csr().der());
        self.owner.as_mut().unwrap().phase = Phase::Reserved(Some(SUCCESSOR));
        true
    }

    pub(super) fn release(&mut self, x: Exchange, kind: ReleaseKind) {
        let release = Fact::Release(x, kind);
        if self.facts.contains(&release) {
            assert!(!self.reserved.contains_key(&x));
            return;
        }
        assert!(self.facts.contains(&Fact::Allocate(x)));
        match kind {
            ReleaseKind::Fenced => {
                assert!(self.facts.contains(&Fact::Fenced(x)));
                assert!(!self.debits().any(|other| other == x));
            }
            ReleaseKind::Settled => {
                assert!(self.facts.iter().any(|f| matches!(f,
                    Fact::Settle(other, Certainty::Confirmed | Certainty::Rejected, ..) if *other == x
                )));
            }
            _ => panic!("unexpected pin release"),
        }
        if self.facts.contains(&Fact::Pin(x)) {
            self.check_pin(x);
            self.reserved.remove(&x).unwrap();
        } else {
            // The allocation reply was lost before pinning. Still close the binding.
            assert_eq!((x, kind), (SUCCESSOR, ReleaseKind::Fenced));
        }
        self.facts.push(release);
        if self.owner.as_ref().is_some_and(|o| o.exchange == x)
            && (kind == ReleaseKind::Fenced || (x == SUBMISSION && self.unreserved()))
        {
            self.owner = None;
        }
    }

    fn rejection_settlement(&self) -> Option<(Option<usize>, FinalizeRetry)> {
        self.facts.iter().find_map(|fact| match *fact {
            Fact::Settle(SUBMISSION, Certainty::Rejected, bytes, _, decision) => {
                Some((bytes, decision))
            }
            _ => None,
        })
    }

    fn unreserved(&self) -> bool {
        matches!(
            self.rejection_settlement(),
            Some((_, FinalizeRetry::NoReservation))
        )
    }

    pub(crate) fn confirm(&mut self, channel: &mut Channel, x: Exchange, bytes: usize, run: Run) {
        let owner = self.owner.as_mut().unwrap();
        assert_eq!((owner.exchange, owner.phase), (x, Phase::InFlight));
        let fact = Fact::Settle(
            x,
            Certainty::Confirmed,
            Some(bytes),
            None,
            FinalizeRetry::NoReservation,
        );
        channel.expect(fact);
        owner.phase = Phase::Confirmed;
        self.facts.push(fact);
        if run == Run::RetrySettlementCut {
            return;
        }
        channel.reply(true);
        channel.expect(Fact::Release(x, ReleaseKind::Settled));
        self.release(x, ReleaseKind::Settled);
        assert_eq!(self.owner.as_ref().unwrap().phase, Phase::Confirmed);
        assert!(self.reserved.is_empty());
        if run != Run::RetryReleaseCut {
            channel.reply(true);
        }
    }

    // Shared by the actual close_finalization_retry callback and the post-crash sweep.
    // Resolve the successor from the reservation, independent of any worker's reply.
    fn close_retry(&mut self, prior: Exchange) -> bool {
        let close = Fact::CloseRetry(prior);
        if self.facts.contains(&close) {
            return true;
        }
        let Some(owner) = &self.owner else {
            return false;
        };
        let Phase::Reserved(next) = owner.phase else {
            return false;
        };
        if owner.exchange != prior
            || !self
                .facts
                .contains(&Fact::Release(prior, ReleaseKind::Settled))
            || next.is_some_and(|x| !self.facts.contains(&Fact::Release(x, ReleaseKind::Fenced)))
        {
            return false;
        }
        self.facts.push(close);
        self.owner = None;
        true
    }

    // Called only after wait has fenced the worker. Use no script, worker memory or peer
    // oracle to infer what committed. In particular a missing reply is not proof of no send.
    pub(crate) fn reconcile_retry(&mut self) {
        // Replay only the recorded decision. With no settlement report, do not invent
        // a byte count or retain a reservation requested by the dead worker.
        let (bytes, decision) = self
            .rejection_settlement()
            .unwrap_or((None, FinalizeRetry::NoReservation));
        self.settle_refusal(bytes, decision);
        self.release(SUBMISSION, ReleaseKind::Settled);
        assert!(!self.close_retry(SUCCESSOR));
        if self.facts.contains(&Fact::Allocate(SUCCESSOR))
            && !self.facts.contains(&Fact::Fenced(SUCCESSOR))
        {
            assert!(!self.close_retry(SUBMISSION));
            if self.debits().any(|x| x == SUCCESSOR) {
                // A committed confirmation permits release, never another submission.
                // A 200 head alone leaves both the charge and the pin unresolved.
                if self.settled(SUCCESSOR) {
                    self.release(SUCCESSOR, ReleaseKind::Settled);
                } else {
                    self.assert_owner(SUCCESSOR);
                }
                return;
            }
            // An admitted successor has its own permit. Fence it before releasing its pin.
            let owner = self.owner.as_ref().unwrap();
            if self.facts.contains(&Fact::Admit(SUCCESSOR)) {
                assert_eq!((owner.exchange, owner.phase), (SUCCESSOR, Phase::Admitted));
                self.check_pin(SUCCESSOR);
            } else {
                assert_eq!(
                    (owner.exchange, owner.phase),
                    (SUBMISSION, Phase::Reserved(Some(SUCCESSOR)))
                );
            }
            self.facts.push(Fact::Fenced(SUCCESSOR));
            assert!(!self.close_retry(SUBMISSION));
            self.release(SUCCESSOR, ReleaseKind::Fenced);
        }
        let unused =
            decision == FinalizeRetry::Reserve && !self.facts.contains(&Fact::Admit(SUCCESSOR));
        assert_eq!(self.close_retry(SUBMISSION), unused);
        assert!(!self.assign_successor());
        assert!(self.owner.is_none() && self.reserved.is_empty());
    }

    pub(crate) fn approve_again(&mut self, channel: &mut Channel, x: Exchange, read: Exchange) {
        assert_eq!(x.1, Call::Approved);
        assert_ne!(x.operation(), SUBMISSION.operation());
        assert!(self.owner.is_none() && self.reserved.is_empty());
        assert!(self.settled(SUBMISSION));
        assert!(!self.debits().any(|prior| prior == SUCCESSOR));
        assert!(
            self.unreserved()
                || self.facts.contains(&Fact::CloseRetry(SUBMISSION))
                || self
                    .facts
                    .contains(&Fact::Release(SUCCESSOR, ReleaseKind::Fenced))
        );
        assert_eq!(self.current().unwrap().source, read.observation());
        assert!(self.settled(read) && read.1 == Call::Read);
        assert!(self.approved.insert(x));
        self.commit(channel, Fact::Approve(x, read));
    }

    pub(crate) fn assert_cut(&self, cut: Run) {
        if cut == Run::RetryCloseCut {
            assert!(self.owner.is_none() && self.reserved.is_empty());
            assert!(self.facts.contains(&Fact::CloseRetry(SUBMISSION)));
            assert!(!self.facts.contains(&Fact::Allocate(SUCCESSOR)));
            assert!(self.facts.contains(&refusal(
                Some(peer::BAD_NONCE.len()),
                FinalizeRetry::Reserve
            )));
            return;
        }
        let owner = self.owner.as_ref().unwrap();
        assert_eq!(owner.view.source, CREATION.observation());
        assert!(owner.csr.as_slice() == ORIGINAL.der());
        let (exchange, phase, pin) = match cut {
            Run::RejectionCut | Run::BeforeSettlement => {
                (SUBMISSION, Phase::InFlight, Some(SUBMISSION))
            }
            Run::ReservationCut => (SUBMISSION, Phase::Reserved(None), Some(SUBMISSION)),
            Run::ReleaseCut => (SUBMISSION, Phase::Reserved(None), None),
            Run::AllocationCut => (SUBMISSION, Phase::Reserved(Some(SUCCESSOR)), None),
            Run::PinCut => (
                SUBMISSION,
                Phase::Reserved(Some(SUCCESSOR)),
                Some(SUCCESSOR),
            ),
            Run::TransferCut => (SUCCESSOR, Phase::Admitted, Some(SUCCESSOR)),
            Run::DispatchCut | Run::RetryEffect | Run::RetryHeadCut => {
                (SUCCESSOR, Phase::InFlight, Some(SUCCESSOR))
            }
            Run::RetrySettlementCut => (SUCCESSOR, Phase::Confirmed, Some(SUCCESSOR)),
            Run::RetryReleaseCut => (SUCCESSOR, Phase::Confirmed, None),
            _ => panic!("unexpected retry interruption"),
        };
        assert_eq!((owner.exchange, owner.phase), (exchange, phase));
        assert_eq!(self.reserved.len(), usize::from(pin.is_some()));
        if let Some(x) = pin {
            self.check_pin(x);
        }
        assert!(self.facts.contains(&Fact::BadNonce(SUBMISSION)));
        assert_eq!(
            self.settled(SUBMISSION),
            !matches!(cut, Run::RejectionCut | Run::BeforeSettlement)
        );
        assert_eq!(self.settled(SUCCESSOR), cut.confirmed_retry());
        assert_eq!(
            self.facts
                .contains(&Fact::Release(SUCCESSOR, ReleaseKind::Settled)),
            cut == Run::RetryReleaseCut
        );
    }

    pub(crate) fn assert_reconciled(&self, cut: Run) {
        let before = matches!(cut, Run::RejectionCut | Run::BeforeSettlement);
        let dispatched =
            matches!(cut, Run::DispatchCut | Run::RetryEffect) || Run::REPLY_CUTS.contains(&cut);
        let transferred = dispatched || cut == Run::TransferCut;
        let fenced = matches!(cut, Run::AllocationCut | Run::PinCut | Run::TransferCut);
        let has = |fact| self.facts.contains(&fact);
        assert!(has(if before {
            refusal(None, FinalizeRetry::NoReservation)
        } else {
            refusal(Some(peer::BAD_NONCE.len()), FinalizeRetry::Reserve)
        }));
        assert!(has(Fact::Release(SUBMISSION, ReleaseKind::Settled)));
        assert_eq!(has(Fact::CloseRetry(SUBMISSION)), !before && !transferred);
        assert_eq!(has(Fact::Admit(SUCCESSOR)), transferred);
        assert_eq!(has(Fact::Fenced(SUCCESSOR)), fenced);
        assert_eq!(has(Fact::Release(SUCCESSOR, ReleaseKind::Fenced)), fenced);
        assert_eq!(
            has(Fact::Release(SUCCESSOR, ReleaseKind::Settled)),
            cut.confirmed_retry()
        );
        if cut.confirmed_retry() {
            let owner = self.owner.as_ref().unwrap();
            assert_eq!((owner.exchange, owner.phase), (SUCCESSOR, Phase::Confirmed));
            assert!(owner.csr.as_slice() == ORIGINAL.der());
            assert!(self.reserved.is_empty() && self.settled(SUCCESSOR));
        } else if dispatched {
            self.assert_owner(SUCCESSOR);
        }
    }
}
