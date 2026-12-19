//! Deterministic two-worker schedules. No sleeps, sockets or runtime.

use std::{
    sync::{Barrier, mpsc::sync_channel},
    thread,
};

use crate::{AccountRole, PinReservation, Registry, RegistryError, ReleaseProof};

use super::{claim, delay, drive, fence, fresh, pinned, register, reserve, scope, settle};

#[test]
fn a_delayed_reservation_cannot_undo_an_earlier_fence() {
    let registry = fresh();
    let binding = register(1);
    let delayed = registry.reserve_account_key(binding.intent().claim(), &binding);
    thread::scope(|workers| {
        let (release_worker, start) = sync_channel(0);
        let worker = workers.spawn(move || {
            start.recv().unwrap();
            drive(delayed)
        });
        let impossible = ReleaseProof::settled(binding.clone());
        assert_eq!(
            drive(registry.release_pin(&binding, &impossible)),
            Err(RegistryError::InvalidBinding)
        );
        fence(&registry, &binding);
        fence(&registry, &binding);
        release_worker.send(()).unwrap();
        assert_eq!(worker.join().unwrap(), Err(RegistryError::InvalidBinding));
    });
    assert_eq!(
        drive(registry.account_role(&scope(), &claim())),
        Err(RegistryError::KeyConflict)
    );
    let owner = pinned(&registry, &register(2));
    fence(&registry, &binding);
    assert_eq!(drive(registry.revalidate_pin(&owner)), Ok(()));
}

#[test]
fn competing_workers_get_one_pin_and_one_sticky_deferral() {
    let registry = fresh();
    let barrier = Barrier::new(2);
    let run = |id| {
        let binding = register(id);
        barrier.wait();
        let decision = reserve(&registry, &binding).unwrap();
        (binding, decision)
    };
    let (a, b) = thread::scope(|workers| {
        let other = workers.spawn(|| run(1));
        (run(2), other.join().unwrap())
    });
    let (winner, witness, loser) = match (a, b) {
        ((winner, PinReservation::Pinned(witness)), (loser, PinReservation::Deferred(wait)))
        | ((loser, PinReservation::Deferred(wait)), (winner, PinReservation::Pinned(witness))) => {
            assert_eq!(wait, delay());
            (winner, witness, loser)
        }
        _ => panic!("a competing registration must defer"),
    };
    let settled = ReleaseProof::settled(loser.clone());
    assert_eq!(
        drive(registry.release_pin(&loser, &settled)),
        Err(RegistryError::InvalidBinding)
    );
    assert_eq!(pinned(&registry, &winner), witness);
    settle(&registry, &winner);
    assert_eq!(
        reserve(&registry, &loser),
        Ok(PinReservation::Deferred(delay()))
    );
    fence(&registry, &loser);
    assert_eq!(
        reserve(&registry, &loser),
        Err(RegistryError::InvalidBinding)
    );

    let next = pinned(&registry, &register(3));
    fence(&registry, &loser);
    settle(&registry, &winner);
    assert_eq!(drive(registry.revalidate_pin(&next)), Ok(()));
}

#[test]
fn lost_reply_and_concurrent_same_binding_never_add_a_second_owner() {
    let registry = fresh();
    let binding = register(1);
    drop(registry.reserve_account_key(binding.intent().claim(), &binding));
    assert_eq!(
        drive(registry.account_role(&scope(), &claim())),
        Err(RegistryError::KeyConflict)
    );

    let barrier = Barrier::new(2);
    let work = || {
        barrier.wait();
        pinned(&registry, &register(1))
    };
    let (first, repeated) = thread::scope(|workers| {
        let other = workers.spawn(work);
        (work(), other.join().unwrap())
    });
    assert_eq!(first, repeated);
    assert_eq!(
        drive(registry.account_role(&scope(), &claim())),
        Ok(AccountRole::Pending)
    );

    // The journal can fence and close an attempt using its stored association alone.
    drop((first, repeated));
    fence(&registry, &binding);
    assert_eq!(
        reserve(&registry, &binding),
        Err(RegistryError::InvalidBinding)
    );
    pinned(&registry, &register(2));
}
