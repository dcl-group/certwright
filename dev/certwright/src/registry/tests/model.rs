//! Two attempts can arrive, repeat and close in any order, including before a reserve reply.

use crate::{
    AccountRole, ExclusionWitness, IsolatedRegistry, PinBinding, PinReservation, Registry,
    RegistryError, ReleaseKind, ReleaseProof,
};

use super::{claim, delay, drive, journal, register, reserve, scope};

#[derive(Default)]
struct History {
    witness: Option<ExclusionWitness>,
    deferred: bool,
    closed: Option<ReleaseKind>,
}

impl History {
    fn live(&self) -> bool {
        self.witness.is_some() && self.closed.is_none()
    }

    fn request(&mut self, registry: &IsolatedRegistry, binding: &PinBinding, competing: bool) {
        let response = reserve(registry, binding);
        if self.closed.is_some() {
            assert_eq!(response, Err(RegistryError::InvalidBinding));
        } else if self.deferred || competing {
            assert_eq!(response, Ok(PinReservation::Deferred(delay())));
            self.deferred = true;
        } else {
            let PinReservation::Pinned(witness) = response.unwrap() else {
                panic!("an eligible registration needs a pin");
            };
            assert_eq!(witness.binding(), binding);
            if let Some(previous) = &self.witness {
                assert_eq!(previous, &witness);
            } else {
                self.witness = Some(witness);
            }
        }
    }

    fn close(&mut self, registry: &IsolatedRegistry, binding: &PinBinding, kind: ReleaseKind) {
        let proof = match kind {
            ReleaseKind::Fenced => ReleaseProof::fenced(binding.clone()),
            ReleaseKind::Settled => ReleaseProof::settled(binding.clone()),
        };
        let response = drive(registry.release_pin(binding, &proof));
        let eligible = self
            .closed
            .map_or(kind == ReleaseKind::Fenced || self.live(), |prior| {
                prior == kind
            });
        if eligible {
            assert_eq!(response, Ok(()));
            self.closed = Some(kind);
        } else {
            assert_eq!(response, Err(RegistryError::InvalidBinding));
        }
    }
}

#[test]
fn all_five_step_registration_schedules_preserve_exclusions_and_fences() {
    // All 6^5 traces of reserve, fence and settle for either of two attempts. Include
    // impossible settlement evidence and contradictory proof kinds as negative inputs.
    let scope = scope();
    let claim = claim();
    let bindings = [register(1), register(2)];
    for mut trace in 0..6_usize.pow(5) {
        let registry =
            IsolatedRegistry::new(scope.clone(), claim.clone(), journal(), delay()).unwrap();
        let mut history = [History::default(), History::default()];
        for _ in 0..5 {
            let event = trace % 6;
            trace /= 6;
            let index = event % 2;
            let binding = &bindings[index];
            let competing = history[index ^ 1].live();
            let row = &mut history[index];
            match event {
                0 | 1 => row.request(&registry, binding, competing),
                2 | 3 => row.close(&registry, binding, ReleaseKind::Fenced),
                _ => row.close(&registry, binding, ReleaseKind::Settled),
            }
            assert!(history.iter().filter(|row| row.live()).count() <= 1);
            let enrolled = history.iter().any(|row| row.witness.is_some());
            let expected = enrolled
                .then_some(AccountRole::Pending)
                .ok_or(RegistryError::KeyConflict);
            assert_eq!(drive(registry.account_role(&scope, &claim)), expected);
            for row in &history {
                if let Some(witness) = &row.witness {
                    assert_eq!(drive(registry.revalidate_pin(witness)).is_ok(), row.live());
                }
            }
        }
    }
}
