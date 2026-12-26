//! A third client gets only the supervisor's authenticated data (design §§8.2 and 10.1).
//! Use a grant with one byte and one attempt left so an empty result requires graph replay.

use std::sync::atomic::Ordering::Relaxed;

use super::*;
use crate::mtc::restart::{read_with_nonces, restart};
use certwright::FailureKind;

fn next(value: RecordVersion) -> RecordVersion {
    RecordVersion::new(value.id(), value.revision().checked_add(1).unwrap())
}

impl Saved {
    pub(super) fn reopen_pair(
        &self,
        p: &Peer,
        record: &CollectionRecord,
        snapshot: &MtcSnapshot<'_>,
    ) -> CollectionRecord {
        assert!(record.pending().is_empty() && record.alternates().len() == 1);
        assert!(record.attempts_used() < record.budget().attempt_limit());
        assert!(record.spent_bytes() < record.budget().byte_limit());
        let (client, log) = restart(p, record);
        let (_, user, order) = read_with_nonces(p, &client, self, ("Dg", "Dw"));
        let certificate = order.certificate().unwrap();
        assert_eq!(
            client.resume_paths(&user, certificate, record).unwrap_err(),
            FailureKind::BindingMismatch
        );
        let (parent, edge) = self.refresh_at(p, &user, &order, 3);
        let restored = self.revalidate_pair(p, &parent, &edge, snapshot);

        // A missing digest must fail before returning an empty list. A second
        // local attempt with the same validated inputs must not refetch either path.
        client.crypto().fail_hash.store(true, Relaxed);
        assert_eq!(
            client
                .resume_paths(&user, certificate, &restored)
                .unwrap_err(),
            FailureKind::Crypto
        );
        let paths = client.resume_paths(&user, certificate, &restored).unwrap();
        assert!(paths.is_empty());
        assert_eq!(record.ledger(), restored.ledger());
        assert_eq!(record.attempts_used(), restored.attempts_used());
        assert_eq!(record.spent_bytes(), restored.spent_bytes());
        for (old, new) in [
            (
                record.primary().unwrap().artifact(),
                restored.primary().unwrap().artifact(),
            ),
            (
                record.alternates()[0].artifact(),
                restored.alternates()[0].artifact(),
            ),
        ] {
            assert_eq!(new.version, next(old.version));
            assert_eq!(new.certificate, parent.version());
            assert_eq!(new.fetch, old.fetch);
            assert_eq!(new.body, old.body);
            assert_eq!(new.digest, old.digest);
        }
        let journal = log.lock().unwrap();
        assert_eq!(journal.completed, 4);
        assert!(journal.debits.is_empty());
        p.debits
            .set(p.debits.get().checked_add(journal.completed).unwrap());
        restored
    }

    fn revalidate_pair(
        &self,
        p: &Peer,
        parent: &CertificateRecord,
        edge: &PathRecord,
        snapshot: &MtcSnapshot<'_>,
    ) -> CollectionRecord {
        // Advance the current record and reverse references as one transaction.
        // Keep the original grants, operation parents, receipts and blob IDs.
        let original = &snapshot.paths;
        let mut dispatches = original.collection.attempts.to_vec();
        for row in &mut dispatches {
            if let Some(receipt) = &mut row.primary {
                receipt.artifact = next(receipt.artifact);
            }
        }
        let mut attempts = original.attempts.to_vec();
        for row in &mut attempts {
            if let Some(receipt) = &mut row.alternate {
                receipt.artifact = next(receipt.artifact);
            }
        }
        let mut primary = original.collection.artifact.unwrap();
        primary.version = next(primary.version);
        primary.certificate = parent.version();
        let mut alternates = original.alternates.to_vec();
        for row in &mut alternates {
            row.artifact.version = next(row.artifact.version);
            row.artifact.certificate = parent.version();
        }
        let paths = PathSnapshot {
            collection: CollectionSnapshot {
                attempts: &dispatches,
                artifact: Some(primary),
                ..original.collection
            },
            paths: std::slice::from_ref(edge),
            attempts: &attempts,
            alternates: &alternates,
            ..*original
        };
        let current = MtcSnapshot { paths, ..*snapshot };
        self.round_trip(p, parent, 4, &current)
    }
}
