//! Ordinary v1 records (design §§8.2–8.3 and 10.1). Never derive a caller binding
//! from the document being decoded or grant a live visit from a successful restore.

use std::time::{Duration, SystemTime};

use certwright::{
    AccountReference, CertificateRecord, Clock, CollectionCharge, CollectionRecord, EncodedRecord,
    Limits, Link, PathRecord, PathRecordFields, PathSnapshot, RecordVersion, ResumeError,
    RoutingPolicy,
};
use serde_json::{Value, from_slice};

use crate::{Frozen, SECOND, account::MAX_INPUT, documents::exact, measured, protocol::timestamp};

mod history;
#[cfg(test)]
mod tests;

use history::{Inputs, digest, version, with_history};

// Independently specified examples of the design §10.1 fields and RFC 4648 §5 IDs.
// The runner starts with these same documents, including their ordered references.
const PATH: &[u8] = include_bytes!("../../seeds/path.json");
const COLLECTION: &[u8] = include_bytes!("../../seeds/collection.json");

/// Check ordinary path and collection JSON against two synthetic publications.
///
/// # Panics
///
/// Signals a change in binding, projection, byte accounting or decoder limits.
pub fn path(input: &[u8]) {
    if input.len() > MAX_INPUT + 1 {
        return;
    }
    with_history(input, |h| {
        let raw = [h.check_path(input), h.check_collection(input)];
        if input.len() > MAX_INPUT {
            for result in raw {
                assert_eq!(result.unwrap_err(), ResumeError::LimitExceeded);
            }
        }
        // A seed must remain usable even when the arbitrary input is rejected.
        h.check_path(PATH).unwrap();
        let collection = h.check_collection(COLLECTION).unwrap();
        let projected = measured(|| {
            CollectionRecord::new_with_paths(
                version(94, 6),
                &h.parent.certificate,
                &h.snapshot,
                Frozen.utc() + 2 * SECOND,
                &h.parent.routes,
                &h.parent.limits,
                &h.crypto,
            )
            .unwrap()
            .encode()
            .unwrap()
        });
        assert!(collection.as_bytes().eq(projected.as_bytes()));
        h.reject_changed_history(
            collection.as_bytes(),
            input.first().copied().unwrap_or_default(),
        );
    });
}

// Keep only the reconciled ancestry. The in-memory client is dropped before decoding.
struct Parent {
    account: AccountReference,
    certificate: CertificateRecord,
    limits: Limits,
    routes: RoutingPolicy,
}

impl Parent {
    fn decode_path(
        &self,
        bytes: &[u8],
        id: RecordVersion,
        fields: PathRecordFields<'_>,
    ) -> Result<(PathRecord, EncodedRecord), ResumeError> {
        measured(|| {
            let row = PathRecord::decode(
                bytes,
                id,
                &self.certificate,
                fields,
                &self.routes,
                &self.limits,
            )?;
            let encoded = row.encode().unwrap();
            Ok((row, encoded))
        })
    }

    // Only the two known projections supply rows for collection recovery.
    fn project_path(&self, id: RecordVersion, fields: PathRecordFields<'_>) -> PathRecord {
        let bytes = measured(|| {
            PathRecord::new(id, &self.certificate, fields, &self.routes, &self.limits)
                .unwrap()
                .encode()
                .unwrap()
        });
        let (edge, again) = self.decode_path(bytes.as_bytes(), id, fields).unwrap();
        assert!(bytes.as_bytes().eq(again.as_bytes()));
        edge
    }
}

struct History<'a> {
    parent: &'a Parent,
    fields: [PathRecordFields<'a>; 2],
    crypto: Inputs<'a>,
    snapshot: PathSnapshot<'a>,
    leaf: &'a [u8],
    issuer: &'a [u8],
}

impl History<'_> {
    fn check_path(&self, bytes: &[u8]) -> Result<EncodedRecord, ResumeError> {
        let (edge, encoded) = self
            .parent
            .decode_path(bytes, version(101, 7), self.fields[0])?;
        self.edge(&edge, 0);
        compare(PATH, bytes, encoded.as_bytes(), self.fields[0].observed_at);
        let canonical = measured(|| self.snapshot.paths[0].encode()).unwrap();
        assert!(canonical.as_bytes().eq(encoded.as_bytes()));
        Ok(encoded)
    }

    fn edge(&self, row: &PathRecord, index: usize) {
        let source = self.fields[index];
        assert_eq!(row.version(), [version(101, 7), version(102, 8)][index]);
        assert_eq!(row.parent(), self.parent.certificate.version());
        assert_eq!(row.observed_at(), source.observed_at);
        assert_eq!(row.source_attempt(), source.source_attempt);
        exact(Some(row.url().as_str()), Some(source.url.as_str()));
        assert_eq!(row.relations(), source.relations);
        assert_eq!(row.collection(), source.collection);
        assert_eq!(row.issuance(), self.parent.certificate.issuance());
    }

    fn decode_collection(
        &self,
        bytes: &[u8],
        snapshot: &PathSnapshot<'_>,
    ) -> Result<(CollectionRecord, EncodedRecord), ResumeError> {
        measured(|| {
            let row = CollectionRecord::decode_with_paths(
                bytes,
                version(94, 6),
                &self.parent.certificate,
                snapshot,
                &self.parent.routes,
                &self.parent.limits,
                &self.crypto,
            )?;
            let encoded = row.encode().unwrap();
            Ok((row, encoded))
        })
    }

    // Change one protected fact, keeping a valid document and every other join intact.
    fn reject_changed_history(&self, bytes: &[u8], selector: u8) {
        let mut bad = self.snapshot;
        let mut alternate = bad.alternates[0];
        let mut debits: [_; 2] = bad.collection.debits.try_into().unwrap();
        let mut attempts: [_; 2] = bad.attempts.try_into().unwrap();
        let (mut body, links);
        match selector % 8 {
            0 => {
                links = [Link::from_stored(self.fields[1].url, self.fields[0].relations).unwrap()];
                bad.primary.as_mut().unwrap().head.links = &links;
            }
            1 => alternate.receipt.advertised_by = Some(alternate.artifact.fetch),
            2 => alternate.body.0 = version(122, 7),
            3 => {
                // Both final line endings are legal (RFC 7468 §3), with identical DER.
                body = alternate.body.1.to_vec();
                *body.last_mut().unwrap() = b'\r';
                alternate.body.1 = &body;
            }
            4 => debits[0].charge = CollectionCharge::Settled(alternate.artifact.size - 1),
            5 => debits[0].target = debits[1].target,
            6 => attempts[0].selection.as_mut().unwrap().source_digest = alternate.artifact.digest,
            _ => attempts[0].alternate = None,
        }
        bad.alternates = std::slice::from_ref(&alternate);
        bad.collection.debits = &debits;
        bad.attempts = &attempts;
        assert_eq!(
            self.decode_collection(bytes, &bad).unwrap_err(),
            ResumeError::BindingMismatch
        );
    }

    fn check_collection(&self, bytes: &[u8]) -> Result<EncodedRecord, ResumeError> {
        let (row, encoded) = self.decode_collection(bytes, &self.snapshot)?;
        let saved = self.snapshot.collection;
        assert_eq!(row.version(), version(94, 6));
        assert_eq!(row.parent(), self.parent.certificate.version());
        assert_eq!(row.ledger(), saved.ledger);
        assert_eq!(row.budget(), &saved.budget);
        assert_eq!(row.attempts_used(), 2);
        assert_eq!(row.outstanding(), 0);
        assert_eq!(row.reserved_bytes(), 0);
        assert_eq!(row.target(), Some(digest(1)));
        assert_eq!(row.targets(), &[digest(2), digest(1)]);
        assert_eq!(row.paths().len(), 2);
        for (index, edge) in row.paths().iter().enumerate() {
            self.edge(edge, index);
        }
        let primary = row.primary().unwrap();
        let [alternate] = row.alternates() else {
            panic!("expected one completed alternate")
        };
        let other = self.snapshot.alternates[0];
        assert_eq!(primary.artifact(), &saved.artifact.unwrap());
        assert_eq!(alternate.artifact(), &other.artifact);
        assert_eq!(primary.source(), self.parent.certificate.url());
        assert_eq!(alternate.source(), self.fields[0].url);
        assert_eq!(alternate.advertised_by(), self.fields[0].source_attempt);
        assert!(primary.pem() == saved.body.unwrap().1 && alternate.pem() == other.body.1);
        assert!(primary.certificates().eq([self.leaf]));
        assert!(alternate.certificates().eq([self.leaf, self.issuer]));
        assert_eq!(
            row.spent_bytes(),
            primary.pem().len() + alternate.pem().len()
        );
        compare(COLLECTION, bytes, encoded.as_bytes(), row.observed_at());
        let (again, canonical) = self
            .decode_collection(encoded.as_bytes(), &self.snapshot)
            .unwrap();
        assert_eq!(again.observed_at(), row.observed_at());
        assert!(encoded.as_bytes().eq(canonical.as_bytes()));
        Ok(encoded)
    }
}

// RFC 8259 §4 and design §10.1. Compare only after measured acceptance. UTC
// spelling can lose trailing zeroes. A collection's own time comes from the
// record, whereas a path must match its separately supplied source instant.
fn compare(seed: &[u8], raw: &[u8], canonical: &[u8], observed: SystemTime) {
    assert!(raw.len() <= MAX_INPUT && canonical.len() <= MAX_INPUT);
    let expected: Value = from_slice(seed).unwrap();
    for bytes in [raw, canonical] {
        let mut actual: Value = from_slice(bytes).unwrap();
        for (key, instant) in [
            ("observed_at", observed),
            ("expires", Frozen.utc() + Duration::from_hours(1)),
        ] {
            if let Some(value) = actual.get_mut(key) {
                let text = value.as_str().unwrap();
                assert!(text.contains('T') && text.ends_with('Z'));
                assert_eq!(timestamp(text).unwrap(), instant);
                *value = expected[key].clone();
            }
        }
        assert!(actual == expected, "different v1 projection");
    }
}
