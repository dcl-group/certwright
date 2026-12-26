//! Exact v1 collection fields. Verify protected references against host data rather
//! than adopting any ID, grant or target from plaintext (design §10.1).

use serde::de::{Error as _, MapAccess};
use zeroize::Zeroizing;

use crate::{
    Digest, Limits, PathRecord, RecordVersion, ResumeError,
    certificate::graph::MAX_EDGES,
    protocol::json::{Array, Object, Text, object},
    resume::{
        HASH_CHARS, ID_CHARS,
        decode::{Header, matches_binary, required, text},
        utc,
    },
};

use super::{Input, decode};

#[derive(Default)]
struct Reference {
    id: Option<Zeroizing<String>>,
    revision: Option<u64>,
}

impl Object for Reference {
    fn read<'de, M: MapAccess<'de>>(mut map: M, _: &Limits) -> Result<Self, M::Error> {
        let mut row = Self::default();
        while let Some(key) = map.next_key::<String>()? {
            match key.as_str() {
                "id" => row.id = Some(text(&mut map, ID_CHARS)?),
                "revision" => row.revision = Some(map.next_value()?),
                _ => return Err(M::Error::custom("unknown collection reference field")),
            }
        }
        Ok(row)
    }
}

#[cfg(feature = "mtc")]
#[derive(Default)]
struct PollFields {
    target: Option<Zeroizing<String>>,
    attempt: Option<Zeroizing<String>>,
    next_poll: Option<Zeroizing<String>>,
}

#[cfg(feature = "mtc")]
impl Object for PollFields {
    fn read<'de, M: MapAccess<'de>>(mut map: M, _: &Limits) -> Result<Self, M::Error> {
        let mut row = Self::default();
        while let Some(key) = map.next_key::<String>()? {
            match key.as_str() {
                "target" => row.target = Some(text(&mut map, HASH_CHARS)?),
                "attempt" => row.attempt = Some(text(&mut map, ID_CHARS)?),
                "next_poll" => row.next_poll = Some(text(&mut map, utc::MAX_BYTES)?),
                _ => return Err(M::Error::custom("unknown poll field")),
            }
        }
        Ok(row)
    }
}

#[derive(Default)]
pub(super) struct Saved {
    issuance: Option<Zeroizing<String>>,
    expires: Option<Zeroizing<String>>,
    attempt_limit: Option<u32>,
    byte_limit: Option<u64>,
    path_limit: Option<u16>,
    targets: Option<Zeroizing<Vec<String>>>,
    edges: Option<Vec<Reference>>,
    #[cfg(not(feature = "mtc"))]
    pending: bool,
    #[cfg(feature = "mtc")]
    pending: Option<Vec<PollFields>>,
    artifacts: Option<Vec<Reference>>,
    ledger: Option<Zeroizing<String>>,
    ledger_revision: Option<u64>,
}

impl decode::Fields for Saved {
    fn member<'de, M: MapAccess<'de>>(
        &mut self,
        header: &mut Header,
        key: &str,
        map: &mut M,
        limits: &Limits,
    ) -> Result<(), M::Error> {
        match key {
            "issuance" => self.issuance = Some(text(map, ID_CHARS)?),
            "expires" => self.expires = Some(text(map, utc::MAX_BYTES)?),
            "attempt_limit" => self.attempt_limit = Some(map.next_value()?),
            "byte_limit" => self.byte_limit = Some(map.next_value()?),
            "path_limit" => self.path_limit = Some(map.next_value()?),
            "targets" => {
                self.targets = Some(Zeroizing::new(
                    map.next_value_seed(Array(limits.collection_paths(), || Text(HASH_CHARS)))?,
                ));
            }
            "edges" => {
                self.edges =
                    Some(map.next_value_seed(Array(MAX_EDGES, || object::<Reference>(limits)))?);
            }
            #[cfg(not(feature = "mtc"))]
            "pending" => {
                map.next_value_seed(Array(0, || Text(0)))?;
                self.pending = true;
            }
            #[cfg(feature = "mtc")]
            "pending" => {
                self.pending =
                    Some(map.next_value_seed(Array(limits.collection_paths(), || {
                        object::<PollFields>(limits)
                    }))?);
            }
            "artifacts" => {
                self.artifacts =
                    Some(map.next_value_seed(Array(limits.collection_paths(), || {
                        object::<Reference>(limits)
                    }))?);
            }
            "ledger" => self.ledger = Some(text(map, ID_CHARS)?),
            "ledger_revision" => self.ledger_revision = Some(map.next_value()?),
            _ => header.member(key, map, limits)?,
        }
        Ok(())
    }
}

impl Saved {
    pub(super) fn check(&self, input: &Input<'_>) -> Result<(), ResumeError> {
        let snapshot = input.snapshot;
        #[cfg(not(feature = "mtc"))]
        if !self.pending {
            return Err(ResumeError::InvalidRecord);
        }
        #[cfg(feature = "mtc")]
        if !required(self.pending.as_ref())?.is_empty() && !input.is_mtc() {
            return Err(ResumeError::InvalidRecord);
        }
        let budget = snapshot.budget;
        if !matches_binary(
            required(self.issuance.as_ref())?,
            budget.issuance().as_bytes(),
        ) || utc::parse(required(self.expires.as_ref())?)? != budget.expires()
            || required(self.attempt_limit)? != budget.attempt_limit()
            || usize::try_from(required(self.byte_limit)?).ok() != Some(budget.byte_limit())
            || usize::from(required(self.path_limit)?) != budget.path_limit()
        {
            return Err(ResumeError::BindingMismatch);
        }
        if !matches_binary(
            required(self.ledger.as_ref())?,
            snapshot.ledger.id().as_bytes(),
        ) || required(self.ledger_revision)? != snapshot.ledger.revision()
        {
            return Err(ResumeError::VersionMismatch);
        }
        let edges = input.paths().map_or(&[][..], |paths| paths.paths);
        let alternates = input.paths().map_or(&[][..], |paths| paths.alternates);
        references(
            required(self.edges.as_deref())?,
            edges.iter().map(PathRecord::version),
        )?;
        let expected = snapshot.artifact.map(|row| row.version).into_iter().chain(
            alternates
                .iter()
                .map(|completed| completed.artifact.version),
        );
        references(required(self.artifacts.as_deref())?, expected)
    }

    pub(super) fn check_targets(&self, targets: &[Digest]) -> Result<(), ResumeError> {
        let saved = required(self.targets.as_ref())?;
        if saved.len() != targets.len()
            || saved
                .iter()
                .zip(targets)
                .any(|(value, expected)| !matches_binary(value, expected.as_bytes()))
        {
            return Err(ResumeError::BindingMismatch);
        }
        Ok(())
    }

    #[cfg(feature = "mtc")]
    pub(super) fn check_pending(&self, polls: &[super::PendingPoll]) -> Result<(), ResumeError> {
        let saved = required(self.pending.as_deref())?;
        if saved.len() != polls.len() {
            return Err(ResumeError::BindingMismatch);
        }
        for (row, poll) in saved.iter().zip(polls) {
            let next = row
                .next_poll
                .as_ref()
                .map(|value| utc::parse(value))
                .transpose()?;
            if !matches_binary(required(row.target.as_ref())?, poll.digest().as_bytes())
                || !matches_binary(
                    required(row.attempt.as_ref())?,
                    poll.observed_by().attempt().as_bytes(),
                )
                || next != poll.next_poll()
            {
                return Err(ResumeError::BindingMismatch);
            }
        }
        Ok(())
    }
}

fn references(
    saved: &[Reference],
    mut expected: impl Iterator<Item = RecordVersion>,
) -> Result<(), ResumeError> {
    for entry in saved {
        let version = expected.next().ok_or(ResumeError::VersionMismatch)?;
        if !matches_binary(required(entry.id.as_ref())?, version.id().as_bytes())
            || required(entry.revision)? != version.revision()
        {
            return Err(ResumeError::VersionMismatch);
        }
    }
    if expected.next().is_some() {
        return Err(ResumeError::VersionMismatch);
    }
    Ok(())
}
