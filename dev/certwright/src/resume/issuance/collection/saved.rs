//! Exact v1 collection fields. Verify protected references against host data rather
//! than adopting any ID, grant or target from plaintext (design §10.1).

use serde::de::{Error as _, MapAccess};
use zeroize::Zeroizing;

use crate::{
    Digest, Limits, ResumeError,
    protocol::json::{Array, Object, Text, object},
    resume::{
        HASH_CHARS, ID_CHARS,
        decode::{Header, matches_binary, required, text},
        utc,
    },
};

use super::{CollectionSnapshot, decode};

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
                _ => return Err(M::Error::custom("unknown artifact reference field")),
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
    edges: bool,
    pending: bool,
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
                    map.next_value_seed(Array(1, || Text(HASH_CHARS)))?,
                ));
            }
            // Only the primary is supported. Never truncate an alternate graph.
            "edges" => {
                map.next_value_seed(Array(0, || Text(0)))?;
                self.edges = true;
            }
            "pending" => {
                map.next_value_seed(Array(0, || Text(0)))?;
                self.pending = true;
            }
            "artifacts" => {
                self.artifacts =
                    Some(map.next_value_seed(Array(1, || object::<Reference>(limits)))?);
            }
            "ledger" => self.ledger = Some(text(map, ID_CHARS)?),
            "ledger_revision" => self.ledger_revision = Some(map.next_value()?),
            _ => header.member(key, map, limits)?,
        }
        Ok(())
    }
}

impl Saved {
    pub(super) fn check(&self, snapshot: &CollectionSnapshot<'_>) -> Result<(), ResumeError> {
        if !self.pending || !self.edges {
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
        match (required(self.artifacts.as_deref())?, snapshot.artifact) {
            ([], None) => Ok(()),
            ([saved], Some(row))
                if matches_binary(required(saved.id.as_ref())?, row.version.id().as_bytes())
                    && required(saved.revision)? == row.version.revision() =>
            {
                Ok(())
            }
            _ => Err(ResumeError::VersionMismatch),
        }
    }

    pub(super) fn check_target(&self, target: Option<Digest>) -> Result<(), ResumeError> {
        match (required(self.targets.as_ref())?.as_slice(), target) {
            ([], None) => Ok(()),
            ([saved], Some(expected)) if matches_binary(saved, expected.as_bytes()) => Ok(()),
            _ => Err(ResumeError::BindingMismatch),
        }
    }
}
