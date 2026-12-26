//! An authenticated search checkpoint (design §§10.1 and 10.4). The protected attempt
//! ledger and policy stay with the host. A cursor cannot supply mutable order authority.

use std::{collections::BTreeSet, sync::Arc, time::SystemTime};

use base64ct::{Base64UrlUnpadded, Encoding};
use serde::de::MapAccess;
use zeroize::Zeroizing;

use crate::{
    AccountRecord, Crypto, Digest, Limits, ListCursor, ListedCandidate, ListingBudget, OrderPage,
    Purpose, RoutingPolicy, Target,
    listing::{History, digest},
    order::same_account,
    protocol::json::{Array, Text},
    resume::{
        HASH_CHARS, ID_CHARS,
        decode::{Header, matches_binary, required, text},
        utc,
    },
};

use super::{EncodedRecord, Kind, Metadata, RecordVersion, ResumeError, authorize, decode, encode};

/// One committed listing checkpoint for an authenticated account revision.
///
/// Protect the exact next URL and digest sets as confidential data. Authenticate their
/// origin and completeness with the original grant and search ledger before restoring.
pub struct ListCursorRecord {
    meta: Metadata,
    cursor: ListCursor,
}

record!(ListCursorRecord, ListCursor);

impl ListCursorRecord {
    /// Capture one complete page. Use its search ID as the record ID.
    ///
    /// # Errors
    ///
    /// Rejects inconsistent account, endpoint, cursor, revision, policy or size.
    pub fn new(
        version: RecordVersion,
        parent: &AccountRecord,
        page: &OrderPage,
        routing: &RoutingPolicy,
        limits: &Limits,
    ) -> Result<Self, ResumeError> {
        Self::checked(
            version,
            parent,
            page.observed_at(),
            page.cursor().clone(),
            routing,
            limits,
        )
    }

    fn checked(
        version: RecordVersion,
        parent: &AccountRecord,
        observed_at: SystemTime,
        cursor: ListCursor,
        routing: &RoutingPolicy,
        limits: &Limits,
    ) -> Result<Self, ResumeError> {
        if version.id() != cursor.budget().search() {
            return Err(ResumeError::VersionMismatch);
        }
        if routing.scope() != cursor.account().scope()
            || !same_account(cursor.account(), parent.reference())
            || Some(cursor.root()) != parent.orders()
        {
            return Err(ResumeError::BindingMismatch);
        }
        cursor.budget().check(limits).map_err(super::failure)?;
        authorize(
            routing,
            Purpose::Directory,
            routing.scope().directory().target(),
            limits,
        )?;
        authorize(
            routing,
            Purpose::ReadAccount,
            parent.reference().url(),
            limits,
        )?;
        authorize(routing, Purpose::ListOrders, cursor.root(), limits)?;
        if let Some(target) = cursor.next() {
            authorize(routing, Purpose::ListOrders, target, limits)?;
        }
        Self {
            meta: Metadata::new(version, parent.version(), observed_at, routing)?
                .with_formats(parent.dialect()),
            cursor,
        }
        .measured(limits)
    }

    /// Check the authenticated plaintext against the independently retained original grant.
    ///
    /// The caller verifies the exact current revision, visited sets, every HTTP debit and
    /// any unresolved attempts against the authoritative ledger. Revalidate the account
    /// before requesting another page. Expired and exhausted records confer no new credit.
    ///
    /// # Errors
    ///
    /// Rejects an inconsistent envelope, endpoint, grant, sum or digest sequence, repeated
    /// page, denied route, unsupported record, unavailable digest or size violation.
    pub fn decode(
        bytes: &[u8],
        version: RecordVersion,
        parent: &AccountRecord,
        budget: &ListingBudget,
        routing: &RoutingPolicy,
        limits: &Limits,
        crypto: &impl Crypto,
    ) -> Result<Self, ResumeError> {
        let (observed_at, fields) = decode::read_for::<Saved>(
            bytes,
            Self::KIND,
            version,
            parent.version(),
            None,
            routing,
            limits,
            parent.dialect(),
        )?;
        let root = parent.orders().ok_or(ResumeError::BindingMismatch)?;
        if !matches_binary(&required(fields.intent)?, budget.intent().as_bytes())
            || utc::parse(&required(fields.expires)?)? != budget.expires()
        {
            return Err(ResumeError::BindingMismatch);
        }
        let pages = history(fields.pages, fields.pages_left, budget.page_limit())?;
        let candidates = history(
            fields.candidates,
            fields.candidates_left,
            budget.candidate_limit(),
        )?;
        if pages.first() != Some(&digest(crypto, root).map_err(|_| ResumeError::Crypto)?) {
            return Err(ResumeError::BindingMismatch);
        }
        let incomplete = required(fields.incomplete)?;
        let next = fields
            .next
            .map(|raw| Target::parse(&raw, limits).map_err(|_| ResumeError::InvalidRecord))
            .transpose()?;
        if let Some(target) = &next
            && (!incomplete
                || pages.contains(&digest(crypto, target).map_err(|_| ResumeError::Crypto)?))
        {
            return Err(ResumeError::InvalidRecord);
        }
        let cursor = ListCursor(Arc::new(History {
            account: parent.reference().clone(),
            root: root.clone(),
            budget: *budget,
            pages,
            candidates,
            next,
            incomplete,
        }));
        Self::checked(version, parent, observed_at, cursor, routing, limits)
    }

    /// Current history for a separately admitted continuation.
    #[must_use]
    pub const fn cursor(&self) -> &ListCursor {
        &self.cursor
    }

    /// Reconstruct only a read-only candidate using the protected listed URL from the
    /// same search. Verify its page association and outstanding attempts separately.
    ///
    /// # Errors
    ///
    /// Rejects a changed scope, reduced grant, denied target, missing membership or
    /// unavailable digest. A successful check supplies no authorization or order binding.
    pub fn candidate(
        &self,
        trusted_url: &Target,
        routing: &RoutingPolicy,
        limits: &Limits,
        crypto: &impl Crypto,
    ) -> Result<ListedCandidate, ResumeError> {
        if routing.scope() != self.cursor.account().scope() {
            return Err(ResumeError::BindingMismatch);
        }
        self.cursor.budget().check(limits).map_err(super::failure)?;
        authorize(routing, Purpose::ReadOrder, trusted_url, limits)?;
        let hash = digest(crypto, trusted_url).map_err(|_| ResumeError::Crypto)?;
        if !self.cursor.candidates().contains(&hash) {
            return Err(ResumeError::BindingMismatch);
        }
        Ok(ListedCandidate {
            source: self.cursor.clone(),
            url: trusted_url.clone(),
            digest: hash,
        })
    }
}

type Texts = Zeroizing<Vec<String>>;

fn history(
    list: Option<Texts>,
    left: Option<u16>,
    original: usize,
) -> Result<Vec<Digest>, ResumeError> {
    let list = required(list)?;
    if list.len().checked_add(usize::from(required(left)?)) != Some(original) {
        return Err(ResumeError::InvalidRecord);
    }
    let mut seen = BTreeSet::new();
    list.iter()
        .map(|value| {
            let mut bytes = [0; 32];
            let decoded = Base64UrlUnpadded::decode(value, &mut bytes)
                .map_err(|_| ResumeError::InvalidRecord)?;
            if decoded.len() != 32 || !matches_binary(value, decoded) || !seen.insert(bytes) {
                return Err(ResumeError::InvalidRecord);
            }
            Ok(Digest::new(bytes))
        })
        .collect()
}

#[derive(Default)]
struct Saved {
    intent: Option<Zeroizing<String>>,
    next: Option<Zeroizing<String>>,
    pages_left: Option<u16>,
    candidates_left: Option<u16>,
    pages: Option<Texts>,
    candidates: Option<Texts>,
    expires: Option<Zeroizing<String>>,
    incomplete: Option<bool>,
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
            "intent" => self.intent = Some(text(map, ID_CHARS)?),
            "next" => self.next = Some(text(map, limits.url_bytes())?),
            "pages_left" => self.pages_left = Some(map.next_value()?),
            "candidates_left" => self.candidates_left = Some(map.next_value()?),
            "pages" => {
                self.pages = Some(Zeroizing::new(
                    map.next_value_seed(Array(limits.listing_pages(), || Text(HASH_CHARS)))?,
                ));
            }
            "candidates" => {
                self.candidates = Some(Zeroizing::new(
                    map.next_value_seed(Array(limits.listing_candidates(), || Text(HASH_CHARS)))?,
                ));
            }
            "expires" => self.expires = Some(text(map, utc::MAX_BYTES)?),
            "incomplete" => self.incomplete = Some(map.next_value()?),
            _ => header.member(key, map, limits)?,
        }
        Ok(())
    }
}
