//! One inert, source-specific edge (RFC 8555 §7.4.2, MTC-09 §9.1 and design §10.1).
//! The destination need not have been visited. Only a complete collection can prove membership.

use std::time::SystemTime;

use serde::de::MapAccess;
use zeroize::Zeroizing;

use crate::{
    Limits, Link, ObservationId, PathRef, Purpose, RecordId, Relation, RoutingPolicy, Target,
    protocol::json::{Array, Text},
    resume::{
        ID_CHARS, TEXT_BYTES,
        decode::{Header, matches_binary, required, text},
    },
};

use super::{
    CertificateRecord, EncodedRecord, Kind, Metadata, OrderRecord, RecordVersion, ResumeError,
    authorize, decode, encode,
};

/// Independent protected facts for an incoming edge. Obtain these from the advertising
/// response and its checked resource links, never from a destination's fetch or the path JSON.
#[derive(Clone, Copy)]
pub struct PathRecordFields<'a> {
    /// Exact resolved destination, including escapes and query.
    pub url: &'a Target,
    /// Journal and completed fetch of the advertising representation.
    pub source_attempt: ObservationId,
    /// UTC receipt time of that response.
    pub observed_at: SystemTime,
    /// All recognized relations in first-observed order, including inert constraints.
    pub relations: &'a [Relation],
    /// The caller's independently authenticated collection identity.
    pub collection: RecordId,
}

redacted!(PathRecordFields<'_>);

/// One edge under a pinned certificate revision. An edge never authorizes
/// a request by itself. Use [the complete history](crate::CollectionRecord) for recovery.
///
/// ```compile_fail
/// use certwright::{PathRecord, PathRef};
/// fn restore_from_bytes(record: PathRecord) -> PathRef {
///     record.into()
/// }
/// ```
#[derive(Clone)]
pub struct PathRecord {
    meta: Metadata,
    order: OrderRecord,
    certificate_observed_at: SystemTime,
    url: Target,
    source_attempt: ObservationId,
    relations: Vec<Relation>,
    issuance: RecordId,
    collection: RecordId,
}

record!(PathRecord, Path);

impl PathRecord {
    /// Project a protected edge. Authenticate the source and its entire receipt separately.
    /// The collection checks reachability, completeness and cycles across all sources.
    ///
    /// # Errors
    ///
    /// Rejects inconsistent ancestry, IDs, an unsupported relation set, a denied destination,
    /// an invalid time or a projection beyond the active limits.
    pub fn new(
        version: RecordVersion,
        parent: &CertificateRecord,
        fields: PathRecordFields<'_>,
        routing: &RoutingPolicy,
        limits: &Limits,
    ) -> Result<Self, ResumeError> {
        parent.order.recheck(routing, limits)?;
        let ancestors = [
            parent.order.parent().id(),
            parent.parent().id(),
            parent.version().id(),
            parent.issuance(),
        ];
        if ancestors.contains(&version.id())
            || ancestors.contains(&fields.collection)
            || fields.collection == version.id()
        {
            return Err(ResumeError::VersionMismatch);
        }
        let creation = parent.order.reference().intent().creation();
        if fields.source_attempt.journal() != creation.journal()
            || fields.source_attempt == creation
            || Some(fields.source_attempt) == parent.order.observation
            || fields.url == parent.url()
        {
            return Err(ResumeError::BindingMismatch);
        }
        // RFC 8555 §7.4.2 and MTC-09 §9.1. Only the pinned dialect activates optional links.
        check_relations(fields.relations)?;
        if !(fields.relations.contains(&Relation::Alternate)
            || (parent.policy().is_mtc()
                && fields.relations.contains(&Relation::OptionalAlternate)))
        {
            return Err(ResumeError::Unsupported);
        }
        authorize(routing, Purpose::Download, fields.url, limits)?;
        Self {
            meta: Metadata::new(version, parent.version(), fields.observed_at, routing)?
                .with_formats(parent.policy()),
            order: parent.order.clone(),
            certificate_observed_at: parent.observed_at(),
            url: fields.url.clone(),
            source_attempt: fields.source_attempt,
            relations: fields.relations.to_vec(),
            issuance: parent.issuance(),
            collection: fields.collection,
        }
        .measured(limits)
    }

    /// Save a live reference from a successfully published primary or alternate. This
    /// does not visit the destination or store a copy of the live permission.
    ///
    /// # Errors
    ///
    /// Rejects a different order observation, issuance or source route and all failures
    /// of [local projection](Self::new).
    pub fn from_reference(
        version: RecordVersion,
        parent: &CertificateRecord,
        path: &PathRef,
        routing: &RoutingPolicy,
        limits: &Limits,
    ) -> Result<Self, ResumeError> {
        parent.order.compare_observation(path.order_observation())?;
        let source = path.source_metadata();
        if path.budget().issuance() != parent.issuance()
            || path.formats() != parent.policy()
            || source.scope() != routing.scope()
        {
            return Err(ResumeError::BindingMismatch);
        }
        if source.info().link_count() > limits.links() {
            return Err(ResumeError::LimitExceeded);
        }
        path.budget()
            .check(limits)
            .map_err(|_| ResumeError::LimitExceeded)?;
        authorize(routing, Purpose::Download, source.target(), limits)?;
        Self::new(
            version,
            parent,
            PathRecordFields {
                url: path.url(),
                source_attempt: path.source_attempt(),
                observed_at: source.observed_at(),
                relations: path.relations(),
                collection: path.budget().collection(),
            },
            routing,
            limits,
        )
    }

    /// Compare a decrypted, authenticated v1 path with independent protected source facts.
    /// Recheck the latest revision, all incoming edges and the artifact joins separately.
    ///
    /// # Errors
    ///
    /// Rejects malformed or oversized input, a different spelling, revision, source,
    /// relation sequence, issuance, collection or time and any failure of [projection](Self::new).
    pub fn decode(
        bytes: &[u8],
        version: RecordVersion,
        parent: &CertificateRecord,
        fields: PathRecordFields<'_>,
        routing: &RoutingPolicy,
        limits: &Limits,
    ) -> Result<Self, ResumeError> {
        let (at, saved) = decode::read_for::<Saved>(
            bytes,
            Self::KIND,
            version,
            parent.version(),
            Some(fields.url),
            routing,
            limits,
            parent.policy(),
        )?;
        let record = Self::new(version, parent, fields, routing, limits)?;
        if at != record.observed_at()
            || !matches_binary(
                &required(saved.source_attempt)?,
                record.source_attempt.attempt().as_bytes(),
            )
            || !matches_binary(&required(saved.issuance)?, record.issuance.as_bytes())
            || !matches_binary(&required(saved.collection)?, record.collection.as_bytes())
            || !required(saved.relations)?
                .iter()
                .map(String::as_str)
                .eq(record.relation_names())
        {
            return Err(ResumeError::BindingMismatch);
        }
        Ok(record)
    }

    /// The exact resolved destination.
    #[must_use]
    pub const fn url(&self) -> &Target {
        &self.url
    }

    /// The advertising fetch, distinct from any later visit to this destination.
    #[must_use]
    pub const fn source_attempt(&self) -> ObservationId {
        self.source_attempt
    }

    /// Recognized relations in first-observed order.
    #[must_use]
    pub fn relations(&self) -> &[Relation] {
        &self.relations
    }

    /// The original issuance identity.
    #[must_use]
    pub const fn issuance(&self) -> RecordId {
        self.issuance
    }

    /// The collection to which the edge belongs.
    #[must_use]
    pub const fn collection(&self) -> RecordId {
        self.collection
    }

    pub(super) fn relation_names(&self) -> impl Iterator<Item = &'static str> {
        self.relations.iter().map(|relation| relation.as_str())
    }

    pub(super) fn check_parent(
        &self,
        parent: &CertificateRecord,
        limits: &Limits,
    ) -> Result<(), ResumeError> {
        let expected = &parent.order;
        if self.parent() != parent.version()
            || self.dialect() != parent.dialect()
            || self.order.reference().intent().formats() != parent.policy()
            || self.certificate_observed_at != parent.observed_at()
            || self.order.version() != expected.version()
            || self.order.parent() != expected.parent()
            || self.order.observed_at() != expected.observed_at()
            || self
                .order
                .observation
                .zip(expected.observation)
                .is_some_and(|(a, b)| a != b)
            || !self.order.reference().same_resource(expected.reference())
            || self.order.details()? != expected.details()?
            || self.issuance != parent.issuance()
        {
            return Err(ResumeError::BindingMismatch);
        }
        encode::measure(Self::KIND, &self.meta, self, limits)?;
        Ok(())
    }
}

impl Link {
    /// Reconstruct one merged, resolved resource observation for a protected download head.
    /// Authenticate the exact target and every relation separately. This does not grant a
    /// request or supply a [live path](PathRef).
    ///
    /// # Errors
    ///
    /// Rejects an empty, repeated or excessive relation list.
    pub fn from_stored(target: &Target, relations: &[Relation]) -> Result<Self, ResumeError> {
        check_relations(relations)?;
        Ok(Self::resource(target.clone(), relations.to_vec()))
    }
}

fn check_relations(relations: &[Relation]) -> Result<(), ResumeError> {
    if relations.is_empty() || relations.len() > Relation::RESOURCES.len() {
        return Err(ResumeError::InvalidRecord);
    }
    for (index, relation) in relations.iter().enumerate() {
        if relations.iter().take(index).any(|seen| seen == relation) {
            return Err(ResumeError::InvalidRecord);
        }
    }
    Ok(())
}

#[derive(Default)]
struct Saved {
    source_attempt: Option<Zeroizing<String>>,
    relations: Option<Vec<String>>,
    issuance: Option<Zeroizing<String>>,
    collection: Option<Zeroizing<String>>,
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
            "source_attempt" => self.source_attempt = Some(text(map, ID_CHARS)?),
            "relations" => {
                self.relations = Some(
                    map.next_value_seed(Array(Relation::RESOURCES.len(), || Text(TEXT_BYTES)))?,
                );
            }
            "issuance" => self.issuance = Some(text(map, ID_CHARS)?),
            "collection" => self.collection = Some(text(map, ID_CHARS)?),
            _ => header.member(key, map, limits)?,
        }
        Ok(())
    }
}
