//! Measure and emit the same compact v1 object with the account codec's fixed writer.
//! Charge arrays and their elements separately from the top-level members (design §14.2).

use std::{
    fmt::{self, Write as _},
    time::SystemTime,
};

use crate::{
    DnsName, Limits, OrderReference, Target,
    resume::{
        SCHEMA,
        encode::{Document, storage},
        utc,
    },
};

use super::{
    AuthorizationRecord, CertificateRecord, ChallengeRecord, EncodedRecord, Kind, Metadata,
    OrderRecord, ProvisionalOrderRecord, ResumeError,
};

pub(super) fn measure(
    kind: Kind,
    meta: &Metadata,
    fields: &impl Fields,
    limits: &Limits,
) -> Result<usize, ResumeError> {
    let mut output = Output::default();
    output.emit(kind, meta, fields)?;
    let doc = output.doc;
    // One root plus each member's value, including each array, plus each array element.
    let values = doc
        .members
        .checked_add(output.elements)
        .and_then(|n| n.checked_add(1));
    if doc.bytes > kind.limit(limits)
        || doc.members > limits.json_members()
        || values.is_none_or(|n| n > limits.json_values())
        || output.depth > limits.json_depth()
        || doc.longest > limits.json_key_bytes()
        || doc.keys > limits.json_total_key_bytes()
    {
        return Err(ResumeError::LimitExceeded);
    }
    Ok(doc.bytes)
}

pub(super) fn write(
    kind: Kind,
    meta: &Metadata,
    fields: &impl Fields,
) -> Result<EncodedRecord, ResumeError> {
    let mut buffer = storage(meta.encoded_len)?;
    let mut output = Output::default();
    output.doc.output = Some(&mut buffer);
    output.emit(kind, meta, fields)?;
    if output.doc.bytes != meta.encoded_len {
        return Err(ResumeError::Capacity);
    }
    Ok(EncodedRecord(buffer))
}

fn capacity(_: fmt::Error) -> ResumeError {
    ResumeError::Capacity
}

#[derive(Default)]
pub(super) struct Output<'a> {
    doc: Document<'a>,
    elements: usize,
    depth: usize,
}

impl Output<'_> {
    fn emit(
        &mut self,
        kind: Kind,
        meta: &Metadata,
        fields: &impl Fields,
    ) -> Result<(), ResumeError> {
        // Design §10.1. Preserve account header order, followed by both parent coordinates.
        self.doc.write_char('{').map_err(capacity)?;
        self.number("schema", SCHEMA.into())?;
        self.text("kind", kind.tag())?;
        self.binary("id", meta.version.id().as_bytes())?;
        self.number("revision", meta.version.revision())?;
        self.binary("scope", meta.scope.provider().as_bytes())?;
        self.number("generation", meta.scope.generation())?;
        self.text("directory", meta.scope.directory().as_str())?;
        self.text("dialect", meta.dialect.as_str())?;
        self.time("observed_at", meta.observed_at)?;
        self.binary("parent_id", meta.parent.id().as_bytes())?;
        self.number("parent_revision", meta.parent.revision())?;
        fields.emit(self)?;
        self.doc.write_char('}').map_err(capacity)
    }

    fn text(&mut self, key: &str, value: &str) -> Result<(), ResumeError> {
        self.doc.text(key, value).map_err(capacity)
    }

    fn binary(&mut self, key: &str, bytes: &[u8]) -> Result<(), ResumeError> {
        self.doc.binary(key, bytes).map_err(capacity)
    }

    fn number(&mut self, key: &str, value: u64) -> Result<(), ResumeError> {
        self.doc.number(key, value).map_err(capacity)
    }

    fn time(&mut self, key: &str, value: SystemTime) -> Result<(), ResumeError> {
        // Design §10.1 narrows RFC 3339 §§5.6–5.7 to exact UTC instants.
        let date = utc::observation(value)?;
        self.doc.key(key).map_err(capacity)?;
        write!(self.doc, r#""{date}Z""#).map_err(capacity)
    }

    fn array<'a>(
        &mut self,
        key: &str,
        values: impl IntoIterator<Item = &'a str>,
    ) -> Result<(), ResumeError> {
        self.depth = self.depth.max(2);
        self.doc.key(key).map_err(capacity)?;
        self.doc.write_char('[').map_err(capacity)?;
        for (index, value) in values.into_iter().enumerate() {
            self.elements = self
                .elements
                .checked_add(1)
                .ok_or(ResumeError::LimitExceeded)?;
            if index != 0 {
                self.doc.write_char(',').map_err(capacity)?;
            }
            // RFC 8259 §7. Arrays contain only checked ASCII DNS names, absolute URI
            // spellings and the fixed classic media type. None requires JSON escaping.
            write!(self.doc, r#""{value}""#).map_err(capacity)?;
        }
        self.doc.write_char(']').map_err(capacity)
    }

    fn request(&mut self, reference: &OrderReference) -> Result<(), ResumeError> {
        // Design §10.1, RFC 8555 §§6.4 and 7.4 and ACME Profiles draft 03 §4.
        let intent = reference.intent();
        self.binary("intent", intent.operation().as_bytes())?;
        self.binary("creation_journal", intent.creation().journal().as_bytes())?;
        self.binary("creation_attempt", intent.creation().attempt().as_bytes())?;
        self.text("url", reference.url().as_str())?;
        self.array("expected_names", intent.names().iter().map(DnsName::as_str))?;
        if let Some(profile) = intent.requested_profile() {
            self.text("requested_profile", profile)?;
        }
        #[cfg(feature = "mtc")]
        if let Some(capability) = intent.mtc() {
            // Design §§10.1 and 11.1. Bind these choices before the certificate URL exists.
            self.text("mtc_algorithm", capability.algorithm_name())?;
            self.array(
                "mtc_formats",
                capability.formats().media_types().iter().copied(),
            )?;
        }
        // RFC 9773 §5 and design §10.1. The authenticated request supplies the identity.
        if let Some(predecessor) = intent.predecessor() {
            self.text("replaces", predecessor.identifier().as_str())?;
        }
        Ok(())
    }
}

pub(super) trait Fields {
    fn emit(&self, output: &mut Output<'_>) -> Result<(), ResumeError>;
}

impl Fields for ProvisionalOrderRecord {
    fn emit(&self, output: &mut Output<'_>) -> Result<(), ResumeError> {
        output.request(self.reference())
    }
}

impl Fields for OrderRecord {
    fn emit(&self, output: &mut Output<'_>) -> Result<(), ResumeError> {
        // RFC 8555 §7.1.3. Never drop a field to make an oversized order fit.
        output.request(self.reference())?;
        let details = self.details()?;
        output.text("status", details.status().as_str())?;
        output.text("finalize", details.finalize().as_str())?;
        output.array(
            "authorizations",
            details.authorizations().iter().map(Target::as_str),
        )?;
        if let Some(profile) = details.selected_profile() {
            output.text("selected_profile", profile)?;
        }
        for (key, value) in [
            ("expires", details.expires()),
            ("not_before", details.not_before()),
            ("not_after", details.not_after()),
        ] {
            if let Some(instant) = value {
                output.time(key, instant)?;
            }
        }
        if let Some(url) = details.certificate() {
            output.text("certificate", url.as_str())?;
        }
        Ok(())
    }
}

impl Fields for AuthorizationRecord {
    fn emit(&self, output: &mut Output<'_>) -> Result<(), ResumeError> {
        // RFC 8555 §7.1.4 and design §10.1. Persist the base and wildcard bit separately.
        output.text("url", self.url().as_str())?;
        output.text("base", self.base())?;
        output.doc.key("wildcard").map_err(capacity)?;
        write!(output.doc, "{}", self.wildcard()).map_err(capacity)?;
        output.text("status", self.status())?;
        if let Some(expires) = self.expires() {
            output.time("expires", expires)?;
        }
        Ok(())
    }
}

impl Fields for ChallengeRecord {
    fn emit(&self, output: &mut Output<'_>) -> Result<(), ResumeError> {
        // RFC 8555 §§7.5.1 and 8.4. No token, TXT or answer material.
        output.text("url", self.url().as_str())?;
        output.text("type", self.challenge_type())?;
        output.text("status", self.status())
    }
}

impl Fields for CertificateRecord {
    fn emit(&self, output: &mut Output<'_>) -> Result<(), ResumeError> {
        // RFC 8555 §7.4.2 and design §§8.1 and 10.1. A reference never embeds a chain.
        output.text("url", self.url().as_str())?;
        output.array("formats", self.formats().iter().copied())?;
        output.binary("issuance", self.issuance().as_bytes())
    }
}

impl Fields for super::PathRecord {
    fn emit(&self, output: &mut Output<'_>) -> Result<(), ResumeError> {
        // Design §10.1. The source attempt belongs to the creation journal.
        output.text("url", self.url().as_str())?;
        output.binary("source_attempt", self.source_attempt().attempt().as_bytes())?;
        output.array("relations", self.relation_names())?;
        output.binary("issuance", self.issuance().as_bytes())?;
        output.binary("collection", self.collection().as_bytes())
    }
}

impl Output<'_> {
    fn hashes(&mut self, key: &str, values: &[crate::Digest]) -> Result<(), ResumeError> {
        use base64ct::{Base64UrlUnpadded, Encoding};
        use zeroize::Zeroizing;
        self.depth = self.depth.max(2);
        self.elements = self
            .elements
            .checked_add(values.len())
            .ok_or(ResumeError::LimitExceeded)?;
        self.doc.key(key).map_err(capacity)?;
        self.doc.write_char('[').map_err(capacity)?;
        let mut buffer = Zeroizing::new([0; crate::resume::HASH_CHARS]);
        for (index, value) in values.iter().enumerate() {
            if index != 0 {
                self.doc.write_char(',').map_err(capacity)?;
            }
            let encoded = Base64UrlUnpadded::encode(value.as_bytes(), &mut *buffer)
                .map_err(|_| ResumeError::Capacity)?;
            write!(self.doc, r#""{encoded}""#).map_err(capacity)?;
        }
        self.doc.write_char(']').map_err(capacity)
    }
}

impl Fields for super::ListCursorRecord {
    fn emit(&self, output: &mut Output<'_>) -> Result<(), ResumeError> {
        let cursor = self.cursor();
        output.binary("intent", cursor.budget().intent().as_bytes())?;
        if let Some(next) = cursor.next() {
            output.text("next", next.as_str())?;
        }
        output.number(
            "pages_left",
            u64::try_from(cursor.pages_left()).map_err(|_| ResumeError::LimitExceeded)?,
        )?;
        output.number(
            "candidates_left",
            u64::try_from(cursor.candidates_left()).map_err(|_| ResumeError::LimitExceeded)?,
        )?;
        output.hashes("pages", cursor.pages())?;
        output.hashes("candidates", cursor.candidates())?;
        output.time("expires", cursor.budget().expires())?;
        output.doc.key("incomplete").map_err(capacity)?;
        write!(output.doc, "{}", cursor.incomplete()).map_err(capacity)
    }
}

impl Fields for super::CollectionRecord {
    fn emit(&self, output: &mut Output<'_>) -> Result<(), ResumeError> {
        let grant = self.budget();
        output.binary("issuance", grant.issuance().as_bytes())?;
        output.time("expires", grant.expires())?;
        output.number("attempt_limit", u64::from(grant.attempt_limit()))?;
        output.number(
            "byte_limit",
            u64::try_from(grant.byte_limit()).map_err(|_| ResumeError::LimitExceeded)?,
        )?;
        output.number(
            "path_limit",
            u64::try_from(grant.path_limit()).map_err(|_| ResumeError::LimitExceeded)?,
        )?;
        output.hashes("targets", self.targets())?;
        output.references("edges", self.paths().iter().map(super::PathRecord::version))?;
        #[cfg(feature = "mtc")]
        output.polls(self.pending())?;
        #[cfg(not(feature = "mtc"))]
        output.array("pending", [])?;
        output.references("artifacts", self.artifacts())?;
        output.binary("ledger", self.ledger().id().as_bytes())?;
        output.number("ledger_revision", self.ledger().revision())
    }
}

impl Output<'_> {
    fn references(
        &mut self,
        key: &str,
        versions: impl Iterator<Item = super::RecordVersion>,
    ) -> Result<(), ResumeError> {
        self.depth = self.depth.max(2);
        self.doc.key(key).map_err(capacity)?;
        self.doc.write_char('[').map_err(capacity)?;
        for (index, version) in versions.enumerate() {
            if index != 0 {
                self.doc.write_char(',').map_err(capacity)?;
            }
            // Design §10.1. Each nested object adds itself and two scalar values.
            // Count keys globally and members per object. The root always has more than two.
            self.depth = 3;
            self.elements = self
                .elements
                .checked_add(3)
                .ok_or(ResumeError::LimitExceeded)?;
            let outer = std::mem::take(&mut self.doc.members);
            self.doc.write_char('{').map_err(capacity)?;
            self.binary("id", version.id().as_bytes())?;
            self.number("revision", version.revision())?;
            self.doc.write_char('}').map_err(capacity)?;
            self.doc.members = outer;
        }
        self.doc.write_char(']').map_err(capacity)
    }
}

#[cfg(feature = "mtc")]
impl Output<'_> {
    fn polls(&mut self, polls: &[crate::PendingPoll]) -> Result<(), ResumeError> {
        self.depth = self.depth.max(2);
        self.doc.key("pending").map_err(capacity)?;
        self.doc.write_char('[').map_err(capacity)?;
        for (index, poll) in polls.iter().enumerate() {
            if index != 0 {
                self.doc.write_char(',').map_err(capacity)?;
            }
            // Design §10.1. Count the object, two values and any optional UTC instant.
            self.depth = 3;
            self.elements = self
                .elements
                .checked_add(if poll.next_poll().is_some() { 4 } else { 3 })
                .ok_or(ResumeError::LimitExceeded)?;
            let outer = std::mem::take(&mut self.doc.members);
            self.doc.write_char('{').map_err(capacity)?;
            self.binary("target", poll.digest().as_bytes())?;
            self.binary("attempt", poll.observed_by().attempt().as_bytes())?;
            if let Some(time) = poll.next_poll() {
                self.time("next_poll", time)?;
            }
            self.doc.write_char('}').map_err(capacity)?;
            self.doc.members = outer;
        }
        self.doc.write_char(']').map_err(capacity)
    }
}
