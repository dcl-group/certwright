//! Independent observations from a well-framed response. No field grants a request capability.

use crate::{Limits, Purpose, RoutingPolicy, Target, transport::ResponseFields};

use super::{
    DisplayReference,
    link::{self, IndexStatus, Link, LinkStatus, Links},
    syntax::{Cursor, ows},
};

/// Result of inspecting the single Content-Type field (RFC 9110 §8.3).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum MediaType {
    /// No field was received.
    Missing,
    /// Multiple fields were received.
    Ambiguous,
    /// Malformed syntax or a parameter outside the accepted profile.
    Invalid,
    /// Another media type, with no supported representation for this operation.
    Unsupported,
    /// An application/json representation with an allowed charset declaration.
    Json,
    /// An application/problem+json representation with an allowed charset declaration.
    ProblemJson,
    /// A parameter-free PEM certificate chain (RFC 8555 §9.1).
    PemChain,
    /// Exact parameterized fixture type emitted by Pebble v2.10.3. Rejected by the
    /// ordinary profile even when the response arrived on loopback.
    PebblePemChain,
    /// Strict PEM with one leading property list (Trust Anchor IDs draft 08 §7.3).
    #[cfg(feature = "mtc")]
    PemChainWithProperties,
}

/// Observation of Content-Encoding (RFC 9110 §8.4).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum ContentCoding {
    /// The preferred case. No coding is declared.
    Missing,
    /// Exactly one identity token, accepted for compatibility.
    Identity,
    /// Multiple fields, which are outside the profile.
    Ambiguous,
    /// An unsupported coding, list or malformed value.
    Invalid,
}

/// Validation of a Location field, independent of status or any future resource binding.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum LocationStatus {
    /// A recovered download receipt does not retain Location diagnostics.
    Unavailable,
    /// No Location was received.
    Missing,
    /// More than one field, even if identical.
    Ambiguous,
    /// The field did not resolve to a safe HTTPS reference within the limit.
    Invalid,
    /// The resolved reference falls outside the applicable policy.
    Denied,
    /// One checked reference. It confers no authority to send a request.
    Valid,
}

/// Safe field diagnostics retained after a complete response head.
///
/// A valid representation still needs the expected status and a complete, validated body.
/// Links and locations record observations only. Discovery never follows them.
#[derive(Clone)]
pub struct ResponseInfo {
    media: MediaType,
    coding: ContentCoding,
    location_status: LocationStatus,
    location: Option<Target>,
    links: Links,
}

redacted!(ResponseInfo);

impl ResponseInfo {
    // Recovery preserves the authenticated resource projection only. Display references and
    // Location are never taken from an artifact or promoted into current authority.
    pub(crate) fn recovered(
        media: MediaType,
        coding: ContentCoding,
        status: LinkStatus,
        count: usize,
        index: IndexStatus,
        links: &[Link],
    ) -> Self {
        Self {
            media,
            coding,
            location_status: LocationStatus::Unavailable,
            location: None,
            links: Links {
                status,
                count,
                index,
                items: links.to_vec(),
                help: Vec::new(),
                terms: Vec::new(),
                unusable_terms: true,
            },
        }
    }

    /// Whether both fields permit decoding a JSON representation.
    #[must_use]
    pub fn accepts_json(&self) -> bool {
        self.media == MediaType::Json && self.accepts_coding()
    }

    /// Whether both fields permit decoding a problem representation.
    #[must_use]
    pub fn accepts_problem(&self) -> bool {
        self.media == MediaType::ProblemJson && self.accepts_coding()
    }

    /// Whether the response fields permit an ordinary PEM chain (RFC 8555 §7.4.2).
    #[must_use]
    pub fn accepts_pem_chain(&self) -> bool {
        self.media == MediaType::PemChain && self.accepts_coding()
    }

    pub(crate) fn accepts_coding(&self) -> bool {
        matches!(
            self.coding,
            ContentCoding::Missing | ContentCoding::Identity
        )
    }

    /// The media classification, independent of the content coding.
    #[must_use]
    pub const fn media_type(&self) -> MediaType {
        self.media
    }

    /// The content coding classification, independent of the media type.
    #[must_use]
    pub const fn content_coding(&self) -> ContentCoding {
        self.coding
    }

    /// The independent Location diagnostic.
    #[must_use]
    pub const fn location_status(&self) -> LocationStatus {
        self.location_status
    }

    /// Explicit access to a sensitive, checked Location spelling, without request authority.
    #[must_use]
    pub fn location(&self) -> Option<&str> {
        self.location_target().map(Target::as_str)
    }

    pub(crate) fn location_target(&self) -> Option<&Target> {
        self.location.as_ref()
    }

    /// The directory index diagnostic. No untrusted index target is retained.
    #[must_use]
    pub const fn index(&self) -> IndexStatus {
        self.links.index
    }

    /// Whether the Link list supplied usable observations.
    #[must_use]
    pub const fn link_status(&self) -> LinkStatus {
        self.links.status
    }

    /// Number of Link values before filtering or merging, including inert references.
    /// Zero for a missing or unusable list. Check [the status](Self::link_status) separately.
    #[must_use]
    pub const fn link_count(&self) -> usize {
        self.links.count
    }

    /// Human help references, including inert values, in occurrence order (RFC 8555 §6.6).
    #[must_use]
    pub fn help(&self) -> &[DisplayReference] {
        &self.links.help
    }

    /// Observed terms links (RFC 8555 §7.3.3). No observation establishes consent.
    #[must_use]
    pub fn terms_of_service_links(&self) -> &[DisplayReference] {
        &self.links.terms
    }

    /// The sole applicable, displayable terms link for an operator decision (RFC 8555 §7.3.3).
    ///
    /// An unusable competing link prevents a decision even when it also carries the index
    /// relation. The returned reference grants no consent or authority to make a request.
    #[must_use]
    pub fn unique_terms_of_service(&self) -> Option<&DisplayReference> {
        match self.terms_of_service_links() {
            [terms]
                if !self.links.unusable_terms
                    && self.link_status() == LinkStatus::Valid
                    && terms.display_url().is_some() =>
            {
                Some(terms)
            }
            _ => None,
        }
    }

    /// Sensitive, non-index relation observations in order of first appearance.
    #[must_use]
    pub fn links(&self) -> &[Link] {
        &self.links.items
    }
}

pub(crate) fn inspect(
    fields: &ResponseFields,
    target: &Target,
    routing: &RoutingPolicy,
    limits: &Limits,
    purpose: Purpose,
) -> ResponseInfo {
    // RFC 9110 §§8.3, 8.4 and 10.2.2. A bad field cannot erase independent evidence.
    let media = match single(fields.values("content-type")) {
        Err(()) => MediaType::Ambiguous,
        Ok(None) => MediaType::Missing,
        // Pebble v2.10.3 wfe/wfe.go:2590. Classify this spelling separately.
        // RFC 8555 §9.1 defines no optional parameters. Do not normalize the exception.
        Ok(Some(b"application/pem-certificate-chain; charset=utf-8"))
            if purpose == Purpose::Download =>
        {
            MediaType::PebblePemChain
        }
        Ok(Some(raw)) => media_type(raw).unwrap_or(MediaType::Invalid),
    };
    let coding = match single(fields.values("content-encoding")) {
        Err(()) => ContentCoding::Ambiguous,
        Ok(None) => ContentCoding::Missing,
        Ok(Some(raw)) if raw.eq_ignore_ascii_case(b"identity") => ContentCoding::Identity,
        Ok(Some(_)) => ContentCoding::Invalid,
    };
    let context = Context {
        target,
        routing,
        limits,
        purpose,
    };
    let (location_status, location) = match single(fields.values("location")) {
        Err(()) => (LocationStatus::Ambiguous, None),
        Ok(None) => (LocationStatus::Missing, None),
        // Local profile. An empty Location cannot identify a provisionally created resource.
        Ok(Some([])) => (LocationStatus::Invalid, None),
        Ok(Some(raw)) => match context.resolve(raw) {
            None => (LocationStatus::Invalid, None),
            Some(url) if !context.permits_location(&url) => (LocationStatus::Denied, None),
            Some(url) => (LocationStatus::Valid, Some(url)),
        },
    };
    ResponseInfo {
        media,
        coding,
        location_status,
        location,
        links: link::inspect(fields, &context),
    }
}

pub(super) struct Context<'a> {
    pub target: &'a Target,
    pub routing: &'a RoutingPolicy,
    pub limits: &'a Limits,
    pub purpose: Purpose,
}

impl Context<'_> {
    pub fn resolve(&self, raw: &[u8]) -> Option<Target> {
        // RFC 3986 §5.2.2. Empty Link references inherit the full path and exact query.
        self.target
            .resolve(str::from_utf8(raw).ok()?, self.limits)
            .ok()
    }

    fn permits_location(&self, url: &Target) -> bool {
        // RFC 8555 §§7.3–7.3.2. The account URL is a future read target, never a
        // replacement registration endpoint or proof of permission to change contacts.
        let purpose = match self.purpose {
            Purpose::NewAccount | Purpose::UpdateContacts => Purpose::ReadAccount,
            // RFC 8555 §7.4. The created resource is read at the order URL.
            Purpose::NewOrder | Purpose::Finalize => Purpose::ReadOrder,
            _ => return self.allowed(url),
        };
        self.routing.authorize(purpose, url, self.limits).is_ok()
    }

    pub fn allowed(&self, url: &Target) -> bool {
        // A directory grant covers only the configured spelling. A same-origin observation on
        // that response is diagnostic text and never becomes another executable directory.
        if self.purpose == Purpose::Directory {
            return self.target.same_origin(url)
                && self
                    .routing
                    .authorize(self.purpose, self.target, self.limits)
                    .is_ok();
        }
        self.routing
            .authorize(self.purpose, url, self.limits)
            .is_ok()
    }
}

fn single<'a>(mut values: impl Iterator<Item = &'a [u8]>) -> Result<Option<&'a [u8]>, ()> {
    let value = values.next().map(ows);
    if values.next().is_some() {
        Err(())
    } else {
        Ok(value)
    }
}

// RFC 9110 §§5.6.6 and 8.3.1–8.3.2. RFC 8259 §11 and RFC 7807 §6.1 name the
// representations. Design §3.2 permits at most one explicit UTF-8 parameter for either.
fn media_type(raw: &[u8]) -> Option<MediaType> {
    let mut field = Cursor(raw);
    let kind = field.token()?;
    field.eat(b'/').then_some(())?;
    let subtype = field.token()?;
    let media = if !kind.eq_ignore_ascii_case(b"application") {
        MediaType::Unsupported
    } else if subtype.eq_ignore_ascii_case(b"json") {
        MediaType::Json
    } else if subtype.eq_ignore_ascii_case(b"problem+json") {
        MediaType::ProblemJson
    } else if subtype.eq_ignore_ascii_case(b"pem-certificate-chain") {
        // RFC 8555 §9.1 and design §3.2. A charset is not a chain parameter.
        MediaType::PemChain
    } else {
        certificate_extension(subtype)
    };
    let mut charset = false;
    field.skip_space();
    while field.eat(b';') {
        field.skip_space();
        // RFC 9110 §5.6.6 allows an empty parameter slot. It supplies no charset.
        if field.0.is_empty() || field.0.starts_with(b";") {
            continue;
        }
        if media.is_chain()
            || charset
            || !field.token()?.eq_ignore_ascii_case(b"charset")
            || !field.eat(b'=')
            || !field.value()?.eq_ignore_ascii_case(b"utf-8")
        {
            return None;
        }
        charset = true;
        field.skip_space();
    }
    field.0.is_empty().then_some(media)
}

// Trust Anchor IDs draft 08 §§7.3 and 12.2. No parameters are defined.
fn certificate_extension(subtype: &[u8]) -> MediaType {
    #[cfg(not(feature = "mtc"))]
    let _ = subtype;
    #[cfg(feature = "mtc")]
    if subtype.eq_ignore_ascii_case(b"pem-certificate-chain-with-properties") {
        return MediaType::PemChainWithProperties;
    }
    MediaType::Unsupported
}

impl MediaType {
    fn is_chain(self) -> bool {
        match self {
            Self::PemChain => true,
            #[cfg(feature = "mtc")]
            Self::PemChainWithProperties => true,
            _ => false,
        }
    }
}
