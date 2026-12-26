//! RFC 8288 §3. Interpret a bounded Link list only in the actual response context.

use std::borrow::Cow;

use iri_string::types::{UriReferenceStr, UriStr};

use crate::{Purpose, Target, transport::ResponseFields};

use super::{DisplayReference, fields::Context, syntax::Cursor};

#[cfg(test)]
mod tests;

/// Result of comparing the index relation with the configured directory (RFC 8555 §7.1).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum IndexStatus {
    /// The directory itself has no index requirement.
    NotApplicable,
    /// No applicable index relation was supplied.
    Missing,
    /// A malformed list or unsafe index prevented a reliable comparison.
    Invalid,
    /// Distinct targets competed or one link combined index and a resource relation.
    Ambiguous,
    /// One well-formed target differed from the configured spelling.
    Mismatch,
    /// The index identified exactly the configured directory.
    Match,
}

/// Observation of the bounded Link fields, independent of status, media type and Location.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum LinkStatus {
    /// No Link field was received.
    Missing,
    /// A malformed list, ambiguous relation or unsafe resource reference prevented use.
    Invalid,
    /// The number of link values exceeded the active limit before deduplication.
    TooMany,
    /// The list was parsed. It may have no applicable resource links.
    Valid,
}

/// An observed relation, without authority to navigate or issue a request.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum Relation {
    /// A certificate alternate (RFC 8555 §7.4.2).
    Alternate,
    /// An optional alternate (MTC draft 09 §9.1). Inert in conventional collections.
    OptionalAlternate,
    /// A subsequent page (RFC 8555 §7.1.2.1).
    Next,
    /// The link to a parent resource (RFC 8555 §7.1).
    Up,
}

impl Relation {
    // All resource relations the RFC 8288 parser preserves, in no precedence order.
    pub(crate) const RESOURCES: [Self; 4] = [
        Self::Alternate,
        Self::OptionalAlternate,
        Self::Up,
        Self::Next,
    ];

    /// Canonical spelling for the protected receipt and v1 relation list.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        // RFC 8555 §§7.1, 7.1.2.1 and 7.4.2. MTC draft 09 §9.1 adds the optional relation.
        match self {
            Self::Alternate => "alternate",
            Self::OptionalAlternate => "acme-optional-alternate",
            Self::Next => "next",
            Self::Up => "up",
        }
    }
}

/// Sensitive observations merged by exact resolved target in first-seen order.
#[derive(Clone)]
pub struct Link {
    target: Target,
    relations: Vec<Relation>,
}

redacted!(Link);

impl Link {
    pub(crate) fn resource(target: Target, relations: Vec<Relation>) -> Self {
        Self { target, relations }
    }

    /// The exact absolute spelling, for explicit inspection only.
    #[must_use]
    pub fn target(&self) -> &str {
        self.target.as_str()
    }

    pub(crate) fn resolved(&self) -> &Target {
        &self.target
    }

    /// All recognized resource relations for this spelling. No relation weakens another.
    #[must_use]
    pub fn relations(&self) -> &[Relation] {
        &self.relations
    }
}

#[derive(Clone)]
pub(super) struct Links {
    pub status: LinkStatus,
    pub count: usize,
    pub index: IndexStatus,
    pub items: Vec<Link>,
    pub help: Vec<DisplayReference>,
    pub terms: Vec<DisplayReference>,
    pub unusable_terms: bool,
}

pub(super) fn inspect(fields: &ResponseFields, context: &Context<'_>) -> Links {
    let mut list = List {
        left: context.limits.links(),
        first_index: None,
        mixed_downloads: Vec::new(),
        result: Links {
            status: LinkStatus::Missing,
            count: 0,
            index: if context.purpose == Purpose::Directory {
                IndexStatus::NotApplicable
            } else {
                IndexStatus::Missing
            },
            items: Vec::new(),
            help: Vec::new(),
            terms: Vec::new(),
            unusable_terms: false,
        },
    };
    for field in fields.values("link") {
        if list.result.status == LinkStatus::Missing {
            list.result.status = LinkStatus::Valid;
        }
        if let Err(status) = list.field(Cursor(field), context) {
            // A syntax error or excess count can hide another competing index.
            list.result.status = status;
            if list.result.index != IndexStatus::NotApplicable {
                list.result.index = IndexStatus::Invalid;
            }
            break;
        }
    }
    match list.result.status {
        LinkStatus::Valid
            if list.result.items.iter().any(|link| {
                list.mixed_downloads.contains(link.resolved())
                    && (link.relations.contains(&Relation::Alternate)
                        || link.relations.contains(&Relation::OptionalAlternate))
            }) =>
        {
            // The complete list was well formed. Preserve its independent display values
            // and index diagnostic, but publish no certificate destinations.
            list.result.status = LinkStatus::Invalid;
            list.result.items.clear();
        }
        LinkStatus::Valid => {
            list.result.count = context.limits.links().saturating_sub(list.left);
        }
        _ => {
            list.result.items.clear();
            list.result.help.clear();
            list.result.terms.clear();
        }
    }
    list.result
}

struct List {
    left: usize,
    first_index: Option<Target>,
    mixed_downloads: Vec<Target>,
    result: Links,
}

impl List {
    fn field(&mut self, mut cursor: Cursor<'_>, context: &Context<'_>) -> Result<(), LinkStatus> {
        loop {
            cursor.skip_space();
            // RFC 9110 §5.6.1.2. Empty list elements are bounded by the aggregate byte cap.
            if cursor.0.is_empty() {
                return Ok(());
            }
            if cursor.eat(b',') {
                continue;
            }
            self.left = self.left.checked_sub(1).ok_or(LinkStatus::TooMany)?;
            let raw = reference(&mut cursor).ok_or(LinkStatus::Invalid)?;
            let parameters = parameters(&mut cursor).ok_or(LinkStatus::Invalid)?;
            if !cursor.0.is_empty() && !cursor.eat(b',') {
                return Err(LinkStatus::Invalid);
            }
            if let Some(anchor) = parameters.anchor {
                // RFC 8288 §3.2. A different or unsupported context cannot describe this
                // response. Resolve a relative anchor independently of the link target.
                let anchor = str::from_utf8(&anchor).map_err(|_| LinkStatus::Invalid)?;
                let uri = UriReferenceStr::new(anchor).map_err(|_| LinkStatus::Invalid)?;
                if uri.fragment_str().is_some()
                    || uri
                        .scheme_str()
                        .is_some_and(|s| !s.eq_ignore_ascii_case("https"))
                {
                    continue;
                }
                match context.target.resolve(anchor, context.limits) {
                    Ok(target) if &target == context.target => {}
                    Err(_) if parameters.relations.index => {
                        // Reject unsafe context data without processing the target. An
                        // independent matching index cannot erase this diagnostic.
                        self.index(None, false, context);
                        continue;
                    }
                    _ => continue,
                }
            }
            self.record(raw, parameters.relations, context);
        }
    }

    fn record(&mut self, raw: &[u8], rels: Relations, context: &Context<'_>) {
        let challenge_parent = matches!(
            context.purpose,
            Purpose::Acknowledge | Purpose::ReadChallenge
        ) && rels.resources.contains(&Relation::Up);
        if rels.index {
            let target = context.resolve(raw);
            // RFC 8555 §7.4.2, MTC draft 09 §9.1 and design §8.2. Discarding just
            // this link could leave the same target looking exclusively optional.
            // Decide after checking the whole list, regardless of field order.
            if context.purpose == Purpose::Download
                && (rels.resources.contains(&Relation::Alternate)
                    || rels.resources.contains(&Relation::OptionalAlternate))
                && let Some(url) = &target
            {
                self.mixed_downloads.push(url.clone());
            }
            // RFC 8555 §§7.1 and 7.1.2.1. A mixed index cannot silently hide an
            // applicable parent or turn paginated discovery into a final page.
            if challenge_parent
                || (context.purpose == Purpose::ListOrders
                    && rels.resources.contains(&Relation::Next))
            {
                self.result.status = LinkStatus::Invalid;
            }
            // An unresolvable index must stay out of public evidence. Keep only the
            // fact that a competing terms relation exists (RFC 8288 §3.3).
            self.result.unusable_terms |= rels.terms && target.is_none();
            let human = target.is_some() && (rels.help || rels.terms);
            self.index(target, !rels.resources.is_empty(), context);
            if !human {
                return;
            }
        }
        // RFC 8555 §§6.6 and 7.3.3. Human references are separate from resource links.
        if rels.help || rels.terms {
            let Some(reference) = display(raw, context) else {
                self.result.status = LinkStatus::Invalid;
                return;
            };
            if rels.terms {
                if rels.help {
                    self.result.help.push(reference.clone());
                }
                self.result.terms.push(reference);
            } else {
                self.result.help.push(reference);
            }
        }
        // A combined index can supply independent human metadata, never a resource.
        if rels.index {
            return;
        }
        if rels.resources.is_empty() {
            if !rels.help && !rels.terms && !valid_reference(raw, context) {
                self.result.status = LinkStatus::Invalid;
            }
            return;
        }
        let Some(target) = context.resolve(raw).filter(|url| {
            if challenge_parent {
                // RFC 8555 §7.5.1. Compare up with the authorization, never sign it as an answer.
                context
                    .routing
                    .authorize(Purpose::ReadAuthorization, url, context.limits)
                    .is_ok()
            } else {
                context.allowed(url)
            }
        }) else {
            self.result.status = LinkStatus::Invalid;
            return;
        };
        if let Some(link) = self
            .result
            .items
            .iter_mut()
            .find(|item| item.target == target)
        {
            for rel in rels.resources {
                if !link.relations.contains(&rel) {
                    link.relations.push(rel);
                }
            }
        } else {
            self.result
                .items
                .push(Link::resource(target, rels.resources));
        }
    }

    // Design §4.2. Unsafe data outranks conflicts, which outrank exact-spelling mismatches.
    // Compare foreign origins as mismatches without retaining them in the receipt.
    fn index(&mut self, target: Option<Target>, mixed: bool, context: &Context<'_>) {
        let status = &mut self.result.index;
        if matches!(status, IndexStatus::NotApplicable | IndexStatus::Invalid) {
            return;
        }
        let Some(target) = target else {
            *status = IndexStatus::Invalid;
            return;
        };
        if mixed
            || *status == IndexStatus::Ambiguous
            || self
                .first_index
                .as_ref()
                .is_some_and(|first| first != &target)
        {
            *status = IndexStatus::Ambiguous;
            return;
        }
        *status = if &target == context.routing.scope().directory().target() {
            IndexStatus::Match
        } else {
            IndexStatus::Mismatch
        };
        self.first_index = Some(target);
    }
}

fn display(raw: &[u8], context: &Context<'_>) -> Option<DisplayReference> {
    if raw.len() > context.limits.url_bytes() {
        return None;
    }
    let input = str::from_utf8(raw).ok()?;
    let value = context
        .resolve(raw)
        .map_or_else(|| input.to_owned(), |url| url.as_str().to_owned());
    DisplayReference::new(value, context.limits).ok()
}

fn valid_reference(raw: &[u8], context: &Context<'_>) -> bool {
    raw.len() <= context.limits.url_bytes()
        && str::from_utf8(raw).is_ok_and(|s| UriReferenceStr::new(s).is_ok())
}

// RFC 8288 §3.1. Neither commas nor semicolons inside the target terminate a link-value.
fn reference<'a>(cursor: &mut Cursor<'a>) -> Option<&'a [u8]> {
    cursor.eat(b'<').then_some(())?;
    let end = cursor.0.iter().position(|&b| b == b'>')?;
    let (value, rest) = cursor.0.split_at_checked(end)?;
    cursor.0 = rest.strip_prefix(b">")?;
    Some(value)
}

struct Parameters<'a> {
    anchor: Option<Cow<'a, [u8]>>,
    relations: Relations,
}

// RFC 8288 §§3.2–3.4. Locally reject repeated rel and anchor, even when identical.
fn parameters<'a>(cursor: &mut Cursor<'a>) -> Option<Parameters<'a>> {
    let mut anchor = None;
    let mut relations = None;
    cursor.skip_space();
    while cursor.eat(b';') {
        cursor.skip_space();
        let name = cursor.token()?;
        cursor.skip_space();
        let value = if cursor.eat(b'=') {
            cursor.skip_space();
            Some(cursor.value()?)
        } else {
            None
        };
        if name.eq_ignore_ascii_case(b"rel") {
            if relations.is_some() {
                return None;
            }
            relations = Some(Relations::parse(&value?)?);
        } else if name.eq_ignore_ascii_case(b"anchor") {
            if anchor.is_some() {
                return None;
            }
            anchor = Some(value?);
        }
        cursor.skip_space();
    }
    Some(Parameters {
        anchor,
        relations: relations?,
    })
}

#[derive(Default)]
struct Relations {
    resources: Vec<Relation>,
    index: bool,
    help: bool,
    terms: bool,
}

impl Relations {
    fn parse(value: &[u8]) -> Option<Self> {
        // RFC 8288 §§2.1 and 3.3. Only a complete registered name is case-insensitive.
        // Extension relation URIs can contain punctuation and never match by substring.
        let value = str::from_utf8(value).ok()?;
        if value.is_empty() || value.starts_with(' ') || value.ends_with(' ') {
            return None;
        }
        let mut rels = Self::default();
        for name in value.split(' ').filter(|name| !name.is_empty()) {
            if name.eq_ignore_ascii_case("index") {
                rels.index = true;
            } else if name.eq_ignore_ascii_case("help") {
                rels.help = true;
            } else if name.eq_ignore_ascii_case("terms-of-service") {
                rels.terms = true;
            } else if let Some(resource) = resource_relation(name) {
                if !rels.resources.contains(&resource) {
                    rels.resources.push(resource);
                }
            } else if !registered(name) && UriStr::new(name).is_err() {
                return None;
            }
        }
        Some(rels)
    }
}

fn registered(name: &str) -> bool {
    let mut bytes = name.bytes();
    bytes.next().is_some_and(|b| b.is_ascii_alphabetic())
        && bytes.all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.'))
}

fn resource_relation(name: &str) -> Option<Relation> {
    Relation::RESOURCES
        .into_iter()
        .find(|relation| name.eq_ignore_ascii_case(relation.as_str()))
}
