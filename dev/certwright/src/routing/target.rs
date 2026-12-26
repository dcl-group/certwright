//! URI syntax, wire spelling and comparison keys.

use std::{
    fmt,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    sync::Arc,
};

use iri_string::{
    percent_encode::decode::{DecodedFragment, decode_whatwg_bytes},
    types::{UriAbsoluteStr, UriAbsoluteString, UriReferenceStr},
};

use crate::Limits;

use super::RouteError;

/// A checked absolute HTTPS URL. Equality compares the exact wire spelling.
///
/// Parsing grants no network permission. Use [`crate::RoutingPolicy::authorize`] before
/// admission. Use [`Self::same_origin`] only for comparing origins, never for resource binding.
///
/// ```
/// use std::time::Duration;
/// use certwright::{Limits, Target};
///
/// let limits = Limits::new(Duration::from_secs(2), Duration::from_secs(10))?;
/// let target = Target::parse("https://CA.example:443?key=%2f&key=%2F", &limits)?;
/// assert_eq!(target.authority(), "CA.example:443");
/// assert_eq!(target.origin_form(), "/?key=%2f&key=%2F");
/// assert_eq!(target.as_str(), "https://CA.example:443?key=%2f&key=%2F");
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Clone, Eq, PartialEq)]
pub struct Target(Arc<Parts>);

#[derive(Eq, PartialEq)]
struct Parts {
    absolute: UriAbsoluteString,
    authority: String,
    origin_form: String,
    host: String,
    origin: Origin,
}

// Only HTTPS reaches this key. Keep IPv4 and IPv6 identities distinct here, even when a
// mapped IP requires the same address check as its IPv4 counterpart (RFC 9110 §4.3.1).
#[derive(Clone, Eq, Ord, PartialEq, PartialOrd)]
pub(super) struct Origin {
    host: Host,
    port: u16,
}

#[derive(Clone, Eq, Ord, PartialEq, PartialOrd)]
enum Host {
    Dns(Arc<str>),
    Literal(IpAddr),
}

impl Target {
    // Include a trailing empty query. The validated origin form retains the
    // literal separator independently of percent-encoded bytes.
    pub(crate) fn has_query(&self) -> bool {
        self.origin_form().contains('?')
    }

    /// Validates an absolute HTTPS endpoint under the non-directory URL ceiling.
    ///
    /// # Errors
    ///
    /// Rejects excess length, invalid URI syntax, userinfo, fragments, ambiguous authorities
    /// and unsafe path segments. Supply ASCII DNS names without a trailing dot, strict
    /// dotted-decimal IPv4 or bracketed IPv6 without a zone.
    pub fn parse(value: &str, limits: &Limits) -> Result<Self, RouteError> {
        Self::checked(value, limits.url_bytes())
    }

    fn checked(value: &str, limit: usize) -> Result<Self, RouteError> {
        if value.len() > limit {
            return Err(RouteError::TooLong);
        }
        // RFC 3986 §§2–4.3 exclude fragments from absolute-URI. RFC 8555 §6.1 requires HTTPS.
        let uri = UriAbsoluteStr::new(value).map_err(|_| RouteError::InvalidUrl)?;
        let authority = uri.authority_components().ok_or(RouteError::InvalidHost)?;
        if !uri.scheme_str().eq_ignore_ascii_case("https") || authority.userinfo().is_some() {
            return Err(RouteError::InvalidUrl);
        }
        let (host, key) = checked_host(authority.host())?;
        // RFC 9110 §§4.2.2, 4.3.1. Locally require a nonzero port after any explicit colon.
        let port = match authority.port() {
            None => 443,
            Some(raw) => raw
                .parse::<u16>()
                .ok()
                .filter(|&p| p != 0)
                .ok_or(RouteError::InvalidPort)?,
        };
        let path = uri.path_str();
        check_path(path, false)?;
        // RFC 9112 §§3.2–3.2.1. Add the required slash only to origin-form.
        let mut origin_form = if path.is_empty() { "/" } else { path }.to_owned();
        if let Some(query) = uri.query_str() {
            origin_form.push('?');
            origin_form.push_str(query);
        }
        Ok(Self(Arc::new(Parts {
            absolute: uri.to_owned(),
            authority: uri
                .authority_str()
                .ok_or(RouteError::InvalidHost)?
                .to_owned(),
            origin_form,
            host: host.to_owned(),
            origin: Origin { host: key, port },
        })))
    }

    /// Resolves an HTTP reference against this response URL once (RFC 3986 §§5.2–5.3).
    ///
    /// Absolute references must already pass [`Self::parse`]. Relative references may
    /// traverse literal dot segments. The result can change origins and needs separate approval.
    ///
    /// # Errors
    ///
    /// Rejects malformed or unsafe references, fragments and excess input or expanded length.
    pub fn resolve(&self, reference: &str, limits: &Limits) -> Result<Self, RouteError> {
        if reference.len() > limits.url_bytes() {
            return Err(RouteError::TooLong);
        }
        let uri = UriReferenceStr::new(reference).map_err(|_| RouteError::InvalidUrl)?;
        if uri.scheme_str().is_some() {
            return Self::parse(reference, limits);
        }
        if uri.fragment_str().is_some() {
            return Err(RouteError::InvalidUrl);
        }
        // Check before merging, even for segments that a later ".." would remove.
        check_path(uri.path_str(), true)?;
        let base = &self.0.absolute;
        let mut path = uri.path_str();
        let mut query = uri.query_str();
        let merged;
        if !path.is_empty() {
            merged = merge_path(base.path_str(), path);
            path = &merged;
        } else if uri.authority_str().is_none() {
            path = base.path_str();
            query = query.or_else(|| base.query_str());
        }
        let components = [
            base.scheme_str(),
            "://",
            uri.authority_str().unwrap_or_else(|| self.authority()),
            path,
            if query.is_some() { "?" } else { "" },
            query.unwrap_or_default(),
        ];
        let length = components
            .iter()
            .try_fold(0usize, |n, s| n.checked_add(s.len()));
        if length.is_none_or(|n| n > limits.url_bytes()) {
            return Err(RouteError::TooLong);
        }
        Self::parse(&components.concat(), limits)
    }

    /// The exact absolute spelling for resource binding and RFC 8555 §6.4.
    #[must_use]
    pub fn as_str(&self) -> &str {
        self.0.absolute.as_str()
    }

    /// The original Host field value, including any IPv6 brackets and explicit port.
    #[must_use]
    pub fn authority(&self) -> &str {
        &self.0.authority
    }

    /// The direct HTTP/1 request target, including an empty query marker when present.
    #[must_use]
    pub fn origin_form(&self) -> &str {
        &self.0.origin_form
    }

    /// The original unbracketed host for name resolution and TLS identity verification.
    #[must_use]
    pub fn host(&self) -> &str {
        &self.0.host
    }

    /// The effective HTTPS port.
    #[must_use]
    pub fn port(&self) -> u16 {
        self.0.origin.port
    }

    /// Compares the HTTPS origin using a case-insensitive DNS name or parsed IP and effective port.
    #[must_use]
    pub fn same_origin(&self, other: &Self) -> bool {
        self.origin() == other.origin()
    }

    pub(super) fn origin(&self) -> &Origin {
        &self.0.origin
    }

    pub(super) fn literal(&self) -> Option<IpAddr> {
        match self.origin().host {
            Host::Literal(ip) => Some(ip),
            Host::Dns(_) => None,
        }
    }

    // RFC 6761 §6.3 and design §15.3. Never infer fixture eligibility from DNS answers.
    pub(crate) fn is_loopback_name(&self) -> bool {
        self.is_localhost()
            || self
                .literal()
                .is_some_and(|ip| ip.to_canonical().is_loopback())
    }

    pub(super) fn is_localhost(&self) -> bool {
        // RFC 6761 §6.3 covers the entire reserved suffix.
        matches!(&self.origin().host, Host::Dns(name) if name.rsplit('.').next() == Some("localhost"))
    }
}

impl fmt::Debug for Target {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.debug_struct("Target").finish_non_exhaustive()
    }
}

/// The exact directory URL with its own byte ceiling (design §4.3).
#[derive(Clone, Eq, PartialEq)]
pub struct DirectoryUrl(Target);

impl DirectoryUrl {
    /// Checks an absolute HTTPS directory URL without resolving it.
    ///
    /// # Errors
    ///
    /// Applies [`Target::parse`]'s syntax restrictions and [`Limits::directory_url_bytes`]
    /// in place of the other-URL limit.
    pub fn new(value: &str, limits: &Limits) -> Result<Self, RouteError> {
        Target::checked(value, limits.directory_url_bytes()).map(Self)
    }

    /// The checked request target for this directory.
    #[must_use]
    pub fn target(&self) -> &Target {
        &self.0
    }

    /// The exact configured directory spelling.
    #[must_use]
    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }
}

impl fmt::Debug for DirectoryUrl {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.debug_struct("DirectoryUrl").finish_non_exhaustive()
    }
}

fn checked_host(host: &str) -> Result<(&str, Host), RouteError> {
    // RFC 3986 §§3.2.2 and 7.4. No IPvFuture, zone identifier or legacy IPv4 notation.
    if let Some(inner) = host.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        let ip = inner
            .parse::<Ipv6Addr>()
            .map_err(|_| RouteError::InvalidHost)?;
        return Ok((inner, Host::Literal(IpAddr::V6(ip))));
    }
    if let Ok(ip) = host.parse::<Ipv4Addr>() {
        return Ok((host, Host::Literal(IpAddr::V4(ip))));
    }
    // RFC 1035 §§2.3.1, 2.3.4 and RFC 1123 §2.1. A wire name adds a root octet and
    // one more length byte than there are separating dots in the presentation form.
    if host.len() > 253
        || !host.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
    {
        return Err(RouteError::InvalidHost);
    }
    // Reject a numeric final label even when a platform would parse it in octal or hex.
    let last = host.rsplit('.').next().ok_or(RouteError::InvalidHost)?;
    if last.bytes().all(|b| b.is_ascii_digit())
        || last
            .strip_prefix("0x")
            .or_else(|| last.strip_prefix("0X"))
            .is_some_and(|s| s.bytes().all(|b| b.is_ascii_hexdigit()))
    {
        return Err(RouteError::InvalidHost);
    }
    Ok((host, Host::Dns(host.to_ascii_lowercase().into())))
}

// RFC 3986 §§5.2.3–5.2.4 for a nonempty reference path and a base with a known authority.
// The path alone is a stack. Each byte is appended and removed at most once, even with many
// empty segments. Parents can never consume authority bytes. Scratch space is bounded by the
// checked base and reference lengths plus one leading slash.
fn merge_path(base: &str, reference: &str) -> String {
    let mut path = String::new();
    let tail = if let Some(absolute) = reference.strip_prefix('/') {
        absolute
    } else {
        if let Some((parent, _)) = base.rsplit_once('/') {
            path.push_str(parent);
        }
        reference
    };
    let mut segments = tail.split('/').peekable();
    while let Some(segment) = segments.next() {
        match segment {
            "." | ".." => {
                if segment == ".." {
                    path.truncate(path.rfind('/').unwrap_or(0));
                }
                if segments.peek().is_none() {
                    path.push('/');
                }
            }
            _ => {
                path.push('/');
                path.push_str(segment);
            }
        }
    }
    path
}

fn check_path(path: &str, relative: bool) -> Result<(), RouteError> {
    fn strip_dot(segment: &str) -> Option<&str> {
        segment
            .strip_prefix('.')
            .or_else(|| segment.strip_prefix("%2E"))
            .or_else(|| segment.strip_prefix("%2e"))
    }

    // Local restrictions on RFC 3986 §§2.1–2.4, 3.3 and 5.2.4. Never decode the query.
    for segment in path.split('/') {
        if let Some(rest) = strip_dot(segment)
            && (rest.is_empty() || strip_dot(rest) == Some(""))
            && (!relative || segment.contains('%'))
        {
            return Err(RouteError::UnsafePath);
        }
        if segment.contains('%') {
            check_escapes(segment)?;
        }
    }
    Ok(())
}

fn check_escapes(segment: &str) -> Result<(), RouteError> {
    // The URI parser has already validated each triplet. Inspect adjacent escaped octets
    // without building a decoded path or using it for signing (RFC 3986 §2.4).
    let mut previous = None;
    for fragment in decode_whatwg_bytes(segment.as_bytes()).bytes_fragments() {
        let byte = match fragment {
            DecodedFragment::Direct(_) => {
                previous = None;
                continue;
            }
            DecodedFragment::StrayPercent => return Err(RouteError::InvalidUrl),
            DecodedFragment::DecodedByte(byte) => byte,
        };
        // RFC 3629 §4 and §10. Reject non-shortest prefixes, including the obsolete extended
        // forms, before a downstream decoder could reinterpret an encoded path separator.
        if byte.is_ascii_control()
            || matches!(byte, b'/' | b'\\' | b'?' | b'#')
            || matches!(
                (previous, byte),
                (Some(0xc0 | 0xc1 | 0xf8 | 0xfc), 0x80..=0xbf)
                    | (Some(0xe0), 0x80..=0x9f)
                    | (Some(0xf0), 0x80..=0x8f)
            )
        {
            return Err(RouteError::UnsafePath);
        }
        previous = Some(byte);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use crate::Limits;

    use super::{RouteError, Target};

    #[test]
    fn escaped_octets_preserve_case_and_remain_component_specific() {
        // RFC 3986 §§2.1, 3.3–3.4 and design §4.2. Generate upper and lower hex
        // independently of the parser and compare exact spellings on both wire surfaces.
        let limits = Limits::new(Duration::from_secs(1), Duration::from_secs(2)).unwrap();
        let base = Target::parse("https://ca.example/", &limits).unwrap();
        for byte in 0..=u8::MAX {
            for encoded in [format!("%{byte:02x}"), format!("%{byte:02X}")] {
                let query = format!("?q={encoded}&q={encoded}");
                let resolved = base.resolve(&query, &limits).unwrap();
                assert_eq!(resolved.origin_form(), format!("/{query}"));
                assert_eq!(resolved.as_str(), format!("https://ca.example/{query}"));
                let path = base.resolve(&encoded, &limits);
                if byte.is_ascii_control() || matches!(byte, b'.' | b'/' | b'\\' | b'?' | b'#') {
                    assert_eq!(path, Err(RouteError::UnsafePath));
                } else {
                    assert_eq!(path.unwrap().origin_form(), format!("/{encoded}"));
                }
            }
        }
    }

    #[test]
    fn non_shortest_path_prefixes_are_rejected_before_relative_resolution() {
        // RFC 3629 §10 and design §4.2. The query stays opaque. No valid UTF-8 is rewritten.
        let limits = Limits::new(Duration::from_secs(1), Duration::from_secs(2)).unwrap();
        let base = Target::parse("https://ca.example/", &limits).unwrap();
        for path in [
            "a%C0%AFb",
            "%c0%ae%2e",
            "%e0%80%af",
            "%F0%80%80%AF",
            "%fc%80%80%80%80%ae",
        ] {
            let full = format!("https://ca.example/{path}/admin");
            assert_eq!(Target::parse(&full, &limits), Err(RouteError::UnsafePath));
            assert_eq!(
                base.resolve(&format!("{path}/../test"), &limits),
                Err(RouteError::UnsafePath)
            );
            let query = format!("?q={path}");
            assert_eq!(
                base.resolve(&query, &limits).unwrap().origin_form(),
                format!("/{query}")
            );
        }
        for path in [
            "%C3%A9",
            "%e0%A0%80",
            "%F0%90%80%80",
            "%c0x%af",
            "%C0/%af",
            "%C0",
            "%FF",
        ] {
            assert_eq!(
                base.resolve(path, &limits).unwrap().origin_form(),
                format!("/{path}")
            );
        }
    }

    #[test]
    fn raw_control_bytes_are_never_valid() {
        // RFC 3986 §§2–3. An encoded octet in a query does not make the raw control legal.
        let limits = Limits::new(Duration::from_secs(1), Duration::from_secs(2)).unwrap();
        let base = Target::parse("https://ca.example/", &limits).unwrap();
        for control in (0..=32).chain([127]).map(char::from) {
            assert!(Target::parse(&format!("https://ca{control}.example/"), &limits).is_err());
            assert!(base.resolve(&format!("x{control}y"), &limits).is_err());
            assert!(base.resolve(&format!("?x={control}"), &limits).is_err());
        }
    }

    #[test]
    fn dense_empty_segments_preserve_the_boundary_between_path_and_authority() {
        // RFC 3986 §§5.2.3–5.2.4 and 5.4.2. Parents never remove the authority.
        let limits = Limits::new(Duration::from_secs(1), Duration::from_secs(2)).unwrap();
        let prefix = format!("https://ca.example/a{}", "/".repeat(8_100));
        let base = Target::parse(&format!("{prefix}item"), &limits).unwrap();
        let directory = base.resolve(".", &limits).unwrap();
        assert_eq!(directory.as_str(), prefix);
        let long = format!("b{}/..", "/".repeat(8_100));
        assert_eq!(base.resolve(&long, &limits), Err(RouteError::TooLong));
        let shallow = Target::parse("https://ca.example/a/b", &limits).unwrap();
        let resolved = shallow
            .resolve("../../../..//other.example/?", &limits)
            .unwrap();
        assert_eq!(resolved.as_str(), "https://ca.example//other.example/?");
        assert_eq!(resolved.authority(), "ca.example");
        assert_eq!(resolved.origin_form(), "//other.example/?");
    }
}
