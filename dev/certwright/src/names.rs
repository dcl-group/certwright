//! DNS order identities and the shared DNS-01 owner bound (design §7.1).

use std::{error::Error, fmt, net::IpAddr, slice, sync::Arc};

use idna::{
    domain_to_ascii_strict,
    uts46::{AsciiDenyList, Hyphens, Uts46},
};

use crate::Limits;

// RFC 1035 §2.3.4 allows 255 wire octets including the root and label lengths.
const MAX_NAME: usize = 253;
// RFC 8555 §8.4. The service label is outside host-name IDNA processing.
const SERVICE_PREFIX: &str = "_acme-challenge.";

/// A DNS identifier or set did not meet the local order profile.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum DnsNameError {
    /// An identifier failed ASCII, wildcard, address or IDNA validation.
    InvalidName,
    /// The identifier or its DNS-01 owner would exceed the DNS length limit.
    TooLong,
    /// An order must request at least one identifier.
    Empty,
    /// Two identifiers have the same normalized base and wildcard flag.
    Duplicate,
    /// The supplied set exceeds the active identifier count.
    TooMany,
}

impl fmt::Display for DnsNameError {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.write_str(match self {
            Self::InvalidName => "invalid ASCII DNS identifier",
            Self::TooLong => "DNS identifier or challenge owner is too long",
            Self::Empty => "supply at least one DNS identifier",
            Self::Duplicate => "duplicate DNS identifier",
            Self::TooMany => "too many DNS identifiers",
        })
    }
}

impl Error for DnsNameError {}

/// A normalized ASCII order identifier, including any leading wildcard.
///
/// The application chooses registrable names and converts Unicode input to ASCII.
/// A wildcard and its base are distinct identifiers even when they share an owner.
///
/// ```
/// use certwright::{DnsName, DnsNameError};
///
/// let wildcard = DnsName::parse("*.Leaf.Example")?;
/// assert_eq!(wildcard.as_str(), "*.leaf.example");
/// assert_eq!(wildcard.base(), "leaf.example");
/// assert!(wildcard.is_wildcard());
/// assert_ne!(wildcard, DnsName::parse(wildcard.base())?);
/// # Ok::<(), DnsNameError>(())
/// ```
#[derive(Clone, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct DnsName(String);

impl DnsName {
    /// Validates a DNS identifier under design §7.1 and folds ASCII case.
    ///
    /// # Errors
    ///
    /// Rejects IP literals, invalid host labels, non-ASCII input, a trailing
    /// dot, any wildcard except one leading `*.` and bases over 237 bytes.
    pub fn parse(name: &str) -> Result<Self, DnsNameError> {
        let base = name.strip_prefix("*.").unwrap_or(name);
        if name.len() > MAX_NAME
            || SERVICE_PREFIX
                .len()
                .checked_add(base.len())
                .is_none_or(|n| n > MAX_NAME)
        {
            return Err(DnsNameError::TooLong);
        }
        if !base.is_ascii() || base.parse::<IpAddr>().is_ok() {
            return Err(DnsNameError::InvalidName);
        }

        // UTS #46 §§4.1–4.2 and RFC 5890 §2.3.2.1. Decode before re-encoding
        // so an already ASCII A-label cannot pass just by being copied.
        // Process the complete base because Bidi rules span labels.
        let (unicode, valid) =
            Uts46::new().to_unicode(base.as_bytes(), AsciiDenyList::STD3, Hyphens::Check);
        valid.map_err(|_| DnsNameError::InvalidName)?;
        let ascii = domain_to_ascii_strict(&unicode).map_err(|_| DnsNameError::InvalidName)?;
        if !ascii.eq_ignore_ascii_case(base) {
            return Err(DnsNameError::InvalidName);
        }
        Ok(Self(name.to_ascii_lowercase()))
    }

    /// Returns the normalized identifier for order and CSR comparison.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Returns the normalized base without the wildcard marker.
    #[must_use]
    pub fn base(&self) -> &str {
        self.0.strip_prefix("*.").unwrap_or(&self.0)
    }

    /// Returns whether the order requested a wildcard.
    #[must_use]
    pub fn is_wildcard(&self) -> bool {
        self.0.starts_with("*.")
    }

    /// Builds the length-checked DNS-01 owner without a trailing root dot.
    /// The owner alone cannot identify or authorize a challenge.
    #[must_use]
    pub fn dns01_owner(&self) -> String {
        format!("{SERVICE_PREFIX}{}", self.base())
    }
}

impl fmt::Debug for DnsName {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.debug_struct("DnsName").finish_non_exhaustive()
    }
}

/// Nonempty, duplicate-free order identities. Equality ignores input order.
///
/// ```
/// use std::time::Duration;
/// use certwright::{DnsNames, Limits};
///
/// let limits = Limits::new(Duration::from_secs(3), Duration::from_secs(10))?;
/// let names = DnsNames::parse(["Leaf.Example", "*.leaf.example"], &limits)?;
/// assert_eq!(names, DnsNames::parse(["*.LEAF.EXAMPLE", "leaf.example"], &limits)?);
/// assert_eq!(names.iter().next().map(|name| name.as_str()), Some("leaf.example"));
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Clone, Eq)]
pub struct DnsNames(Arc<[DnsName]>);

impl DnsNames {
    /// Checks and normalizes an iterable of ASCII order identifiers.
    ///
    /// # Errors
    ///
    /// Propagates [name validation](DnsName::parse) errors and rejects empty,
    /// duplicate or excessive input under [`Limits::identifiers`].
    pub fn parse(
        names: impl IntoIterator<Item = impl AsRef<str>>,
        limits: &Limits,
    ) -> Result<Self, DnsNameError> {
        Self::collect(names, limits, |name| DnsName::parse(name.as_ref()))
    }

    /// Groups previously checked identifiers under the active limits.
    ///
    /// # Errors
    ///
    /// Rejects an empty set, duplicates or more than [`Limits::identifiers`] names.
    pub fn new(
        names: impl IntoIterator<Item = DnsName>,
        limits: &Limits,
    ) -> Result<Self, DnsNameError> {
        Self::collect(names, limits, Ok)
    }

    fn collect<T>(
        names: impl IntoIterator<Item = T>,
        limits: &Limits,
        check: impl Fn(T) -> Result<DnsName, DnsNameError>,
    ) -> Result<Self, DnsNameError> {
        // Never reserve from an untrusted size hint. The profile caps this
        // list at 128 items and preserves the caller's serialization order.
        let mut checked = Vec::new();
        for item in names {
            if checked.len() >= limits.identifiers() {
                return Err(DnsNameError::TooMany);
            }
            let name = check(item)?;
            if checked.contains(&name) {
                return Err(DnsNameError::Duplicate);
            }
            checked.push(name);
        }
        if checked.is_empty() {
            return Err(DnsNameError::Empty);
        }
        Ok(Self(checked.into()))
    }

    /// Returns the number of requested identifiers.
    #[must_use]
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Returns whether the set is empty. Checked sets are always nonempty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Tests membership, including the wildcard flag.
    #[must_use]
    pub fn contains(&self, name: &DnsName) -> bool {
        self.0.contains(name)
    }

    /// Borrows the normalized identifiers in input order.
    pub fn iter(&self) -> slice::Iter<'_, DnsName> {
        self.0.iter()
    }
}

impl PartialEq for DnsNames {
    fn eq(&self, other: &Self) -> bool {
        self.len() == other.len() && self.iter().all(|name| other.contains(name))
    }
}

impl<'a> IntoIterator for &'a DnsNames {
    type Item = &'a DnsName;
    type IntoIter = slice::Iter<'a, DnsName>;

    fn into_iter(self) -> Self::IntoIter {
        self.iter()
    }
}

impl fmt::Debug for DnsNames {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.debug_struct("DnsNames").finish_non_exhaustive()
    }
}
