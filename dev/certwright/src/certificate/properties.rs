//! Untrusted selection hints from draft-ietf-tls-trust-anchor-ids-08 §§7–7.3.
//! MTC draft 09 §9.2 uses a separate list for each representation.

use std::{fmt, iter};

use zeroize::Zeroizing;

use crate::{FailureKind, FailureKind::InvalidResponse};

mod wire;

// Trust Anchor IDs draft 08 §7. The uint16 length excludes its own two bytes.
pub(super) const MAX_BYTES: usize = u16::MAX as usize + 2;

/// A complete, syntactically checked certificate property list for one unverified path.
///
/// Equality includes the original serialized bytes, including all unknown properties.
/// These hints establish neither trust nor an issuance identity. Verify them independently
/// against the authenticated issuer and proof for this path.
#[derive(Clone, Eq, PartialEq)]
pub struct CertificateProperties(Zeroizing<Vec<u8>>);

redacted!(CertificateProperties);

impl CertificateProperties {
    /// Parses one binary list, including its length, under Trust Anchor IDs draft 08 §7.
    ///
    /// An encoded empty list is present. Ordinary PEM has no list at all.
    ///
    /// ```
    /// use certwright::CertificateProperties;
    ///
    /// let properties = CertificateProperties::parse(&[0, 0])?;
    /// assert!(properties.is_empty());
    /// assert!(CertificateProperties::parse(&[]).is_err());
    /// # Ok::<(), certwright::FailureKind>(())
    /// ```
    ///
    /// # Errors
    ///
    /// Returns [`FailureKind::InvalidResponse`] for malformed, duplicate or out-of-order
    /// entries, empty patterns, more than 256 properties or 256 patterns, or allocation failure.
    pub fn parse(bytes: &[u8]) -> Result<Self, FailureKind> {
        wire::validate(bytes, None)?;
        let mut owned = Zeroizing::new(Vec::new());
        owned
            .try_reserve_exact(bytes.len())
            .map_err(|_| InvalidResponse)?;
        owned.extend_from_slice(bytes);
        Ok(Self(owned))
    }

    // Reuse the bounded PEM decoder's wiping allocation.
    pub(super) fn from_decoded(
        bytes: Zeroizing<Vec<u8>>,
        limits: &crate::Limits,
    ) -> Result<Self, FailureKind> {
        wire::validate(&bytes, Some(limits))?;
        Ok(Self(bytes))
    }

    /// The original serialized list, including the two-byte length and all opaque data.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// Whether this path carried the encoded empty list.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.as_bytes() == [0, 0]
    }

    /// The path's advertised trust anchor ID, when present.
    #[must_use]
    pub fn trust_anchor_id(&self) -> Option<TrustAnchorId<'_>> {
        // Type zero must be first when present.
        match self.entries().next()? {
            (wire::ID, bytes) => Some(TrustAnchorId(bytes)),
            _ => None,
        }
    }

    /// Advertised group patterns in wire order. No items means the property was absent.
    pub fn trust_anchor_groups(&self) -> impl Iterator<Item = TrustAnchorPattern<'_>> {
        let mut bytes = self
            .entries()
            .find(|(kind, _)| *kind == wire::GROUPS)
            .and_then(|(_, data)| wire::list(data))
            .unwrap_or_default();
        iter::from_fn(move || wire::pattern(&mut bytes).map(TrustAnchorPattern))
    }

    /// All unrecognized properties in numeric order, including reserved type 2.
    pub fn opaque_properties(&self) -> impl Iterator<Item = OpaqueProperty<'_>> {
        self.entries().filter_map(|(kind, data)| {
            (!matches!(kind, wire::ID | wire::GROUPS)).then_some(OpaqueProperty { kind, data })
        })
    }

    // Only the two constructors can supply this immutable, exhaustively validated list.
    // Reuse the wire readers for borrowed views without allocating per entry or range.
    fn entries(&self) -> impl Iterator<Item = (u16, &[u8])> {
        let mut bytes = wire::list(self.as_bytes()).unwrap_or_default();
        iter::from_fn(move || wire::entry(&mut bytes))
    }
}

/// A relative OID identifying a proposed anchor for this path (Trust Anchor IDs draft 08 §4).
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct TrustAnchorId<'a>(&'a [u8]);

impl<'a> TrustAnchorId<'a> {
    /// Validate binary relative OID content octets for comparison with path hints.
    /// Do not include an ASN.1 tag, length or an additional vector prefix.
    ///
    /// # Errors
    ///
    /// Rejects an empty, oversized, truncated or nonminimal ID (TAI draft 08 §4).
    pub fn parse(bytes: &'a [u8]) -> Result<Self, FailureKind> {
        if bytes.len() > wire::MAX_ID_BYTES || super::der::open::arcs(bytes).is_err() {
            return Err(FailureKind::InvalidInput);
        }
        Ok(Self(bytes))
    }

    /// Original relative OID content octets, without any tag or length.
    #[must_use]
    pub const fn as_bytes(self) -> &'a [u8] {
        self.0
    }

    /// Minimal big-endian base-128 encodings, one per component in order.
    pub fn components(self) -> impl Iterator<Item = &'a [u8]> {
        self.0.split_inclusive(|byte| byte & 0x80 == 0)
    }
}

/// One nonempty group pattern (Trust Anchor IDs draft 08 §§5.3.1 and 7.2).
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct TrustAnchorPattern<'a>(&'a [u8]);

impl<'a> TrustAnchorPattern<'a> {
    /// Original encoded pattern, excluding its length.
    #[must_use]
    pub const fn as_bytes(self) -> &'a [u8] {
        self.0
    }

    /// Inclusive ranges, one per component of a matching group ID.
    pub fn ranges(self) -> impl Iterator<Item = TrustAnchorRange<'a>> {
        let mut bytes = self.0;
        iter::from_fn(move || wire::range(&mut bytes))
    }

    /// Compare a group ID with this pattern (TAI draft 08 §5.3.1).
    /// Require exactly one component per inclusive range. A match is a
    /// selection hint and cannot establish issuer identity or trust.
    #[must_use]
    pub fn contains(self, group: TrustAnchorId<'_>) -> bool {
        let mut components = group.components();
        for range in self.ranges() {
            let Some(component) = components.next() else {
                return false;
            };
            let value = (component.len(), component);
            if value < (range.lower.len(), range.lower)
                || range
                    .upper
                    .is_some_and(|upper| value > (upper.len(), upper))
            {
                return false;
            }
        }
        components.next().is_none()
    }
}

/// A group pattern component with arbitrary-precision, minimal base-128 bounds.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct TrustAnchorRange<'a> {
    lower: &'a [u8],
    upper: Option<&'a [u8]>,
}

impl<'a> TrustAnchorRange<'a> {
    /// Inclusive lower bound in its original encoding.
    #[must_use]
    pub const fn lower(self) -> &'a [u8] {
        self.lower
    }

    /// Inclusive upper bound in its original encoding, or `None` for infinity.
    #[must_use]
    pub const fn upper(self) -> Option<&'a [u8]> {
        self.upper
    }
}

/// An uninterpreted property (Trust Anchor IDs draft 08 §7).
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct OpaqueProperty<'a> {
    kind: u16,
    data: &'a [u8],
}

impl<'a> OpaqueProperty<'a> {
    /// Original numeric type, including reserved and unknown values.
    #[must_use]
    pub const fn property_type(self) -> u16 {
        self.kind
    }

    /// Original data field without the type or length. It may be empty.
    #[must_use]
    pub const fn data(self) -> &'a [u8] {
        self.data
    }
}

// Design §12.3. Borrowed views must not expose any remote data through Debug.
macro_rules! redacted_view {
    ($name:ident) => {
        impl fmt::Debug for $name<'_> {
            fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
                out.debug_struct(stringify!($name)).finish_non_exhaustive()
            }
        }
    };
}

redacted_view!(TrustAnchorId);
redacted_view!(TrustAnchorPattern);
redacted_view!(TrustAnchorRange);
redacted_view!(OpaqueProperty);
