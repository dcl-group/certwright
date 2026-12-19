//! Account contact input, explicit updates and inert observations (design §6.2).

use std::{error::Error, fmt};

use zeroize::{Zeroize, Zeroizing};

use crate::{FailureKind, Limits, Scope};

mod uri;

#[cfg(test)]
mod tests;

/// A contact refusal. No variant retains a URI, scope or parser diagnostic.
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum ContactError {
    /// An entry failed URI or mailbox validation.
    InvalidUri,
    /// The caller supplied a scheme outside the outbound profile.
    UnsupportedScheme,
    /// The list exceeds the active occurrence limit.
    TooMany,
    /// An entry exceeds the active contact or URL byte limit.
    TooLong,
    /// An empty replacement would require explicit approval to clear.
    EmptyReplacement,
    /// The caller approved clearing for a different provider configuration.
    ScopeMismatch,
    /// Storage for a bounded list or entry could not be reserved.
    Capacity,
}

impl ContactError {
    // Caller input only. The account decoder maps invalid wire data to InvalidResponse.
    pub(crate) const fn failure_kind(&self) -> FailureKind {
        match self {
            Self::InvalidUri | Self::TooMany | Self::TooLong | Self::EmptyReplacement => {
                FailureKind::InvalidInput
            }
            Self::UnsupportedScheme => FailureKind::Unsupported,
            Self::ScopeMismatch => FailureKind::BindingMismatch,
            Self::Capacity => FailureKind::BudgetExhausted,
        }
    }
}

impl fmt::Display for ContactError {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.write_str(match self {
            Self::InvalidUri => "invalid account contact URI",
            Self::UnsupportedScheme => "only mailto contacts can be submitted",
            Self::TooMany => "too many account contacts",
            Self::TooLong => "account contact exceeds the URI byte limit",
            Self::EmptyReplacement => "supply contacts or explicitly approve clearing them",
            Self::ScopeMismatch => "contact removal approval belongs to a different scope",
            Self::Capacity => "could not reserve account contact storage",
        })
    }
}

impl Error for ContactError {}

/// Checked caller input for registration or a contact replacement.
///
/// An empty list means omission at registration. Only [`ContactUpdate::clear`] requests
/// removal. Preserve these sensitive values in protected storage and never follow them.
///
/// ```
/// use std::time::Duration;
/// use certwright::{ContactUpdate, Contacts, Limits};
///
/// let limits = Limits::new(Duration::from_secs(2), Duration::from_secs(10))?;
/// let entries = ["mailto:alerts%3Fteam@unit.example"];
/// let update = ContactUpdate::replace(Contacts::new(&entries, &limits)?)?;
/// assert!(update.contacts().as_slice().eq(&entries));
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub struct Contacts(Zeroizing<Vec<String>>);

impl Contacts {
    /// Checks each `mailto` URI for one address without headers, fragments or controls
    /// (RFC 8555 §7.3 and RFC 6068 §2). Percent-encode UTF-8 and any data that would
    /// otherwise serve as a delimiter, including an at sign inside a quoted local part.
    ///
    /// The local profile accepts UTF-8 local parts (RFC 6532 §3.2). It requires a DNS
    /// name passing UTS #46 §4.2 with STD3, hyphen and length checks, or a nonempty
    /// domain literal with escaped brackets. It checks syntax only, never deliverability.
    ///
    /// # Errors
    ///
    /// Rejects invalid entries, unsupported schemes, excess occurrences or bytes, and
    /// allocation failures. Each duplicate counts toward [`Limits::contacts`]. Both
    /// [`Limits::contact_bytes`] and [`Limits::url_bytes`] apply before percent decoding.
    pub fn new(values: &[&str], limits: &Limits) -> Result<Self, ContactError> {
        check_bounds(values, limits)?;
        for value in values {
            uri::check(value, uri::Source::Caller)?;
        }
        let mut owned = storage(values.len())?;
        for value in values {
            let mut entry = String::new();
            entry
                .try_reserve_exact(value.len())
                .map_err(|_| ContactError::Capacity)?;
            entry.push_str(value);
            owned.push(entry);
        }
        Ok(Self(owned))
    }

    /// Borrows sensitive URI spellings in caller order, including duplicates.
    #[must_use]
    pub fn as_slice(&self) -> &[String] {
        &self.0
    }

    pub(crate) fn check(&self, limits: &Limits) -> Result<(), ContactError> {
        // The validated strings are immutable. A different client can lower either ceiling.
        check_bounds(self.as_slice(), limits)
    }
}

impl fmt::Debug for Contacts {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.debug_struct("Contacts").finish_non_exhaustive()
    }
}

/// An explicit replacement or provider-approved clear (RFC 8555 §7.3.2 and design §6.2).
pub struct ContactUpdate {
    contacts: Contacts,
    clear_scope: Option<Scope>,
}

impl ContactUpdate {
    /// Requests replacement of the entire contact list.
    ///
    /// # Errors
    ///
    /// Returns [`ContactError::EmptyReplacement`] for an empty list.
    pub fn replace(contacts: Contacts) -> Result<Self, ContactError> {
        if contacts.as_slice().is_empty() {
            return Err(ContactError::EmptyReplacement);
        }
        Ok(Self {
            contacts,
            clear_scope: None,
        })
    }

    /// Attests that the caller has verified and approved the provider's empty-array
    /// removal rule for this exact scope. RFC 8555 §7.3.2 leaves that behavior unspecified.
    #[must_use]
    pub fn clear(scope: &Scope) -> Self {
        Self {
            contacts: Contacts(Zeroizing::new(Vec::new())),
            clear_scope: Some(scope.clone()),
        }
    }

    /// Borrows the requested list. Only an explicit clear has an empty list.
    #[must_use]
    pub fn contacts(&self) -> &Contacts {
        &self.contacts
    }

    pub(crate) fn check(&self, scope: &Scope, limits: &Limits) -> Result<(), ContactError> {
        if let Some(approved) = &self.clear_scope
            && approved != scope
        {
            return Err(ContactError::ScopeMismatch);
        }
        self.contacts.check(limits)
    }
}

impl fmt::Debug for ContactUpdate {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.debug_struct("ContactUpdate").finish_non_exhaustive()
    }
}

/// A present contact array from an account object (RFC 8555 §7.1.2).
///
/// An empty array is distinct from an omitted member. A `mailto` URI must pass the
/// same syntax checks as [`Contacts::new`]. Other schemes need only valid URI syntax
/// and remain inert. To submit contacts, validate the caller's choices separately.
pub struct ObservedContacts(Zeroizing<Vec<String>>);

impl ObservedContacts {
    pub(crate) fn from_wire(values: Vec<String>, limits: &Limits) -> Result<Self, ContactError> {
        let observed = Self(Zeroizing::new(values));
        check_bounds(observed.as_slice(), limits)?;
        for value in observed.as_slice() {
            uri::check(value, uri::Source::Server)?;
        }
        Ok(observed)
    }

    /// Borrows sensitive, untrusted strings in response order. Never follow these URIs.
    #[must_use]
    pub fn as_slice(&self) -> &[String] {
        &self.0
    }

    /// Compares the exact URI spellings and occurrence counts, ignoring order (design §6.2).
    #[must_use]
    pub fn matches(&self, requested: &Contacts) -> bool {
        let actual = self.as_slice();
        let expected = requested.as_slice();
        // At most 16 entries (design §4.3). Counting in place preserves both lists
        // without allocating a second copy, sorting or discarding repeated entries.
        actual.len() == expected.len()
            && expected.iter().all(|value| {
                actual.iter().filter(|&item| item == value).count()
                    == expected.iter().filter(|&item| item == value).count()
            })
    }
}

impl fmt::Debug for ObservedContacts {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.debug_struct("ObservedContacts").finish_non_exhaustive()
    }
}

fn check_bounds(values: &[impl AsRef<str>], limits: &Limits) -> Result<(), ContactError> {
    // RFC 8555 §7.1.2 defines contact entries as URLs. Apply both design §4.3 ceilings
    // to the original URI spelling after JSON decoding and before percent decoding.
    if values.len() > limits.contacts() {
        return Err(ContactError::TooMany);
    }
    let bytes = limits.contact_bytes().min(limits.url_bytes());
    if values.iter().any(|value| value.as_ref().len() > bytes) {
        return Err(ContactError::TooLong);
    }
    Ok(())
}

fn storage<T: Zeroize>(capacity: usize) -> Result<Zeroizing<Vec<T>>, ContactError> {
    let mut buffer = Zeroizing::new(Vec::new());
    buffer
        .try_reserve_exact(capacity)
        .map_err(|_| ContactError::Capacity)?;
    Ok(buffer)
}
