//! ACME account payloads and observations (RFC 8555 §§7.1.2 and 7.3).
//! The operation owns consent, account status decisions and authorization of any URL.

use std::fmt;

use serde::de::{Error, IgnoredAny, MapAccess};

use crate::{
    FailureKind, Limits, ObservedContacts,
    protocol::json::{self, Array, Object, Text},
};

use self::{binding::Binding, orders::Orders};

mod binding;
mod orders;
mod payload;

pub(crate) use payload::{registration, update};

/// RFC 8555 §7.3.1. This is the entire lookup payload. Account reads use zero bytes (§6.3).
pub(crate) const LOOKUP: &[u8] = br#"{"onlyReturnExisting":true}"#;

// RFC 8555 §7.1.2 defines the field. Apply the local resume-v1 text ceiling (design §10.1)
// to every observation, including unknown statuses, so it can be preserved without truncation.
const STATUS_BYTES: usize = 256;

/// Validated fields only. An exact binding echo is evidence for the creating operation alone.
pub(crate) struct AccountDocument {
    pub(crate) status: String,
    pub(crate) contacts: Option<ObservedContacts>,
    pub(crate) orders: OrdersField,
    pub(crate) reflected: bool,
}

/// Listing metadata is independent of the account's usability for known resources.
pub(crate) enum OrdersField {
    Missing,
    Malformed,
    /// Exact decoded spelling, still subject to the listing route and purpose checks.
    Reference(String),
}

redacted!(AccountDocument);
redacted!(OrdersField);

/// Compare against the original inner JWS only when the operation supplies it (RFC 8555
/// §7.3.4). The returned observation owns no signed segments.
pub(crate) fn decode(
    body: &[u8],
    expected_eab: Option<&[u8]>,
    limits: &Limits,
) -> Result<AccountDocument, FailureKind> {
    let Wire {
        mut document,
        binding,
    } = json::decode(body, limits.body_bytes(), limits)?;
    if let Some(expected) = expected_eab {
        let expected = Binding::local(expected, limits)?;
        document.reflected = binding.as_ref() == Some(&expected);
    }
    Ok(document)
}

struct Wire {
    document: AccountDocument,
    binding: Option<Binding>,
}

impl Object for Wire {
    fn read<'de, M: MapAccess<'de>>(mut map: M, limits: &Limits) -> Result<Self, M::Error> {
        let (mut status, mut contacts, mut binding) = (None, None, None);
        let mut orders = OrdersField::Missing;
        // RFC 8555 §7.1.2. The structural pass has already checked every extension and
        // rejected duplicate decoded names, including those in a reflected binding.
        while let Some(key) = map.next_key::<String>()? {
            match key.as_str() {
                "status" => {
                    let value = map.next_value_seed(Text(STATUS_BYTES))?;
                    if value.is_empty() || value.chars().any(char::is_control) {
                        return Err(M::Error::custom("invalid account status"));
                    }
                    status = Some(value);
                }
                "contact" => {
                    let bytes = limits.contact_bytes().min(limits.url_bytes());
                    let values = map.next_value_seed(Array(limits.contacts(), || Text(bytes)))?;
                    contacts = Some(
                        ObservedContacts::from_wire(values, limits)
                            .map_err(|_| M::Error::custom("invalid account contacts"))?,
                    );
                }
                "orders" => orders = map.next_value_seed(Orders(limits.url_bytes()))?,
                "termsOfServiceAgreed" => {
                    // A server's boolean never supplies the caller's consent.
                    map.next_value::<bool>()?;
                }
                "externalAccountBinding" => {
                    binding = Some(map.next_value_seed(json::object(limits))?);
                }
                // RFC 8555 §7.3 prohibits reflecting this request-only field.
                "onlyReturnExisting" => return Err(M::Error::custom("reflected lookup flag")),
                _ => {
                    map.next_value::<IgnoredAny>()?;
                }
            }
        }
        Ok(Self {
            document: AccountDocument {
                status: status.ok_or_else(|| M::Error::custom("missing account status"))?,
                contacts,
                orders,
                reflected: false,
            },
            binding,
        })
    }
}

#[cfg(test)]
mod tests;
