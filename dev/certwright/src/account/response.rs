//! RFC 8555 §§7.1.2 and 7.3. Bind a complete representation to its own attempt.

use std::sync::Arc;

use crate::{
    Client, Clock, Contacts, Crypto, Failure, FailureKind, Method, Observer, Purpose, Target,
    Transport,
    exchange::{Decoded, signed::Representation},
};

use super::{
    AccountGuard, AccountIdentity, AccountOrigin, AccountReference, AccountSnapshot, AccountStatus,
    Confirmed, ContactDiscrepancy, ExternalAssociation, ListingCapability, RevocationOnly,
    Unconfirmed,
    wire::{self, OrdersField},
};

// RFC 8555 §7.3.1. A problem from the nonce endpoint is never an answer to a lookup.
pub(super) fn absent(error: &Failure) -> bool {
    error.kind == FailureKind::Acme
        && error.evidence.decisive_attempt().is_some_and(|row| {
            row.purpose == Purpose::NewAccount
                && row.method == Method::Post
                && row.parent.is_none()
                && row.pin.is_none()
                && row.status == Some(400)
                && row.headers_recorded
                && row.settled
                && row.problem.as_ref().is_some_and(|problem| {
                    problem.status_matches(400)
                        && problem.problem_type()
                            == "urn:ietf:params:acme:error:accountDoesNotExist"
                })
        })
}

#[derive(Clone, Copy)]
pub(super) enum Intent<'a> {
    Lookup,
    Register,
    Read(&'a AccountReference),
    Update(&'a AccountReference, &'a Contacts),
}

impl<T: Transport, O: Observer, C: Clock, K: Crypto> Client<T, O, C, K> {
    pub(super) fn account_response<S, G>(
        &self,
        identity: &AccountIdentity<'_, S, G>,
        guard: &AccountGuard,
        intent: Intent<'_>,
        reply: Representation<'_>,
    ) -> Result<Decoded<AccountSnapshot>, FailureKind> {
        let url = self.account_location(identity, intent, &reply)?;
        let document = wire::decode(reply.body, reply.expected_eab, &self.limits)?;
        let status = AccountStatus::observed(document.status);
        // The journal needs adverse evidence even if this response loses publication.
        let observation = reply.account_status;
        *observation = Some(Arc::new(status.clone()));
        self.accounts.observe(identity.claim, guard, url, &status)?;
        let (origin, association) = match intent {
            Intent::Lookup => (AccountOrigin::Lookup, ExternalAssociation::Unproven),
            // RFC 8555 §7.3. An existing account can ignore every submitted field.
            Intent::Register if reply.head.status() == 200 => {
                (AccountOrigin::Existing, ExternalAssociation::Unproven)
            }
            Intent::Register => {
                // RFC 8555 §7.3.4. Compare the three segments from this creation only.
                let association = if reply.expected_eab.is_some() {
                    if !document.reflected {
                        return Err(FailureKind::InvalidResponse);
                    }
                    ExternalAssociation::Reflected
                } else {
                    ExternalAssociation::Unproven
                };
                (AccountOrigin::Created, association)
            }
            Intent::Read(bound) => (AccountOrigin::Read, bound.association()),
            Intent::Update(bound, requested) => {
                // Local echo policy, design §6.2. Preserve multiplicity and field presence.
                let origin = match &document.contacts {
                    None => AccountOrigin::UpdateUnconfirmed(ContactDiscrepancy::Missing),
                    Some(echo) if echo.matches(requested) => AccountOrigin::Updated,
                    Some(_) => AccountOrigin::UpdateUnconfirmed(ContactDiscrepancy::Different),
                };
                (origin, bound.association())
            }
        };
        let reference = Unconfirmed(AccountReference::bound(
            self.scope(),
            identity.claim,
            url,
            association,
        ));
        let listing = self.listing(document.orders);
        let confirmed = (status == AccountStatus::Valid
            && (!identity.require_association || association != ExternalAssociation::Unproven))
            .then(|| Confirmed {
                revocation: RevocationOnly::active(reference.clone(), guard.clone()),
                listing: listing.clone(),
            });
        Ok(Decoded {
            confirms_effect: !matches!(origin, AccountOrigin::UpdateUnconfirmed(_)),
            value: AccountSnapshot {
                origin,
                status,
                contacts: document.contacts,
                listing,
                observed_at: reply.head.observed_at(),
                reference,
                confirmed,
            },
        })
    }

    pub(super) fn account_location<'a, S, G>(
        &self,
        identity: &AccountIdentity<'_, S, G>,
        intent: Intent<'a>,
        reply: &Representation<'a>,
    ) -> Result<&'a Target, FailureKind> {
        let info = reply.head.info();
        let conflict = || self.accounts.conflict(identity.claim);
        // RFC 8555 §§7.3 and 7.3.1. Location is mandatory for both JWK successes.
        match (intent, reply.head.status()) {
            (Intent::Lookup | Intent::Register, 200) | (Intent::Register, 201) => {
                let target = info.location_target().ok_or(FailureKind::InvalidResponse)?;
                if reply.original.is_some_and(|original| original != target)
                    || identity
                        .provisional
                        .is_some_and(|earlier| earlier.as_str() != target.as_str())
                {
                    return Err(conflict());
                }
                Ok(target)
            }
            (Intent::Read(bound) | Intent::Update(bound, _), 200) => {
                // A returned Location cannot replace a known KID (design §6.2).
                if reply.original != Some(bound.url()) || reply.head.target() != bound.url() {
                    return Err(conflict());
                }
                // RFC 8555 §§6.3 and 7.3.2. Location is optional on the bound
                // resource. An unusable field supplies no reference (design §4.5).
                if info
                    .location_target()
                    .is_some_and(|target| target != bound.url())
                {
                    return Err(conflict());
                }
                Ok(bound.url())
            }
            _ => Err(FailureKind::InvalidResponse),
        }
    }

    fn listing(&self, field: OrdersField) -> ListingCapability {
        match field {
            OrdersField::Missing => ListingCapability::Missing,
            OrdersField::Malformed => ListingCapability::Malformed,
            OrdersField::Reference(url) => Target::parse(&url, &self.limits)
                .ok()
                .filter(|target| {
                    self.routing
                        .authorize(Purpose::ListOrders, target, &self.limits)
                        .is_ok()
                })
                .map_or(ListingCapability::Malformed, ListingCapability::Available),
        }
    }
}
