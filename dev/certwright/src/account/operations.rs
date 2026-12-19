//! RFC 8555 §§6.3 and 7.3. Only these typed decisions select the target and payload.

use crate::{
    Certainty, Client, Clock, ContactUpdate, Crypto, FailureKind, Observed, Observer,
    OperationContext, Outcome, Purpose, Registry, Signer, Transport,
    exchange::signed::{self, Access, Request},
};

use super::{
    Account, AccountGuard, AccountIdentity, AccountLookup, AccountReference, AccountSnapshot,
    ExternalAssociation, PendingAccount, Registration, Unconfirmed,
    response::{Intent, absent},
    wire,
};

impl<T: Transport, O: Observer, C: Clock, K: Crypto> Client<T, O, C, K> {
    /// Looks up the original key by signed JWK without creating an account (RFC 8555 §7.3.1).
    ///
    /// The inventory must recognize the claim before the signer is consulted. Only an
    /// acknowledged, matching HTTP 400 problem from this POST can establish absence. Resolve
    /// a lost registration by lookup under its original key. A miss cannot authorize a replay.
    ///
    /// The matching error settles as [`FailureKind::Acme`] at [`Stage::BodyComplete`](crate::Stage::BodyComplete).
    /// Only then can lookup return [`AccountLookup::Absent`]. A complete account with a
    /// disabled or unknown status yields [`AccountLookup::Found`] without a usable confirmation.
    ///
    /// # Cancellation
    ///
    /// Stops new work. Journal and inventory transactions use their own commit timeout.
    /// Reconcile missing acknowledgments, including after dropping this future.
    ///
    /// # Errors
    ///
    /// Rejects a wrong key, stale or foreign identity, changed account URL, malformed
    /// status or invalid account. Admission, signing, transport and observer failures retain
    /// the decisive attempt and any provisional location for comparison only.
    pub async fn lookup_account<S: Signer, G: Registry>(
        &self,
        op: &OperationContext<'_>,
        identity: &AccountIdentity<'_, S, G>,
    ) -> Outcome<AccountLookup> {
        let guard = self
            .account_guard(op, identity, None, None)
            .map_err(|kind| op.local_failure(kind, Certainty::NotApplicable))?;
        // A protected earlier observation still constrains a lookup if this
        // process loses the next body or the header acknowledgment (design §6.2).
        if let Some(earlier) = identity.provisional {
            self.accounts
                .remember(identity.claim, earlier.target())
                .map_err(|kind| op.local_failure(kind, Certainty::NotApplicable))?;
        }
        let request = Request {
            directory: identity.directory,
            signer: identity.signer,
            registry: identity.registry,
            claim: identity.claim,
            access: Access::Lookup {
                payload: wire::LOOKUP,
            },
            target: identity.directory.data().new_account(),
            issuance: None,
            account_guard: Some(&guard),
            consent: None,
            purpose: Purpose::NewAccount,
            effect: Certainty::NotApplicable,
            body_limit: self.limits.body_bytes(),
        };
        match signed::execute(self, op, request, |reply| {
            self.account_response(identity, &guard, Intent::Lookup, &reply)
        })
        .await
        {
            Ok(Observed { value, evidence }) => Ok(Observed {
                value: AccountLookup::Found(Box::new(value)),
                evidence,
            }),
            Err(error) if absent(&error) => Ok(Observed {
                value: AccountLookup::Absent,
                evidence: *error.evidence,
            }),
            Err(error) => Err(error),
        }
    }

    /// Requests explicit registration of a dedicated pending key (RFC 8555 §7.3).
    ///
    /// Pass current consent for published terms and the scoped credential if required.
    /// Record the returned URL under this claim in a separate authoritative transaction.
    /// A 200 for an existing account establishes no external association. Do not copy
    /// submitted fields into the observed account.
    ///
    /// # Cancellation
    ///
    /// Stops new work. A dispatched attempt may have created the account. Preserve the pin
    /// and charge on uncertainty, including after a dropped future. Reconcile with
    /// [`Client::lookup_account`] using the original key, never an automatic registration.
    ///
    /// # Errors
    ///
    /// Rejects ineligible inputs, policy changes, a missing or different binding reflection
    /// on creation, or a missing or unsafe Location. Inspect the returned evidence on every
    /// signing, admission, transport, settlement or key-inventory error.
    pub async fn register_account<S: Signer, G: Registry>(
        &self,
        op: &OperationContext<'_>,
        pending: &PendingAccount<'_, S, G>,
        registration: Registration,
    ) -> Outcome<AccountSnapshot> {
        let identity = pending.identity;
        let refuse = |kind| op.local_failure(kind, Certainty::Unsent);
        self.check_local_context(op).map_err(refuse)?;
        if identity.provisional.is_some() {
            return Err(refuse(FailureKind::PolicyDenied));
        }
        let contacts = registration.contacts.as_ref();
        if let Some(list) = contacts {
            list.check(&self.limits)
                .map_err(|error| refuse(error.failure_kind()))?;
        }
        let consent = registration.consent.as_ref();
        let encode = |inner: Option<&[u8]>| {
            wire::registration(contacts, consent.is_some(), inner, &self.limits)
        };
        let guard = self
            .account_guard(op, identity, None, None)
            .map_err(refuse)?;
        let request = Request {
            directory: identity.directory,
            signer: identity.signer,
            registry: identity.registry,
            claim: identity.claim,
            access: Access::Register {
                external: pending.external,
                encode: &encode,
            },
            target: identity.directory.data().new_account(),
            issuance: None,
            account_guard: Some(&guard),
            consent,
            purpose: Purpose::NewAccount,
            effect: Certainty::Unsent,
            body_limit: self.limits.body_bytes(),
        };
        signed::execute(self, op, request, |reply| {
            self.account_response(identity, &guard, Intent::Register, &reply)
        })
        .await
    }

    /// Refreshes an authenticated account binding with a signed, empty POST-as-GET
    /// (RFC 8555 §6.3). This call neither registers nor changes the account.
    ///
    /// # Cancellation
    ///
    /// Stops new work. Reconcile interrupted dispatch or observation in the journal before
    /// issuing a new call. A previously observed inactive status can withdraw older views.
    ///
    /// # Errors
    ///
    /// Rejects a wrong claim, inactive inventory role, conflicting response location or
    /// invalid reply. Admission, signing, transport and commit failures retain their evidence.
    pub async fn read_account<S: Signer, G: Registry>(
        &self,
        op: &OperationContext<'_>,
        account: &Account<'_, S, G, Unconfirmed>,
    ) -> Outcome<AccountSnapshot> {
        let reference = account.state.reference();
        let guard = self
            .account_guard(op, account.identity, Some(reference), None)
            .map_err(|kind| op.local_failure(kind, Certainty::NotApplicable))?;
        let request =
            account
                .identity
                .account_request(reference, &guard, None, self.limits.body_bytes());
        signed::execute(self, op, request, |reply| {
            self.account_response(account.identity, &guard, Intent::Read(reference), &reply)
        })
        .await
    }

    /// Replaces contacts or explicitly requests a provider-approved clear (RFC 8555 §7.3.2).
    ///
    /// Compare the returned origin and effect. A missing or different echo yields an
    /// [`AccountOrigin::UpdateUnconfirmed`](crate::AccountOrigin::UpdateUnconfirmed) observation
    /// with an unknown effect. Reconcile with a separately approved [`Client::read_account`].
    ///
    /// # Cancellation
    ///
    /// Dropping or canceling after handoff can leave the mutation unresolved. Never
    /// automatically submit a replacement after a lost response or journal acknowledgment.
    ///
    /// # Errors
    ///
    /// Rejects a stale confirmation, unauthorized clear, unusable account, outstanding
    /// operator challenge or binding conflict.
    /// Admission, signer, HTTP or observer failures carry the evidence available so far.
    pub async fn update_contacts<S: Signer, G: Registry>(
        &self,
        op: &OperationContext<'_>,
        account: &Account<'_, S, G>,
        update: ContactUpdate,
    ) -> Outcome<AccountSnapshot> {
        let refuse = |kind| op.local_failure(kind, Certainty::Unsent);
        let reference = account.state.as_unconfirmed().reference();
        let guard = self.confirmed_guard(op, account).map_err(refuse)?;
        update
            .check(self.scope(), &self.limits)
            .map_err(|error| refuse(error.failure_kind()))?;
        let payload = wire::update(update.contacts(), &self.limits).map_err(refuse)?;
        let request = account.identity.account_request(
            reference,
            &guard,
            Some(&payload),
            self.limits.body_bytes(),
        );
        signed::execute(self, op, request, |reply| {
            self.account_response(
                account.identity,
                &guard,
                Intent::Update(reference, update.contacts()),
                &reply,
            )
        })
        .await
    }

    pub(crate) fn confirmed_guard<S: Signer, G: Registry>(
        &self,
        op: &OperationContext<'_>,
        account: &Account<'_, S, G>,
    ) -> Result<AccountGuard, FailureKind> {
        self.account_guard(
            op,
            account.identity,
            Some(account.state.as_unconfirmed().reference()),
            Some(account.state.as_revocation_only().guard()),
        )
    }

    pub(super) fn account_guard<S: Signer, G: Registry>(
        &self,
        op: &OperationContext<'_>,
        identity: &AccountIdentity<'_, S, G>,
        bound: Option<&AccountReference>,
        required: Option<&AccountGuard>,
    ) -> Result<AccountGuard, FailureKind> {
        self.check_local_context(op)?;
        self.current_for(identity.directory)?;
        let claim = identity.claim;
        claim
            .check_scope(op.scope)
            .map_err(|error| error.failure_kind())?;
        if identity.registry.namespace() != claim.registry()
            || claim.registry().as_bytes() == self.observer.namespace().as_bytes()
        {
            return Err(FailureKind::Registry);
        }
        if let Some(provisional) = identity.provisional {
            if bound.is_some()
                || provisional.scope() != self.scope()
                || provisional.claim() != claim
                || provisional.journal() != self.observer.namespace()
            {
                return Err(FailureKind::BindingMismatch);
            }
            self.routing
                .authorize(Purpose::ReadAccount, provisional.target(), &self.limits)
                .map_err(|_| FailureKind::PolicyDenied)?;
        }
        if let Some(reference) = bound {
            if reference.claim() != claim || reference.scope() != self.scope() {
                return Err(FailureKind::BindingMismatch);
            }
            if required.is_some()
                && identity.require_association
                && reference.association() == ExternalAssociation::Unproven
            {
                return Err(FailureKind::PolicyDenied);
            }
        }
        self.accounts
            .begin(claim, bound.map(AccountReference::url), required)
    }
}

impl<S, G> AccountIdentity<'_, S, G> {
    fn account_request<'a>(
        &'a self,
        reference: &'a AccountReference,
        guard: &'a AccountGuard,
        update: Option<&'a [u8]>,
        body_limit: usize,
    ) -> Request<'a, S, G> {
        let (purpose, effect) = if update.is_some() {
            (Purpose::UpdateContacts, Certainty::Unsent)
        } else {
            (Purpose::ReadAccount, Certainty::NotApplicable)
        };
        Request {
            directory: self.directory,
            signer: self.signer,
            registry: self.registry,
            claim: self.claim,
            access: Access::Account {
                kid: reference.url(),
                payload: update.unwrap_or_default(),
            },
            consent: None,
            issuance: None,
            account_guard: Some(guard),
            target: reference.url(),
            purpose,
            effect,
            body_limit,
        }
    }
}
