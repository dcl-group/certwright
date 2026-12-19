//! External account binding credentials (RFC 8555 §7.3.4 and design §6.3).

use std::{any::Any, sync::Arc};

use zeroize::Zeroizing;

use crate::{Limits, Scope, Target};

use super::{KeyError, KeyFingerprint, text};

/// A pre-provisioned HS256 key reference bound to one pending registration.
///
/// The caller controls key custody and attests to the decoded length when provisioning. The
/// identifier is cleared on drop. The provider owns its key storage, including any shared copies.
/// Never put this handle or its identifier in a resume record.
pub struct EabHandle {
    scope: Scope,
    registration: Target,
    pending_key: KeyFingerprint,
    external_id: Zeroizing<String>,
    key: Arc<dyn Any + Send + Sync>,
}

redacted!(EabHandle);

impl EabHandle {
    /// Binds a caller-provisioned opaque key to trusted registration evidence.
    ///
    /// Supply a handle understood by the chosen [`crate::Crypto`] adapter. For the bundled
    /// provider, supply an `Arc<aws_lc_rs::hmac::Key>` already configured for HMAC-SHA-256.
    /// For an external adapter, use a dedicated reference type with a stable key version.
    /// Do not pass raw key bytes.
    ///
    /// By passing `decoded_key_bytes` the trusted provisioner attests to the original key length
    /// **after decoding and before HMAC preprocessing**. Neither an encoded string length nor a
    /// tag length establishes this. If provisioning cannot establish the length, refuse EAB.
    ///
    /// # Errors
    ///
    /// Fails for a nonprintable, empty or oversized identifier, an excessive URL, fewer than
    /// 32 decoded key bytes, a known incompatible algorithm or unavailable identifier storage.
    pub fn new(
        scope: Scope,
        registration: Target,
        pending_key: KeyFingerprint,
        external_id: &str,
        key: Arc<dyn Any + Send + Sync>,
        decoded_key_bytes: usize,
        limits: &Limits,
    ) -> Result<Self, KeyError> {
        check_limits(&scope, &registration, external_id, limits)?;
        // RFC 7518 §3.2. No provider tag or block size attests to the original key length.
        if decoded_key_bytes < 32 {
            return Err(KeyError::ShortMacKey);
        }
        #[cfg(feature = "aws-lc-rs")]
        if let Some(key) = key.downcast_ref::<aws_lc_rs::hmac::Key>()
            && key.algorithm() != aws_lc_rs::hmac::HMAC_SHA256
        {
            return Err(KeyError::WrongAlgorithm);
        }
        Ok(Self {
            scope,
            registration,
            pending_key,
            external_id: text(&[external_id])?,
            key,
        })
    }

    /// Rechecks the exact credential binding before capability checks, MAC use and dispatch.
    ///
    /// Compare the current trusted scope, endpoint and pending claim, independent of this
    /// handle's getters. Route authorization and consent remain separate requirements.
    ///
    /// # Errors
    ///
    /// Rejects any changed provider, generation, directory, registration target or pending key,
    /// and any credential outside the current limits.
    pub fn check_binding(
        &self,
        scope: &Scope,
        registration: &Target,
        pending_key: KeyFingerprint,
        limits: &Limits,
    ) -> Result<(), KeyError> {
        if scope != &self.scope
            || registration != &self.registration
            || pending_key != self.pending_key
        {
            return Err(KeyError::BindingMismatch);
        }
        check_limits(scope, registration, self.external_id(), limits)
    }

    /// The original provider, generation and exact directory.
    #[must_use]
    pub const fn scope(&self) -> &Scope {
        &self.scope
    }

    /// The exact newAccount target authorized by the provisioner.
    #[must_use]
    pub const fn registration(&self) -> &Target {
        &self.registration
    }

    /// The pending account's SPKI identity.
    #[must_use]
    pub const fn pending_key(&self) -> KeyFingerprint {
        self.pending_key
    }

    /// The sensitive inner key identifier, preserving all spaces, case and punctuation.
    #[must_use]
    pub fn external_id(&self) -> &str {
        &self.external_id
    }

    /// Borrows a provider's opaque reference only when its concrete type matches.
    ///
    /// Providers must also check their own key version, algorithm and permission.
    #[must_use]
    pub fn key<T: Any + Send + Sync>(&self) -> Option<&T> {
        self.key.downcast_ref()
    }
}

fn check_limits(
    scope: &Scope,
    registration: &Target,
    external_id: &str,
    limits: &Limits,
) -> Result<(), KeyError> {
    // RFC 8555 §7.3.4 requires ASCII. Design §§4.3 and 5.1 restrict it to 1–1,024 printable bytes.
    if !(1..=limits.eab_id_bytes()).contains(&external_id.len())
        || !external_id
            .bytes()
            .all(|byte| (0x20..=0x7e).contains(&byte))
    {
        return Err(KeyError::ExternalId);
    }
    if scope.directory().as_str().len() > limits.directory_url_bytes()
        || registration.as_str().len() > limits.url_bytes()
    {
        return Err(KeyError::LimitExceeded);
    }
    Ok(())
}
