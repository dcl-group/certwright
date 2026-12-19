//! One authorized, immutable ACME signing input. The operation owns admission and freshness.

use base64ct::{Base64UrlUnpadded, Encoding};
use zeroize::Zeroizing;

use crate::{AccountKey, Crypto, EabHandle, FailureKind, KeyError, Limits, Scope, Signer, Target};

mod wire;

#[cfg(test)]
mod tests;

/// Mutually exclusive protected key references (RFC 8555 §6.2).
pub(crate) enum Authorization<'a> {
    Jwk,
    Kid(&'a Target),
}

/// The caller pins the checked account key and authorizes these exact bytes through dispatch.
pub(crate) struct Input<'a> {
    pub(crate) target: &'a Target,
    pub(crate) key: &'a AccountKey,
    pub(crate) authorization: Authorization<'a>,
    pub(crate) payload: &'a [u8],
}

impl Input<'_> {
    /// Reject a body that could overflow with a full-size nonce before any nonce exchange.
    pub(crate) fn preflight(&self, limits: &Limits) -> Result<(), FailureKind> {
        // RFC 8555 §6.5.1 and RFC 7515 Appendix C. Even one octet needs two symbols.
        if limits.nonce_bytes() < 2 {
            return Err(FailureKind::InvalidInput);
        }
        let header = self.header(b"", limits)?;
        wire::preflight(&header, self.payload.len(), limits)
    }

    /// Sign once and verify against the pinned key. A dropped future discards the prepared
    /// message. The operation must discard the checkout and recheck all authority at dispatch.
    pub(crate) async fn sign(
        &self,
        crypto: &impl Crypto,
        signer: &impl Signer,
        nonce: &[u8],
        limits: &Limits,
    ) -> Result<Zeroizing<Vec<u8>>, FailureKind> {
        check_nonce(nonce, limits)?;
        let header = self.header(nonce, limits)?;
        let prepared = wire::Prepared::outer(&header, self.payload, limits)?;
        self.check_signer(signer)?;
        crypto
            .validate_key(self.key.public_key())
            .map_err(|_| FailureKind::Crypto)?;
        let signature = signer
            .sign(prepared.input())
            .await
            .map_err(|_| FailureKind::Signer)?;
        self.check_signer(signer)?;
        crypto
            .verify_es256(self.key, prepared.input(), &signature)
            .map_err(|_| FailureKind::Crypto)?;
        prepared.finish(signature.as_bytes())
    }

    fn check_signer(&self, signer: &impl Signer) -> Result<(), FailureKind> {
        if signer.public().map_err(|_| FailureKind::Signer)? != self.key {
            return Err(FailureKind::Signer);
        }
        Ok(())
    }

    fn header<'a>(
        &'a self,
        nonce: &'a [u8],
        limits: &Limits,
    ) -> Result<[&'a [u8]; 7], FailureKind> {
        // RFC 8555 §§6.2, 6.4 and 6.5.2. Checked absolute URIs exclude quotes, backslashes
        // and controls. The canonical JWK is an object, never a quoted string.
        let (prefix, identity, next): (&[u8], &[u8], &[u8]) = match self.authorization {
            Authorization::Jwk => (
                br#"{"alg":"ES256","jwk":"#,
                self.key.jwk().as_bytes(),
                br#","nonce":""#,
            ),
            Authorization::Kid(kid) => (
                br#"{"alg":"ES256","kid":""#,
                url(kid, limits)?,
                br#"","nonce":""#,
            ),
        };
        Ok([
            prefix,
            identity,
            next,
            nonce,
            br#"","url":""#,
            url(self.target, limits)?,
            br#""}"#,
        ])
    }
}

fn url<'a>(target: &'a Target, limits: &Limits) -> Result<&'a [u8], FailureKind> {
    let bytes = target.as_str().as_bytes();
    if bytes.len() > limits.url_bytes() {
        return Err(FailureKind::InvalidInput);
    }
    Ok(bytes)
}

fn check_nonce(nonce: &[u8], limits: &Limits) -> Result<(), FailureKind> {
    // RFC 8555 §6.5.2 and design §§4.3, 5.2. Only insert canonical base64url verbatim.
    // The operation separately checks source, freshness and exclusive ownership.
    if nonce.is_empty() || nonce.len() > limits.nonce_bytes() {
        return Err(FailureKind::InvalidInput);
    }
    let mut decoded = Zeroizing::new([0; 384]); // At most 512 base64url symbols.
    Base64UrlUnpadded::decode(nonce, &mut *decoded).map_err(|_| FailureKind::InvalidInput)?;
    Ok(())
}

/// Bind the identical public JWK to a pre-provisioned credential (RFC 8555 §7.3.4).
/// Check the current binding before exposing the handle to the provider. Dropping this
/// future cancels the local wait and wipes the prepared input.
pub(crate) async fn eab(
    crypto: &impl Crypto,
    handle: &EabHandle,
    scope: &Scope,
    target: &Target,
    key: &AccountKey,
    limits: &Limits,
) -> Result<Zeroizing<Vec<u8>>, FailureKind> {
    crypto
        .validate_key(key.public_key())
        .map_err(|_| FailureKind::Crypto)?;
    let fingerprint = key.fingerprint(crypto).map_err(|_| FailureKind::Crypto)?;
    handle
        .check_binding(scope, target, fingerprint, limits)
        .map_err(eab_binding_error)?;
    let prepared = wire::Prepared::binding(handle.external_id(), target, key, limits)?;
    if !crypto.supports_eab(handle) {
        return Err(FailureKind::Unsupported);
    }
    let mac = Zeroizing::new(
        crypto
            .hs256(handle, prepared.input())
            .await
            .map_err(|_| FailureKind::Crypto)?,
    );
    prepared.finish(&mac)
}

// Apply the same distinction at request preflight and immediately before the MAC.
// A tighter identifier limit changes eligibility without changing the credential's owner.
pub(crate) const fn eab_binding_error(error: KeyError) -> FailureKind {
    match error {
        KeyError::BindingMismatch => FailureKind::BindingMismatch,
        _ => FailureKind::InvalidInput,
    }
}
