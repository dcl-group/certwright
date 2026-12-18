//! Decoded HTTP response fields.

use std::{fmt, sync::Arc};

use crate::{AdapterError, AdapterResult};

mod fields;

pub(crate) use fields::{ResponseFields, RetryEvidence, RetryField};

// RFC 9110 §15. Interim responses and protocol upgrades never become final receipts.
fn check_status(status: u16) -> AdapterResult<()> {
    if (200..=599).contains(&status) {
        Ok(())
    } else {
        Err(AdapterError::InvalidResponse)
    }
}

/// Single-use permission to read one accepted response after its header commit.
#[derive(Debug)]
pub struct BodyLimits {
    key: Arc<()>,
    cap: usize,
    length: Option<usize>,
}

impl BodyLimits {
    fn new(cap: usize, length: Option<usize>) -> Self {
        Self {
            key: Arc::new(()),
            cap,
            length,
        }
    }

    /// Maximum application data in bytes. Enforce it on each frame before storage.
    #[must_use]
    pub fn max_bytes(&self) -> usize {
        self.cap
    }

    /// Returns the fixed length when present and valid.
    #[must_use]
    pub fn declared_length(&self) -> Option<usize> {
        self.length
    }

    /// Binds the bytes to this grant only after observing the actual end of the message.
    ///
    /// # Errors
    ///
    /// Rejects data over the ceiling or inconsistent with a declared length.
    pub fn finish(self, bytes: Vec<u8>) -> AdapterResult<BodyBytes> {
        if bytes.len() > self.cap || self.length.is_some_and(|len| len != bytes.len()) {
            return Err(AdapterError::InvalidResponse);
        }
        Ok(BodyBytes {
            key: self.key,
            bytes,
        })
    }

    pub(crate) fn key(&self) -> BodyKey {
        BodyKey(Arc::clone(&self.key))
    }
}

/// The complete, bounded application data for one response.
pub struct BodyBytes {
    key: Arc<()>,
    bytes: Vec<u8>,
}

impl fmt::Debug for BodyBytes {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.debug_struct("BodyBytes").finish_non_exhaustive()
    }
}

pub(crate) struct BodyKey(Arc<()>);

impl BodyKey {
    pub(crate) fn open(self, body: BodyBytes) -> AdapterResult<Vec<u8>> {
        if !Arc::ptr_eq(&self.0, &body.key) {
            return Err(AdapterError::InvalidResponse);
        }
        Ok(body.bytes)
    }
}

#[cfg(test)]
mod tests;
