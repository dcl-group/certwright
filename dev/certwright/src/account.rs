//! Account identity and local recovery. Private keys and protected storage belong to the caller.

use std::{fmt, sync::Arc};

use crate::{
    AccountClaim, AttemptId, Client, Clock, Crypto, Evidence, FailureKind, JournalId, Limits,
    Observed, Observer, OperationContext, OperationId, Outcome, Purpose, RoutingPolicy, Scope,
    Signer, Target, Transport,
};

// Design §12.3. Never delegate formatting to an account reference, contact or host adapter.
macro_rules! redacted {
    ($name:ident) => {
        impl fmt::Debug for $name {
            fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
                out.debug_struct(stringify!($name)).finish_non_exhaustive()
            }
        }
    };
}

#[cfg(test)]
mod book;
mod reference;
#[cfg(test)]
mod status;
#[cfg(test)]
mod wire;

#[cfg(test)]
pub use status::AccountStatus;

pub use reference::{
    AccountReference, ExternalAssociation, ProvisionalAccountLocation, Unconfirmed,
};
