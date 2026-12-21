//! RFC 8555 §§7.1.4, 7.1.5, 7.5 and 8.4. DNS belongs to the caller.
//! Observations, publication material and approval for one acknowledgment are distinct.

// Never format untrusted challenge fields, a token, a DNS owner or a TXT value.
macro_rules! redacted {
    ($name:ident) => {
        impl std::fmt::Debug for $name {
            fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                out.debug_struct(stringify!($name)).finish_non_exhaustive()
            }
        }
    };
}

mod book;
mod dns;
mod material;
mod observation;
mod operations;
mod wire;

pub(crate) use book::{AuthorizationExpiry, ValidationBook, ValidationWindow};
pub use dns::{Acknowledgment, Dns01Material, DnsApproval};
pub use observation::{
    AuthorizationObservation, AuthorizationSnapshot, AuthorizationStatus, ChallengeDetails,
    ChallengeObservation, ChallengeRef, ChallengeSnapshot, ChallengeStatus,
};
