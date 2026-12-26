//! Original creation evidence is distinct from a later authenticated observation.

// Design §12.3. Never delegate formatting to an identifier set, target or wire value.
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
mod details;
#[cfg(feature = "mtc")]
mod mtc;
#[cfg(feature = "mtc")]
pub use mtc::MtcCapability;
mod operations;
mod plan;
mod reference;
mod response;
mod state;
pub(crate) mod wire;

pub(crate) use book::{Dependency, Guard, OrderBook, same_account};
pub use plan::Issuance;
pub(crate) use plan::IssuePlan;
pub use response::IssuanceEvidence;
pub use state::{
    AuthorizationRef, CertificateRef, OrderObservation, OrderOrigin, OrderSnapshot, ReadyOrder,
};

pub use details::{OrderDetails, OrderStatus};

pub use reference::{
    BindingConflict, CreationAction, ObservationId, OrderInput, OrderIntent, OrderReference,
};

#[cfg(test)]
mod tests;
