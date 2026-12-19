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

mod reference;

pub use reference::{
    BindingConflict, CreationAction, ObservationId, OrderInput, OrderIntent, OrderReference,
};
