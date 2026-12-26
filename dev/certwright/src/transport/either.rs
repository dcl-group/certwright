//! A fixed choice of two transport types under the same exchange contract.

use std::fmt;

use crate::{AdapterError, AdapterResult, FramingPolicy, RoutingPolicy};

use super::{BodyBytes, BodyLimits, Dispatched, Head, Received, Transport};

enum Branch<L, R> {
    Left(L),
    Right(R),
}

/// One adapter chosen at construction, with a single [client](crate::Client) type for both choices.
///
/// The adapters can have different suspended body types. Only the selected adapter is stored.
/// It handles every preflight and exchange, with no fallback on failure. Supply its routing
/// policy and identity to [`Client::new`](crate::Client::new). Switching adapters requires a
/// new client. The choice holds its adapter and suspended body inline.
///
/// Dropping a pending start or read drops the selected adapter's future. Reconcile any
/// unacknowledged dispatch through the observer before authorizing more work.
///
/// For example, select a local test adapter or an HTTPS connector from explicit configuration.
/// A construction error propagates without trying the other adapter.
///
/// ```
/// use certwright::{EitherTransport, Transport};
///
/// fn configure<L: Transport, R: Transport, E>(
///     use_local: bool,
///     local: impl FnOnce() -> Result<L, E>,
///     https: impl FnOnce() -> Result<R, E>,
/// ) -> Result<EitherTransport<L, R>, E> {
///     if use_local {
///         local().map(EitherTransport::left)
///     } else {
///         https().map(EitherTransport::right)
///     }
/// }
/// ```
pub struct EitherTransport<L, R>(Branch<L, R>);

impl<L: Transport, R: Transport> EitherTransport<L, R> {
    /// Selects the left adapter for the lifetime of the client.
    #[must_use]
    pub const fn left(transport: L) -> Self {
        Self(Branch::Left(transport))
    }

    /// Selects the right adapter for the lifetime of the client.
    #[must_use]
    pub const fn right(transport: R) -> Self {
        Self(Branch::Right(transport))
    }
}

impl<L, R> fmt::Debug for EitherTransport<L, R> {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.debug_struct("EitherTransport").finish_non_exhaustive()
    }
}

/// The selected adapter's suspended body. Only [`Transport::read`] resumes it after header
/// acknowledgment. Dropping it releases the underlying exchange without reading it.
pub struct EitherBody<L, R>(Branch<L, R>);

impl<L, R> fmt::Debug for EitherBody<L, R> {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.debug_struct("EitherBody").finish_non_exhaustive()
    }
}

impl<L: Transport, R: Transport> Transport for EitherTransport<L, R> {
    type Body = EitherBody<L::Body, R::Body>;

    #[cfg(feature = "https")]
    fn __certwright_tracks_http_write(&self, probe: super::HttpWriteProbe) -> bool {
        match &self.0 {
            Branch::Left(t) => t.__certwright_tracks_http_write(probe),
            Branch::Right(t) => t.__certwright_tracks_http_write(probe),
        }
    }

    #[cfg(feature = "https")]
    async fn __certwright_probe_tls(
        &self,
        probe: super::HttpWriteProbe,
        request: Dispatched<'_>,
    ) -> AdapterResult<()> {
        match &self.0 {
            Branch::Left(t) => t.__certwright_probe_tls(probe, request).await,
            Branch::Right(t) => t.__certwright_probe_tls(probe, request).await,
        }
    }

    fn framing_policy(&self) -> FramingPolicy {
        match &self.0 {
            Branch::Left(t) => t.framing_policy(),
            Branch::Right(t) => t.framing_policy(),
        }
    }

    fn tls_policy(&self) -> crate::TlsPolicy {
        match &self.0 {
            Branch::Left(t) => t.tls_policy(),
            Branch::Right(t) => t.tls_policy(),
        }
    }

    fn supports(&self, routing: &RoutingPolicy) -> bool {
        match &self.0 {
            Branch::Left(t) => t.supports(routing),
            Branch::Right(t) => t.supports(routing),
        }
    }

    fn preflight(&self) -> AdapterResult<()> {
        match &self.0 {
            Branch::Left(t) => t.preflight(),
            Branch::Right(t) => t.preflight(),
        }
    }

    async fn start(&self, request: Dispatched<'_>) -> AdapterResult<Received<Self::Body>> {
        // Only tag the suspended owner. No adapter callback can open the head or body here.
        macro_rules! tag {
            ($side:ident, $response:expr) => {{
                let response = $response;
                Received {
                    binding: response.binding,
                    status: response.status,
                    retry: response.retry,
                    head: response.head.map(|head| Head {
                        fields: head.fields,
                        body: EitherBody(Branch::$side(head.body)),
                        limits: head.limits,
                    }),
                }
            }};
        }
        Ok(match &self.0 {
            Branch::Left(t) => tag!(Left, t.start(request).await?),
            Branch::Right(t) => tag!(Right, t.start(request).await?),
        })
    }

    async fn read(&self, body: Self::Body, limits: BodyLimits) -> AdapterResult<BodyBytes> {
        match (&self.0, body.0) {
            (Branch::Left(t), Branch::Left(body)) => t.read(body, limits).await,
            (Branch::Right(t), Branch::Right(body)) => t.read(body, limits).await,
            _ => Err(AdapterError::InvalidResponse),
        }
    }
}
