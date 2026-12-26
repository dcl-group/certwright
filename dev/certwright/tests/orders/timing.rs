//! Move wall time after the HTTP adapter completes, before the wrapper observes the head.

use std::sync::{Arc, Mutex};

use certwright::{
    AdapterResult, BodyBytes, BodyLimits, Dispatched, FramingPolicy, HttpsBody, HttpsTransport,
    Received, RoutingPolicy, TlsPolicy, Transport,
};

use super::{Log, PeerResolver};

pub(crate) struct Connection(
    pub(super) HttpsTransport<PeerResolver>,
    pub(super) Arc<Mutex<Log>>,
);

impl Transport for Connection {
    type Body = HttpsBody;

    fn framing_policy(&self) -> FramingPolicy {
        self.0.framing_policy()
    }

    fn tls_policy(&self) -> TlsPolicy {
        self.0.tls_policy()
    }

    fn supports(&self, routing: &RoutingPolicy) -> bool {
        self.0.supports(routing)
    }

    fn preflight(&self) -> AdapterResult<()> {
        self.0.preflight()
    }

    async fn start(&self, request: Dispatched<'_>) -> AdapterResult<Received<Self::Body>> {
        let result = self.0.start(request).await?;
        let action = self.1.lock().unwrap().before_receipt.take();
        if let Some(adjust) = action {
            adjust();
        }
        Ok(result)
    }

    fn read(
        &self,
        body: Self::Body,
        limits: BodyLimits,
    ) -> impl Future<Output = AdapterResult<BodyBytes>> + Send {
        self.0.read(body, limits)
    }
}
