//! Run the packaged worker against an independently provisioned loopback peer.
//! Every invocation constructs a fresh client and accepts just one explicitly supplied root.

use std::{
    future::ready,
    net::Ipv4Addr,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use certwright::{
    AdapterResult, AwsLcCrypto, Clock, Crypto, DirectoryUrl, HttpsTransport, Limits, ProviderId,
    Purpose, ResolvedAddresses, Resolver, RoutingPolicy, Scope, TokioClock,
};
use tokio::runtime::Builder;

use super::{EXPIRY, service, session};

struct Local;

impl Resolver for Local {
    fn resolve(
        &self,
        name: &str,
        limits: &Limits,
    ) -> impl Future<Output = AdapterResult<ResolvedAddresses>> + Send {
        assert_eq!(name, "localhost");
        ready(ResolvedAddresses::complete(
            [Ipv4Addr::LOCALHOST.into()],
            limits,
        ))
    }
}

struct Time(TokioClock, SystemTime);

impl Clock for Time {
    fn utc(&self) -> SystemTime {
        self.1
    }
    fn now(&self) -> Duration {
        self.0.now()
    }
    async fn sleep_until(&self, at: Duration) {
        self.0.sleep_until(at).await;
    }
}

pub(super) fn routes(origin: &str) -> RoutingPolicy {
    let directory =
        DirectoryUrl::new(&format!("{origin}/directory"), &session::limits().unwrap()).unwrap();
    let scope = Scope::new(ProviderId::new([1; 16]).unwrap(), 1, directory.clone());
    let mut policy = RoutingPolicy::new(scope);
    for purpose in [
        Purpose::Directory,
        Purpose::NewNonce,
        Purpose::NewAccount,
        Purpose::ReadAccount,
        Purpose::ReadAccountForRevocation,
        Purpose::NewOrder,
        Purpose::ReadOrder,
        Purpose::ReadAuthorization,
        Purpose::Finalize,
        Purpose::Download,
        Purpose::RevokeCert,
    ] {
        policy = policy
            .with_address(purpose, directory.target(), Ipv4Addr::LOCALHOST.into())
            .unwrap();
    }
    policy
}

pub(super) fn run() {
    let start = service::start().unwrap();
    let port: u16 = serde_json::from_value(start.job["port"].clone()).unwrap();
    let origin = format!("https://localhost:{port}");
    let routes = routes(&origin);
    let at = UNIX_EPOCH
        .checked_add(Duration::from_secs(start.job["at"].as_u64().unwrap()))
        .unwrap();
    let root: Vec<u8> = serde_json::from_value(start.job["root"].clone()).unwrap();
    assert!(HttpsTransport::new(routes.clone(), Local, &[]).is_err());
    let transport = HttpsTransport::new(routes.clone(), Local, &[&root]).unwrap();
    let binding = session::Binding::new(routes, &start.key, &origin, EXPIRY).unwrap();
    let policy = AwsLcCrypto.sha256(&root).unwrap();
    let result = Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(session::run(
            start,
            binding,
            policy,
            transport,
            Time(TokioClock::new(), at),
        ));
    // A caller action needs a separate positive outcome. This code never makes an implicit retry.
    service::report(result.unwrap_or(super::REFUSED)).unwrap();
}
