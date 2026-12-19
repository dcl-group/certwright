//! A fixed in-memory script. Any request other than an explicit directory GET fails the test.

use std::{
    collections::VecDeque,
    future::{pending, ready},
    net::Ipv4Addr,
    pin::pin,
    sync::Mutex,
    task::{Context, Poll, Waker},
    time::{Duration, SystemTime},
};

use certwright::{
    AdapterResult, BodyBytes, BodyLimits, Client, Clock, CorrelationToken, DirectorySnapshot,
    DirectoryUrl, Dispatched, FramingPolicy, JournalId, Limits, Method, NeverCancel,
    OperationContext, OperationId, Outcome, ProductVersion, ProviderId, Purpose, Received,
    RoutingPolicy, Scope, Transport, TransportIdentity, VolatileObserver,
};

const SECOND: Duration = Duration::from_secs(1);

pub(super) struct Fixed;

impl Clock for Fixed {
    fn utc(&self) -> SystemTime {
        SystemTime::UNIX_EPOCH.checked_add(SECOND).unwrap()
    }

    fn now(&self) -> Duration {
        Duration::ZERO
    }

    async fn sleep_until(&self, at: Duration) {
        if !at.is_zero() {
            pending::<()>().await;
        }
    }
}

pub(super) struct Reply {
    status: u16,
    fields: Vec<(&'static str, Vec<u8>)>,
    body: Vec<u8>,
}

impl Reply {
    // RFC 8555 §7.1.1. Supply raw metadata to exercise JSON unescaping and duplicate checks.
    pub(super) fn directory(meta: &str) -> Self {
        Self {
            status: 200,
            fields: vec![("Content-Type", b"application/json".to_vec())],
            body: format!(
                r#"{{"newNonce":"https://localhost/n","newAccount":"https://localhost/a",
                    "newOrder":"https://localhost/o","meta":{{{meta}}}}}"#
            )
            .into_bytes(),
        }
    }

    // RFC 8555 §§6.7 and 7.3.3, RFC 8288 §3. Preserve separate Link occurrences.
    pub(super) fn problem(status: u16, links: &[&str], body: &str) -> Self {
        let mut fields = vec![("Content-Type", b"application/problem+json".to_vec())];
        fields.extend(
            links
                .iter()
                .map(|value| ("Link", value.as_bytes().to_vec())),
        );
        Self {
            status,
            fields,
            body: body.as_bytes().to_vec(),
        }
    }

    pub(super) fn with_field(mut self, name: &'static str, value: &str) -> Self {
        self.fields.push((name, value.as_bytes().to_vec()));
        self
    }
}

pub(super) struct Peer {
    routing: RoutingPolicy,
    replies: Mutex<VecDeque<Reply>>,
}

impl Transport for Peer {
    type Body = Vec<u8>;

    fn framing_policy(&self) -> FramingPolicy {
        FramingPolicy::NormalizedHttp1
    }

    fn supports(&self, policy: &RoutingPolicy) -> bool {
        policy == &self.routing
    }

    fn start(
        &self,
        request: Dispatched<'_>,
    ) -> impl Future<Output = AdapterResult<Received<Self::Body>>> + Send {
        request.check().unwrap();
        assert_eq!(request.purpose(), Purpose::Directory);
        assert_eq!(request.method(), Method::Get);
        assert_eq!(request.payload().len(), 0);
        let target = self.routing.scope().directory().target();
        assert_eq!(request.target(), target);
        let reply = self
            .replies
            .lock()
            .unwrap()
            .pop_front()
            .expect("unexpected request");
        let fields = reply
            .fields
            .iter()
            .map(|(name, bytes)| (*name, bytes.as_slice()));
        ready(request.respond(target, reply.status, fields, reply.body))
    }

    fn read(
        &self,
        body: Self::Body,
        grant: BodyLimits,
    ) -> impl Future<Output = AdapterResult<BodyBytes>> + Send {
        ready(grant.finish(body))
    }
}

type TestClient = Client<Peer, VolatileObserver, Fixed>;

pub(super) fn client(replies: impl IntoIterator<Item = Reply>) -> TestClient {
    let limits = Limits::new(SECOND, SECOND).unwrap();
    let url = DirectoryUrl::new("https://localhost/directory", &limits).unwrap();
    let scope = Scope::new(ProviderId::new([1; 16]).unwrap(), 1, url);
    let mut routing = RoutingPolicy::new(scope.clone());
    for purpose in [
        Purpose::Directory,
        Purpose::NewNonce,
        Purpose::NewAccount,
        Purpose::NewOrder,
    ] {
        routing = routing
            .with_address(
                purpose,
                scope.directory().target(),
                Ipv4Addr::LOCALHOST.into(),
            )
            .unwrap();
    }
    let peer = Peer {
        routing: routing.clone(),
        replies: Mutex::new(replies.into_iter().collect()),
    };
    Client::new(
        peer,
        VolatileObserver::new(JournalId::new([2; 16]).unwrap(), scope),
        Fixed,
        limits,
        routing,
        TransportIdentity::new(ProductVersion::new("offline/1").unwrap(), None),
    )
}

pub(super) fn fetch(client: &TestClient, id: u8) -> Outcome<DirectorySnapshot> {
    let op = OperationContext {
        scope: client.scope(),
        operation: OperationId::new([id; 16]).unwrap(),
        correlation: &CorrelationToken::new("private-marker").unwrap(),
        deadline: client.deadline_after(SECOND).unwrap(),
        cancellation: &NeverCancel,
        attempt_limit: 1,
        commit_timeout: SECOND,
    };
    let mut work = pin!(client.directory(&op, client.scope().directory()));
    let mut context = Context::from_waker(Waker::noop());
    let Poll::Ready(outcome) = work.as_mut().poll(&mut context) else {
        panic!("the in-memory operation did not complete");
    };
    assert!(!format!("{outcome:#?}").contains("private-marker"));
    outcome
}
