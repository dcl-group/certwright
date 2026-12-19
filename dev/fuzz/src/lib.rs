//! Offline fuzz properties using the public client and its production HTTP field parsers.
//!
//! The single-threaded harness measures Rust allocations after input construction. It also
//! measures the interval from body delivery through validation separately. The process and
//! per-input limits belong to the runner.

use std::{
    alloc::System,
    future::{pending, ready},
    pin::pin,
    sync::atomic::{AtomicUsize, Ordering::Relaxed},
    task::{Context, Poll, Waker},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use certwright::{
    AdapterError, AdapterResult, BodyBytes, BodyLimits, Certainty, Client, Clock, CorrelationToken,
    DirectorySnapshot, DirectoryUrl, Dispatched, FailureKind, FramingPolicy, JournalId, Limits,
    Method, NeverCancel, OperationContext, OperationId, Outcome, ProductVersion, ProviderId,
    Purpose, Receipt, Received, RoutingPolicy, Scope, Target, Transport, TransportIdentity,
    VolatileObserver,
};
use stats_alloc::{INSTRUMENTED_SYSTEM, StatsAlloc};

// Keep the client's module hierarchy and visibility intact. Only the parsers are compiled here.
// The public client dependency still owns every exchange. There is no request constructor here.
#[path = "../../certwright/src"]
mod parser {
    #[allow(
        dead_code,
        unused_imports,
        reason = "The protocol module also contains JSON parsers and accessors used only by the client"
    )]
    pub(super) mod protocol;
    pub(super) mod transport {
        mod fields;
        pub(crate) use fields::{ResponseFields, RetryEvidence, RetryField};

        use crate::{Method, framing::Frame};
        use fields::{Framing, Refusal};

        pub(crate) fn classify(fields: &ResponseFields, method: Method, status: u16) -> Frame {
            match fields.framing(method, status) {
                Ok(Framing::Bodyless) => Frame::Bodyless,
                Ok(Framing::Stream) => Frame::Stream,
                Ok(Framing::Fixed(n)) => Frame::Fixed(n),
                Ok(Framing::Oversize) => Frame::Oversize,
                Err(Refusal::Local) => Frame::Local,
                Err(Refusal::DiscardFields) => Frame::Discard,
            }
        }
    }
}

use parser::{protocol, transport};
// The client's own parser unit tests use its crate-root names.
#[cfg(test)]
use protocol::{
    ContentCoding, DateStatus, DirectoryData, IndexStatus, LinkStatus, LocationStatus, MediaType,
    Relation, ResponseInfo, RetryAdvice, RetrySource, RetryStatus,
};

mod framing;
mod links;
pub use framing::framing;
pub use links::link;

#[global_allocator]
static HEAP: &StatsAlloc<System> = &INSTRUMENTED_SYSTEM;

// Independent test ceilings on cumulative allocations. Design §4.3 separately limits the wire,
// each decoded field, nested object, body and URL. No allocation threshold widens those limits.
const TOTAL: usize = 16 * 1024 * 1024;
const PARSE: usize = 8 * 1024 * 1024;
const DIRECTORY: &[u8] = br#"{"newNonce":"https://ca.example/n","newAccount":"https://ca.example/a","newOrder":"https://ca.example/o"}"#;
const BASE: &str = "https://ca.example/certificates/7";
const SECOND: Duration = Duration::from_secs(1);

fn allocated() -> usize {
    HEAP.stats().bytes_allocated
}

fn measured<T>(parse: impl FnOnce() -> T) -> T {
    let start = allocated();
    let result = parse();
    assert!(allocated().checked_sub(start).unwrap() <= PARSE);
    result
}

fn limits() -> Limits {
    Limits::new(SECOND, SECOND).unwrap()
}

struct Frozen;

impl Clock for Frozen {
    fn utc(&self) -> SystemTime {
        // UTC reference instant in docs/vectors/http.json.
        UNIX_EPOCH
            .checked_add(Duration::from_hours(499_320))
            .unwrap()
    }

    fn now(&self) -> Duration {
        Duration::ZERO
    }

    async fn sleep_until(&self, at: Duration) {
        if at != Duration::ZERO {
            pending::<()>().await;
        }
    }
}

#[derive(Default)]
struct Counts {
    calls: AtomicUsize,
    reads: AtomicUsize,
    delivered: AtomicUsize,
}

type Field<'a> = (&'a str, &'a [u8]);

struct Input<'a> {
    status: u16,
    fields: &'a [Field<'a>],
    data: &'a [u8],
    counts: &'a Counts,
    policy: &'a RoutingPolicy,
}

impl<'a> Transport for Input<'a> {
    type Body = &'a [u8];

    fn supports(&self, policy: &RoutingPolicy) -> bool {
        self.policy == policy
    }

    fn framing_policy(&self) -> FramingPolicy {
        FramingPolicy::RawHttp1
    }

    fn start(
        &self,
        request: Dispatched<'_>,
    ) -> impl Future<Output = AdapterResult<Received<Self::Body>>> + Send {
        assert_eq!(self.counts.calls.fetch_add(1, Relaxed), 0);
        assert_eq!(request.purpose(), Purpose::Directory);
        assert_eq!(request.method(), Method::Get);
        ready(request.respond(
            self.policy.scope().directory().target(),
            self.status,
            self.fields.iter().copied(),
            self.data,
        ))
    }

    fn read(
        &self,
        body: Self::Body,
        grant: BodyLimits,
    ) -> impl Future<Output = AdapterResult<BodyBytes>> + Send {
        assert_eq!(self.counts.reads.fetch_add(1, Relaxed), 0);
        assert!(grant.max_bytes() <= 65_536);
        assert!(
            grant
                .declared_length()
                .is_none_or(|n| n <= grant.max_bytes())
        );
        if body.len() > grant.max_bytes() {
            return ready(Err(AdapterError::InvalidResponse));
        }
        let bytes = grant.finish(body.to_vec());
        self.counts.delivered.store(allocated(), Relaxed);
        ready(bytes)
    }
}

struct Sample {
    outcome: Outcome<DirectorySnapshot>,
    reads: usize,
    #[cfg(test)]
    parse_bytes: usize,
    #[cfg(test)]
    total_bytes: usize,
}

impl Sample {
    fn receipt(&self) -> Option<&Receipt> {
        let evidence = match &self.outcome {
            Ok(value) => &value.evidence,
            Err(failure) => &*failure.evidence,
        };
        evidence.decisive_attempt().unwrap().metadata.as_ref()
    }
}

fn sample(status: u16, fields: &[Field<'_>], data: &[u8]) -> Sample {
    let limits = limits();
    let directory = DirectoryUrl::new(BASE, &limits).unwrap();
    let scope = Scope::new(ProviderId::new([1; 16]).unwrap(), 1, directory.clone());
    let policy = RoutingPolicy::new(scope.clone());
    let counts = Counts::default();
    let peer = Input {
        status,
        fields,
        data,
        counts: &counts,
        policy: &policy,
    };
    let client = Client::new(
        peer,
        VolatileObserver::new(JournalId::new([2; 16]).unwrap(), scope),
        Frozen,
        limits,
        policy.clone(),
        TransportIdentity::new(ProductVersion::new("fuzz/1").unwrap(), None),
    );
    let op = OperationContext {
        scope: client.scope(),
        operation: OperationId::new([3; 16]).unwrap(),
        correlation: &CorrelationToken::new("offline").unwrap(),
        deadline: client.deadline_after(SECOND).unwrap(),
        cancellation: &NeverCancel,
        attempt_limit: 1,
        commit_timeout: SECOND,
    };
    let start = allocated();
    let mut fetch = pin!(client.directory(&op, &directory));
    let Poll::Ready(outcome) = fetch.as_mut().poll(&mut Context::from_waker(Waker::noop())) else {
        panic!("synchronous exchange blocked")
    };
    let end = allocated();
    let total_bytes = end.checked_sub(start).unwrap();
    let delivered = counts.delivered.load(Relaxed);
    let parse_bytes = if delivered == 0 {
        0
    } else {
        end.checked_sub(delivered).unwrap()
    };
    assert!(total_bytes <= TOTAL && parse_bytes <= PARSE);
    let evidence = match &outcome {
        Ok(value) => &value.evidence,
        Err(failure) => &*failure.evidence,
    };
    assert_eq!(counts.calls.load(Relaxed), 1);
    assert_eq!(evidence.attempts.len(), 1);
    let attempt = evidence.decisive_attempt().unwrap();
    assert_eq!(attempt.effect, Certainty::NotApplicable);
    assert!(attempt.dispatched() && attempt.handed_off() && attempt.settled);
    assert_eq!(attempt.headers_recorded, attempt.metadata.is_some());
    assert_eq!(
        attempt.status,
        attempt.metadata.as_ref().map(Receipt::status)
    );
    let reads = counts.reads.load(Relaxed);
    if reads != 0 {
        assert!(attempt.headers_recorded && matches!(attempt.metadata, Some(Receipt::Headers(_))));
    }
    if let Some(len) = attempt.body_bytes {
        assert_eq!(len, data.len());
        assert!(len <= 65_536);
    }
    Sample {
        outcome,
        reads,
        #[cfg(test)]
        parse_bytes,
        #[cfg(test)]
        total_bytes,
    }
}

/// Check exact URL spellings, independent length bounds and reference resolution.
///
/// # Panics
///
/// Reports a fuzz failure if target spelling or size changes unexpectedly.
pub fn url(input: &[u8]) {
    let Ok(s) = str::from_utf8(input) else { return };
    let limits = limits();
    let base = Target::parse("https://Ca.Example:0443/d/e//f?x=%2F&x=%2f", &limits).unwrap();
    let start = allocated();
    if let Ok(directory) = DirectoryUrl::new(s, &limits) {
        assert!(s.len() <= 512);
        assert_eq!(directory.as_str(), s);
    }
    if let Ok(target) = Target::parse(s, &limits) {
        assert_eq!(target.as_str(), s);
        assert_eq!(base.resolve(s, &limits).unwrap(), target);
    }
    if let Ok(t) = base.resolve(s, &limits) {
        assert_eq!(Target::parse(t.as_str(), &limits).unwrap(), t);
        assert!(t.as_str().len() <= 8192);
        assert!(t.origin_form().starts_with('/'));
        assert!(t.as_str().is_ascii());
        assert!(!t.as_str().contains(['#', '\\', '\0']));
        assert!(!t.authority().is_empty() && !t.authority().contains('@'));
        assert_ne!(t.port(), 0);
        if let Some((_, query)) = s.split_once('?') {
            assert_eq!(t.origin_form().split_once('?').unwrap().1, query);
        }
    }
    assert!(allocated().checked_sub(start).unwrap() <= PARSE);
}

/// Feed the same bytes to the directory and problem paths, including malformed UTF-8.
///
/// # Panics
///
/// Reports a fuzz failure if malformed data passes validation or an output exceeds a field limit.
pub fn json(input: &[u8]) {
    let success = sample(200, &[("Content-Type", b"application/json")], input);
    let error = sample(403, &[("Content-Type", b"application/problem+json")], input);
    let failure = error.outcome.unwrap_err();
    if input.len() > 65_536 || str::from_utf8(input).is_err() {
        assert!(success.outcome.is_err() && failure.problem.is_none());
    }
    if let Ok(value) = success.outcome {
        let data = value.value.data();
        assert!(data.profiles().len() <= 128 && data.caa_identities().len() <= 128);
        for profile in data.profiles() {
            assert!((1..=256).contains(&profile.name().len()));
            assert!(!profile.name().chars().any(char::is_control));
            assert!(profile.descriptor().len() <= 4096);
        }
        for endpoint in [data.new_nonce(), data.new_order(), data.new_account()] {
            assert!(endpoint.as_str().len() <= 8192);
            assert!(endpoint.same_origin(value.value.scope().directory().target()));
        }
    }
    if let Some(problem) = failure.problem {
        assert!(problem.problem_type().len() <= 2048 && problem.subproblems().len() <= 64);
        assert!(problem.detail().is_none_or(|d| d.len() <= 4096));
        assert!(problem.title().is_none_or(|t| t.len() <= 1024));
    }
}

// NUL delimits synthetic field occurrences. The adapter receives already decoded fields.
fn parts(input: &[u8]) -> impl Iterator<Item = &[u8]> {
    input.split(|b| *b == 0).take(257)
}

fn with_fields(mut fields: Vec<Field<'_>>) -> Sample {
    fields.push(("Content-Type", b"application/json"));
    sample(200, &fields, DIRECTORY)
}

/// Interpret a Date followed by zero or more Retry-After fields.
///
/// # Panics
///
/// Reports a fuzz failure if field multiplicity or receipt time disagrees with the resolved delay.
pub fn retry(input: &[u8]) {
    use certwright::RetryStatus;

    let mut tokens = parts(input);
    let date = tokens.next().unwrap();
    let mut fields = vec![("Date", date)];
    fields.extend(tokens.map(|v| ("Retry-After", v)));
    let count = fields.len().saturating_sub(1);
    let response = with_fields(fields);
    if let Ok(observed) = response.outcome {
        let attempt = observed.evidence.decisive_attempt().unwrap();
        let advice = attempt.metadata.as_ref().unwrap().advice();
        match count {
            0 => assert_eq!(advice.status(), RetryStatus::Missing),
            1 => {
                if let Some(earliest) = advice.earliest() {
                    assert_eq!(advice.status(), RetryStatus::Valid);
                    assert_eq!(
                        earliest.duration_since(advice.observed_at()).ok(),
                        advice.delay()
                    );
                }
            }
            _ => assert_eq!(advice.status(), RetryStatus::Ambiguous),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn instrumented_decoder_and_small_valid_examples() {
        let response = sample(200, &[("Content-Type", b"application/json")], DIRECTORY);
        assert!(response.outcome.is_ok());
        assert!(response.parse_bytes > 0 && response.total_bytes > response.parse_bytes);
        println!(
            "Directory post-delivery bytes {}, total Rust allocation bytes {}",
            response.parse_bytes, response.total_bytes
        );
        url(b"../a?x=%2f&x=%2F");
        json(DIRECTORY);
        link(br#"<../c>; rel="up alternate""#);
        retry(b"\0\x30");
        framing(b"Tchunked\0L10");
    }
}
