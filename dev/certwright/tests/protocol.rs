//! Exercise the published boundary through unsigned discovery with a synchronous in-memory peer.
#![cfg(test)]

use std::{
    error::Error,
    future::{pending, ready},
    pin::pin,
    sync::atomic::{AtomicUsize, Ordering::SeqCst},
    task::{Context, Poll, Waker},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use certwright::{
    AdapterResult, BodyBytes, BodyLimits, Client, Clock, CorrelationToken, DirectorySnapshot,
    DirectoryUrl, Dispatched, Evidence, FailureKind, FramingPolicy, IndexStatus, JournalId, Limits,
    LinkStatus, Method, NeverCancel, OperationContext, OperationId, Outcome, ProductVersion,
    ProviderId, Purpose, Receipt, Received, Relation, RetryStatus, RoutingPolicy, Scope, Transport,
    TransportIdentity, VolatileObserver,
};
use serde_json::Value;

const DIRECTORY: &str = "https://ca.example/directory";
const BODY: &[u8] = br#"{
    "newNonce":"https://ca.example/n","newAccount":"https://ca.example/a",
    "newOrder":"https://ca.example/o"
}"#;
const JSON: (&str, &[u8]) = ("Content-Type", b"application/json");
const PROBLEM: (&str, &[u8]) = ("Content-Type", b"application/problem+json");
const SECOND: Duration = Duration::from_secs(1);
const MARKER: &str = "private-MARKER";

struct Fixed<'a> {
    instant: SystemTime,
    samples: &'a AtomicUsize,
}

impl Clock for Fixed<'_> {
    fn utc(&self) -> SystemTime {
        assert_eq!(self.samples.fetch_add(1, SeqCst), 0);
        self.instant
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

struct Reply<'a> {
    status: u16,
    fields: &'a [(&'a str, &'a [u8])],
    body: &'a [u8],
}

struct Peer<'a> {
    routing: RoutingPolicy,
    reply: Reply<'a>,
    starts: &'a AtomicUsize,
    reads: &'a AtomicUsize,
}

impl<'a> Transport for Peer<'a> {
    type Body = &'a [u8];

    fn framing_policy(&self) -> FramingPolicy {
        FramingPolicy::RawHttp1
    }

    fn supports(&self, policy: &RoutingPolicy) -> bool {
        policy == &self.routing
    }

    fn start(
        &self,
        request: Dispatched<'_>,
    ) -> impl Future<Output = AdapterResult<Received<Self::Body>>> + Send {
        request.check().unwrap();
        assert_eq!(self.starts.fetch_add(1, SeqCst), 0);
        assert_eq!(request.method(), Method::Get);
        assert_eq!(request.purpose(), Purpose::Directory);
        assert_eq!(request.payload(), b"");
        let target = self.routing.scope().directory().target();
        assert_eq!(request.target(), target);
        ready(request.respond(
            target,
            self.reply.status,
            self.reply.fields.iter().copied(),
            self.reply.body,
        ))
    }

    fn read(
        &self,
        body: Self::Body,
        grant: BodyLimits,
    ) -> impl Future<Output = AdapterResult<BodyBytes>> + Send {
        assert_eq!(self.reads.fetch_add(1, SeqCst), 0);
        ready(grant.finish(body.to_vec()))
    }
}

fn limits() -> Limits {
    Limits::new(SECOND, SECOND).unwrap()
}

fn fetch(
    base: &str,
    observed: SystemTime,
    reply: Reply<'_>,
    caps: Limits,
    expected_reads: usize,
) -> Outcome<DirectorySnapshot> {
    let directory = DirectoryUrl::new(base, &caps).unwrap();
    let scope = Scope::new(ProviderId::new([1; 16]).unwrap(), 1, directory);
    let routing = RoutingPolicy::new(scope.clone());
    let starts = AtomicUsize::new(0);
    let reads = AtomicUsize::new(0);
    let peer = Peer {
        routing: routing.clone(),
        reply,
        starts: &starts,
        reads: &reads,
    };
    let journal = VolatileObserver::new(JournalId::new([2; 16]).unwrap(), scope);
    let identity = TransportIdentity::new(ProductVersion::new("offline/1").unwrap(), None);
    let samples = AtomicUsize::new(0);
    let clock = Fixed {
        instant: observed,
        samples: &samples,
    };
    let client = Client::new(peer, journal, clock, caps, routing, identity);
    let op = OperationContext {
        scope: client.scope(),
        operation: OperationId::new([3; 16]).unwrap(),
        correlation: &CorrelationToken::new(MARKER).unwrap(),
        deadline: client.deadline_after(SECOND).unwrap(),
        cancellation: &NeverCancel,
        attempt_limit: 1,
        commit_timeout: SECOND,
    };
    let mut work = pin!(client.directory(&op, client.scope().directory()));
    let mut cx = Context::from_waker(Waker::noop());
    let Poll::Ready(outcome) = work.as_mut().poll(&mut cx) else {
        panic!("the in-memory operation did not complete");
    };
    assert_eq!(starts.load(SeqCst), 1);
    assert_eq!(reads.load(SeqCst), expected_reads);
    assert_eq!(samples.load(SeqCst), 1);
    assert!(!format!("{outcome:#?}").contains(MARKER));
    outcome
}

fn receipt(evidence: &Evidence) -> &Receipt {
    assert_eq!(evidence.attempts.len(), 1);
    let attempt = evidence.decisive_attempt().unwrap();
    assert!(attempt.headers_recorded && attempt.settled);
    attempt.metadata.as_ref().unwrap()
}

fn vectors() -> Value {
    // Repository-only synthetic reference data. Packaging excludes integration tests.
    serde_json::from_slice(include_bytes!("../../../docs/vectors/http.json")).unwrap()
}

fn values(case: &Value) -> impl Iterator<Item = &[u8]> {
    case["fields"]
        .as_array()
        .unwrap()
        .iter()
        .map(|value| value.as_str().unwrap().as_bytes())
}

fn observed_at(text: &str) -> SystemTime {
    // Independent UTC inputs for RFC 9110 §§5.6.7 and 10.2.3.
    let seconds = match text {
        "2026-12-18T00:00:00Z" => 1_797_552_000,
        "2024-02-29T12:30:00Z" => 1_709_209_800,
        "9950-01-01T00:00:00Z" => 251_824_464_000,
        _ => panic!("missing independent clock input"),
    };
    UNIX_EPOCH
        .checked_add(Duration::from_secs(seconds))
        .unwrap()
}

#[test]
fn retry_vectors_agree_for_accepted_and_locally_refused_heads() {
    // RFC 9110 §§5.6.7 and 10.2.3, RFC 9112 §6.3 and design §4.4.
    let data = vectors();
    let cases = data["retry"].as_array().unwrap();
    assert_eq!(cases.len(), 23);
    // RFC 9110 §5.6.7 and design §4.4. The inclusive fiftieth anniversary
    // is valid but falls outside the supported UTC range on either path.
    let boundary = serde_json::json!({
        "observed": "9950-01-01T00:00:00Z",
        "fields": ["Saturday, 01-Jan-00 00:00:00 GMT"],
        "result": "overflow"
    });
    for case in cases.iter().chain([&boundary]) {
        let observed = observed_at(
            case.get("observed")
                .unwrap_or(&data["observed"])
                .as_str()
                .unwrap(),
        );
        let mut fields = vec![JSON];
        fields.extend(values(case).map(|value| ("Retry-After", value)));
        if let Some(date) = case.get("date") {
            fields.push(("Date", date.as_str().unwrap().as_bytes()));
        }
        let accepted = fetch(
            DIRECTORY,
            observed,
            Reply {
                status: 200,
                fields: &fields,
                body: BODY,
            },
            limits(),
            1,
        )
        .unwrap();
        let head = receipt(&accepted.evidence);
        assert!(matches!(head, Receipt::Headers(_)));
        let advice = head.advice();
        assert_eq!(head.observed_at(), observed);
        assert_eq!(advice.observed_at(), observed);
        let wait = case["result"].as_u64().map(Duration::from_secs);
        let status = match (wait, case["result"].as_str()) {
            (Some(_), None) => RetryStatus::Valid,
            (None, Some("missing")) => RetryStatus::Missing,
            (None, Some("ambiguous")) => RetryStatus::Ambiguous,
            (None, Some("invalid")) => RetryStatus::Invalid,
            (None, Some("overflow")) => RetryStatus::Overflow,
            _ => panic!("unknown retry expectation"),
        };
        assert_eq!(advice.status(), status);
        assert_eq!(advice.delay(), wait);
        assert_eq!(
            advice.earliest(),
            wait.and_then(|delay| observed.checked_add(delay))
        );

        // Equal lengths violate the local policy but leave the independent advice usable.
        fields.extend([("Content-Length", b"0".as_slice()); 2]);
        let failed = fetch(
            DIRECTORY,
            observed,
            Reply {
                status: 429,
                fields: &fields,
                body: b"",
            },
            limits(),
            0,
        )
        .unwrap_err();
        let refused = receipt(&failed.evidence);
        assert!(matches!(refused, Receipt::FramingRefused(_)));
        assert_eq!(refused.status(), 429);
        assert_eq!(refused.advice(), advice);
    }
}

#[test]
fn link_vectors_preserve_context_spelling_and_combined_relations_as_diagnostics() {
    // RFC 8288 §3, RFC 8555 §7.4.2, MTC draft 09 §9.1. Only test inert alternate facts.
    let data = vectors();
    let cases = data["links"].as_array().unwrap();
    assert_eq!(cases.len(), 11);
    for case in cases {
        let mut fields = vec![JSON];
        fields.extend(values(case).map(|value| ("Link", value)));
        let observed = fetch(
            data["base"].as_str().unwrap(),
            UNIX_EPOCH,
            Reply {
                status: 200,
                fields: &fields,
                body: BODY,
            },
            limits(),
            1,
        )
        .unwrap();
        let Receipt::Headers(head) = receipt(&observed.evidence) else {
            panic!("expected headers")
        };
        let info = head.info();
        assert_eq!(info.index(), IndexStatus::NotApplicable);
        if case["result"] == "reject" {
            assert_eq!(info.link_status(), LinkStatus::Invalid);
            assert_eq!(info.links().len(), 0);
        } else {
            assert_eq!(info.link_status(), LinkStatus::Valid);
            let mut paths = Vec::new();
            for link in info.links() {
                let mut row = vec![link.target().to_owned()];
                for relation in link.relations() {
                    match relation {
                        Relation::Alternate => row.push("alternate".to_owned()),
                        Relation::OptionalAlternate => {
                            row.push("acme-optional-alternate".to_owned());
                        }
                        _ => {}
                    }
                }
                if row.len() > 1 {
                    paths.push(row);
                }
            }
            assert_eq!(serde_json::to_value(paths).unwrap(), case["result"]);
        }
    }
}

#[test]
fn escaped_duplicate_names_and_caller_limits_block_publication() {
    // RFC 8259 §§4 and 8.3, RFC 8555 §7.1.1 and ACME Profiles draft 03 §3.
    let prefix = r#"{"newNonce":"https://ca.example/n","newAccount":"https://ca.example/a","newOrder":"https://ca.example/o","#;
    for member in [
        r#""new\u004frder":"https://ca.example/private-MARKER""#,
        r#""meta":{"profiles":{"private-MARKER":"a","\u0070rivate-MARKER":"b"}}"#,
        r#""ignored":[{"x":true,"\u0078":null}]"#,
        r#""meta":{"profiles":{"\u00E9a":"legacy"}}"#,
        r#""ignored":[[[]]]"#,
    ] {
        let document = format!("{prefix}{member}}}");
        let caps = limits()
            .with_profile_name_bytes(2)
            .unwrap()
            .with_json_depth(3)
            .unwrap();
        let reply = Reply {
            status: 200,
            fields: &[JSON],
            body: document.as_bytes(),
        };
        let failure = fetch(DIRECTORY, UNIX_EPOCH, reply, caps, 1).unwrap_err();
        assert_eq!(failure.kind, FailureKind::InvalidResponse);
        assert!(failure.source().is_none());
        assert_eq!(receipt(&failure.evidence).status(), 200);
        assert!(failure.problem.is_none());
    }
    let body =
        format!(r#"{prefix}"meta":{{"profiles":{{"\u00E9":"data:text/plain,private-MARKER"}}}}}}"#);
    let caps = limits()
        .with_profile_name_bytes(2)
        .unwrap()
        .with_json_depth(3)
        .unwrap()
        .with_links(1)
        .unwrap();
    let reply = Reply {
        status: 200,
        fields: &[JSON, ("Link", b"<a>; rel=next, <a>; rel=next")],
        body: body.as_bytes(),
    };
    let success = fetch(DIRECTORY, UNIX_EPOCH, reply, caps, 1).unwrap();
    let data = success.value.data();
    assert_eq!(data.profiles()[0].name(), "é");
    assert!(!data.profiles()[0].is_legacy());
    assert!(!format!("{data:#?} {:?}", data.profiles()).contains(MARKER));
    let Receipt::Headers(head) = receipt(&success.evidence) else {
        panic!("expected headers")
    };
    assert_eq!(head.info().link_status(), LinkStatus::TooMany);
    assert_eq!(head.info().links().len(), 0);
}

#[test]
fn only_complete_unambiguous_rate_problems_can_establish_a_body_hold() {
    // RFC 8555 §§6.6–6.7.1 and the local consistency rule in design §3.2.
    let rate = br#"{"type":"urn:ietf:params:acme:error:rateLimited","status":403}"#;
    let duplicate = br#"{"type":"urn:x","t\u0079pe":"urn:ietf:params:acme:error:rateLimited"}"#;
    let nested =
        br#"{"type":"urn:x","subproblems":[{"type":"urn:ietf:params:acme:error:rateLimited"}]}"#;
    let mismatch = br#"{"type":"urn:ietf:params:acme:error:rateLimited","status":400}"#;
    let truncated = br#"{"type":"urn:ietf:params:acme:error:rateLimited""#;
    let gzip = ("Content-Encoding", b"gzip".as_slice());
    for (fields, body, reads, hold) in [
        (vec![PROBLEM], rate.as_slice(), 1, true),
        (vec![PROBLEM], duplicate.as_slice(), 1, false),
        (vec![PROBLEM], nested.as_slice(), 1, false),
        (vec![PROBLEM], mismatch.as_slice(), 1, false),
        (vec![PROBLEM], truncated.as_slice(), 1, false),
        (vec![JSON], rate.as_slice(), 0, false),
        (vec![PROBLEM, PROBLEM], rate.as_slice(), 0, false),
        (vec![PROBLEM, gzip], rate.as_slice(), 0, false),
    ] {
        let reply = Reply {
            status: 403,
            fields: &fields,
            body,
        };
        let failure = fetch(DIRECTORY, UNIX_EPOCH, reply, limits(), reads).unwrap_err();
        let decisive = failure.evidence.decisive_attempt().unwrap();
        assert_eq!(decisive.body_limit_recorded, hold);
        if hold {
            assert!(failure.problem.unwrap().is_rate_limited(403));
        }
    }
}

#[test]
fn hostile_problem_details_and_response_references_are_never_formatted() {
    // RFC 8555 §§6.6–6.7.1 and design §12.3.
    let body = br#"{
        "type":"urn:private-MARKER","instance":"https://ca.example/private-MARKER",
        "detail":"private-MARKER","subproblems":[{
          "type":"urn:private-MARKER","identifier":{"type":"dns","value":"private-MARKER"}
        }]
    }"#;
    let fields = [
        PROBLEM,
        ("Retry-After", b"private-MARKER"),
        ("Location", b"/private-MARKER"),
        (
            "Link",
            b"<private-MARKER>; rel=alternate, <private-MARKER>; rel=help",
        ),
    ];
    let reply = Reply {
        status: 400,
        fields: &fields,
        body,
    };
    let failure = fetch(DIRECTORY, UNIX_EPOCH, reply, limits(), 1).unwrap_err();
    assert!(failure.source().is_none());
    let Receipt::Headers(head) = receipt(&failure.evidence) else {
        panic!("expected headers")
    };
    let problem = failure.problem.as_ref().unwrap();
    let sub = &problem.subproblems()[0];
    assert_eq!(sub.identifier().unwrap().value(), MARKER);
    assert_eq!(head.advice().status(), RetryStatus::Invalid);
    assert_eq!(
        head.info().location(),
        Some("https://ca.example/private-MARKER")
    );
    let output = format!(
        "{failure} {failure:#?} {:?} {problem:#?} {sub:?} {:?} {:?} {:?} {:?} {:?}",
        failure.evidence,
        sub.identifier(),
        head.info(),
        head.info().links(),
        head.info().help(),
        head.advice()
    );
    assert!(!output.contains(MARKER));
}

#[test]
fn discovery_status_gates_each_representation_before_any_body_poll() {
    // RFC 8555 §§6.6–6.7 and 7.1.1, RFC 9110 §15. Every admitted final status is covered.
    let rate = br#"{"type":"urn:ietf:params:acme:error:rateLimited"}"#;
    for status in 200..=599 {
        let reply = Reply {
            status,
            fields: &[JSON],
            body: BODY,
        };
        let outcome = fetch(
            DIRECTORY,
            UNIX_EPOCH,
            reply,
            limits(),
            usize::from(status == 200),
        );
        assert_eq!(outcome.is_ok(), status == 200);
        let reply = Reply {
            status,
            fields: &[PROBLEM],
            body: rate,
        };
        let error = status >= 400;
        let failure =
            fetch(DIRECTORY, UNIX_EPOCH, reply, limits(), usize::from(error)).unwrap_err();
        let decisive = failure.evidence.decisive_attempt().unwrap();
        assert_eq!(decisive.status, Some(status));
        assert_eq!(decisive.body_limit_recorded, error);
        assert_eq!(failure.problem.is_some(), error);
    }
}
