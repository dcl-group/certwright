//! End-to-end issuance policy decisions after the independent protocol projection.

use std::time::Duration;

use crate::{
    DirectoryUrl, Limits, ProviderId, Purpose, RoutingPolicy, Scope, Target,
    protocol::{inspect, problem},
    transport::ResponseFields,
};

fn limits() -> Limits {
    Limits::new(Duration::from_secs(2), Duration::from_secs(10)).unwrap()
}

fn routing(limits: &Limits) -> RoutingPolicy {
    let directory = DirectoryUrl::new("https://ca.example/directory", limits).unwrap();
    RoutingPolicy::new(Scope::new(ProviderId::new([1; 16]).unwrap(), 1, directory))
}

#[test]
fn finalize_refusals_require_the_operation_status_and_exact_problem() {
    // RFC 8555 §7.4 and design §3.2. Only badNonce is retryable.
    use crate::Rejection;

    for (name, status, expected) in [
        ("badCSR", 400, Rejection::BadCsr),
        ("orderNotReady", 403, Rejection::OrderNotReady),
    ] {
        let classify = |purpose, code, body: &str| {
            let item = problem(body.as_bytes(), &limits()).unwrap();
            Rejection::for_problem(purpose, code, &item)
        };
        let kind = format!("urn:ietf:params:acme:error:{name}");
        let wire = format!(r#"{{"type":"{kind}"}}"#);
        assert_eq!(classify(Purpose::Finalize, status, &wire), Some(expected));
        assert_eq!(classify(Purpose::NewOrder, status, &wire), None);
        assert_eq!(classify(Purpose::Finalize, 500, &wire), None);
        for body in [
            format!(r#"{{"type":"{kind}","status":500}}"#),
            format!(r#"{{"type":"{kind}x"}}"#),
            format!(r#"{{"type":"urn:example:parent","subproblems":[{wire}]}}"#),
        ] {
            assert_eq!(classify(Purpose::Finalize, status, &body), None);
        }
    }
}

#[test]
fn only_the_exact_pebble_header_can_opt_in_to_the_local_profile() {
    // Pebble v2.10.3 wfe/wfe.go:2590. RFC 8555 §9.1 defines no optional parameters.
    let caps = limits();
    let target = Target::parse("https://ca.example/certificates/7", &caps).unwrap();
    let check = |fields: &[(&str, &[u8])]| {
        let (projected, _) = ResponseFields::project(fields.iter().copied(), &caps).unwrap();
        let reply = inspect(
            &projected,
            &target,
            &routing(&caps),
            &caps,
            Purpose::Download,
        );
        assert!(!crate::Formats::PemChain.permits(&reply));
        crate::Formats::LocalPebble.permits(&reply)
    };
    let correct = (
        "Content-Type",
        b"application/pem-certificate-chain; charset=utf-8".as_slice(),
    );
    assert!(check(&[correct]));
    assert!(!check(&[correct, correct]));
    assert!(!check(&[correct, ("Content-Encoding", b"gzip")]));
    for other in [
        "charset=UTF-8",
        "charset=utf-16",
        "charset=utf-8;",
        "charset=utf-8; charset=utf-8",
    ] {
        let raw = format!("application/pem-certificate-chain; {other}");
        assert!(!check(&[("Content-Type", raw.as_bytes())]));
    }
}
