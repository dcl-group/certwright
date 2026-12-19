//! Redaction of the complete signed failure, including a caller's panic (design §12.3).
//! The script uses synthetic fields, a test provider and a transport with no sockets.

use std::{env, error::Error, process::Command, sync::Arc};

use serde_json::Value;

use crate::{Certainty, EabHandle, FailureKind};

use super::{Access, CORRELATION, Log, Mark, Reply, drive, registration_with_eab, setup};

const WORKER: &str = "exchange::tests::signing::privacy::application_diagnostics_are_redacted";
const CHILD: &str = "CERTWRIGHT_TEST_SIGNED_DIAGNOSTICS";
const STOP: &str = "synthetic caller stopped after rejection";
// RFC 8555 sections 6.5 and 7.3.4. The response echoes a synthetic credential identifier.
const NONCE: &str = "c2lnbi1ncmFudC0x";
const REPLACEMENT: &str = "c2lnbi1ncmFudC0y";
const EXTERNAL: &str = "opaque-fixture-external-id";
const PROBLEM: &[u8] = br#"{
    "type":"urn:ietf:params:acme:error:badNonce",
    "status":400,"detail":"opaque-fixture-external-id","title":"private-fixture-title",
    "instance":"https://ca.example/action?private-action",
    "subproblems":[{"type":"urn:synthetic:reason","identifier":{"type":"dns","value":"protected.invalid"}}]
}"#;

// RFC 7515 §7.2.2. Check that the exact prefixes we scan for occur in these test
// records. Both levels carry three segments, including the test signature or MAC.
const OUTER: [&str; 3] = [
    "eyJhbGciOiJFUzI1NiIs",
    "eyJleHRlcm5hbEFjY291bnRCaW5kaW5nIjp7",
    "DAwMDAwMDAwMDAwM",
];
const INNER: [&str; 3] = [
    "eyJhbGciOiJIUzI1NiIs",
    "eyJjcnYiOiJQLTI1NiIs",
    "CQkJCQkJCQkJCQkJ",
];

fn check_markers(envelope: &Value, payload: &Value) {
    for (object, segments) in [
        (envelope, OUTER),
        (&payload["externalAccountBinding"], INNER),
    ] {
        for (field, prefix) in ["protected", "payload", "signature"]
            .into_iter()
            .zip(segments)
        {
            assert!(
                object[field]
                    .as_str()
                    .is_some_and(|s| s.starts_with(prefix))
            );
        }
    }
}

fn assert_private(output: &[u8]) {
    let output = String::from_utf8_lossy(output);
    let cleartext = [
        CORRELATION,
        NONCE,
        REPLACEMENT,
        EXTERNAL,
        "private-fixture-title",
        "private-action",
        "protected.invalid",
        "urn:synthetic:reason",
        "private-marker",
        "https://",
        "externalAccountBinding",
        "f83OJ3D2xF1Bg8vu",
    ];
    for marker in cleartext.into_iter().chain(OUTER).chain(INNER) {
        assert!(
            !output.contains(marker),
            "protected value appeared in output"
        );
    }
}

fn caller() {
    let h = setup(
        Log {
            volatile: true,
            ..Log::default()
        },
        vec![
            Reply::head(204, Some(NONCE)),
            Reply {
                bytes: PROBLEM,
                inspect: Some(check_markers),
                ..Reply::rejection(NONCE, Some(REPLACEMENT))
            },
        ],
    );
    let credential = EabHandle::new(
        h.client.scope().clone(),
        h.directory.data().new_account().clone(),
        h.claim.fingerprint(),
        EXTERNAL,
        Arc::new(()),
        32,
        h.client.limits(),
    )
    .unwrap();
    let result = drive(h.submit(
        1,
        3,
        Access::Register {
            external: Some(&credential),
            encode: &registration_with_eab,
        },
    ));
    let failure = result.as_ref().unwrap_err();
    assert_eq!(failure.kind, FailureKind::Acme);
    assert_eq!(failure.effect, Certainty::Rejected);
    assert!(failure.source().is_none());
    let evidence = &failure.evidence;
    let problem = failure.problem.as_ref().unwrap();
    assert_eq!(problem.detail(), Some(EXTERNAL));
    assert_eq!(problem.title(), Some("private-fixture-title"));
    assert!(
        problem
            .instance()
            .unwrap()
            .as_str()
            .ends_with("private-action")
    );
    let sub = problem.subproblems().first().unwrap();
    let id = sub.identifier().unwrap();
    assert_eq!(id.value(), "protected.invalid");
    assert_eq!(h.log.count(Mark::Mac), 1);
    assert_eq!(h.log.count(Mark::Sign), 1);
    assert_eq!(h.log.count(Mark::Write), 1);
    let diagnostics = format!(
        "{failure} {failure:?} {failure:#?} {result:?} {evidence:#?} {problem:?} {sub:?} {id:?} {credential:?} {:?} {:?}",
        h.key.public, h.claim
    );
    assert_private(diagnostics.as_bytes());
    // Only the child takes this deliberate application action. It runs after every positive
    // check, so a failed assertion cannot be mistaken for the expected panic.
    result.expect(STOP);
}

#[test]
fn application_diagnostics_are_redacted() {
    if env::var_os(CHILD).is_some() {
        caller();
        return;
    }
    let output = Command::new(env::current_exe().unwrap())
        .args(["--exact", WORKER, "--nocapture"])
        .env(CHILD, "1")
        .env("RUST_BACKTRACE", "0")
        .env_remove("RUST_LIB_BACKTRACE")
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert_private(&output.stdout);
    assert_private(&output.stderr);
    let diagnostic = String::from_utf8_lossy(&output.stderr);
    assert!(
        diagnostic.contains(STOP)
            && diagnostic.contains("Failure")
            && diagnostic.contains("Rejected")
    );
}
