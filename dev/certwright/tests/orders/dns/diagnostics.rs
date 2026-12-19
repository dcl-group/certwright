//! RFC 8555 §§6.5, 6.7 and 7.5.1. Inspect synthetic fields explicitly, then check
//! the actual text emitted by a failed application assertion (design §12.3).

use std::{env, error::Error, panic::catch_unwind, process::Command};

use certwright::{Certainty, FailureKind, Rejection};

use super::{ORDINARY, OWNER, Reply, both};

const WORKER: &str = "CERTWRIGHT_APPROVAL_DIAGNOSTICS";
const NAME: &str =
    "dns::diagnostics::issuance_diagnostics_omit_the_approved_value_and_remote_problem";
const STOP: &str = "intentional approval failure";
const NEW_NONCE: &str = "cHJpdmF0ZS1ub25jZQ";
const TITLE: &str = "remote-approval-marker";

fn private(output: &str) {
    for value in [
        ORDINARY.token,
        OWNER,
        NEW_NONCE,
        TITLE,
        "leaf.test",
        "localhost",
        "/dns/%61",
        "private-",
        "remote-",
        "urn:ietf:params:acme",
        "https://",
        "eyJ",
    ] {
        assert!(
            !output.contains(value),
            "protected value appeared in output"
        );
    }
}

fn application() {
    both(7, &[3, 5], |p, account| {
        let order = p.profiled_order(account, "pending");
        let auth = ORDINARY.observe(p, account, &order, "pending", ("BA", "BQ"));
        let material = ORDINARY.material(p, &order, &auth);
        let txt = material.value().to_owned();
        let approved = material.approve(OWNER, &txt).unwrap();
        let before = format!("{order:#?} {auth:#?} {approved:?} {approved:#?}");
        private(&before);
        assert!(!before.contains(&txt));
        // Echo the actual dynamic TXT value and the independently supplied synthetic token.
        let token = ORDINARY.token;
        let problem = format!(
            r#"{{"type":"urn:ietf:params:acme:error:badNonce","status":400,"title":"{TITLE}","detail":"{txt}","instance":"https://display.invalid/{token}"}}"#
        );
        let response = Reply::problem(400, &problem).nonce(NEW_NONCE);
        p.queue(p.kid(ORDINARY.challenge, "BQ", "{}", &response));
        let result = p.run(p.client.acknowledge(&p.op(), account, approved));
        let failure = result.as_ref().unwrap_err();
        assert_eq!(failure.kind, FailureKind::Acme);
        assert_eq!(failure.effect, Certainty::Rejected);
        assert!(failure.source().is_none());
        let details = failure.problem.as_ref().unwrap();
        assert!(details.detail() == Some(txt.as_str()) && details.title() == Some(TITLE));
        assert!(details.instance().unwrap().as_str().ends_with(token));
        let evidence = &failure.evidence;
        let attempt = evidence.decisive_attempt().unwrap();
        assert_eq!(attempt.rejection.unwrap().reason, Rejection::BadNonce);
        let log = format!(
            "{failure} {failure:?} {result:#?} {evidence:#?} {attempt:?} {:?} {details:#?}",
            attempt.issuance
        );
        private(&log);
        assert!(!log.contains(&txt));

        // Use the ordinary panic hook. The parent checks stderr and the child checks
        // the unwound payload before it can drop the dynamic fixture value.
        let panic = catch_unwind(move || result.expect(STOP)).unwrap_err();
        let message = panic.downcast_ref::<String>().unwrap();
        assert!(message.contains(STOP) && message.contains("Rejected") && !message.contains(&txt));
        private(message);
    });
}

#[test]
fn issuance_diagnostics_omit_the_approved_value_and_remote_problem() {
    if env::var_os(WORKER).is_some() {
        application();
        return;
    }
    let output = Command::new(env::current_exe().unwrap())
        .args(["--exact", NAME, "--nocapture"])
        .env(WORKER, "1")
        .env("RUST_BACKTRACE", "0")
        .env_remove("RUST_LIB_BACKTRACE")
        .output()
        .unwrap();
    let diagnostic = String::from_utf8_lossy(&output.stderr);
    private(&diagnostic);
    private(&String::from_utf8_lossy(&output.stdout));
    assert!(output.status.success());
    assert_eq!(diagnostic.matches(STOP).count(), 2);
    assert_eq!(diagnostic.matches("Rejected").count(), 2);
}
