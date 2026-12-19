//! RFC 8555 §§6.7 and 7.3.3, RFC 7807 §3.1 and RFC 8288 §§3.1–3.3.

use certwright::{Failure, FailureKind, OperatorAction, Receipt, ReceiptMetadata};

use super::{
    MARKER,
    peer::{Reply, client, fetch},
};

const REQUIRED: &str = "urn:ietf:params:acme:error:userActionRequired";
const TERMS: &str = "</private-marker?x=%2f&x=%2F>; rel=terms-of-service";
const INSTANCE: &str = "https://operator.example:443/approve?token=private-marker";

fn head(failure: &Failure) -> &ReceiptMetadata {
    let attempt = failure.evidence.decisive_attempt().unwrap();
    assert!(attempt.headers_recorded && attempt.settled);
    let Some(Receipt::Headers(head)) = &attempt.metadata else {
        panic!("missing accepted response head");
    };
    head
}

fn classify(status: u16, links: &[&str], body: &str) -> Option<OperatorAction> {
    let owner = client([Reply::problem(status, links, body)]);
    let failure = fetch(&owner, 1).unwrap_err();
    let problem = failure
        .problem
        .as_deref()
        .expect("expected a valid problem");
    let action = OperatorAction::from_problem(head(&failure), problem);
    assert!(!format!("{action:?} {action:#?} {problem:#?} {failure:#?}").contains(MARKER));
    action
}

fn incomplete(links: &[&str], body: &str) {
    let action = classify(403, links, body).expect("a confirmed challenge must stay blocked");
    assert!(!action.is_complete());
    assert!(action.terms().is_none() && action.instance().is_none());
}

#[test]
fn complete_challenges_preserve_the_two_display_references() {
    let links = [
        "</directory>; rel=index, </help>; rel=help",
        r#"</private-marker?x=%2f&x=%2F>; rel="HELP Terms-Of-Service"; title="a,b""#,
    ];
    for extra in ["", r#","status":403"#] {
        let body = format!(
            r#"{{"type":"{REQUIRED}","detail":"private-marker","instance":"{INSTANCE}"{extra}}}"#
        );
        let action = classify(403, &links, &body).unwrap();
        assert!(action.is_complete());
        assert!(
            action
                .terms()
                .eq(&Some("https://localhost/private-marker?x=%2f&x=%2F"))
        );
        assert!(action.instance().eq(&Some(INSTANCE)));
    }
}

#[test]
fn only_the_exact_top_level_type_and_consistent_status_can_identify_a_challenge() {
    let body = format!(r#"{{"type":"{REQUIRED}","instance":"{INSTANCE}"}}"#);
    for status in [400, 401, 404, 409, 500] {
        assert!(classify(status, &[TERMS], &body).is_none());
    }
    for problem in [
        format!(r#"{{"type":"{REQUIRED}","status":400}}"#),
        format!(r#"{{"type":"{REQUIRED}x"}}"#),
        format!(r#"{{"type":"{}"}}"#, REQUIRED.to_ascii_lowercase()),
        format!(
            r#"{{"type":"urn:other","detail":"{REQUIRED}","subproblems":[{{"type":"{REQUIRED}"}}]}}"#
        ),
    ] {
        assert!(classify(403, &[TERMS], &problem).is_none());
    }
    let escaped = body.replace("Required", r"\u0052equired");
    assert!(classify(403, &[TERMS], &escaped).unwrap().is_complete());
}

#[test]
fn invalid_problems_and_unsupported_media_supply_no_action() {
    let body = format!(r#"{{"type":"{REQUIRED}","instance":"{INSTANCE}"}}"#);
    let good = fetch(&client([Reply::problem(403, &[TERMS], &body)]), 1).unwrap_err();
    let problem = good.problem.as_deref().unwrap();
    for bad in [
        format!(r#"{{"type":"{REQUIRED}","t\u0079pe":"{REQUIRED}"}}"#),
        format!(r#"{{"type":"{REQUIRED}","status":null}}"#),
        format!("{body}{{}}"),
    ] {
        let failure = fetch(&client([Reply::problem(403, &[TERMS], &bad)]), 1).unwrap_err();
        assert_eq!(failure.kind, FailureKind::InvalidResponse);
        assert!(failure.problem.is_none());
    }
    for (name, value) in [
        ("Content-Encoding", "gzip"),
        ("Content-Type", "application/json"),
    ] {
        let reply = Reply::problem(403, &[TERMS], &body).with_field(name, value);
        let failure = fetch(&client([reply]), 1).unwrap_err();
        assert!(failure.problem.is_none());
        // Even a separately supplied, matching document cannot make this head compatible.
        assert!(OperatorAction::from_problem(head(&failure), problem).is_none());
    }
}

#[test]
fn missing_unsafe_or_competing_terms_links_leave_the_challenge_incomplete() {
    let body = format!(r#"{{"type":"{REQUIRED}","instance":"{INSTANCE}"}}"#);
    for fields in [
        vec![],
        vec!["</other>; rel=help"],
        vec!["</terms>; rel=terms-of-service; anchor=\"/another\""],
        vec!["<http://terms.example/>; rel=terms-of-service"],
        vec!["<https://user@terms.example/>; rel=terms-of-service"],
        vec!["<https://terms.example/#fragment>; rel=terms-of-service"],
        vec!["<https://terms.example/%ZZ>; rel=terms-of-service"],
        vec!["<data:text/plain,Do%20what%20thou%20wilt>; rel=terms-of-service"],
        vec![TERMS, TERMS],
        vec![TERMS, "</other>; rel=terms-of-service"],
        vec![TERMS, "<http://terms.example/>; rel=terms-of-service"],
        vec![TERMS, "malformed"],
        vec![TERMS; 33],
    ] {
        incomplete(&fields, &body);
    }
}

#[test]
fn a_competing_terms_relation_on_a_discarded_index_still_counts() {
    // RFC 8288 §3.3 and design §4.2. A separate invalid index alone is diagnostic.
    let body = format!(r#"{{"type":"{REQUIRED}","instance":"{INSTANCE}"}}"#);
    let mixed = r#"<http://other.example/>; rel="index terms-of-service""#;
    for fields in [[TERMS, mixed], [mixed, TERMS]] {
        incomplete(&fields, &body);
    }
    for other in [
        "<http://other.example/>; rel=index",
        r#"<http://other.example/>; rel="index terms-of-service"; anchor="/other""#,
    ] {
        assert!(classify(403, &[other, TERMS], &body).unwrap().is_complete());
    }
}

#[test]
fn the_instance_must_independently_qualify_for_display() {
    incomplete(&[TERMS], &format!(r#"{{"type":"{REQUIRED}"}}"#));
    for instance in [
        "",
        "/relative",
        "http://operator.example/",
        "https://user@operator.example/",
        "https://operator.example/#fragment",
        "https://operator.example/%ZZ",
        r"https://operator.example/\u0000",
        "data:text/plain,Do%20what%20thou%20wilt",
    ] {
        let body = format!(r#"{{"type":"{REQUIRED}","instance":"{instance}"}}"#);
        incomplete(&[TERMS], &body);
    }
}
