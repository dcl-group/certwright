//! Independent acceptance and refusal cases for RFC 8555 §§7.1.3–7.1.6, 7.4,
//! 7.5 and 8.4 with erratum 6364. Local caps and eligibility follow design §§4.3 and 7.

use crate::account::wire::run;

use super::*;

// A wildcard and its base can share one advertised authorization. No URL-to-name zip.
const READY: &[u8] = br#"{
    "identifiers":[{"value":"UNIT.example","type":"dns"},{"type":"dns","value":"*.Unit.Example"}],
    "authorizations":["https://ca.example/auth?x=%2f"],"status":"ready",
    "finalize":"https://ca.example/finish?","profile":"Case","extension":[null]
}"#;
const PENDING: &[u8] = br#"{
    "status":"pending","identifier":{"type":"dns","value":"UNIT.example"},
    "wildcard":true,"challenges":[{"token":"AAECAwQFBgcICQoLDA0ODx","type":"dns-01",
    "url":"https://ca.example/validate?x=%2f","status":"pending"}]
}"#;

#[test]
fn positive_examples_and_generated_status_and_correlation_matrix() {
    creation(READY).unwrap();
    assert_eq!(authorization::raw(PENDING), Ok(true));
    for raw in [READY, PENDING, b"", &[0xff]] {
        order(raw);
    }
    for status in 0..=5 {
        for variant in [0, 8, 160, 192, 224] {
            generated(&[status | variant, variant | status, 234]);
        }
    }
}

#[test]
fn complete_substitution_and_unsolicited_echo_have_distinct_recovery() {
    let mut body = document("pending");
    body["identifiers"][0]["value"] = json!("*.other.example");
    body["replaces"] = json!("unsolicited");
    assert_eq!(
        creation(&to_vec(&body).unwrap()),
        Err((
            FailureKind::BindingMismatch,
            Some(BindingConflict::Confirmed)
        ))
    );
    body["identifiers"][0]["value"] = json!("*.unit.example");
    assert_eq!(
        creation(&to_vec(&body).unwrap()),
        Err((
            FailureKind::BindingMismatch,
            Some(BindingConflict::Provisional)
        ))
    );
}

#[test]
fn required_fields_exact_duplicates_and_non_executable_statuses() {
    for name in [
        "status",
        "identifiers",
        "authorizations",
        "finalize",
        "expires",
    ] {
        let mut body = document("pending");
        body.as_object_mut().unwrap().remove(name);
        assert_eq!(
            creation(&to_vec(&body).unwrap()),
            Err((FailureKind::InvalidResponse, None))
        );
    }
    for status in ["pending", "processing", "valid", "invalid", "READY"] {
        let mut body = document(status);
        if status == "valid" {
            assert!(creation(&to_vec(&body).unwrap()).is_err());
            body["certificate"] = json!(CERTIFICATE);
        }
        creation(&to_vec(&body).unwrap()).unwrap();
        body["authorizations"] = json!([AUTH, AUTH]);
        assert!(creation(&to_vec(&body).unwrap()).is_err());
    }
    // RFC 8259 §8.3. Value trees collapse duplicate names, so test the bytes directly.
    for original in [READY, PENDING] {
        let mut bytes = br#"{"extension2":{"key":1,"k\u0065y":2},"#.to_vec();
        bytes.extend_from_slice(&original[1..]);
        assert!(creation(&bytes).is_err() && authorization::raw(&bytes).is_err());
    }
}

#[test]
fn literal_token_corpus_and_pending_eligibility() {
    // RFC 8555 §8.4. The independent corpus includes 22- and 25-symbol literals
    // that are not canonical encodings of octets. No entropy or real hash claim.
    let vectors: Value =
        from_slice(include_bytes!("../../../../../docs/vectors/tokens.json")).unwrap();
    let mut body: Value = from_slice(PENDING).unwrap();
    for case in vectors["cases"].as_array().unwrap() {
        body["challenges"][0]["token"] = case["value"].clone();
        let accepted = authorization::raw(&to_vec(&body).unwrap());
        if case["txt"].is_null() {
            assert_eq!(accepted, Err(FailureKind::InvalidResponse));
        } else {
            assert_eq!(accepted, Ok(true));
        }
    }
    for len in [21, 22, 23, 25, 255, 256, 257] {
        body["challenges"][0]["token"] = json!("Z".repeat(len));
        assert_eq!(
            authorization::raw(&to_vec(&body).unwrap()).is_ok(),
            (22..=256).contains(&len)
        );
    }
    for (flag, expected) in [
        (0, true),
        (8, true),
        (16, true),
        (1, false),
        (2, false),
        (3, false),
        (4, false),
        (32, false),
        (64, false),
    ] {
        assert_eq!(
            authorization::raw(&authorization::example(&[0, flag])),
            Ok(expected)
        );
    }
}

#[test]
fn no_substitution_for_an_ambiguous_or_ineligible_choice() {
    let mut body: Value = from_slice(PENDING).unwrap();
    let dns = body["challenges"][0].clone();
    let other = json!({"type":"other","url":dns["url"],"status":"pending","token":[]});
    for (choices, kind) in [
        (json!([other]), FailureKind::Unsupported),
        (json!([dns, dns]), FailureKind::InvalidResponse),
        (json!([other, dns]), FailureKind::InvalidResponse),
    ] {
        body["challenges"] = choices;
        assert_eq!(authorization::raw(&to_vec(&body).unwrap()), Err(kind));
    }
    body["challenges"] = json!([dns]);
    body["identifier"]["value"] = json!("other.example");
    assert_eq!(
        authorization::raw(&to_vec(&body).unwrap()),
        Err(FailureKind::BindingMismatch)
    );
    body["identifier"]["value"] = json!("*.unit.example");
    assert_eq!(
        authorization::raw(&to_vec(&body).unwrap()),
        Err(FailureKind::InvalidResponse)
    );
    body["identifier"]["value"] = json!("unit.example");
    body["challenges"][0]["url"] = json!("https://other.example/validate");
    for status in ["pending", "processing", "other", "invalid"] {
        body["challenges"][0]["status"] = json!(status);
        assert_eq!(
            authorization::raw(&to_vec(&body).unwrap()),
            Err(FailureKind::PolicyDenied)
        );
    }
}

#[test]
fn inspection_preserves_the_member_without_requiring_a_dns_selection() {
    let mut body: Value = from_slice(PENDING).unwrap();
    let dns = body["challenges"][0].clone();
    let other = json!({"type":"other","url":"https://other.example/check","status":"pending"});
    for choices in [json!([other]), json!([dns, dns]), json!([])] {
        body["challenges"] = choices;
        authorization::diagnosis(&to_vec(&body).unwrap()).unwrap();
    }
    body["status"] = json!("invalid");
    body["challenges"] = json!([dns]);
    body["challenges"][0]["status"] = json!("invalid");
    body["challenges"][0]["error"] = json!({
        "type":"urn:ietf:params:acme:error:incorrectResponse",
        "subproblems":[{"type":"urn:ietf:params:acme:error:caa"}]
    });
    authorization::diagnosis(&to_vec(&body).unwrap()).unwrap();
    body["identifier"]["value"] = json!("other.example");
    assert_eq!(
        authorization::diagnosis(&to_vec(&body).unwrap()),
        Err(FailureKind::BindingMismatch)
    );
}

#[test]
fn authorization_and_challenge_counts_and_body_ceilings() {
    for count in [127, 128, 129] {
        let mut body = document("ready");
        let urls: Vec<_> = (0..count)
            .map(|i| format!("https://ca.example/z/{i}"))
            .collect();
        body["authorizations"] = json!(urls);
        assert_eq!(creation(&to_vec(&body).unwrap()).is_ok(), count <= 128);
    }
    for count in [31, 32, 33] {
        let mut body: Value = from_slice(PENDING).unwrap();
        let other = json!({"type":"other","url":"https://ca.example/inert","status":"pending"});
        body["challenges"]
            .as_array_mut()
            .unwrap()
            .resize(count, other);
        assert_eq!(
            authorization::raw(&to_vec(&body).unwrap()).is_ok(),
            count <= 32
        );
        assert_eq!(
            authorization::diagnosis(&to_vec(&body).unwrap()).is_ok(),
            count <= 32
        );
    }
    for len in [MAX_INPUT - 1, MAX_INPUT, MAX_INPUT + 1] {
        let mut order = READY.to_vec();
        let mut auth = PENDING.to_vec();
        order.resize(len, b' ');
        auth.resize(len, b' ');
        assert_eq!(creation(&order).is_ok(), len <= MAX_INPUT);
        assert_eq!(authorization::raw(&auth).is_ok(), len <= MAX_INPUT);
        assert_eq!(authorization::diagnosis(&auth).is_ok(), len <= MAX_INPUT);
    }
}

#[test]
fn a_confirmed_url_change_withdraws_ready_authority_and_blocks_further_reads() {
    // Design §§7.1 and 10.3. Removing an empty query changes the signing target.
    let first = to_vec(&document("ready")).unwrap();
    let mut next = document("ready");
    next["finalize"] = json!("https://ca.example/finish");
    let last = to_vec(&next).unwrap();
    let replies = [
        Reply::new(Purpose::NewOrder, &first),
        Reply::new(Purpose::ReadOrder, &last),
    ];
    issuance(&replies, |s| {
        let reply = create(s);
        replies[0].check(&reply);
        let ready = reply.unwrap().value;
        assert!(ready.ready().is_some());
        let reply = reread(s, &ready);
        replies[1].check(&reply);
        let failure = reply.unwrap_err();
        assert_eq!(
            failure.evidence.binding_conflict,
            Some(BindingConflict::Confirmed)
        );
        assert!(ready.ready().is_none());
        let blocked = run(s
            .client
            .read_order(&s.op(7, 1), &s.account, ready.reference()))
        .unwrap_err();
        assert_eq!(blocked.kind, FailureKind::BindingMismatch);
        assert!(blocked.evidence.attempts.is_empty());
    });
}
