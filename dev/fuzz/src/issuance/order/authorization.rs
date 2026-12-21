//! RFC 8555 §§7.1.4–7.1.6, 7.5, 8.1 and 8.4 with errata 5732 and 6364.
//! Design §§7.2–7.3. Choice and eligibility are separate observations.

use certwright::{
    AuthorizationObservation, AuthorizationSnapshot, Clock, FailureKind, OrderSnapshot, Purpose,
};
use serde_json::{Value, from_slice, json, to_vec};

use crate::{
    Frozen,
    account::wire::{Session, issuance, run},
    documents,
    issuance::{AUTH, EXPIRES, Reply, document},
    measured,
};

use super::pending;

// RFC 4648 §5, RFC 8555 §8.4. Use symbols directly. No pad-bit or octet check.
const SYMBOLS: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
const CHALLENGE: &str = "https://CA.example:443/challenge?t=%2F&t=%2f";

pub(super) fn example(input: &[u8]) -> Vec<u8> {
    let pick = input.get(1).copied().unwrap_or_default();
    let len = 22 + usize::from(input.get(2).copied().unwrap_or(3)) % 235;
    let bytes = if input.is_empty() { b"_-" } else { input };
    let token: String = bytes
        .iter()
        .cycle()
        .take(len)
        .map(|&v| char::from(SYMBOLS[usize::from(v & 63)]))
        .collect();
    let mut selected =
        json!({"url": CHALLENGE, "type":"dns-01", "token":token, "status":"pending"});
    match pick & 7 {
        1 => {
            selected["status"] = json!("processing");
            selected["error"] = json!({"type":"urn:ietf:params:acme:error:dns"});
        }
        2 => {
            selected["status"] = json!("valid");
            selected["validated"] = json!("2026-12-17T23:59:59Z");
        }
        3 => selected["status"] = json!("invalid"),
        4 => selected["status"] = json!("Pending"),
        _ => {}
    }
    let unrelated = json!({"type":"other", "url":"https://ca.example/inert",
        "status":"pending", "token":{"ignored":true}});
    let mut body = json!({
        "identifier":{"type":"dns","value":"Unit.Example"},
        "wildcard":pick & 8 != 0,
        "status":"pending",
        "challenges":[unrelated,selected],
        "expires":EXPIRES
    });
    if pick & 16 != 0 {
        body["challenges"].as_array_mut().unwrap().reverse();
    }
    if pick & 32 != 0 {
        body["expires"] = json!("2026-12-18T00:00:00Z");
    }
    if pick & 64 != 0 {
        body["status"] = json!("valid");
    }
    to_vec(&body).unwrap()
}

pub(super) fn raw(body: &[u8]) -> Result<bool, FailureKind> {
    let order = to_vec(&document("pending")).unwrap();
    let replies = [
        Reply::new(Purpose::NewOrder, &order),
        Reply::new(Purpose::ReadAuthorization, body),
    ];
    issuance(&replies, |s| {
        let parent = pending(s, &replies[0]);
        read(s, &parent, &replies[1])
    })
}

pub(super) fn diagnosis(body: &[u8]) -> Result<(), FailureKind> {
    let order = to_vec(&document("invalid")).unwrap();
    let replies = [
        Reply::new(Purpose::NewOrder, &order),
        Reply::new(Purpose::ReadAuthorization, body),
    ];
    issuance(&replies, |s| {
        let parent = super::created(&replies[0], super::create(s)).unwrap();
        inspect(s, &parent, &replies[1])
    })
}

// RFC 8555 §§6.3 and 7.5. The most recent order can reverse the URL list. A diagnostic
// read needs no DNS-01 choice or challenge route and must never compute a TXT value.
pub(super) fn inspect(
    s: &Session<'_>,
    parent: &OrderSnapshot,
    response: &Reply<'_>,
) -> Result<(), FailureKind> {
    let member = parent
        .authorizations()
        .iter()
        .find(|r| r.url().as_str() == AUTH)
        .unwrap();
    let reply = measured(|| {
        run(s
            .client
            .inspect_authorization(&s.op(7, 1), &s.account, member))
    });
    let id = response.check(&reply);
    s.check_digest(None);
    assert!(parent.ready().is_none() && parent.certificate().is_none());
    let facts = reply
        .map_err(|e| {
            assert!(matches!(
                e.kind,
                FailureKind::InvalidResponse | FailureKind::BindingMismatch
            ));
            assert!(
                e.evidence
                    .decisive_attempt()
                    .unwrap()
                    .issuance
                    .authorization()
                    .is_none()
            );
            e.kind
        })?
        .value;
    assert_eq!(facts.observed_by(), id);
    assert_eq!(facts.observed_at(), Frozen.utc());
    assert_eq!(facts.creation(), parent.reference().intent().creation());
    assert_eq!(facts.url(), member.url());
    compare_facts(&facts, &from_slice(response.body).unwrap());
    Ok(())
}

pub(super) fn read(
    s: &Session<'_>,
    parent: &OrderSnapshot,
    response: &Reply<'_>,
) -> Result<bool, FailureKind> {
    let reply = measured(|| {
        run(s
            .client
            .read_authorization(&s.op(4, 1), &s.account, &parent.authorizations()[0]))
    });
    let id = response.check(&reply);
    let auth = reply
        .map_err(|e| {
            assert!(matches!(
                e.kind,
                FailureKind::InvalidResponse
                    | FailureKind::Unsupported
                    | FailureKind::PolicyDenied
                    | FailureKind::BindingMismatch
            ));
            let post = e.evidence.decisive_attempt().unwrap();
            if let Some(facts) = post.issuance.authorization() {
                assert_eq!(facts.observed_by(), id);
                assert_eq!(facts.creation(), parent.reference().intent().creation());
                assert!(facts.url().as_str().eq(AUTH));
                let source: Value = from_slice(response.body).unwrap();
                compare_facts(facts, &source);
                assert_eq!(facts.status(), &certwright::AuthorizationStatus::Pending);
                match selected(&source) {
                    Ok(Some(_)) => assert_eq!(e.kind, FailureKind::PolicyDenied),
                    Err(kind) => assert_eq!(e.kind, kind),
                    Ok(None) => panic!("a pending authorization requires a choice"),
                }
            }
            s.check_digest(None);
            e.kind
        })?
        .value;
    let facts = auth.observation();
    assert_eq!(facts.observed_by(), id);
    assert_eq!(facts.observed_at(), Frozen.utc());
    assert_eq!(facts.creation(), parent.reference().intent().creation());
    assert!(facts.url().as_str() == AUTH && auth.reference().url() == facts.url());
    let source: Value = from_slice(response.body).unwrap();
    let selected = compare(&auth, &source);
    let eligible = selected.is_some_and(|c| c["status"] == "pending")
        && facts.expires().is_none_or(|end| end > Frozen.utc());

    // A read alone consumes no approval. The public local operation has no attempts.
    let result = measured(|| s.client.dns01(&s.op(6, 1), s.key, parent, &auth));
    assert_eq!(result.is_ok(), eligible);
    if let Ok(result) = result {
        assert!(result.evidence.attempts.is_empty());
        let material = result.value;
        assert!(material.owner().eq("_acme-challenge.unit.example"));
        assert_eq!(material.challenge().url(), auth.challenge().unwrap().url());
        // RFC 7638 §3, RFC 8555 §§8.1 and 8.4. The inert adapter distinguishes JWK
        // (zeroes), SPKI and final input (ones). Compare the full literal digest input.
        let token = selected.unwrap()["token"].as_str().unwrap();
        let expected = format!("{token}.{}", "A".repeat(43));
        s.check_digest(Some(expected.as_bytes()));
        assert!(material.value().eq(&format!("{}8", "_".repeat(42))));
    } else {
        assert!(result.unwrap_err().evidence.attempts.is_empty());
        s.check_digest(None);
    }
    Ok(eligible)
}

fn compare_facts(facts: &AuthorizationObservation, source: &Value) {
    assert!(
        facts
            .status()
            .as_str()
            .eq(source["status"].as_str().unwrap())
    );
    assert!(source["identifier"]["type"].eq("dns"));
    assert!(
        source["identifier"]["value"]
            .as_str()
            .unwrap()
            .eq_ignore_ascii_case("unit.example")
    );
    assert!(facts.name().base().eq("unit.example"));
    assert_eq!(
        facts.name().is_wildcard(),
        source.get("wildcard").is_some_and(|v| v.as_bool().unwrap())
    );
    assert_eq!(facts.expires().is_some(), source.get("expires").is_some());
    if source["status"] == "valid" {
        assert!(facts.expires().is_some());
    }
    let all = source["challenges"].as_array().unwrap();
    assert!(all.len() <= 32 && all.len() == facts.challenges().len());
    for (wire, observed) in all.iter().zip(facts.challenges()) {
        assert!(
            observed.challenge_type() == wire["type"] && observed.url().as_str() == wire["url"]
        );
        assert!(
            observed
                .status()
                .as_str()
                .eq(wire["status"].as_str().unwrap())
        );
        assert_eq!(
            observed.validated().is_some(),
            wire.get("validated").is_some()
        );
        assert_eq!(observed.error().is_some(), wire.get("error").is_some());
        if let Some(error) = observed.error() {
            documents::problem(error, wire["error"].as_object().unwrap());
        }
        if wire["type"] == "dns-01" {
            let token = wire["token"].as_str().unwrap();
            assert!(
                (22..=256).contains(&token.len()) && token.bytes().all(|b| SYMBOLS.contains(&b))
            );
        }
    }
}

fn selected(source: &Value) -> Result<Option<&Value>, FailureKind> {
    if source["status"] != "pending" {
        return Ok(None);
    }
    let all = source["challenges"].as_array().unwrap();
    match all.iter().filter(|c| c["type"] == "dns-01").count() {
        0 => return Err(FailureKind::Unsupported),
        1 => {}
        _ => return Err(FailureKind::InvalidResponse),
    }
    let selected = all.iter().find(|c| c["type"] == "dns-01").unwrap();
    if all.iter().filter(|c| c["url"] == selected["url"]).count() != 1 {
        return Err(FailureKind::InvalidResponse);
    }
    Ok(Some(selected))
}

fn compare<'a>(auth: &AuthorizationSnapshot, source: &'a Value) -> Option<&'a Value> {
    let facts = auth.observation();
    compare_facts(facts, source);
    let expected = selected(source).unwrap();
    assert_eq!(auth.challenge().is_some(), expected.is_some());
    let choice = auth.challenge()?;
    assert_eq!(
        choice.authorization_observation().observed_by(),
        facts.observed_by()
    );
    assert_eq!(choice.authorization().url(), facts.url());
    let selected = expected.unwrap();
    assert!(
        choice.url().as_str() == selected["url"]
            && choice.details().status().as_str() == selected["status"]
    );
    Some(selected)
}
