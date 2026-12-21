//! RFC 8555 §§7.1.3–7.1.6 and 7.4, design §§7.1–7.3. The known-good cases
//! must succeed. Arbitrary inputs get an independent projection only after acceptance.

use std::time::Duration;

use certwright::{
    AuthorizationRef, BindingConflict, Certainty, Clock, CreationAction, DnsName, FailureKind,
    ObservationId, OrderOrigin, OrderReference, OrderSnapshot, OrderStatus, Outcome, Purpose,
    Target,
};
use serde_json::{Value, from_slice, json, to_vec};

use crate::{
    Frozen,
    account::{
        MAX_INPUT,
        wire::{Session, issuance},
    },
    documents,
};

use super::{AUTH, CERTIFICATE, EXPIRES, LOCATION, NAMES, OTHER, Reply, create, document, reread};

mod authorization;
#[cfg(test)]
mod tests;

/// Check raw order and authorization responses and a generated correlated sequence.
///
/// # Panics
///
/// Signals a change in response projection, scope, eligibility, digest input or bounds.
pub fn order(input: &[u8]) {
    if input.len() > MAX_INPUT + 1 {
        return;
    }
    let _ = creation(input);
    let _ = authorization::raw(input);
    let _ = authorization::diagnosis(input);
    generated(input);
}

fn creation(body: &[u8]) -> Result<(), (FailureKind, Option<BindingConflict>)> {
    let replies = [Reply::new(Purpose::NewOrder, body)];
    issuance(&replies, |s| created(&replies[0], create(s)).map(drop))
}

pub(super) fn created(
    response: &Reply<'_>,
    reply: Outcome<OrderSnapshot>,
) -> Result<OrderSnapshot, (FailureKind, Option<BindingConflict>)> {
    let id = response.check(&reply);
    match reply {
        Ok(accepted) => {
            let wire = from_slice(response.body).unwrap();
            compare(&accepted.value, &wire, id, id, response.replaces);
            assert!(accepted.evidence.provisional_order.is_none());
            Ok(accepted.value)
        }
        Err(failure) => {
            // Design §§3.2 and 7.1. The peer always supplies a usable 201 Location.
            assert_eq!(failure.effect, Certainty::Unknown);
            assert!(matches!(
                failure.kind,
                FailureKind::InvalidResponse
                    | FailureKind::BindingMismatch
                    | FailureKind::PolicyDenied
            ));
            let facts = &failure.evidence;
            assert_eq!(
                facts.binding_conflict.is_some(),
                failure.kind == FailureKind::BindingMismatch
            );
            if facts.binding_conflict == Some(BindingConflict::Confirmed) {
                assert_eq!(failure.creation_action(), CreationAction::Quarantine);
                assert!(facts.provisional_order.is_none());
            } else {
                assert_eq!(failure.creation_action(), CreationAction::ReconcileLocation);
                let reference = facts.provisional_order.as_ref().unwrap();
                assert!(reference.url().as_str().eq(LOCATION));
                assert_eq!(reference.intent().creation(), id);
                check_predecessor(reference, response.replaces);
                assert!(reference.details().is_none());
            }
            Err((failure.kind, facts.binding_conflict))
        }
    }
}

fn check_predecessor(reference: &OrderReference, replaces: Option<&str>) {
    let predecessor = reference.intent().predecessor();
    documents::exact(predecessor.map(|p| p.identifier().as_str()), replaces);
}

pub(super) fn compare(
    order: &OrderSnapshot,
    wire: &Value,
    creation: ObservationId,
    observed: ObservationId,
    replaces: Option<&str>,
) {
    let view = order.observation();
    let details = view.details();
    let first = observed == creation;
    let status = wire["status"].as_str().unwrap();
    assert!(order.status().as_str() == status && (1..=256).contains(&status.len()));
    assert_eq!(view.observed_by(), observed);
    assert_eq!(view.observed_at(), Frozen.utc());
    assert_eq!(
        view.origin(),
        if first {
            OrderOrigin::Created
        } else {
            OrderOrigin::Read
        }
    );
    assert!(order.reference().url().as_str().eq(LOCATION));
    assert_eq!(order.reference().intent().creation(), creation);
    assert_eq!(order.reference().details(), Some(details));
    assert!(order.identifiers().iter().map(DnsName::as_str).eq(NAMES));
    let names = wire["identifiers"].as_array().unwrap();
    assert_eq!(names.len(), NAMES.len());
    for name in NAMES {
        assert!(
            names.iter().any(|id| id["type"] == "dns"
                && id["value"].as_str().unwrap().eq_ignore_ascii_case(name))
        );
    }

    assert!(
        details
            .finalize()
            .as_str()
            .eq(wire["finalize"].as_str().unwrap())
    );
    let urls = wire["authorizations"].as_array().unwrap();
    assert!(urls.len() <= 128);
    assert!(
        details
            .authorizations()
            .iter()
            .map(Target::as_str)
            .eq(urls.iter().map(|url| url.as_str().unwrap()))
    );
    assert!(
        order
            .authorizations()
            .iter()
            .map(AuthorizationRef::url)
            .eq(details.authorizations())
    );
    for (index, url) in urls.iter().enumerate() {
        assert!(!urls[..index].contains(url));
        assert_eq!(
            order.authorizations()[index].order().observed_by(),
            observed
        );
    }
    // ACME Profiles draft 03 §4 and RFC 9773 §5. Compare both the actual echo
    // and the retained intent to the independently selected request.
    documents::exact(
        details.selected_profile(),
        wire.get("profile").map(|v| v.as_str().unwrap()),
    );
    documents::exact(wire.get("replaces").map(|v| v.as_str().unwrap()), replaces);
    check_predecessor(order.reference(), replaces);
    assert_eq!(details.expires().is_some(), wire.get("expires").is_some());
    assert_eq!(
        details.not_before().is_some(),
        wire.get("notBefore").is_some()
    );
    assert_eq!(
        details.not_after().is_some(),
        wire.get("notAfter").is_some()
    );
    assert!(
        details
            .not_before()
            .zip(details.not_after())
            .is_none_or(|(a, b)| a < b)
    );
    if matches!(status, "pending" | "valid") {
        assert!(details.expires().is_some());
    }
    documents::exact(
        details.certificate().map(Target::as_str),
        wire.get("certificate").map(|v| v.as_str().unwrap()),
    );
    assert_eq!(
        view.requires_reconciliation(),
        first && matches!(status, "processing" | "valid")
    );
    assert_eq!(order.ready().is_some(), status == "ready");
    assert_eq!(order.certificate().is_some(), !first && status == "valid");
    if status == "valid" {
        assert!(details.certificate().is_some());
    }
    assert_eq!(order.error().is_some(), wire.get("error").is_some());
    if let Some(error) = order.error() {
        documents::problem(error, wire["error"].as_object().unwrap());
    }
}

// RFC 8555 §§7.1.3 and 7.4, design §§6.1 and 7.1. Reordering is harmless.
// An immutable substitution takes precedence even when a profile echo is also missing.
fn generated(input: &[u8]) {
    let flags = input.first().copied().unwrap_or_default();
    let (status, expected) = match flags & 7 {
        0 => ("pending", OrderStatus::Pending),
        1 => ("ready", OrderStatus::Ready),
        2 => ("processing", OrderStatus::Processing),
        3 => ("valid", OrderStatus::Valid),
        4 => ("invalid", OrderStatus::Invalid),
        _ => ("Future", OrderStatus::Unknown("Future".into())),
    };
    let mut initial = document("pending");
    initial["profile"] = json!("Default-Case");
    initial["notBefore"] = json!("2026-12-18T02:00:00+02:00");
    initial["notAfter"] = json!(EXPIRES);
    let mut next = initial.clone();
    next["status"] = json!(status);
    next["identifiers"].as_array_mut().unwrap().reverse();
    next["authorizations"] = json!([OTHER, AUTH]);
    next["notBefore"] = json!("2026-12-18T00:00:00Z");
    if status == "valid" || flags & 8 != 0 {
        next["certificate"] = json!(CERTIFICATE);
    }
    let expected_conflict = match flags >> 5 {
        5 => {
            next["profile"] = json!("default-case");
            Some(BindingConflict::Provisional)
        }
        6 => {
            next["authorizations"][0] = json!("https://ca.example/auth?x=/");
            Some(BindingConflict::Confirmed)
        }
        7 => {
            next["finalize"] = json!("https://ca.example/finish");
            next.as_object_mut().unwrap().remove("profile");
            Some(BindingConflict::Confirmed)
        }
        _ => None,
    };
    let first = to_vec(&initial).unwrap();
    let auth = authorization::example(input);
    let last = to_vec(&next).unwrap();
    let mut replies = vec![
        Reply::new(Purpose::NewOrder, &first),
        Reply::new(Purpose::ReadAuthorization, &auth),
        Reply::new(Purpose::ReadOrder, &last),
    ];
    if expected == OrderStatus::Invalid && expected_conflict.is_none() {
        replies.push(Reply::new(Purpose::ReadAuthorization, &auth));
    }
    issuance(&replies, |s| {
        let parent = pending(s, &replies[0]);
        let creation = parent.observation().observed_by();
        compare(&parent, &initial, creation, creation, None);
        let details = parent.observation().details();
        assert_eq!(details.not_before(), Some(Frozen.utc()));
        assert_eq!(
            details.not_after(),
            Frozen.utc().checked_add(Duration::from_hours(24))
        );
        assert_eq!(details.expires(), details.not_after());
        authorization::read(s, &parent, &replies[1]).expect("generated authorization refused");
        let later = reread(s, &parent);
        let id = replies[2].check(&later);
        assert_ne!(id, creation);
        if let Some(conflict) = expected_conflict {
            let failure = later.unwrap_err();
            assert_eq!(failure.kind, FailureKind::BindingMismatch);
            assert_eq!(failure.evidence.binding_conflict, Some(conflict));
        } else {
            let current = later.expect("generated order refused").value;
            compare(&current, &next, creation, id, None);
            assert_eq!(current.status(), &expected);
            assert!(current.observation().revision() > parent.observation().revision());
            if expected == OrderStatus::Invalid {
                authorization::inspect(s, &current, &replies[3]).unwrap();
            }
        }
    });
}

fn pending(s: &Session<'_>, reply: &Reply<'_>) -> OrderSnapshot {
    let created = create(s);
    reply.check(&created);
    let value = created.unwrap().value;
    assert_eq!(value.status(), &OrderStatus::Pending);
    value
}
