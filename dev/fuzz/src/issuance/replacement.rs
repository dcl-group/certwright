//! RFC 9773 §§4.1 and 5, design §§9.2 and 10.1. Only the caller supplies the
//! original certificate and its history. Neither a wire echo nor a record grants approval.

use std::time::{Duration, UNIX_EPOCH};

use certwright::{
    BindingConflict, Certainty, Digest, DnsNames, FailureKind, IssuanceRecord, OrderInput,
    OrderSnapshot, Predecessor, Purpose, RecordId, ResumeError,
};
use serde_json::{Value, json, to_vec};

use crate::{
    account::{
        MAX_INPUT,
        wire::{Session, issuance, run},
    },
    csr::{sequence, tlv},
    measured,
};

use super::{AUTH, CERTIFICATE, NAMES, OTHER, Reply, chain, document, order};

mod records;
#[cfg(test)]
mod tests;

// RFC 9773 §4.1 and RFC 4648 §5. Independent unpadded spellings for a signed
// INTEGER content of 00 80 and the design §9.1 maxima of 64 and 20 octets.
const ID: &str = "AQID.AIA";
const MAX_ID: &str = "_____________________________________________________________________________________w.AICAgICAgICAgICAgICAgICAgIA";
const OPERATION: u8 = 7;

/// Check a raw creation response and both v1 record forms. Also require a working
/// replacement and a separate, caller-approved read after local withdrawal.
///
/// # Panics
///
/// Signals a change in request, echo, reconciliation, protected history or bounds.
pub fn replacement(input: &[u8]) {
    if input.len() > MAX_INPUT + 1 {
        return;
    }
    let _ = creation(input);
    let _ = generated(input);
}

// RFC 5280 §§4.1.2.2, 4.1.2.5, 4.2.1.1 and 4.2.1.6. Advertise the apex
// alone in the synthetic predecessor. Its UTC notAfter is 2029-01-01.
fn predecessor(s: &Session<'_>, id: &str) -> Predecessor {
    let mut serial = [128; 20];
    serial[0] = 0;
    let (serial, key): (&[u8], &[u8]) = if id == MAX_ID {
        (&serial, &[255; 64])
    } else {
        (&serial[..2], &[1, 2, 3])
    };
    let aki = sequence([
        tlv(6, [0x55, 0x1d, 0x23]),
        tlv(4, sequence([tlv(0x80, key)])),
    ]);
    let san = sequence([
        tlv(6, [0x55, 0x1d, 0x11]),
        tlv(4, sequence([tlv(0x82, NAMES[0])])),
    ]);
    let der = chain::envelope(serial, &[], Some(sequence([aki, san])));
    let original = IssuanceRecord::from_trusted_classic(
        s.snapshot.reference().reference(),
        RecordId::new([92; 16]).unwrap(),
        Digest::new([0xff; 32]),
    );
    let limits = s.client.limits();
    let names = DnsNames::parse([NAMES[0]], limits).unwrap();
    let expires = UNIX_EPOCH + Duration::from_hours(517_200);
    let prior = measured(|| {
        Predecessor::from_trusted(&original, &der, names, expires, s.client.crypto(), limits)
    })
    .unwrap()
    .unwrap();
    s.check_digest(Some(&der));
    assert!(prior.identifier().as_str().eq(id));
    assert_eq!(prior.issuance(), original.issuance());
    assert_eq!(prior.digest(), original.digest());
    prior
}

fn reply<'a>(body: &'a [u8], id: &'static str) -> Reply<'a> {
    Reply {
        replaces: Some(id),
        ..Reply::new(Purpose::NewOrder, body)
    }
}

fn create(
    s: &Session<'_>,
    response: &Reply<'_>,
    prior: &Predecessor,
) -> Result<OrderSnapshot, (FailureKind, Option<BindingConflict>)> {
    let names = DnsNames::parse(NAMES, s.client.limits()).unwrap();
    let input = OrderInput::new(names).replacing(&prior.approve().unwrap());
    let outcome = measured(|| run(s.client.new_order(&s.op(OPERATION, 2), &s.account, input)));
    order::created(response, outcome)
}

fn creation(body: &[u8]) -> Result<(), (FailureKind, Option<BindingConflict>)> {
    let replies = [reply(body, ID)];
    issuance(&replies, |s| {
        create(s, &replies[0], &predecessor(s, ID)).map(drop)
    })
}

fn generated(input: &[u8]) -> [Result<(), ResumeError>; 2] {
    let choice = input.first().copied().unwrap_or_default();
    let id = if choice & 128 == 0 { ID } else { MAX_ID };
    let mut first = document("ready");
    first["replaces"] = json!(id);
    // RFC 3339 §5.6. V1 must preserve this instant in UTC, including fractions.
    first["notBefore"] = json!("2026-12-18T02:00:00.5000+02:00");
    if choice & 8 != 0 {
        first["profile"] = json!("Default-Case");
    }
    let mut next = first.clone();
    next["authorizations"] = json!([OTHER, AUTH]);
    if choice & 16 != 0 {
        next["status"] = json!("valid");
        next["certificate"] = json!(CERTIFICATE);
    }
    let conflict = discrepancy(choice, &next);
    let body = to_vec(&first).unwrap();
    let read = to_vec(&next).unwrap();
    let mut replies = vec![reply(&body, id), Reply::new(Purpose::ReadOrder, &read)];
    if let Some((wire, _)) = &conflict {
        replies.push(Reply::new(Purpose::ReadOrder, wire));
    }
    issuance(&replies, |s| {
        let prior = predecessor(s, id);
        let created = create(s, &replies[0], &prior).expect("replacement refused");
        let creation = created.observation().observed_by();
        prior.withdraw();
        assert_eq!(prior.approve().unwrap_err(), FailureKind::PolicyDenied);
        let (restored, raw) = records::exercise(s, &prior, &created, input);
        let later = measured(|| run(s.client.read_order(&s.op(8, 1), &s.account, &restored)));
        let observed = replies[1].check(&later);
        assert_ne!(observed, creation);
        assert!(created.ready().is_none());
        let current = later.expect("historical read refused").value;
        order::compare(&current, &next, creation, observed, Some(id));
        let history = current.reference().intent().predecessor().unwrap();
        assert!(history.is_withdrawn());
        if let Some((_, expected)) = &conflict {
            let result = measured(|| {
                run(s
                    .client
                    .read_order(&s.op(9, 1), &s.account, current.reference()))
            });
            let last = replies[2].check(&result);
            assert_ne!(last, observed);
            let failure = result.unwrap_err();
            assert_eq!(failure.effect, Certainty::NotApplicable);
            assert_eq!(failure.kind, FailureKind::BindingMismatch);
            assert_eq!(failure.evidence.binding_conflict, Some(*expected));
            assert!(current.ready().is_none() && current.certificate().is_none());
        }
        s.check_digest(None);
        raw
    })
}

// A changed immutable URL wins over a simultaneous missing echo (design §7.1).
fn discrepancy(choice: u8, valid: &Value) -> Option<(Vec<u8>, BindingConflict)> {
    let variant = choice & 3;
    if variant == 0 {
        return None;
    }
    let mut changed = valid.clone();
    if variant == 2 {
        changed["replaces"] = json!("AQID.AIE");
    } else {
        changed.as_object_mut().unwrap().remove("replaces");
    }
    let conflict = if variant == 3 {
        changed["authorizations"][0] = json!("https://ca.example/auth?x=/");
        BindingConflict::Confirmed
    } else {
        BindingConflict::Provisional
    };
    Some((to_vec(&changed).unwrap(), conflict))
}
