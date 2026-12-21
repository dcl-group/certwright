//! RFC 8555 §§7.3.1 and 7.3.4. Access to an account and proof of its association are distinct.

use std::sync::Arc;

use aws_lc_rs::{
    hmac::{self, HMAC_SHA256},
    rand::SystemRandom,
};
use base64ct::{Base64UrlUnpadded, Encoding};
use certwright::{
    Account, AccountLookup, AccountOrigin, AccountRole, AccountSnapshot, Certainty, ContactUpdate,
    Contacts, DirectorySnapshot, EabHandle, ExternalAssociation, FailureKind, KeyFingerprint,
    Outcome, PendingAccount, Purpose, RecordId, RecordVersion, Registration, Scope, Target,
    TermsConsent,
};
use serde_json::json;
use zeroize::Zeroizing;

use super::peer::{ACCOUNT, LOOKUP, Peer, REGISTER, Reply, VALID, both, local, masked, post};

// RFC 8555 §7.3.4 and design §5.1. Preserve spaces, quotes, case and backslash.
const EXTERNAL: &str = r#" private-tenant "WEST"\01 "#;
const CONTACT: &str = "mailto:private-owner%3Fops@unit.example";
const REQUIRED: &str = r#""externalAccountRequired":true"#;

// RFC 7515 §2, RFC 4648 §5.
fn encoded(bytes: &[u8]) -> String {
    let mut buffer = vec![0; Base64UrlUnpadded::encoded_len(bytes)];
    Base64UrlUnpadded::encode(bytes, &mut buffer)
        .unwrap()
        .to_owned()
}

fn directory(p: &Peer) -> DirectorySnapshot {
    let terms = p.url("/private-terms");
    p.discover(&format!(r#"{REQUIRED},"termsOfService":"{terms}""#))
}

#[derive(Clone, Copy)]
enum Echo {
    Exact,
    Missing,
    Changed,
    Protected,
    Payload,
    Extra,
    Duplicate,
}

fn submit(
    p: &Peer,
    directory: &DirectorySnapshot,
    status: u16,
    echo: Echo,
) -> Outcome<AccountSnapshot> {
    // RFC 7518 §§3.2 and 6.2.1, RFC 7638 §3. Form the oracle from the provisioner's
    // uncompressed point, independently of the client's JWK and registration encoders.
    let key = hmac::Key::generate(HMAC_SHA256, &SystemRandom::new()).unwrap();
    let jwk = json!({
        "crv": "P-256", "kty": "EC",
        "x": encoded(&p.point[1..33]), "y": encoded(&p.point[33..]),
    });
    let header = json!({"alg": "HS256", "kid": EXTERNAL, "url": p.url(REGISTER)});
    let protected = encoded(header.to_string().as_bytes());
    let payload = encoded(jwk.to_string().as_bytes());
    let mac = hmac::sign(&key, format!("{protected}.{payload}").as_bytes());
    let signature = Zeroizing::new(encoded(mac.as_ref()));
    let tag = signature.as_str();
    // RFC 7515 §7.2.2. Compare the exact outbound serialization. Reorder the response,
    // preserving the strings and introducing whitespace outside the authenticated bytes.
    let request = Zeroizing::new(format!(
        r#"{{"contact":["{CONTACT}"],"termsOfServiceAgreed":true,"externalAccountBinding":{{"payload":"{payload}","protected":"{protected}","signature":"{tag}"}}}}"#
    ));
    let mut changed = signature.clone();
    changed.replace_range(..1, if tag.starts_with('A') { "B" } else { "A" });
    let reflected = if matches!(echo, Echo::Changed) {
        changed.as_str()
    } else {
        tag
    };
    // RFC 7515 §§2 and 5.1. Equivalent decoded JSON cannot replace a signed segment.
    // Append one space inside just one of the two encoded JSON documents. Keep the
    // original MAC and independently checked request unchanged.
    let protected_echo = if matches!(echo, Echo::Protected) {
        encoded(format!("{header} ").as_bytes())
    } else {
        protected.clone()
    };
    let payload_echo = if matches!(echo, Echo::Payload) {
        encoded(format!("{jwk} ").as_bytes())
    } else {
        payload.clone()
    };
    let extra = match echo {
        Echo::Extra => r#","header":{}"#.to_owned(),
        Echo::Duplicate => format!(r#","payl\u006fad":"{payload}""#),
        _ => String::new(),
    };
    let body = Zeroizing::new(if matches!(echo, Echo::Missing) {
        VALID.to_owned()
    } else {
        format!(
            r#"{{"status":"valid","externalAccountBinding":{{ "signature":"{reflected}", "protected":"{protected_echo}", "payload":"{payload_echo}"{extra} }} }}"#
        )
    });
    let handle = EabHandle::new(
        p.client.scope().clone(),
        directory.data().new_account().clone(),
        p.claim.fingerprint(),
        EXTERNAL,
        Arc::new(key.clone()),
        32,
        p.client.limits(),
    )
    .unwrap();
    masked(&handle);
    p.nonce("AQ");
    // RFC 8555 §§6.7 and 7.3.4. A generic refusal gives no binding disposition.
    let reply = if status == 403 {
        Reply::problem(
            403,
            r#"{"type":"urn:ietf:params:acme:error:unauthorized","status":403}"#,
        )
    } else {
        Reply::account(status, &body)
    };
    let step = p
        .jwk("AQ", &request, &reply.nonce("Ag"))
        .expect_eab(EXTERNAL, key, 32)
        .unwrap();
    p.queue(if status == 201 { step.effect() } else { step });

    let identity = p.identity(directory).require_external_association();
    let pending = PendingAccount::new(&identity).with_eab(&handle);
    let registration = Registration::new()
        .with_contacts(Contacts::new(&[CONTACT], p.client.limits()).unwrap())
        .with_consent(
            TermsConsent::approve(
                directory,
                &p.url("/private-terms"),
                Some("private-revision"),
            )
            .unwrap(),
        );
    masked(&registration);
    let result = p.run(p.client.register_account(&p.op(), &pending, registration));
    check_redaction(
        p,
        &result,
        &[
            tag,
            reflected,
            &payload,
            &protected,
            &payload_echo,
            &protected_echo,
        ],
    );
    result
}

fn check_redaction(p: &Peer, result: &Outcome<AccountSnapshot>, segments: &[&str]) {
    let diagnostics = match result {
        Ok(ok) => {
            // Design §10.1. A stored observation carries no binding segments, credentials,
            // contacts or consent. The caller authenticates its inventory independently.
            let version = RecordVersion::new(RecordId::new([7; 16]).unwrap(), 1);
            let record = ok
                .value
                .record(version, &p.routes, p.client.limits())
                .unwrap();
            masked(&record);
            let bytes = record.encode().unwrap();
            masked(&bytes);
            let text = str::from_utf8(bytes.as_bytes()).unwrap();
            for value in segments.iter().copied().chain([
                "externalAccountBinding",
                "private-",
                r#""contact""#,
            ]) {
                assert!(!text.contains(value), "sensitive value in saved account");
            }
            format!("{:#?} {:#?}", ok.value, ok.evidence)
        }
        Err(err) => format!("{err:#?} {:#?}", err.evidence),
    };
    for &secret in segments {
        assert!(
            !diagnostics.contains(secret),
            "signed binding leaked into diagnostics"
        );
    }
}

// RFC 8555 §§7.3.1 and 7.3.4, design §6.3. Verify both signed payloads under the same key.
#[test]
fn a_generic_refusal_and_lookup_miss_leave_the_eab_registration_pending() {
    both(5, &[], |p| {
        let directory = directory(p);
        let failure = submit(p, &directory, 403, Echo::Missing).unwrap_err();
        assert_eq!(failure.kind, FailureKind::Acme);
        let row = post(
            &failure.evidence,
            Purpose::NewAccount,
            403,
            Certainty::Unknown,
        );
        assert!(row.rejection.is_none() && failure.evidence.operator_action().is_none());
        assert!(failure.evidence.provisional_account.is_none());
        assert_eq!(p.role(), AccountRole::Pending);

        let absent = r#"{"type":"urn:ietf:params:acme:error:accountDoesNotExist","status":400}"#;
        // Discard the nonce from the error response before lookup (design §5.2).
        p.nonce("Aw");
        p.queue(p.jwk("Aw", LOOKUP, &Reply::problem(400, absent)));
        let identity = p.identity(&directory).require_external_association();
        let lookup = p.run(p.client.lookup_account(&p.op(), &identity)).unwrap();
        post(
            &lookup.evidence,
            Purpose::NewAccount,
            400,
            Certainty::NotApplicable,
        );
        assert!(matches!(lookup.value, AccountLookup::Absent));
        assert_ne!(failure.evidence.operation, lookup.evidence.operation);
        assert_eq!(p.role(), AccountRole::Pending);
        let pin = row.pin.as_ref().unwrap();
        assert!(pin.id.is_some() && pin.released.is_none());
    });
}

#[test]
fn exact_creation_reflection_survives_member_reordering_but_a_lookup_proves_only_login() {
    both(4, &[3], |p| {
        let directory = directory(p);
        let created = submit(p, &directory, 201, Echo::Exact).unwrap();
        post(
            &created.evidence,
            Purpose::NewAccount,
            201,
            Certainty::Confirmed,
        );
        assert!(matches!(created.value.origin(), AccountOrigin::Created));
        assert_eq!(
            created.value.reference().reference().association(),
            ExternalAssociation::Reflected
        );
        assert!(created.value.usable().is_some() && created.value.contacts().is_none());
        p.commit(&created.value);

        // A warm JWK lookup sends neither agreement nor a second binding.
        p.queue(p.jwk("Ag", LOOKUP, &Reply::account(200, VALID)));
        let identity = p.identity(&directory).require_external_association();
        let recovered = p.run(p.client.lookup_account(&p.op(), &identity)).unwrap();
        post(
            &recovered.evidence,
            Purpose::NewAccount,
            200,
            Certainty::NotApplicable,
        );
        let AccountLookup::Found(hit) = recovered.value else {
            panic!("missing existing account")
        };
        assert_eq!(
            hit.reference().reference().association(),
            ExternalAssociation::Unproven
        );
        assert!(hit.usable().is_none());
    });
}

#[test]
fn existing_account_ignores_submitted_values_even_if_the_response_repeats_the_binding() {
    both(6, &[6], |p| {
        let directory = directory(p);
        let existing = submit(p, &directory, 200, Echo::Exact).unwrap();
        post(
            &existing.evidence,
            Purpose::NewAccount,
            200,
            Certainty::Confirmed,
        );
        assert!(matches!(existing.value.origin(), AccountOrigin::Existing));
        let reference = existing.value.reference().reference();
        assert_eq!(reference.association(), ExternalAssociation::Unproven);
        assert!(existing.value.usable().is_none() && existing.value.contacts().is_none());
        p.commit(&existing.value);

        // Only a separate, trusted caller decision and a new signed read can lift this gate.
        let saved = reference.with_verified_external_association();
        let restored = p.client.resume_account(&p.op(), &p.signer, &saved).unwrap();
        let identity = p.identity(&directory).require_external_association();
        p.nonce("Aw");
        p.queue(p.kid("Aw", "", &Reply::json(200, VALID).nonce("BA")));
        let refreshed = p
            .run(
                p.client
                    .read_account(&p.op(), &Account::new(&identity, &restored.value)),
            )
            .unwrap();
        post(
            &refreshed.evidence,
            Purpose::ReadAccount,
            200,
            Certainty::NotApplicable,
        );
        assert_eq!(
            refreshed.value.reference().reference().association(),
            ExternalAssociation::Attested
        );
        // RFC 8555 §7.3.2. The directory still has terms and requires EAB for registration.
        // Neither the approval nor any part of the credential belongs in this update.
        let account = Account::new(&identity, refreshed.value.usable().unwrap());
        let reply = Reply::json(200, r#"{"status":"valid","contact":[]}"#);
        p.queue(p.kid("BA", r#"{"contact":[]}"#, &reply).effect());
        let update = p
            .run(p.client.update_contacts(
                &p.op(),
                &account,
                ContactUpdate::clear(p.client.scope()),
            ))
            .unwrap();
        post(
            &update.evidence,
            Purpose::UpdateContacts,
            200,
            Certainty::Confirmed,
        );
        assert_eq!(
            update.value.reference().reference().association(),
            ExternalAssociation::Attested
        );
        assert_eq!(reference.association(), ExternalAssociation::Unproven);
    });
}

#[test]
fn missing_changed_or_unprotected_reflection_cannot_confirm_association() {
    for echo in [
        Echo::Missing,
        Echo::Changed,
        Echo::Protected,
        Echo::Payload,
        Echo::Extra,
        Echo::Duplicate,
    ] {
        both(3, &[3], |p| {
            let directory = directory(p);
            let failure = submit(p, &directory, 201, echo).unwrap_err();
            assert_eq!(failure.kind, FailureKind::InvalidResponse);
            assert_eq!(failure.effect, Certainty::Unknown);
            let row = post(
                &failure.evidence,
                Purpose::NewAccount,
                201,
                Certainty::Unknown,
            );
            assert!(row.pin.as_ref().unwrap().released.is_none());
            let location = failure.evidence.provisional_account.as_ref().unwrap();
            assert!(location.as_str().eq(&p.url(ACCOUNT)));
        });
    }
}

// RFC 8555 §§7.3 and 7.3.4. A 200 may ignore submitted binding values. The object
// must still pass structural validation. A valid account and proof remain separate.
#[test]
fn an_existing_account_has_no_creation_proof_even_for_a_changed_segment() {
    for echo in [Echo::Missing, Echo::Changed, Echo::Protected, Echo::Payload] {
        both(3, &[], |p| {
            let directory = directory(p);
            let hit = submit(p, &directory, 200, echo).unwrap();
            post(
                &hit.evidence,
                Purpose::NewAccount,
                200,
                Certainty::Confirmed,
            );
            assert_eq!(hit.value.origin(), AccountOrigin::Existing);
            assert_eq!(
                hit.value.reference().reference().association(),
                ExternalAssociation::Unproven
            );
            assert!(hit.value.usable().is_none());
        });
    }
    for echo in [Echo::Extra, Echo::Duplicate] {
        both(3, &[], |p| {
            let directory = directory(p);
            let failure = submit(p, &directory, 200, echo).unwrap_err();
            assert_eq!(failure.kind, FailureKind::InvalidResponse);
            assert_eq!(failure.effect, Certainty::Unknown);
            post(
                &failure.evidence,
                Purpose::NewAccount,
                200,
                Certainty::Unknown,
            );
            assert!(
                failure
                    .evidence
                    .provisional_account
                    .as_ref()
                    .unwrap()
                    .as_str()
                    .eq(&p.url(ACCOUNT))
            );
        });
    }
}

#[test]
fn required_eab_and_exact_credential_scope_are_checked_before_key_access() {
    both(1, &[], |p| {
        let directory = p.discover(REQUIRED);
        let identity = p.identity(&directory);
        let missing = p
            .run(p.client.register_account(
                &p.op(),
                &PendingAccount::new(&identity),
                Registration::new(),
            ))
            .unwrap_err();
        local(&missing, FailureKind::InvalidInput, Certainty::Unsent);

        let scope = p.client.scope();
        let url = directory.data().new_account();
        let changed =
            Target::parse(&p.url("/register?tag=%2F&tag=%2F"), p.client.limits()).unwrap();
        let future = Scope::new(scope.provider(), 2, scope.directory().clone());
        let fingerprint = p.claim.fingerprint();
        for (binding, target, key) in [
            (&future, url, fingerprint),
            (scope, &changed, fingerprint),
            (scope, url, KeyFingerprint::from_v1([9; 32])),
        ] {
            let mac = hmac::Key::generate(HMAC_SHA256, &SystemRandom::new()).unwrap();
            let handle = EabHandle::new(
                binding.clone(),
                target.clone(),
                key,
                EXTERNAL,
                Arc::new(mac),
                32,
                p.client.limits(),
            )
            .unwrap();
            let denied = p
                .run(p.client.register_account(
                    &p.op(),
                    &PendingAccount::new(&identity).with_eab(&handle),
                    Registration::new(),
                ))
                .unwrap_err();
            local(&denied, FailureKind::BindingMismatch, Certainty::Unsent);
        }
        assert_eq!(p.identities(), 0);
    });
}

// RFC 8555 §7.3.4 and design §5.1. A provisioned key can outlive a tighter ID limit.
// Keep a mismatched credential separate from a matching one that exceeds the limit.
#[test]
fn a_tighter_id_limit_rejects_provisioned_input_before_signing_or_admission() {
    use super::peer::{configured, limits};
    let active = limits().with_eab_id_bytes(EXTERNAL.len() - 1).unwrap();
    configured(&active, None, 1, &[], |p| {
        let directory = p.discover(REQUIRED);
        let identity = p.identity(&directory);
        for (fingerprint, expected) in [
            (p.claim.fingerprint(), FailureKind::InvalidInput),
            (
                KeyFingerprint::from_v1([9; 32]),
                FailureKind::BindingMismatch,
            ),
        ] {
            let mac = hmac::Key::generate(HMAC_SHA256, &SystemRandom::new()).unwrap();
            let handle = EabHandle::new(
                p.client.scope().clone(),
                directory.data().new_account().clone(),
                fingerprint,
                EXTERNAL,
                Arc::new(mac),
                32,
                &limits(),
            )
            .unwrap();
            let denied = p
                .run(p.client.register_account(
                    &p.op(),
                    &PendingAccount::new(&identity).with_eab(&handle),
                    Registration::new(),
                ))
                .unwrap_err();
            local(&denied, expected, Certainty::Unsent);
            assert_eq!(p.identities(), 0);
        }
    });
}
