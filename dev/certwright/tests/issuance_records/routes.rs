//! Purpose isolation, exact parent bindings and current route checks.
//! RFC 8555 §§6.4, 7.1.3, 7.4 and 7.5, design §§3.1, 4.2 and 10.1.

use certwright::{
    AuthorizationRecord, AuthorizationRecordFields, CertificateRecord, ChallengeRecord,
    OrderRecord, ProvisionalOrderRecord, Purpose, ResumeError, RoutingPolicy,
};
use serde_json::{json, to_vec};

use super::{
    AUTH, CERT, CHALLENGE, Context, LOCATION, PROFILE, Resource, account, id, observed, reference,
    target, version,
};

const REMOTE: &str = "https://secondary.example/path?exact=%2F";

fn location(actual: Purpose, required: Purpose, default: &str) -> &str {
    if actual == required { REMOTE } else { default }
}

#[test]
fn secondary_origins_must_remain_approved_for_the_exact_purpose() {
    let cx = Context::new();
    for purpose in [
        Purpose::ReadAccount,
        Purpose::ReadOrder,
        Purpose::ReadAuthorization,
        Purpose::Finalize,
        Purpose::Download,
    ] {
        let policy = |grant| {
            cx.routes
                .clone()
                .with_origin(grant, &target(REMOTE))
                .unwrap()
        };
        let routes = policy(purpose);
        let denied = policy(Purpose::NewOrder);
        let parent = account(
            &routes,
            version(3),
            location(purpose, Purpose::ReadAccount, "https://ca.example/account"),
            13,
        );
        let url = location(purpose, Purpose::ReadOrder, LOCATION);
        let trusted = reference(
            &parent,
            cx.trusted.intent().names().clone(),
            Some(PROFILE),
            url,
            &routes,
        );
        let auth = location(purpose, Purpose::ReadAuthorization, AUTH);
        let cert = location(purpose, Purpose::Download, CERT);
        let mut fields = Resource::Order.fields();
        fields.insert("url".to_owned(), json!(url));
        fields.insert("authorizations".to_owned(), json!([auth]));
        fields.insert("certificate".to_owned(), json!(cert));
        if purpose == Purpose::Finalize {
            fields.insert("finalize".to_owned(), json!(REMOTE));
        }
        let bytes = to_vec(&fields).unwrap();
        let decode = |routes: &_| {
            OrderRecord::decode(&bytes, version(1), &parent, &trusted, routes, &cx.limits)
        };
        let order = decode(&routes).unwrap();
        assert_eq!(decode(&denied).unwrap_err(), ResumeError::PolicyDenied);
        assert_eq!(
            OrderRecord::new(
                version(1),
                &parent,
                order.reference(),
                observed(),
                &denied,
                &cx.limits,
            )
            .unwrap_err(),
            ResumeError::PolicyDenied
        );
        // A provisional reference has no finalize, authorization or certificate URLs.
        let provisional = ProvisionalOrderRecord::new(
            version(1),
            &parent,
            &trusted,
            observed(),
            &denied,
            &cx.limits,
        );
        assert_eq!(
            provisional.is_err(),
            matches!(purpose, Purpose::ReadAccount | Purpose::ReadOrder)
        );

        check_descendants(&cx, &order, &routes, &denied, auth, cert);
    }
}

fn check_descendants(
    cx: &Context,
    order: &OrderRecord,
    routes: &RoutingPolicy,
    denied: &RoutingPolicy,
    auth: &str,
    cert: &str,
) {
    let authorization = |routes: &RoutingPolicy| {
        AuthorizationRecord::new(
            version(7),
            order,
            &target(auth),
            AuthorizationRecordFields {
                name: cx.authorization.name(),
                status: "pending",
                expires: None,
            },
            observed(),
            routes,
            &cx.limits,
        )
    };
    assert_eq!(
        authorization(denied).unwrap_err(),
        ResumeError::PolicyDenied
    );
    let checked = authorization(routes).unwrap();
    assert_eq!(
        ChallengeRecord::new(
            version(8),
            &checked,
            &target(CHALLENGE),
            "pending",
            observed(),
            denied,
            &cx.limits,
        )
        .unwrap_err(),
        ResumeError::PolicyDenied
    );

    let certificate = |routes: &RoutingPolicy| {
        CertificateRecord::new(
            version(9),
            order,
            &target(cert),
            id(10),
            observed(),
            routes,
            &cx.limits,
        )
    };
    assert_eq!(certificate(denied).unwrap_err(), ResumeError::PolicyDenied);
    assert!(certificate(routes).is_ok());
}
