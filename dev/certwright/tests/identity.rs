//! Downstream checks for connector identity and diagnostic boundaries.

use std::error::Error;

use certwright::{AdapterError, FailureKind, Method, ProductVersion, TransportIdentity};

#[test]
fn product_fields_have_one_separator_and_a_byte_ceiling() {
    for value in [
        "", "/", "/x", "x", "x/", "x/y/z", "x/+1", "x/1 ", " x/1", "x/\t1", "a\r\nb/1", "é/1",
    ] {
        let error = ProductVersion::new(value).unwrap_err();
        assert_eq!(error.to_string(), "invalid product or version");
        assert!(error.source().is_none());
    }
    for (bytes, valid) in [(63_usize, true), (64, true), (65, false)] {
        let value = format!("{}/0", "X".repeat(bytes.saturating_sub(2)));
        assert_eq!(ProductVersion::new(&value).is_ok(), valid);
    }
}

#[test]
fn identification_is_explicit_and_never_appears_in_debug_output() {
    let connector = ProductVersion::new("Marker_Client/10.2-rc").unwrap();
    let caller = ProductVersion::new("Marker_App/2").unwrap();
    let expected = concat!(
        "certwright/",
        env!("CARGO_PKG_VERSION"),
        " Marker_Client/10.2-rc"
    );
    assert!(!format!("{connector:?}").contains("Marker"));
    assert_eq!(
        TransportIdentity::new(connector.clone(), None).user_agent(),
        expected
    );
    let agent = TransportIdentity::new(connector, Some(caller));
    assert_eq!(agent.user_agent(), format!("{expected} Marker_App/2"));
    assert!(!format!("{agent:#?}").contains("Marker"));
}

#[test]
fn method_tokens_and_transport_failures_are_finite() {
    assert_eq!(Method::Get.as_str(), "GET");
    assert_eq!(Method::Head.as_str(), "HEAD");
    assert_eq!(Method::Post.as_str(), "POST");
    for (error, kind) in [
        (AdapterError::Failed, FailureKind::Transport),
        (AdapterError::TlsCertificate, FailureKind::TlsCertificate),
        (AdapterError::InvalidResponse, FailureKind::InvalidResponse),
        (AdapterError::PolicyDenied, FailureKind::PolicyDenied),
        (AdapterError::Deadline, FailureKind::Deadline),
        (AdapterError::Cancelled, FailureKind::Cancelled),
        (AdapterError::BudgetExhausted, FailureKind::BudgetExhausted),
    ] {
        assert_eq!(error.transport_kind(), kind);
        assert!(error.source().is_none());
        assert_ne!(error.to_string(), "");
    }
}

#[test]
fn tls_diagnostics_expose_only_the_category() {
    let error = AdapterError::TlsCertificate;
    let kind = error.transport_kind();
    assert_eq!(
        error.to_string(),
        "TLS server certificate validation failed"
    );
    assert_eq!(
        kind.to_string(),
        "ACME server TLS certificate validation failed"
    );
    assert_eq!(
        format!("{error:?} {kind:?}"),
        "TlsCertificate TlsCertificate"
    );
    assert!(error.source().is_none() && kind.source().is_none());
}
