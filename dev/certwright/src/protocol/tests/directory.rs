//! RFC 8555 §7.1.1, RFC 9773 §3, ACME Profiles draft 03 §3 and local discovery policy.

use crate::{DirectoryData, FailureKind, Limits, Purpose, Target, protocol::directory};

use super::{limits, routing};

const REQUIRED: &str = r#""newNonce":"https://ca.example/n","newAccount":"https://ca.example/a","newOrder":"https://ca.example/o""#;

fn decode(input: &str, caps: &Limits) -> Result<DirectoryData, FailureKind> {
    directory(input.as_bytes(), &routing(caps), caps)
}

fn extra(member: &str, caps: &Limits) -> Result<DirectoryData, FailureKind> {
    decode(&format!("{{{REQUIRED},{member}}}"), caps)
}

fn metadata(member: &str, caps: &Limits) -> Result<DirectoryData, FailureKind> {
    extra(&format!(r#""meta":{{{member}}}"#), caps)
}

#[test]
fn missing_optional_and_unsupported_capabilities_are_distinct() {
    let caps = limits();
    let data = decode(&format!("{{{REQUIRED}}}"), &caps).unwrap();
    assert!(data.missing_key_change());
    assert!(data.unsupported_key_change().is_none());
    assert!(data.unsupported_new_authz().is_none());
    assert!(data.revoke_cert().is_none());
    assert!(data.renewal_info().is_none());
    assert!(data.terms_of_service().is_none());
    assert!(data.website().is_none());
    assert!(!data.external_account_required());
    assert_eq!(data.caa_identities().len(), 0);
    assert!(data.profiles().is_empty());

    let observation = extra(
        r#"
        "keyChange":"https://unsupported.example/key",
        "newAuthz":"https://unsupported.example/preauth",
        "future":{"endpoint":"https://foreign.example/x"},
        "meta":{"extra":false,"externalAccountRequired":true,
                "termsOfService":"data:text/plain,terms",
                "website":"https://www.example/path?A=%2F",
                "caaIdentities":["Issuer.Example","other.example"]}
    "#,
        &caps,
    )
    .unwrap();
    assert!(!observation.missing_key_change());
    assert_eq!(
        observation.unsupported_key_change(),
        Some("https://unsupported.example/key")
    );
    assert_eq!(
        observation.unsupported_new_authz(),
        Some("https://unsupported.example/preauth")
    );
    assert!(observation.external_account_required());
    assert_eq!(
        observation.caa_identities(),
        ["Issuer.Example", "other.example"]
    );
    assert_eq!(observation.unknown_capabilities(), ["future"]);
    assert_eq!(observation.unknown_metadata(), ["extra"]);
    assert_eq!(
        observation.website().unwrap().display_url(),
        Some("https://www.example/path?A=%2F")
    );
    let terms = observation.terms_of_service().unwrap();
    assert_eq!(terms.as_str(), "data:text/plain,terms");
    assert_eq!(terms.display_url(), None);
    assert!(data.same_endpoints(&observation));
}

#[test]
fn every_executable_spelling_and_optional_presence_affects_equality() {
    let caps = limits();
    let base = decode(&format!("{{{REQUIRED}}}"), &caps).unwrap();
    let reordered = decode(r#"{"newOrder":"https://ca.example/o","newNonce":"https://ca.example/n","newAccount":"https://ca.example/a"}"#, &caps).unwrap();
    assert!(base.same_endpoints(&reordered));
    for part in ["/n", "/a", "/o"] {
        let changed = REQUIRED.replace(part, &format!("{part}?"));
        assert!(!base.same_endpoints(&decode(&format!("{{{changed}}}"), &caps).unwrap()));
    }
    let revoke = extra(r#""revokeCert":"https://ca.example/r""#, &caps).unwrap();
    let renewal = extra(r#""renewalInfo":"https://ca.example/ari/""#, &caps).unwrap();
    let both = extra(
        r#""revokeCert":"https://ca.example/r","renewalInfo":"https://ca.example/ari/""#,
        &caps,
    )
    .unwrap();
    assert!(!base.same_endpoints(&revoke));
    assert!(!base.same_endpoints(&renewal));
    assert!(!revoke.same_endpoints(&both));
    assert!(!renewal.same_endpoints(&both));
    assert_eq!(
        both.renewal_info().unwrap().as_str(),
        "https://ca.example/ari/"
    );
    assert_eq!(both.revoke_cert().unwrap().as_str(), "https://ca.example/r");
    for url in [
        "https://ca.example/r?",
        "https://CA.example/r",
        "https://ca.example:443/r",
    ] {
        let changed = extra(&format!(r#""revokeCert":"{url}""#), &caps).unwrap();
        assert!(!revoke.same_endpoints(&changed));
    }
}

#[test]
fn invalid_or_duplicate_endpoint_and_metadata_members_fail_closed() {
    let caps = limits();
    for path in ["acme%c0%afadmin", "%C0%AE%C0%AE/admin"] {
        let endpoint = REQUIRED.replace("ca.example/o", &format!("ca.example/{path}"));
        assert_eq!(
            decode(&format!("{{{endpoint}}}"), &caps).unwrap_err(),
            FailureKind::InvalidResponse
        );
    }
    for field in REQUIRED.split(',') {
        let missing = REQUIRED
            .split(',')
            .filter(|&item| item != field)
            .collect::<Vec<_>>()
            .join(",");
        assert!(decode(&format!("{{{missing}}}"), &caps).is_err());
    }
    for value in [
        "null",
        r#""/relative""#,
        r#""http://ca.example/x""#,
        r#""https://ca.example/%2e""#,
    ] {
        for key in ["keyChange", "newAuthz", "revokeCert", "renewalInfo"] {
            assert!(extra(&format!(r#""{key}":{value}"#), &caps).is_err());
        }
    }
    for extra_field in [
        r#""new\u004frder":"https://ca.example/x""#,
        r#""renewalInfo":"https://ca.example/ari?""#,
        r#""renewalInfo":"https://ca.example/ari?x=1""#,
        r#""renewalInfo":"https://ca.example/ari#fragment""#,
        r#""meta":null"#,
        r#""meta":[]"#,
        r#""meta":{"future":{"x":1,"\u0078":2}}"#,
        r#""future":{"ignored":[{"same":true,"same":false}]}"#,
    ] {
        assert_eq!(
            extra(extra_field, &caps).unwrap_err(),
            FailureKind::InvalidResponse
        );
    }
    let repeated = REQUIRED.replace("/o", "/a");
    assert!(decode(&format!("{{{repeated}}}"), &caps).is_err());
    for bad in [
        r#""profiles":[]"#,
        r#""profiles":{"p":null}"#,
        r#""profiles":{"p":"a","\u0070":"b"}"#,
        r#""externalAccountRequired":"true""#,
        r#""caaIdentities":null"#,
        r#""caaIdentities":["a..b"]"#,
        r#""caaIdentities":["é.example"]"#,
        r#""termsOfService":false"#,
        r#""website":null"#,
    ] {
        assert!(metadata(bad, &caps).is_err());
    }
}

#[test]
fn exact_targets_are_authorized_for_their_individual_purpose() {
    let caps = limits();
    let target = Target::parse("https://other.example/ari", &caps).unwrap();
    let policy = routing(&caps)
        .with_origin(Purpose::RenewalInfo, &target)
        .unwrap();
    let text = format!(r#"{{{REQUIRED},"renewalInfo":"https://other.example/ari"}}"#);
    assert_eq!(decode(&text, &caps).unwrap_err(), FailureKind::PolicyDenied);
    let data = directory(text.as_bytes(), &policy, &caps).unwrap();
    assert_eq!(data.renewal_info(), Some(&target));
    let foreign = text.replace("ca.example/a", "other.example/a");
    assert_eq!(
        directory(foreign.as_bytes(), &policy, &caps).unwrap_err(),
        FailureKind::PolicyDenied
    );
    let exact = REQUIRED.replace("ca.example/o", "CA.example:443/o?k=%2b&k=%2B");
    let checked = decode(&format!("{{{exact}}}"), &caps).unwrap();
    assert_eq!(
        checked.new_order().as_str(),
        "https://CA.example:443/o?k=%2b&k=%2B"
    );
}

#[test]
fn profiles_preserve_decoded_spelling_and_never_promote_descriptions() {
    let caps = limits();
    let data = metadata(
        r#""profiles":{
        "é":"data:text/plain,ok","e\u0301":"https://example.test/p#description",
        "É":"legacy text"," spaced ":"<markup>"
    }"#,
        &caps,
    )
    .unwrap();
    let profiles = data.profiles();
    assert_eq!(profiles.len(), 4);
    assert_eq!(profiles[0].name(), "é");
    assert_eq!(profiles[1].name(), "e\u{301}");
    assert_eq!(profiles[2].name(), "É");
    assert_eq!(profiles[3].name(), " spaced ");
    assert_eq!(profiles[0].descriptor(), "data:text/plain,ok");
    assert!(!profiles[0].is_legacy());
    assert!(!profiles[1].is_legacy());
    assert!(profiles[2].is_legacy());
    assert!(profiles[3].is_legacy());
    for name in ["", r"\u0000", r"x\u007F", r"\u0085", r"\u009F"] {
        assert!(metadata(&format!(r#""profiles":{{"{name}":"ok"}}"#), &caps).is_err());
    }
}

#[test]
fn decoded_name_descriptor_and_count_limits_are_independent() {
    let caps = limits();
    for (suffix, ok) in [("a", true), ("ab", true), ("abc", false)] {
        let name = format!("{}{suffix}", r"\u00e9".repeat(127));
        let input = format!(r#""profiles":{{"{name}":"x"}}"#);
        assert_eq!(metadata(&input, &caps).is_ok(), ok);
    }
    for (size, ok) in [(4_095, true), (4_096, true), (4_097, false)] {
        let profiles = format!(r#""profiles":{{"p":"{}"}}"#, "x".repeat(size));
        assert_eq!(metadata(&profiles, &caps).is_ok(), ok);
    }
    for (count, ok) in [(127, true), (128, true), (129, false)] {
        let items = (0..count)
            .map(|i| format!(r#""p{i}":"x""#))
            .collect::<Vec<_>>()
            .join(",");
        assert_eq!(
            metadata(&format!(r#""profiles":{{{items}}}"#), &caps).is_ok(),
            ok
        );
        let names = vec![r#""ca.example""#; count].join(",");
        assert_eq!(
            metadata(&format!(r#""caaIdentities":[{names}]"#), &caps).is_ok(),
            ok
        );
    }
    let small = caps
        .with_profiles(1)
        .unwrap()
        .with_profile_name_bytes(2)
        .unwrap()
        .with_profile_descriptor_bytes(2)
        .unwrap()
        .with_caa_identities(1)
        .unwrap();
    assert!(metadata(r#""profiles":{"é":"é"}"#, &small).is_ok());
    for input in [
        r#""profiles":{"éé":"x"}"#,
        r#""profiles":{"p":"éx"}"#,
        r#""profiles":{"p":"x","q":"y"}"#,
        r#""caaIdentities":["ca","cb"]"#,
    ] {
        assert!(metadata(input, &small).is_err());
    }
    let keys = limits().with_json_key_bytes(10).unwrap();
    assert!(metadata(r#""profiles":{"1234567890":"ok"}"#, &keys).is_ok());
    assert!(metadata(r#""profiles":{"12345678901":"ok"}"#, &keys).is_err());
}

#[test]
fn discovery_size_caps_cover_unknown_capability_names_and_body_padding() {
    let caps = limits();
    let mut body = format!("{{{REQUIRED}}}").into_bytes();
    for (n, ok) in [(65_535, true), (65_536, true), (65_537, false)] {
        body.resize(n, b' ');
        assert_eq!(directory(&body, &routing(&caps), &caps).is_ok(), ok);
    }
    let smaller = caps.with_json_key_bytes(11).unwrap();
    let valid = extra(r#""0123456789a":{"discarded":true}"#, &smaller).unwrap();
    assert_eq!(valid.unknown_capabilities(), ["0123456789a"]);
    assert!(extra(r#""0123456789ab":null"#, &smaller).is_err());
    assert!(metadata(r#""0123456789ab":null"#, &smaller).is_err());
}

#[test]
fn unsafe_metadata_stays_inert_and_out_of_nested_debug_output() {
    for unsafe_url in [
        "http://ca.example/x",
        "https://user@ca.example/",
        "https://ca.example/#",
        "https://ca.example/%ZZ",
        r"https://ca.example/\u0000",
        "relative",
    ] {
        let input = format!(r#""termsOfService":"{unsafe_url}","website":"{unsafe_url}""#);
        let data = metadata(&input, &limits()).unwrap();
        assert!(data.website().unwrap().display_url().is_none());
        assert!(data.terms_of_service().unwrap().display_url().is_none());
    }
    let data = extra(r#""private-MARKER":true,"meta":{"termsOfService":"https://ca.example/private-MARKER","profiles":{"private-MARKER":"private-MARKER"}} "#, &limits()).unwrap();
    assert!(
        !format!(
            "{data:#?} {:?} {:?}",
            data.profiles(),
            data.terms_of_service()
        )
        .contains("private-MARKER")
    );
}
