//! Public contact inputs under RFC 8555 §7.3, RFC 6068 §2 and design §6.2.
#![cfg(test)]

use std::{error::Error, time::Duration};

use certwright::{ContactError, ContactUpdate, Contacts, DirectoryUrl, Limits, ProviderId, Scope};

fn limits() -> Limits {
    Limits::new(Duration::from_secs(2), Duration::from_secs(10)).unwrap()
}

fn invalid(values: &[&str]) {
    for (index, value) in values.iter().enumerate() {
        assert_eq!(
            Contacts::new(&[value], &limits()).unwrap_err(),
            ContactError::InvalidUri,
            "case {index}"
        );
    }
}

#[test]
fn quoted_data_and_escaped_delimiters_keep_the_exact_wire_spelling() {
    // Fresh examples following RFC 6068 §§2, 5, 6.1 and 6.2. The escaped percent
    // followed by "0A" represents three data characters after one decoding pass.
    let values = [
        "MAILTO:ops+tag@Unit.Example",
        "mailto:%22service%40east%22@unit.example",
        "mailto:%22board%5C%5cdesk%22@unit.example",
        "mailto:%22say%5C%20%5c%22go%5C%22%22@unit.example",
        "mailto:route%3fbackup@unit.example",
        "mailto:%22east%2Cwest%3Bteam%22@unit.example",
        "mailto:team%2Fwest%26day%3D1%23tag@unit.example",
        "mailto:a%250Ab@unit.example",
        "mailto:ops%2Btag@Unit.Example",
        "MAILTO:ops+tag@Unit.Example",
    ];
    let checked = Contacts::new(&values, &limits()).unwrap();
    assert!(checked.as_slice().eq(&values));
    let update = ContactUpdate::replace(checked).unwrap();
    assert!(update.contacts().as_slice().eq(&values));
}

#[test]
fn a_mailto_contact_has_one_literal_address_separator_and_no_headers() {
    // RFC 3986 §§2.4, 3.4–3.5, RFC 6068 §§2 and 6.1, and RFC 8555 §7.3.
    invalid(&[
        "",
        "operator@unit.example",
        "/mailto:operator@unit.example",
        "mailto:",
        "mailto:@unit.example",
        "mailto:operator@",
        "mailto:operator%40unit.example",
        "mailto:operator@@unit.example",
        "mailto:operator@unit.example@other.example",
        "mailto:%22two@signs%22@unit.example",
        "mailto:one@unit.example,two@unit.example",
        "mailto:one,two@unit.example",
        "mailto:one%2Ctwo@unit.example",
        "mailto:%22one,two%22@unit.example",
        "mailto:one%40two@unit.example",
        "mailto:operator@unit.example,",
        "mailto:operator@unit.example?",
        "mailto:operator@unit.example?subject=renew",
        "mailto:?to=operator@unit.example",
        "mailto:operator@unit.example#",
        "mailto:operator@unit.example#section",
        "mailto://operator@unit.example",
        "mailto://host/one@unit.example",
        "mailto:/operator@unit.example",
        "mailto:a/b@unit.example",
        "mailto:a&b@unit.example",
        "mailto:a=b@unit.example",
        "mailto:%22a;b%22@unit.example",
        "mailto:a%2@unit.example",
        "mailto:a%G2@unit.example",
        "mailto:a@unit.example%",
    ]);
    for value in [
        "urn:example:operator",
        "x+private:unit",
        "https://unit.example/",
    ] {
        assert_eq!(
            Contacts::new(&[value], &limits()).unwrap_err(),
            ContactError::UnsupportedScheme
        );
    }
}

#[test]
fn dot_atoms_and_quoted_pairs_exclude_comments_folding_and_broken_quotes() {
    // RFC 5322 §§3.2.1, 3.2.3–3.2.4 with RFC 6068 §2 items 1–3.
    invalid(&[
        "mailto:.a@unit.example",
        "mailto:a..b@unit.example",
        "mailto:a%2E.b@unit.example",
        "mailto:a.@unit.example",
        "mailto:a(comment)@unit.example",
        "mailto:%3Ca@unit.example%3E",
        "mailto:a%20b@unit.example",
        "mailto:%22a%20b%22@unit.example",
        "mailto:\"a\"@unit.example",
        "mailto:%22a@unit.example",
        "mailto:a%22@unit.example",
        "mailto:%22a%22b%22@unit.example",
        "mailto:%22a%22.b@unit.example",
        "mailto:%22a%5C%22@unit.example",
        "mailto:%22a%5C%09b%22@unit.example",
        "mailto:%22a%0D%0A%20b%22@unit.example",
        "mailto:a\nb@unit.example",
        "mailto:a\0b@unit.example",
        "mailto: a@unit.example",
        "mailto:a@unit.example ",
    ]);
}

#[test]
fn raw_local_atoms_obey_both_uri_and_mailbox_syntax() {
    // RFC 3986 §§2.2–2.3, RFC 5322 §3.2.3 and RFC 6068 §2 item 1.
    // The single dot here separates two nonempty atoms. A plus stays literal.
    let limits = limits();
    for byte in 0..=127_u8 {
        let accepted = byte.is_ascii_alphanumeric() || b"-._~!$'*+".contains(&byte);
        let value = format!("mailto:a{}b@unit.example", char::from(byte));
        assert_eq!(
            Contacts::new(&[&value], &limits).is_ok(),
            accepted,
            "octet {byte}"
        );
    }
}

#[test]
fn every_single_escaped_octet_is_checked_in_its_own_component() {
    // RFC 5322 §§3.2.1, 3.2.3 and 3.2.4. Use the complement of "specials"
    // between two atom characters, where a single dot is also a valid separator.
    // RFC 6068 §2 item 4 disallows escaped ASCII in a domain name.
    let limits = limits();
    for byte in 0..=u8::MAX {
        let visible = (33..=126).contains(&byte);
        let atom = visible && !b"()<>[]:;@\\,\"".contains(&byte);
        let quoted = visible && !matches!(byte, b'"' | b'\\');
        let paired = (32..=126).contains(&byte);
        for triplet in [format!("%{byte:02X}"), format!("%{byte:02x}")] {
            for (address, accepted) in [
                (format!("mailto:a{triplet}b@unit.example"), atom),
                (format!("mailto:%22a{triplet}%22@unit.example"), quoted),
                (format!("mailto:%22a%5C{triplet}%22@unit.example"), paired),
                (format!("mailto:ops@a{triplet}b.example"), false),
            ] {
                let checked = Contacts::new(&[&address], &limits);
                assert_eq!(checked.is_ok(), accepted, "octet {byte}");
                if let Ok(contacts) = checked {
                    assert!(contacts.as_slice().eq(&[address]));
                }
            }
        }
    }
}

#[test]
fn utf8_and_domain_literals_use_component_specific_escape_rules() {
    // RFC 6068 §§2, 6.3, RFC 3629 §4 and RFC 6532 §3.2. No IDNA rewriting.
    let values = [
        "mailto:caf%C3%A9@unit.example",
        "mailto:%22%E6%9D%B1%40west%22@unit.example",
        "mailto:ops@b%C3%BCcher.example",
        "mailto:ops@xn--bcher-kva.example",
        "mailto:ops@%5B192.0.2.9%5d",
        "mailto:ops@%5bIPv6:2001:db8::9%5D",
    ];
    assert!(
        Contacts::new(&values, &limits())
            .unwrap()
            .as_slice()
            .eq(&values)
    );
    invalid(&[
        "mailto:café@unit.example",
        "mailto:ops@bücher.example",
        "mailto:ops@%75nit.example",
        "mailto:ops@%C3%BC%6Eit.example",
        "mailto:ops@unit%2eexample",
        "mailto:ops@unit..example",
        "mailto:ops@unit.example.",
        "mailto:ops@-unit.example",
        "mailto:ops@a_b.example",
        "mailto:ops@[192.0.2.9]",
        "mailto:ops@%5B%5D",
        "mailto:ops@%5Bbad%5Ctext%5D",
        "mailto:ops@%5Bbad%5Btext%5D",
        "mailto:ops@%5Bbad%00text%5D",
        "mailto:ops@%5B192.0.2.9",
        "mailto:ops@%5B192.0.2.9%5D.example",
    ]);
    for sequence in [
        "%80",
        "%C0%8A",
        "%C2%85",
        "%C2%A0",
        "%C3",
        "%E0%80%80",
        "%ED%A0%80",
        "%F4%90%80%80",
        "%FF",
    ] {
        invalid(&[
            &format!("mailto:a{sequence}b@unit.example"),
            &format!("mailto:%22a{sequence}b%22@unit.example"),
            &format!("mailto:ops@a{sequence}b.example"),
        ]);
    }
}

#[test]
fn dns_lengths_apply_to_the_domain_and_leave_the_uri_unchanged() {
    // Local DNS profile for RFC 5322 §3.4.1. UTS #46 §4.2 checks the encoded
    // label and whole name lengths independently of the contact byte ceiling.
    let limits = limits();
    for length in [62, 63, 64] {
        let value = format!("mailto:ops@{}.example", "A".repeat(length));
        assert_eq!(Contacts::new(&[&value], &limits).is_ok(), length <= 63);
    }
    let label = "b".repeat(63);
    for length in [60, 61, 62] {
        let domain = format!("{label}.{label}.{label}.{}", "C".repeat(length));
        let value = format!("mailto:ops@{domain}");
        let result = Contacts::new(&[&value], &limits);
        assert_eq!(result.is_ok(), domain.len() <= 253);
        if let Ok(contacts) = result {
            assert!(contacts.as_slice().eq(&[value]));
        }
    }
    invalid(&[
        "mailto:ops@ab--cd.example",
        "mailto:ops@xn--a.example",
        "mailto:ops@xn--.example",
    ]);
}

#[test]
fn contact_and_url_limits_apply_before_parsing_or_copying() {
    // Design §§4.3 and 6.2. Every occurrence and every octet of a triplet counts.
    let entry = "mailto:a%3Fb@unit.example";
    let limits = limits();
    assert_eq!((limits.contacts(), limits.contact_bytes()), (16, 2_048));
    for count in [15, 16, 17] {
        let result = Contacts::new(&vec![entry; count], &limits);
        assert_eq!(result.is_ok(), count <= 16);
    }
    for size in [2_047_usize, 2_048, 2_049] {
        let rest = size.checked_sub(entry.len()).unwrap();
        let value = format!("mailto:{}a%3Fb@unit.example", "a".repeat(rest));
        assert_eq!(value.len(), size);
        assert_eq!(Contacts::new(&[&value], &limits).is_ok(), size <= 2_048);
    }
    let one = limits.clone().with_contacts(1).unwrap();
    assert_eq!(
        Contacts::new(&["", entry], &one).unwrap_err(),
        ContactError::TooMany
    );
    let shorter = entry.len().checked_sub(1).unwrap();
    for active in [
        limits.clone().with_contact_bytes(shorter).unwrap(),
        limits.with_url_bytes(shorter).unwrap(),
    ] {
        assert_eq!(
            Contacts::new(&["", entry], &active).unwrap_err(),
            ContactError::TooLong
        );
    }
}

#[test]
fn registration_omission_cannot_double_as_a_replacement_or_clear() {
    // RFC 8555 §§7.3, 7.3.2 and the provider approval rule in design §6.2.
    let limits = limits();
    let empty = Contacts::new(&[], &limits).unwrap();
    assert_eq!(empty.as_slice().len(), 0);
    assert_eq!(
        ContactUpdate::replace(empty).unwrap_err(),
        ContactError::EmptyReplacement
    );
    let scope = Scope::new(
        ProviderId::new([2; 16]).unwrap(),
        1,
        DirectoryUrl::new("https://ca.example/directory?private-marker", &limits).unwrap(),
    );
    let clear = ContactUpdate::clear(&scope);
    assert_eq!(clear.contacts().as_slice().len(), 0);
    assert!(format!("{clear:?}").eq("ContactUpdate { .. }"));
    assert!(!format!("{clear:#?}").contains("private-marker"));
}

#[test]
fn caller_values_and_parser_failures_are_redacted() {
    // Design §§12.3–12.4. Neither display, debug nor a nested source may relay input.
    let marker = "private-marker";
    let input = format!("mailto:{marker}@unit.example");
    let values = Contacts::new(&[&input], &limits()).unwrap();
    assert!(format!("{values:?}").eq("Contacts { .. }"));
    let update = ContactUpdate::replace(values).unwrap();
    let error = Contacts::new(&[&format!("{input}?")], &limits()).unwrap_err();
    assert!(error.source().is_none());
    let nested: Result<_, ContactError> = Ok(&update);
    let output = format!(
        "{nested:#?} {update:?} {:#?} {error} {error:?}",
        update.contacts()
    );
    assert!(!output.contains(marker));
}
