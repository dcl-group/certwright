//! Trust Anchor IDs draft 08 §7.3, RFC 7468 §3, design §§4.3 and 8.1.

use serde_json::Value;

use crate::ari::octets;

use super::*;

#[test]
fn extended_http_vectors_use_the_original_flow_certificates() {
    let http: Value =
        serde_json::from_slice(include_bytes!("../../../../../docs/vectors/http.json")).unwrap();
    let flow: Value =
        serde_json::from_slice(include_bytes!("../../../../../docs/vectors/flow.json")).unwrap();
    let leaf = octets(flow["leafDer"].as_str().unwrap());
    let issuer = octets(flow["issuerDer"].as_str().unwrap());
    // Trust Anchor IDs draft 08 §7.3. These published groups use only the shared
    // alphanumeric part of the standard and URL-safe alphabets. Drop the two pad bytes.
    let groups = octets("ACYAAAAEgf1ZAQABABoAGAmRC5ELAgJkgUgNgf1Zgf1ZAwMqgGSBSA");
    let mut count = 0;
    for case in http["pem"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|v| v["extended"] == true)
    {
        count += 1;
        let eol = case["eol"].as_str().unwrap_or("\n");
        let mut wire = String::new();
        let mut der = Vec::new();
        for block in case["blocks"].as_array().unwrap() {
            if (!wire.is_empty() && case["gap"] == 1)
                || (block == "issuer" && case["fault"] == "gap-before-issuer")
            {
                wire.push_str(eol);
            }
            wire.push_str(&match block.as_str().unwrap() {
                "properties" => chain::block(LABEL, &[0, 0], eol),
                "groups" => chain::block(LABEL, &groups, eol),
                "damaged" => chain::block(LABEL, &[0, 1], eol),
                "leaf" => {
                    der.push(leaf.as_slice());
                    chain::pem(&leaf, eol)
                }
                "issuer" => {
                    der.push(issuer.as_slice());
                    chain::pem(&issuer, eol)
                }
                _ => panic!("missing extended block fixture"),
            });
        }
        let actual = chain::with_properties(wire.as_bytes());
        match case["result"].as_str().unwrap() {
            "reject" => assert!(actual.is_err()),
            result @ ("extended-empty" | "extended-groups") => {
                let value = actual.unwrap();
                let expected = if result == "extended-empty" {
                    &[0, 0][..]
                } else {
                    &groups
                };
                assert!(value.properties().unwrap().as_bytes() == expected);
                assert!(value.certificates().eq(der));
            }
            _ => panic!("missing extended response expectation"),
        }
        extended(wire.as_bytes());
    }
    assert_eq!(count, 9);
}

#[test]
fn representation_limits_and_padding_hold_at_the_public_download_boundary() {
    extended(&[]);
    let prefix = chain::block(LABEL, &[0, 0], "\n");
    let leaf = chain::pem(&chain::envelope(&[1], &[], None), "\n");
    for count in [15, 16, 17] {
        let body = format!("{prefix}{}", leaf.repeat(count));
        assert_eq!(chain::with_properties(body.as_bytes()).is_ok(), count <= 16);
    }
    for bad in ["AAB=", "AAA", "AAA= ", "AAA=\n", "AA\nA="] {
        let wire = prefix.replace("AAA=", bad) + &leaf;
        assert!(chain::with_properties(wire.as_bytes()).is_err());
    }
    // Vary only LF vs CRLF wrapping around one large, otherwise valid certificate.
    let full = prefix + &chain::pem(&chain::envelope(&[1], &vec![0; 47_800], None), "\n");
    for size in [MAX_INPUT - 1, MAX_INPUT, MAX_INPUT + 1] {
        let wire = full.replacen('\n', "\r\n", size - full.len());
        assert_eq!(wire.len(), size);
        assert_eq!(
            chain::with_properties(wire.as_bytes()).is_ok(),
            size <= MAX_INPUT
        );
    }
    for selector in 0..6 {
        extended(&[selector]);
    }
}
