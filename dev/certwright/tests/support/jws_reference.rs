//! Independent JWS recipient, installed only in a temporary test tree.
//! RFC 7515 sections 5.1 and 7.2.2, RFC 7518 §3.4, RFC 8555 sections 6.2–6.5 and design §4.3.

use std::{
    io::Write,
    process::{Command, Stdio},
};

use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair};
use zeroize::Zeroizing;

use crate::{AwsLcCrypto, AwsLcSigner, FailureKind, Signer, Target};

use super::{Authorization, Input, limits, ready, target};

fn envelope(
    signer: &AwsLcSigner,
    url: &Target,
    kid: Option<&Target>,
    payload: &str,
    nonce: &str,
) -> Result<Zeroizing<Vec<u8>>, FailureKind> {
    let limits = limits();
    let input = Input {
        key: signer.public().unwrap(),
        target: url,
        authorization: kid.map_or(Authorization::Jwk, Authorization::Kid),
        payload: payload.as_bytes(),
    };
    input.preflight(&limits)?;
    ready(input.sign(&AwsLcCrypto, signer, nonce.as_bytes(), &limits))
}

fn full_url(prefix: &str) -> Target {
    let suffix = "x".repeat(8192_usize.checked_sub(prefix.len()).unwrap());
    Target::parse(&format!("{prefix}{suffix}"), &limits()).unwrap()
}

fn append(records: &mut Vec<u8>, value: &[u8]) {
    records.extend_from_slice(value);
    records.push(b'\n');
}

#[test]
fn independent_recipient_checks_each_width_and_wire_limit() {
    // All values are synthetic. Only a public JWK and complete public envelopes cross the pipe.
    let signer =
        AwsLcSigner::new(EcdsaKeyPair::generate(&ECDSA_P256_SHA256_FIXED_SIGNING).unwrap())
            .unwrap();
    let mut records = Zeroizing::new(Vec::new());
    append(&mut records, signer.public().unwrap().jwk().as_bytes());
    let url = target();
    let kid = Target::parse("https://ca.example/A?x=%2f&x=%2F", &limits()).unwrap();

    // RFC 7515 Appendix C. A base64url string cannot have one symbol in its last quartet.
    for width in 2_usize..=512 {
        if width % 4 == 1 {
            continue;
        }
        let (account, payload) = match width % 3 {
            0 => (None, "{ \"onlyReturnExisting\": true }\r\n"),
            1 => (Some(&kid), ""),
            _ => (Some(&kid), "{}"),
        };
        let wire = envelope(&signer, &url, account, payload, &"A".repeat(width)).unwrap();
        append(&mut records, &wire);
    }

    let long_url = full_url("https://CA.example:443/UP?x=%2F&x=%2f&value=");
    let long_kid = full_url("https://ca.example/acct?x=");
    let maximum = envelope(&signer, &long_url, Some(&long_kid), "{}", "AwQ").unwrap();
    append(&mut records, &maximum);

    // Design §4.3. Pad the payload with legal JSON whitespace. The signature has fixed width.
    let mut payload = String::from("{}");
    payload.extend(std::iter::repeat_n(' ', 785_618));
    let nonce = "A".repeat(512);
    let last = envelope(&signer, &url, None, &payload, &nonce).unwrap();
    assert_eq!(last.len(), 1_048_576);
    append(&mut records, &last);
    payload.push(' ');
    assert!(matches!(
        envelope(&signer, &url, None, &payload, &nonce),
        Err(FailureKind::InvalidInput)
    ));

    let mut verifier = Command::new("node")
        .arg(concat!(env!("CARGO_MANIFEST_DIR"), "/jws_reference.mjs"))
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let sent = verifier.stdin.take().unwrap().write_all(&records);
    let status = verifier.wait().unwrap();
    sent.unwrap();
    assert!(status.success(), "independent JWS reference check failed");
}
