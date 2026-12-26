//! RFC 7468 §§3 and 5.1, RFC 8555 §9.1 with erratum 5983 and design §8.1.

use std::time::Duration;

use crate::{FailureKind, Limits};

use super::decode;

// Independently encoded, synthetic RFC 5280 §4.1 envelope. The algorithm is
// 2.40.1, the serial needs a sign octet and the key and signature are placeholders.
const DER: &[u8] = b"\x30\x5e\x30\x52\x02\x02\x00\x80\x30\x04\x06\x02\x78\x01\
    \x30\x0c\x31\x0a\x30\x08\x06\x03\x55\x04\x03\x0c\x01A\
    \x30\x1e\x17\x0d500101000000Z\x17\x0d491231235959Z\
    \x30\x0c\x31\x0a\x30\x08\x06\x03\x55\x04\x03\x0c\x01A\
    \x30\x0a\x30\x04\x06\x02\x78\x01\x03\x02\x00\x01\
    \x30\x04\x06\x02\x78\x01\x03\x02\x00\xff";
const PEM: &str = concat!(
    "-----BEGIN CERTIFICATE-----\n",
    "MF4wUgICAIAwBAYCeAEwDDEKMAgGA1UEAwwBQTAeFw01MDAxMDEwMDAwMDBaFw00\n",
    "OTEyMzEyMzU5NTlaMAwxCjAIBgNVBAMMAUEwCjAEBgJ4AQMCAAEwBAYCeAEDAgD/\n",
    "-----END CERTIFICATE-----\n",
);

fn limits() -> Limits {
    Limits::new(Duration::from_secs(1), Duration::from_secs(2)).unwrap()
}

fn reject(bytes: impl AsRef<[u8]>) {
    assert!(matches!(
        decode(bytes.as_ref(), &limits()),
        Err(FailureKind::InvalidResponse)
    ));
}

#[test]
fn original_bytes_and_order_survive_all_line_endings() {
    let mut second = DER.to_vec();
    *second.last_mut().unwrap() = 0xfe;
    for first_eol in ["\n", "\r", "\r\n"] {
        let first = PEM.replace('\n', first_eol);
        for last_eol in ["\n", "\r", "\r\n"] {
            let last = PEM.replace("AgD/", "AgD+").replace('\n', last_eol);
            for gap in ["", "\n", "\r\n", "\r"] {
                let chain = format!("{first}{gap}{last}");
                let parsed = decode(chain.as_bytes(), &limits()).unwrap();
                assert!(
                    parsed
                        .iter()
                        .map(Vec::as_slice)
                        .eq([DER, second.as_slice()])
                );
            }
        }
        for gap in [
            first_eol.repeat(2),
            first_eol.repeat(3),
            format!(" {first_eol}"),
            format!("\t{first_eol}"),
        ] {
            reject(format!("{first}{gap}{first}"));
        }
        reject(format!("{first_eol}{first}"));
        reject(format!("{first}{first_eol}"));
    }
}

#[test]
fn exact_labels_and_final_line_ending_are_mandatory() {
    reject([]);
    reject("\n");
    reject(PEM.trim_end());
    reject(format!("\u{feff}{PEM}"));
    reject(format!("preamble\n{PEM}"));
    reject(format!("{PEM}garbage"));
    reject(format!("{PEM}\0\n"));
    reject(format!("{PEM}{}", PEM.trim_end()));
    reject("-----BEGIN CERTIFICATE-----\n-----END CERTIFICATE-----\n");
    for label in [
        "certificate",
        " CERTIFICATE",
        "CERTIFICATE ",
        "X509 CERTIFICATE",
        "CERTIFICATE PROPERTIES",
        "CERTIFICATE REQUEST",
        "PRIVATE KEY",
    ] {
        reject(PEM.replace("CERTIFICATE", label));
        reject(PEM.replacen("CERTIFICATE", label, 1));
    }
    for bad in ["----BEGIN", "------BEGIN", " -----BEGIN"] {
        reject(PEM.replace("-----BEGIN", bad));
    }
    reject(PEM.replace("-----END", "-----end"));
    reject(PEM.replace("-----\n", "----- \n"));
    reject(PEM.replace("\n-----END", "-----END"));
}

#[test]
fn only_the_last_line_can_be_short_or_padded() {
    // RFC 4648 §§3.2–3.5 and 4. The last line can also be a full 64 characters.
    let one_pad = PEM.replace("MF4w", "MGAw").replace("AgD/", "BAD/\n//8=");
    let two_pads = PEM.replace("MF4w", "MF8w").replace("AgD/", "AwD/\n/w==");
    for (pem, len) in [(PEM, 96), (one_pad.as_str(), 98), (two_pads.as_str(), 97)] {
        let parsed = decode(pem.as_bytes(), &limits()).unwrap();
        assert_eq!(parsed[0].len(), len);
    }
    for invalid in [
        "//8",
        "//8==",
        "//9=",
        "//+=",
        "///=",
        "//8 ",
        "/_8=",
        "//8=\nAA==",
    ] {
        reject(one_pad.replace("//8=", invalid));
    }
    for invalid in ["/w", "/w=", "/w===", "/x==", "/w=\n=", "/w==\n"] {
        reject(two_pads.replace("/w==", invalid));
    }
    // Rewrap the same exact base64 as 60/64/8 and 64/68.
    reject(
        two_pads
            .replace("Fw00\n", "\nFw00")
            .replace("AwD/\n", "\nAwD/"),
    );
    reject(two_pads.replace("AwD/\n", "AwD/"));
    for invalid in [
        "AgD_",
        "AgD-",
        "AgD!",
        "A D/",
        "AgD/\t",
        "AgD/\n",
        "AgD/\nAAA=",
    ] {
        reject(PEM.replace("AgD/", invalid));
    }
    reject(PEM.replace("Fw00\n", "Fw00\n\n"));
    // Same DER split 47/48/1 bytes. Only the first line's padding is illegal.
    reject(concat!(
        "-----BEGIN CERTIFICATE-----\n",
        "MF4wUgICAIAwBAYCeAEwDDEKMAgGA1UEAwwBQTAeFw01MDAxMDEwMDAwMDBaFw0=\n",
        "NDkxMjMxMjM1OTU5WjAMMQowCAYDVQQDDAFBMAowBAYCeAEDAgABMAQGAngBAwIA\n",
        "/w==\n-----END CERTIFICATE-----\n",
    ));
    reject(PEM.replace("Fw00\n", "Fw00"));
    reject(PEM.replace("MF4w", "MF8w")); // Truncated DER with valid base64.
    reject(PEM.replace("MF4w", "MF0w")); // Trailing DER with valid base64.
    reject("-----BEGIN CERTIFICATE-----\nMAA=\n-----END CERTIFICATE-----\n");
}

#[test]
fn the_entire_body_and_each_occurrence_count_toward_the_limits() {
    // Design §§4.3 and 8.1. Duplicates consume slots even if their bytes match.
    let caps = limits()
        .with_certificates(2)
        .unwrap()
        .with_body_bytes(PEM.len())
        .unwrap();
    let parsed = decode(PEM.as_bytes(), &caps).unwrap();
    assert!(parsed.iter().map(Vec::as_slice).eq([DER]));
    let smaller = caps
        .with_body_bytes(PEM.len().checked_sub(1).unwrap())
        .unwrap();
    assert!(matches!(
        decode(PEM.as_bytes(), &smaller),
        Err(FailureKind::InvalidResponse)
    ));
    let two = limits().with_certificates(2).unwrap();
    assert_eq!(decode(PEM.repeat(2).as_bytes(), &two).unwrap().len(), 2);
    assert!(matches!(
        decode(PEM.repeat(3).as_bytes(), &two),
        Err(FailureKind::InvalidResponse)
    ));
    assert_eq!(
        decode(PEM.repeat(16).as_bytes(), &limits()).unwrap().len(),
        16
    );
    reject(PEM.repeat(17));
    reject(vec![b'A'; 1_048_577]);
}

#[cfg(feature = "mtc")]
mod extended;
