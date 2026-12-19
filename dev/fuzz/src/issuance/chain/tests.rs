//! RFC 8555 §9.1 with erratum 5983, RFC 7468 §§3 and 5.1, RFC 5280 §4.1,
//! RFC 4648 §§3.5 and 4 and the ordinary-chain policy in design §§4.3 and 8.1.

use super::*;

// A separately assembled 104-byte v1 envelope encoded with Python's base64.b64encode.
// The synthetic algorithm and bit strings confer no trust or cryptographic validity.
const BLOCK: &str = concat!(
    "-----BEGIN CERTIFICATE-----\n",
    "MGYwWQIBATAFBgMqAwQwDzENMAsGA1UEAwwEVGVzdDAeFw0yNjAxMDEwMDAwMDBa\n",
    "Fw0yOTAxMDEwMDAwMDBaMA8xDTALBgNVBAMMBFRlc3QwCzAFBgMqAwQDAgABMAUG\n",
    "AyoDBAMCAAE=\n",
    "-----END CERTIFICATE-----\n",
);

#[test]
fn independent_encoding_and_wire_order_survive_all_line_endings() {
    let first = certificate(1, &[]);
    assert_eq!(first.len(), 104);
    assert!(pem(&first, "\n").eq(BLOCK));
    let second = certificate(2, &[0xff, 0x80]);
    for ending in ["\n", "\r", "\r\n"] {
        for separator in ["", "\r\n"] {
            let wire = format!("{BLOCK}{separator}{}", pem(&second, ending));
            let value = download(wire.as_bytes()).unwrap();
            assert!(
                value
                    .certificates()
                    .eq([first.as_slice(), second.as_slice()])
            );
        }
    }
    for raw in [first.as_slice(), BLOCK.as_bytes(), b"", &[0xff]] {
        chain(raw);
    }
}

#[test]
fn no_partial_chain_or_repaired_padding() {
    for wire in [
        format!("\n{BLOCK}"),
        format!("{BLOCK}\n"),
        format!("{BLOCK}\n\n{BLOCK}"),
        format!("{BLOCK} \n{BLOCK}"),
        BLOCK.trim_end().to_owned(),
        BLOCK.replace("AAE=", "AAF="),
        BLOCK.replace("AAE=", "AAE"),
        BLOCK.replace("CERTIFICATE", "CERTIFICATE REQUEST"),
    ] {
        assert!(download(wire.as_bytes()).is_err());
    }
    let der = certificate(1, &[]);
    for invalid in [
        der[..der.len() - 1].to_vec(),
        [der.as_slice(), &[0]].concat(),
        der.repeat(2),
        vec![0x30, 0x80, 0, 0],
        vec![0x30, 0x84, 0xff, 0xff, 0xff, 0xff],
    ] {
        let wire = format!("{BLOCK}{}", pem(&invalid, "\n"));
        assert!(download(wire.as_bytes()).is_err());
    }
}

#[test]
fn repeated_blocks_count_and_declared_bytes_are_independent_limits() {
    for count in [15, 16, 17] {
        let result = download(BLOCK.repeat(count).as_bytes());
        assert_eq!(result.is_ok(), count <= 16);
        if let Ok(value) = result {
            assert_eq!(value.certificates().count(), count);
        }
    }
    // Vary only the number of LF rows encoded as CRLF, keeping every DER byte fixed.
    let der = certificate(3, &vec![0; 47_900]);
    let original = pem(&der, "\n");
    for len in [MAX_INPUT - 1, MAX_INPUT, MAX_INPUT + 1] {
        let wire = original.replacen('\n', "\r\n", len - original.len());
        assert_eq!(wire.len(), len);
        let result = download(wire.as_bytes());
        assert_eq!(result.is_ok(), len <= MAX_INPUT);
        if let Ok(value) = result {
            assert!(value.certificates().eq([der.as_slice()]));
        }
    }
}
