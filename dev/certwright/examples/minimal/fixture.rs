//! One closed transcript. No access to a private leaf key, CA, or DNS server.

use aws_lc_rs::signature::{ECDSA_P384_SHA384_ASN1, UnparsedPublicKey};
use certwright::{
    AwsLcCrypto, CheckedCsr, Digest, DnsNames, KeyFingerprint, Limits, Purpose, RoutingPolicy,
};
use der::{
    Decode, Reader, Tag,
    asn1::{AnyRef, BitStringRef},
};

use super::offline::{Result, Script, Step, decode};

// RFC 8555 §§7.1.2–7.1.5, 7.3–7.5 and 8.4. One reused authorization and one pending wildcard.
const ACCOUNT: &str = r#"{"status":"valid","orders":"https://ca.example/accounts/1/orders"}"#;
const ORDER: &str = "https://ca.example/orders/1";
const APEX: &str = "https://ca.example/auth/apex";
const WILD: &str = "https://ca.example/auth/wild";
const CHALLENGE: &str = "https://ca.example/challenge/1";
const FINALIZE: &str = "https://ca.example/finalize/1";
const CERT: &str = "https://ca.example/cert/1";

fn order(status: &str) -> String {
    let certificate = if status == "valid" {
        format!(r#","certificate":"{CERT}""#)
    } else {
        String::new()
    };
    format!(
        r#"{{
        "status":"{status}","expires":"2026-12-21T00:00:00Z",
        "identifiers":[{{"type":"dns","value":"example.org"}},{{"type":"dns","value":"*.example.org"}}],
        "authorizations":["{APEX}","{WILD}"],"finalize":"{FINALIZE}"{certificate}
    }}"#
    )
}

const REUSED: &str = r#"{
    "identifier":{"type":"dns","value":"example.org"},"status":"valid",
    "expires":"2026-12-21T00:00:00Z","challenges":[{
        "type":"dns-01","url":"https://ca.example/challenge/apex","status":"valid",
        "token":"EBESExQVFhcYGRobHB0eHw","validated":"2026-12-19T23:59:00Z"}]
}"#;
const PENDING: &str = r#"{
    "identifier":{"type":"dns","value":"example.org"},"wildcard":true,"status":"pending",
    "challenges":[{"type":"dns-01","url":"https://ca.example/challenge/1",
        "status":"pending","token":"AAECAwQFBgcICQoLDA0ODw"}]
}"#;
const PROCESSING: &str = r#"{"type":"dns-01","url":"https://ca.example/challenge/1",
    "status":"processing","token":"AAECAwQFBgcICQoLDA0ODw"}"#;
const VALID: &str = r#"{
    "identifier":{"type":"dns","value":"example.org"},"wildcard":true,"status":"valid",
    "expires":"2026-12-21T00:00:00Z","challenges":[{
        "type":"dns-01","url":"https://ca.example/challenge/1","status":"valid",
        "token":"AAECAwQFBgcICQoLDA0ODw","validated":"2026-12-20T00:00:04Z"}]
}"#;

pub(super) fn peer(routes: &RoutingPolicy) -> Script {
    use Purpose::{
        Acknowledge, Download, Finalize, NewAccount, NewNonce, NewOrder, ReadAuthorization,
        ReadOrder,
    };

    // RFC 8555 §§6.5 and 7.2. The pending key and the confirmed account have separate pools.
    let nonce = |value| {
        Step::new(NewNonce, "https://ca.example/nonce", 200, "")
            .field("Cache-Control", "no-store")
            .field("Replay-Nonce", value)
    };
    Script::new(
        routes,
        [
            nonce("AA"),
            Step::new(NewAccount, "https://ca.example/register", 201, ACCOUNT)
                .field("Location", "https://ca.example/accounts/1")
                .field("Replay-Nonce", "AQ"),
            nonce("Ag"),
            Step::new(NewOrder, "https://ca.example/order", 201, order("pending"))
                .field("Location", ORDER)
                .field("Replay-Nonce", "Aw"),
            Step::new(ReadAuthorization, APEX, 200, REUSED).field("Replay-Nonce", "BA"),
            Step::new(ReadAuthorization, WILD, 200, PENDING).field("Replay-Nonce", "BQ"),
            Step::new(Acknowledge, CHALLENGE, 200, PROCESSING).field("Replay-Nonce", "Bg"),
            Step::new(ReadAuthorization, WILD, 200, VALID).field("Replay-Nonce", "Bw"),
            Step::new(ReadOrder, ORDER, 200, order("ready")).field("Replay-Nonce", "CA"),
            Step::new(Finalize, FINALIZE, 200, order("valid")).field("Replay-Nonce", "CQ"),
            Step::new(Download, CERT, 200, CHAIN).field("Replay-Nonce", "Cg"),
        ],
    )
}

// The caller's offline P-384 signer produced this exact request. The reviewed CSR digest
// binds its subject and SANs. The separate SPKI fingerprint stands in for key custody.
// RFC 2986 §4, RFC 5758 §3.2 and RFC 8555 §§7.4 and 11.1.
pub(super) fn signed_request(names: &DnsNames, limits: &Limits) -> Result<CheckedCsr> {
    let csr = CheckedCsr::from_der(&decode::<331>(CSR)?, names, &AwsLcCrypto, limits)?;
    if csr.digest() != Digest::new(decode(CSR_DIGEST)?)
        || csr.fingerprint() != KeyFingerprint::from_v1(decode(LEAF_KEY)?)
    {
        return Err("unapproved request or leaf key".into());
    }
    // CheckedCsr checks signature syntax. Verify the signature over the original DER too.
    let (info, signature) = AnyRef::from_der(csr.der())
        .and_then(|request| {
            request.sequence(|fields| {
                let info = fields.tlv_bytes()?;
                // The pinned request above uses ecdsa-with-SHA384 (RFC 5758 §3.2).
                let _algorithm = fields.tlv_bytes()?;
                let signature = fields
                    .decode::<BitStringRef<'_>>()?
                    .as_bytes()
                    .ok_or_else(|| Tag::BitString.value_error())?;
                Ok((info, signature))
            })
        })
        .map_err(|_| "invalid request envelope")?;
    UnparsedPublicKey::new(&ECDSA_P384_SHA384_ASN1, csr.public_key().key_bytes())
        .verify(info, signature)
        .map_err(|_| "invalid request signature")?;
    Ok(csr)
}

// Synthetic public values from docs/vectors/flow.json, verified by its independent
// DER checks. RFC 2986 §4, RFC 5280 §4.1, RFC 8555 §§7.4.2 and 9.1, erratum 5983.
const CSR_DIGEST: &str = "AXxelTpxNQ4l2sRytz5L926EPI4_y8oikXXh0cHtwmE";
const LEAF_KEY: &str = "sYAyr6WLnpq2FuK267pxylyoCwPBbjN2Ty7HTnuJVSU";
const CSR: &str = "MIIBRzCBzQIBADAWMRQwEgYDVQQDDAtleGFtcGxlLm9yZzB2MBAGByqGSM49AgEGBSuBBAAi\
    A2IABDiTr1r1Mf_hoOEUGlA4jCc6ylgsExlybIF3B1WjkvO6-eo5E0mxNRISj8yeayxz6Bd5\
    KC_Hztu7oVW634wnIkOh-tb36eHSnKbdJ4jnestQQgeCYDIakthItkXZy9P1oaA4MDYGCSqG\
    SIb3DQEJDjEpMCcwJQYDVR0RBB4wHIILZXhhbXBsZS5vcmeCDSouZXhhbXBsZS5vcmcwCgYI\
    KoZIzj0EAwMDaQAwZgIxAJlMh0nbXwzzHXjom2utORDUWtVoqIi5_TbKkw49JEaQ137uVSqv\
    JM41QKTofW0UlQIxAJpok-hK1csnd0_ldaXcd6Jmu8BOcGaHTJCaoTAHE3OKtyIHnQRVEuyO\
    920ZXKP-_A";
pub(super) const CHAIN: &str = "-----BEGIN CERTIFICATE-----
MIIBuDCCAV6gAwIBAgIDAasjMAoGCCqGSM49BAMCMB0xGzAZBgNVBAMMEk9mZmxp
bmUgRml4dHVyZSBDQTAeFw0yNjEyMTgxNjMwMzZaFw0yNjEyMjgxNjMwMzZaMBYx
FDASBgNVBAMMC2V4YW1wbGUub3JnMHYwEAYHKoZIzj0CAQYFK4EEACIDYgAEOJOv
WvUx/+Gg4RQaUDiMJzrKWCwTGXJsgXcHVaOS87r56jkTSbE1EhKPzJ5rLHPoF3ko
L8fO27uhVbrfjCciQ6H61vfp4dKcpt0niOd6y1BCB4JgMhqS2Ei2RdnL0/Who3cw
dTAlBgNVHREEHjAcggtleGFtcGxlLm9yZ4INKi5leGFtcGxlLm9yZzAMBgNVHRMB
Af8EAjAAMB0GA1UdDgQWBBSHCrME2oQlCGekoEkgiAXBPsVkNTAfBgNVHSMEGDAW
gBTpKF3eCuEN7Se4ZRATbamuI50bSzAKBggqhkjOPQQDAgNIADBFAiEAp7864TrY
2AMiANXqjRNQ7xcxtGHxBrz6WflzZlMmCb8CIHXrPM4f09BQq0DtNqUgc8yX+u7c
PCJKXSLpiotRzK6w
-----END CERTIFICATE-----
-----BEGIN CERTIFICATE-----
MIIBazCCARGgAwIBAgIBATAKBggqhkjOPQQDAjAdMRswGQYDVQQDDBJPZmZsaW5l
IEZpeHR1cmUgQ0EwHhcNMjYxMjE4MTYzMDM2WhcNMjcwMTE3MTYzMDM2WjAdMRsw
GQYDVQQDDBJPZmZsaW5lIEZpeHR1cmUgQ0EwWTATBgcqhkjOPQIBBggqhkjOPQMB
BwNCAASnzDip2LqkMh4xNtOwob8k8bSY64xcyK3WiT9AMs9b9N1xu/w/5PuJJVH7
NOzWNhg5WTkFtPz8mJgB5rYOiZGho0IwQDAPBgNVHRMBAf8EBTADAQH/MA4GA1Ud
DwEB/wQEAwIBBjAdBgNVHQ4EFgQU6Shd3grhDe0nuGUQE22priOdG0swCgYIKoZI
zj0EAwIDSAAwRQIgAO6pdzrC1Aq1QKYTDiQ5r5m0i6hIZDTtODYu8M1Aqh8CIQDY
Mlnuo008qyD+cKU8gpjnJ7w7HTSsQgNWjs8fWEdFUg==
-----END CERTIFICATE-----
";
