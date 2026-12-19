//! A synthetic inventory, authenticated independently of the GET and of any live download.

use std::time::{Duration, UNIX_EPOCH};

use certwright::{
    AccountClaim, AccountId, AccountReference, AwsLcCrypto, Digest, DnsNames, IssuanceRecord,
    KeyFingerprint, Limits, Predecessor, Purpose, RecordId, RegistryId, RoutingPolicy, Target,
};

use super::offline::{Result, Script, Step, after, decode};

// RFC 9773 §§4.1–4.2. The serial's initial sign octet is part of the identifier.
const URL: &str = "https://ca.example/renewal/6Shd3grhDe0nuGUQE22priOdG0s.AIdlQyE";
const FUTURE: &str = r#"{"suggestedWindow":{
    "start":"2026-12-20T05:00:00Z","end":"2026-12-20T06:00:00Z"}}"#;
const URGENT: &str = r#"{"suggestedWindow":{
    "start":"2026-12-20T00:15:00Z","end":"2026-12-20T00:45:00Z"}}"#;

// RFC 8555 §6.7, RFC 9110 §§10.2.3 and 15.6.4 and RFC 9773 §4.3.
pub(super) fn peer(routes: &RoutingPolicy) -> Script {
    let get = |status, body| Step::new(Purpose::RenewalInfo, URL, status, body);
    Script::new(
        routes,
        [
            get(200, FUTURE).field("Retry-After", "3600"),
            get(
                503,
                r#"{"type":"urn:ietf:params:acme:error:serverInternal"}"#,
            )
            .field("Retry-After", "120"),
            get(200, URGENT),
        ],
    )
}

// The host must authenticate current history, including the original account, leaf digest,
// verified names and notAfter. Computing a digest of a new download cannot establish this.
pub(super) fn certificate(routes: &RoutingPolicy, limits: &Limits) -> Result<Predecessor> {
    let claim = AccountClaim::new(
        RegistryId::new([2; 16])?,
        routes.scope(),
        AccountId::new([3; 16])?,
        KeyFingerprint::from_v1(decode(ACCOUNT_KEY)?),
    );
    let url = Target::parse("https://ca.example/accounts/42", limits)?;
    let account = AccountReference::from_trusted(routes, &claim, &url, limits)?;
    let issuance = IssuanceRecord::from_trusted_classic(
        &account,
        RecordId::new([5; 16])?,
        Digest::new(decode(ORIGINAL_DIGEST)?),
    );
    // 2026-12-28T16:30:36Z, RFC 5280 §4.1.2.5.
    let expires = after(UNIX_EPOCH, Duration::from_secs(1_798_475_436))?;
    Predecessor::from_trusted(
        &issuance,
        &decode::<431>(LEAF)?,
        DnsNames::parse(["example.org"], limits)?,
        expires,
        &AwsLcCrypto,
        limits,
    )?
    .ok_or_else(|| "no ARI identifier, use local renewal policy".into())
}

// Synthetic public account SPKI fingerprint and predecessor from docs/vectors/flow.json.
// RFC 5480 §2, RFC 5280 §§4.1 and 4.2.1.1 and RFC 9773 §4.1. No signing key is needed.
const ACCOUNT_KEY: &str = "3WNM4lZj-wjXHBUIV-KiWZWNB_y3qTxixxSwSbnB0HA";
const ORIGINAL_DIGEST: &str = "zBB9mx0Gsjzjft6Fb-8oNVSMctMRbz7DJFTTXxJoUhs";
const LEAF: &str = "MIIBqzCCAVGgAwIBAgIFAIdlQyEwCgYIKoZIzj0EAwIwHTEbMBkGA1UEAwwST2ZmbGluZSBG\
    aXh0dXJlIENBMB4XDTI2MTIxODE2MzAzNloXDTI2MTIyODE2MzAzNlowFjEUMBIGA1UEAwwL\
    ZXhhbXBsZS5vcmcwdjAQBgcqhkjOPQIBBgUrgQQAIgNiAAQX2yZUOnXCUmdX3TL0-wqq8oCU\
    wNaqIYjHMosplr52ANjdP8NOboHk4jvemAUVSfWSAMXFZZhbizJGzcOhpK0O95xw7yyW4h2u\
    uDnM2ebdKCf42nTXoXW2gehU6HY40jmjaDBmMBYGA1UdEQQPMA2CC2V4YW1wbGUub3JnMAwG\
    A1UdEwEB_wQCMAAwHQYDVR0OBBYEFGchX6qbIHWIFN7fvqnQPbNWs_zOMB8GA1UdIwQYMBaA\
    FOkoXd4K4Q3tJ7hlEBNtqa4jnRtLMAoGCCqGSM49BAMCA0gAMEUCIQDCAF6owLRkoocG_Cn6\
    30eNCUAQEP8a17dNFlmKtwYVmAIgYQw9vt0jmRj_47u4I5TuGnXmOn48UHz3cIdjmXUn1yk";
