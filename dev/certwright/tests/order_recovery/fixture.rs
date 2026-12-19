//! Single-provider inventory and independently verified caller inputs (design §§5.5 and 10.1).

use std::{
    net::{IpAddr, Ipv4Addr},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use base64ct::{Base64UrlUnpadded, Encoding};
use certwright::{
    AccountClaim, AccountId, AccountKey, AccountReference, AwsLcCrypto, CheckedCsr, Digest,
    DirectoryUrl, DnsNames, KeyFingerprint, Limits, OrderIntent, OrderObservation, OrderOrigin,
    OrderReference, OrderStatus, ProviderId, Purpose, RegistryId, RoutingPolicy, Scope, Target,
};

use super::{CREATION, Call, Exchange, WAIT, peer, primary};

pub(super) const IP: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);

// RFC 2986 §4, RFC 5280 §4.2.1.6 and RFC 8555 §7.4. OpenSSL 4.1.1 generated and
// verified two independent P-256/SHA-256 CSRs for restart.test, with matching CN and SAN.
// No private key was retained. Hash the entire original DER and the exported SPKI separately.
pub(super) struct Csr {
    pub encoded: &'static str,
    request_hash: &'static str,
    spki_hash: &'static str,
}

pub(super) const ORIGINAL: Csr = Csr {
    encoded: concat!(
        "MIH9MIGjAgEAMBcxFTATBgNVBAMMDHJlc3RhcnQudGVzdDBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IA",
        "BGwoBVV-qz5MrQDvH1dYIeZ2sBitoXFnW7oTor8MlDMvGq3Su2wejDpcGUm7w4zENPcRQ9XjTGe_ErlB",
        "nYN4SYmgKjAoBgkqhkiG9w0BCQ4xGzAZMBcGA1UdEQQQMA6CDHJlc3RhcnQudGVzdDAKBggqhkjOPQQD",
        "AgNJADBGAiEAr8t2rQ86o-BkYGUUb7oyy9wDoenDtPyhiauZLMi0vBECIQCFgN3Upsd5l6rwuomlox-o",
        "rIQIKyZ_alyorCW-yfVxBQ",
    ),
    request_hash: "8NdAqvfpwOuYd9k8msFW9NnTmVeVnJH6pxvrUnoXAog",
    spki_hash: "BmOLWKEM8Xq8VyIkzptsk3g47CrL8II_vG_Rgp5ntsE",
};
pub(super) const DIFFERENT: Csr = Csr {
    encoded: concat!(
        "MIH8MIGjAgEAMBcxFTATBgNVBAMMDHJlc3RhcnQudGVzdDBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IA",
        "BIFG5GTKF_t-Hv_GKGqNii3LarrGSKxFBz3brHhhRbYoJq4cOSUfDdMcBBekxpg2WsHWkvfwsmxuGVqF",
        "M67BnwagKjAoBgkqhkiG9w0BCQ4xGzAZMBcGA1UdEQQQMA6CDHJlc3RhcnQudGVzdDAKBggqhkjOPQQD",
        "AgNIADBFAiEAguG-eoMFdwuu8vfvKcOFVXAyFLtuoMXgeEQ2ucmK0iQCIHivJb1xTF-Yw2G8CrS2KGR-",
        "yqWqf-_PKhe66rlRgomn",
    ),
    request_hash: "xF3m99gsfTm-EYYvRy0YDZ38zCbl8ibPWRJ1pkhD3nc",
    spki_hash: "jJk6AhYTIBudxn5pSgEpW9NzgxcjZquan71hItov9lA",
};

impl Csr {
    pub fn for_exchange(exchange: Exchange) -> &'static Self {
        match exchange.1 {
            Call::Submit => &ORIGINAL,
            Call::OtherLeaf => &DIFFERENT,
            _ => panic!("unexpected key reservation"),
        }
    }

    pub fn der(&self) -> Vec<u8> {
        Base64UrlUnpadded::decode(self.encoded, &mut [0; 512])
            .unwrap()
            .to_vec()
    }

    pub fn digest(&self) -> Digest {
        Digest::new(hash(self.request_hash))
    }

    pub fn leaf(&self) -> KeyFingerprint {
        KeyFingerprint::from_v1(hash(self.spki_hash))
    }

    pub fn check(&self, csr: &CheckedCsr) {
        assert!(csr.der() == self.der());
        assert_eq!(csr.digest(), self.digest());
        assert_eq!(csr.fingerprint(), self.leaf());
    }
}

fn hash(encoded: &str) -> [u8; 32] {
    Base64UrlUnpadded::decode(encoded, &mut [0; 32])
        .unwrap()
        .try_into()
        .unwrap()
}

pub(super) struct Bindings {
    pub limits: Limits,
    pub routing: RoutingPolicy,
    pub account: AccountReference,
    pub names: DnsNames,
    pub origin: String,
}

impl Bindings {
    pub fn new(port: u16, key: &AccountKey) -> Self {
        let limits = Limits::new(WAIT, WAIT)
            .unwrap()
            .with_concurrency(1)
            .unwrap();
        let origin = format!("https://localhost:{port}");
        let directory = DirectoryUrl::new(&format!("{origin}{}", peer::DIR), &limits).unwrap();
        let scope = Scope::new(ProviderId::new([2; 16]).unwrap(), 7, directory.clone());
        let mut routing = RoutingPolicy::new(scope.clone());
        for purpose in [
            Purpose::Directory,
            Purpose::NewNonce,
            Purpose::NewAccount,
            Purpose::ReadAccount,
            Purpose::NewOrder,
            Purpose::ReadOrder,
            Purpose::ReadAuthorization,
            Purpose::ReadChallenge,
            Purpose::Acknowledge,
            Purpose::Finalize,
            Purpose::Download,
        ] {
            routing = routing
                .with_address(purpose, directory.target(), IP)
                .unwrap();
        }
        let claim = AccountClaim::new(
            RegistryId::new([3; 16]).unwrap(),
            &scope,
            AccountId::new([4; 16]).unwrap(),
            key.fingerprint(&AwsLcCrypto).unwrap(),
        );
        let url = Target::parse(&format!("{origin}{}", peer::ACCOUNT), &limits).unwrap();
        let account = AccountReference::from_trusted(&routing, &claim, &url, &limits).unwrap();
        let names = DnsNames::parse(["restart.test"], &limits).unwrap();
        Self {
            limits,
            routing,
            account,
            names,
            origin,
        }
    }

    pub fn target(&self, path: &str) -> Target {
        Target::parse(&format!("{}{path}", self.origin), &self.limits).unwrap()
    }

    // Only the supervisor's acknowledged Location can supply this target. All remaining
    // coordinates belong to its one preapproved creation, independent of any later read.
    pub fn located(&self, url: &Target) -> OrderReference {
        assert_eq!(url, &self.target(peer::ORDER));
        let intent = OrderIntent::from_trusted(
            &self.account,
            CREATION.operation(),
            CREATION.observation(),
            self.names.clone(),
            None,
            &self.limits,
        )
        .unwrap();
        OrderReference::from_trusted(intent, url, &self.routing, &self.limits).unwrap()
    }

    pub fn check_reference(&self, reference: &OrderReference) {
        let intent = reference.intent();
        assert_eq!(intent.account().scope(), self.routing.scope());
        assert_eq!(intent.account().claim(), self.account.claim());
        assert_eq!(intent.account().url(), self.account.url());
        assert_eq!(intent.operation(), CREATION.operation());
        assert_eq!(intent.creation(), CREATION.observation());
        assert_eq!(intent.names(), &self.names);
        assert!(intent.requested_profile().is_none());
        assert_eq!(reference.url(), &self.target(peer::ORDER));
    }

    pub fn check_order(
        &self,
        order: &OrderObservation,
        source: Exchange,
        at: SystemTime,
        status: &OrderStatus,
    ) {
        self.check_reference(order.reference());
        assert_eq!(order.observed_by(), source.observation());
        assert_eq!(order.observed_at(), at);
        assert_eq!(order.revision(), 1);
        assert_eq!(
            order.origin(),
            if source == CREATION {
                OrderOrigin::Created
            } else {
                OrderOrigin::Read
            }
        );
        assert!(!order.requires_reconciliation());
        let details = order.details();
        assert_eq!(order.reference().details(), Some(details));
        assert_eq!(details.status(), status);
        let certificate = (status == &OrderStatus::Valid).then(|| self.target(primary::PATH));
        assert_eq!(details.certificate(), certificate.as_ref());
        assert_eq!(details.expires(), Some(expiry()));
        assert!(details.not_before().is_none() && details.not_after().is_none());
        assert!(details.selected_profile().is_none());
        assert_eq!(details.finalize(), &self.target(peer::FINALIZE));
        assert_eq!(
            details.authorizations(),
            &[self.target(peer::AUTHORIZATION)]
        );
    }
}

// RFC 3339 §5.6. The order expires at 2030-01-01T00:00:00Z in the peer script.
pub(super) fn expiry() -> SystemTime {
    UNIX_EPOCH
        .checked_add(Duration::from_hours(525_960))
        .unwrap()
}

// The pending authorization expires before the order (RFC 8555 §7.1.4).
pub(super) fn authorization_expiry() -> SystemTime {
    UNIX_EPOCH
        .checked_add(Duration::from_hours(517_200))
        .unwrap()
}
