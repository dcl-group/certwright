//! Pair every recorded attempt with the actual handoff, including a nonce HEAD
//! dispatched before its signed parent. The fixture never authorizes a retry.

use std::time::Duration;

use certwright::{
    AttemptSummary, Certainty, ContentCoding, Dispatched, IndexStatus, MediaType, Method,
    NonceStatus, Purpose, Receipt, ReceiptMetadata, ReleaseKind, RetrySource, RetryStatus, Scope,
    Stage, Target, TlsGroup, TlsPolicy, TlsVersion,
};

pub(super) struct Handoff {
    method: Method,
    purpose: Purpose,
    target: Target,
    grant: usize,
}

impl Handoff {
    pub(super) fn new(request: &Dispatched<'_>) -> Self {
        let expected = match request.target().port() {
            14001 => TlsPolicy::PreferHybrid,
            14000 | 14002 => TlsPolicy::RequireHybrid,
            _ => panic!("unexpected local fixture"),
        };
        assert_eq!(request.routing().tls_policy(), expected);
        Self {
            method: request.method(),
            purpose: request.purpose(),
            target: request.target().clone(),
            grant: request.body_limit(),
        }
    }

    pub(super) fn check(&self, row: &AttemptSummary, scope: &Scope, stage: Stage) {
        assert_eq!((row.method, row.purpose), (self.method, self.purpose));
        assert!(row.dispatched() && row.handed_off() && row.headers_recorded && row.settled);
        assert!(row.retry_of.is_none() && row.rejection.is_none() && row.problem.is_none());
        assert!(row.issuance.binding_conflict().is_none());
        assert_eq!(row.stage, stage);
        assert_eq!(row.body_grant, Some(self.grant));
        let Some(Receipt::Headers(head)) = &row.metadata else {
            panic!("missing accepted response head")
        };
        assert!(head.scope() == scope && head.target() == &self.target);
        let negotiated = row.tls.expect("completed HTTPS exchange");
        assert_eq!(head.tls(), Some(negotiated));
        if self.target.port() != 14001 {
            // RFC 8446 §4.2 and RFC 10024 §7.1. Check the actual selection on
            // every request, including nonce children and the unsigned ARI GET.
            assert_eq!(negotiated.version(), TlsVersion::Tls13);
            assert_eq!(negotiated.group(), TlsGroup::X25519MLKEM768);
        }
        // RFC 8555 §§7.2–7.6 and RFC 9773 §4.1.
        let (status, effect) = match self.purpose {
            Purpose::NewAccount | Purpose::NewOrder => (201, Certainty::Confirmed),
            Purpose::Acknowledge | Purpose::Finalize | Purpose::RevokeCert => {
                (200, Certainty::Confirmed)
            }
            _ => (200, Certainty::NotApplicable),
        };
        assert_eq!(
            (row.status, head.status(), row.effect),
            (Some(status), status, effect)
        );
        if matches!(self.purpose, Purpose::NewAccount | Purpose::Finalize) {
            let pin = row.pin.as_ref().unwrap();
            assert!(pin.id.is_some() && pin.released == Some(ReleaseKind::Settled));
        } else {
            assert!(row.pin.is_none());
        }
        if stage == Stage::Headers {
            assert_eq!(self.purpose, Purpose::Download);
            assert!(self.grant > 0 && row.body_bytes.is_none());
        } else if matches!(self.purpose, Purpose::NewNonce | Purpose::RevokeCert) {
            assert_eq!(row.body_bytes, Some(0));
        } else {
            assert!(row.body_bytes.is_some_and(|n| n > 0 && n <= self.grant));
        }
        self.fields(head);
    }

    fn fields(&self, head: &ReceiptMetadata) {
        // Pebble v2.10.3 wfe/wfe.go HandleFunc. GET responses carry no replay nonce.
        let nonce = if self.method == Method::Get {
            NonceStatus::Missing
        } else {
            NonceStatus::Valid
        };
        assert_eq!(head.nonce_status(), nonce);
        if self.purpose == Purpose::NewNonce {
            // Pebble v2.10.3 addNoCacheHeader omits RFC 8555 §7.2's no-store
            // directive. Design §5.2 retains this diagnostic without caching HTTP.
            assert!(!head.no_store());
        }
        if self.purpose != Purpose::Directory {
            assert_eq!(head.info().index(), IndexStatus::Match);
        }
        assert_eq!(head.info().content_coding(), ContentCoding::Missing);
        let media = match self.purpose {
            Purpose::Download => MediaType::PebblePemChain,
            Purpose::NewNonce | Purpose::RevokeCert => MediaType::Missing,
            _ => MediaType::Json,
        };
        assert_eq!(head.info().media_type(), media);
        if self.purpose == Purpose::RenewalInfo {
            // RFC 9773 §4.3 and Pebble v2.10.3 wfe/wfe.go RenewalInfo.
            let advice = head.advice();
            let delay = Duration::from_secs(21_600);
            assert_eq!(advice.status(), RetryStatus::Valid);
            assert_eq!(advice.source(), Some(RetrySource::DelaySeconds));
            assert_eq!(advice.observed_at(), head.observed_at());
            assert_eq!(advice.delay(), Some(delay));
            assert_eq!(advice.earliest(), head.observed_at().checked_add(delay));
        }
    }
}
