//! Scripted responses for the public issuance APIs. No input chooses a request destination.

use certwright::{
    AdapterResult, Certainty, Dispatched, DnsNames, FailureKind, Formats, Method, ObservationId,
    OrderInput, OrderSnapshot, Outcome, Purpose, Received, Stage,
};
use serde_json::{Value, from_slice, json};

use crate::{
    account::{
        MAX_INPUT,
        wire::{Session, run},
    },
    ari::octets,
    documents::exact,
    measured,
};

mod chain;
#[cfg(feature = "mtc")]
pub(crate) mod extended;
mod order;
mod path;
mod replacement;

pub use chain::chain;
pub use order::order;
pub use path::path;
pub use replacement::replacement;

// RFC 8555 §§6.4 and 7.1.3. Distinct authorization targets differ by just one octet.
const NAMES: [&str; 2] = ["unit.example", "*.unit.example"];
const LOCATION: &str = "https://CA.example:443/order?x=%2f&x=%2F";
const AUTH: &str = "https://ca.example/auth?x=%2F";
const OTHER: &str = "https://ca.example/auth?x=%2f";
const FINALIZE: &str = "https://ca.example/finish?";
const CERTIFICATE: &str = "https://CA.example:443/cert?x=%2f&x=%2F";
const EXPIRES: &str = "2026-12-19T00:00:00Z";

// RFC 8555 §§7.1.3 and 7.4. Deliberately reverse the requested order and vary ASCII case.
fn document(status: &str) -> Value {
    json!({
        "status": status, "expires": EXPIRES,
        "identifiers": [{"type":"dns","value":"*.Unit.example"},{"type":"dns","value":"UNIT.example"}],
        "authorizations": [AUTH, OTHER], "finalize": FINALIZE
    })
}

pub(crate) struct Reply<'a> {
    purpose: Purpose,
    pub(crate) body: &'a [u8],
    link: Option<&'a str>,
    alternate: Option<&'static str>,
    formats: Formats,
    pub(crate) replaces: Option<&'static str>,
}

impl<'a> Reply<'a> {
    fn new(purpose: Purpose, body: &'a [u8]) -> Self {
        Self {
            purpose,
            body,
            link: None,
            alternate: None,
            formats: Formats::PemChain,
            replaces: None,
        }
    }

    // RFC 8555 §§6.3–6.5, 7.4, 7.4.2, 7.5 and 9.1. Supply a fresh nonce per
    // response and check exact spelling before any simulated body delivery.
    pub(crate) fn respond(
        &self,
        request: Dispatched<'_>,
        index: usize,
    ) -> AdapterResult<Received<&'a [u8]>> {
        let target = request.target().clone();
        assert_eq!(request.purpose(), self.purpose);
        let expected = match self.purpose {
            Purpose::NewOrder => "https://ca.example/o",
            Purpose::ReadOrder => LOCATION,
            Purpose::ReadAuthorization => AUTH,
            Purpose::Download => self.alternate.unwrap_or(CERTIFICATE),
            _ => panic!("unscripted operation"),
        };
        assert!(target.as_str().eq(expected), "wrong issuance target");
        assert_eq!(request.body_limit(), MAX_INPUT);
        // MTC draft 09 §9.2 and Trust Anchor IDs draft 08 §§7.3–7.4. The
        // extended script requires exactly one format, with no ordinary fallback.
        let accept = match (self.purpose, self.formats) {
            #[cfg(feature = "mtc")]
            (Purpose::Download, Formats::MtcStrict) => Some(extended::MEDIA),
            (Purpose::Download, Formats::PemChain) => Some("application/pem-certificate-chain"),
            (Purpose::Download, _) => panic!("unscripted certificate policy"),
            _ => None,
        };
        assert_eq!(request.accept(), accept);
        if self.replaces.is_some()
            || matches!(self.purpose, Purpose::Download | Purpose::ReadAuthorization)
        {
            self.check_request(request.payload(), expected);
        }
        let length = self.body.len().to_string();
        let fields = [
            (
                "Content-Type",
                accept.unwrap_or("application/json").as_bytes(),
            ),
            (
                "Replay-Nonce",
                ["Ag", "Aw", "BA", "Bg", "Bw"][index].as_bytes(),
            ),
            ("Content-Length", length.as_bytes()),
        ];
        if self.purpose == Purpose::NewOrder {
            let location = ("Location", LOCATION.as_bytes());
            request.respond(
                &target,
                201,
                fields.into_iter().chain([location]),
                self.body,
            )
        } else {
            let link = self.link.map(|value| ("Link", value.as_bytes()));
            request.respond(&target, 200, fields.into_iter().chain(link), self.body)
        }
    }

    // RFC 7515 §7.2.2, RFC 8555 §§6.3–6.4 and 7.4, RFC 9773 §5. Check the
    // actual protected target and payload without using the client's encoder.
    fn check_request(&self, request: &[u8], target: &str) {
        let jws: Value = from_slice(request).unwrap();
        let header: Value = from_slice(&octets(jws["protected"].as_str().unwrap())).unwrap();
        exact(header["url"].as_str(), Some(target));
        let payload = jws["payload"].as_str().unwrap();
        if let Some(id) = self.replaces {
            assert_eq!(self.purpose, Purpose::NewOrder);
            let actual: Value = from_slice(&octets(payload)).unwrap();
            let expected = json!({
                "identifiers": NAMES.map(|value| json!({"type":"dns", "value":value})),
                "replaces": id,
            });
            assert!(
                actual == expected,
                "different replacement intent on the wire"
            );
        } else {
            assert!(payload.is_empty(), "read requires POST-as-GET");
        }
    }

    fn check<T>(&self, outcome: &Outcome<T>) -> ObservationId {
        let evidence = match outcome {
            Ok(observed) => &observed.evidence,
            Err(failure) => &*failure.evidence,
        };
        let creation = self.purpose == Purpose::NewOrder;
        let post = evidence.decisive_attempt().unwrap();
        assert_eq!(evidence.attempts.len(), 1 + usize::from(creation));
        if creation {
            let nonce = &evidence.attempts[1];
            assert_eq!(nonce.parent, Some(post.id));
            assert_eq!(
                (nonce.method, nonce.purpose),
                (Method::Head, Purpose::NewNonce)
            );
            assert!(nonce.settled && nonce.stage == Stage::Validated);
        }
        let delivered = self.body.len() <= MAX_INPUT;
        assert_eq!(evidence.decisive, Some(post.id));
        assert_eq!((post.method, post.purpose), (Method::Post, self.purpose));
        assert_eq!(post.status, Some(if creation { 201 } else { 200 }));
        assert!(post.handed_off() && post.headers_recorded && post.settled);
        assert_eq!(post.body_bytes, delivered.then_some(self.body.len()));
        assert_eq!(post.body_grant, Some(MAX_INPUT));
        assert_eq!(post.issuance.binding_conflict(), evidence.binding_conflict);
        if !creation {
            assert_eq!(post.effect, Certainty::NotApplicable);
        }
        let id = ObservationId::new(evidence.journal.unwrap(), post.id);
        if outcome.is_ok() {
            assert!(delivered && post.stage == Stage::Validated);
            assert!(evidence.binding_conflict.is_none());
            if creation {
                assert_eq!(post.effect, Certainty::Confirmed);
            }
            // The journal and caller must agree on the response that supplied the facts.
            let recorded = match self.purpose {
                Purpose::NewOrder | Purpose::ReadOrder => {
                    let order = post.issuance.order().unwrap();
                    assert_eq!(
                        post.issuance.creation(),
                        Some(order.reference().intent().creation())
                    );
                    order.observed_by()
                }
                Purpose::ReadAuthorization => post.issuance.authorization().unwrap().observed_by(),
                Purpose::Download if self.alternate.is_some() => {
                    assert!(post.issuance.primary().is_none());
                    post.issuance.alternate().unwrap().observed_by()
                }
                Purpose::Download => {
                    assert!(post.issuance.alternate().is_none());
                    post.issuance.primary().unwrap().observed_by()
                }
                _ => panic!("unscripted observation"),
            };
            assert_eq!(recorded, id);
        } else {
            assert_eq!(
                post.stage,
                if delivered {
                    Stage::BodyComplete
                } else {
                    Stage::Headers
                }
            );
            assert!(post.issuance.order().is_none() && post.issuance.primary().is_none());
            assert!(post.issuance.alternate().is_none());
            // Design §7.2. A checked member survives a selection or route refusal.
            // The authorization comparison distinguishes ambiguity from malformed input.
            let kind = outcome.as_ref().err().unwrap().kind;
            let facts = post.issuance.authorization();
            if self.purpose == Purpose::ReadAuthorization && delivered {
                match kind {
                    FailureKind::Unsupported | FailureKind::PolicyDenied => {
                        assert!(facts.is_some());
                    }
                    FailureKind::InvalidResponse => {}
                    _ => assert!(facts.is_none()),
                }
            } else {
                assert!(facts.is_none());
            }
        }
        id
    }
}

fn create(s: &Session<'_>) -> Outcome<OrderSnapshot> {
    let names = DnsNames::parse(NAMES, s.client.limits()).unwrap();
    measured(|| {
        run(s
            .client
            .new_order(&s.op(3, 2), &s.account, OrderInput::new(names)))
    })
}

fn reread(s: &Session<'_>, prior: &OrderSnapshot) -> Outcome<OrderSnapshot> {
    measured(|| {
        run(s
            .client
            .read_order(&s.op(5, 1), &s.account, prior.reference()))
    })
}
