//! Design §10.1. The caller authenticates the parent, original operation, attempt,
//! Location and predecessor separately. Raw bytes never supply a live reference.

use std::time::SystemTime;

use certwright::{
    AccountRecord, Clock, DnsNames, EncodedRecord, Limits, OperationId, OrderDetails, OrderIntent,
    OrderRecord, OrderReference, OrderSnapshot, Predecessor, ProvisionalOrderRecord, RecordId,
    RecordVersion, ResumeError, RoutingPolicy, Target,
};
use serde_json::{Value, from_slice, json};

use crate::{
    Frozen,
    account::{MAX_INPUT, wire::Session},
    ari::octets,
    documents::exact,
    issuance::{LOCATION, NAMES},
    measured,
    protocol::timestamp,
};

use super::OPERATION;

#[derive(Clone, Copy)]
enum Kind {
    Provisional,
    Complete,
}

fn version(id: u8, revision: u64) -> RecordVersion {
    RecordVersion::new(RecordId::new([id; 16]).unwrap(), revision)
}

impl Kind {
    fn version(self) -> RecordVersion {
        version(
            91,
            match self {
                Self::Provisional => 6,
                Self::Complete => 7,
            },
        )
    }
}

struct History<'a> {
    parent: AccountRecord,
    original: OrderReference,
    ordinary: OrderReference,
    routes: &'a RoutingPolicy,
    limits: Limits,
}

impl<'a> History<'a> {
    fn new(s: &'a Session<'_>, prior: &Predecessor, created: &OrderSnapshot) -> Self {
        let limits = s
            .client
            .limits()
            .clone()
            .with_order_resume_bytes(MAX_INPUT)
            .unwrap();
        let routes = s.routes;
        let parent = measured(|| s.snapshot.record(version(90, 5), routes, &limits)).unwrap();
        // Model the caller's original POST and 201 Location before body validation.
        // The provisional row will never replace the later complete observation.
        let intent = OrderIntent::from_trusted(
            parent.reference(),
            OperationId::new([OPERATION; 16]).unwrap(),
            created.observation().observed_by(),
            DnsNames::parse(NAMES, &limits).unwrap(),
            None,
            &limits,
        )
        .unwrap();
        let url = Target::parse(LOCATION, &limits).unwrap();
        let trusted = |intent| OrderReference::from_trusted(intent, &url, routes, &limits).unwrap();
        Self {
            parent,
            ordinary: trusted(intent.clone()),
            original: trusted(intent.with_replacement(prior).unwrap()),
            routes,
            limits,
        }
    }

    fn decode(
        &self,
        kind: Kind,
        bytes: &[u8],
        trusted: &OrderReference,
    ) -> Result<(OrderReference, SystemTime, EncodedRecord), ResumeError> {
        let version = kind.version();
        measured(|| match kind {
            Kind::Provisional => {
                let row = ProvisionalOrderRecord::decode(
                    bytes,
                    version,
                    &self.parent,
                    trusted,
                    self.routes,
                    &self.limits,
                )?;
                assert_eq!(row.version(), version);
                assert_eq!(row.parent(), self.parent.version());
                assert!(row.reference().details().is_none());
                Ok((
                    row.reference().clone(),
                    row.observed_at(),
                    row.encode().unwrap(),
                ))
            }
            Kind::Complete => {
                let row = OrderRecord::decode(
                    bytes,
                    version,
                    &self.parent,
                    trusted,
                    self.routes,
                    &self.limits,
                )?;
                assert_eq!(row.version(), version);
                assert_eq!(row.parent(), self.parent.version());
                assert!(row.reference().details().is_some());
                Ok((
                    row.reference().clone(),
                    row.observed_at(),
                    row.encode().unwrap(),
                ))
            }
        })
    }

    fn check(
        &self,
        kind: Kind,
        bytes: &[u8],
    ) -> Result<(OrderReference, SystemTime, EncodedRecord), ResumeError> {
        let (reference, at, encoded) = self.decode(kind, bytes, &self.original)?;
        assert!(bytes.len() <= MAX_INPUT && encoded.as_bytes().len() <= MAX_INPUT);
        assert_eq!(
            self.decode(kind, bytes, &self.ordinary).unwrap_err(),
            ResumeError::BindingMismatch
        );
        let prior = reference.intent().predecessor().unwrap();
        let original = self.original.intent().predecessor().unwrap();
        assert!(prior.is_withdrawn());
        assert_eq!(prior.issuance(), original.issuance());
        assert_eq!(prior.digest(), original.digest());
        assert_eq!(prior.identifier(), original.identifier());
        assert_eq!(prior.names(), original.names());
        assert_eq!(prior.expires(), original.expires());
        assert_eq!(prior.account().claim(), self.parent.reference().claim());
        assert_eq!(prior.account().url(), self.parent.reference().url());
        assert_eq!(
            reference.intent().creation(),
            self.original.intent().creation()
        );
        assert_eq!(
            reference.intent().operation(),
            self.original.intent().operation()
        );
        assert_eq!(reference.url(), self.original.url());
        compare(bytes, encoded.as_bytes(), &reference, at);
        Ok((reference, at, encoded))
    }

    fn raw(&self, kind: Kind, bytes: &[u8]) -> Result<(), ResumeError> {
        let (reference, at, encoded) = self.check(kind, bytes)?;
        // A valid but noncanonical input may change on the first encoding only.
        let (again, when, second) = self.decode(kind, encoded.as_bytes(), &reference).unwrap();
        assert_eq!(again.details(), reference.details());
        assert_eq!(when, at);
        assert!(encoded.as_bytes() == second.as_bytes());
        Ok(())
    }

    fn projected(&self, kind: Kind, bytes: &[u8]) -> OrderReference {
        let (reference, at, encoded) = self.check(kind, bytes).unwrap();
        assert_eq!(at, Frozen.utc());
        assert!(bytes == encoded.as_bytes());
        reference
    }
}

// RFC 8259 §4 and design §10.1. The projection preserves every field except
// insignificant fractional zeroes and set order. Check actual instants separately
// with the wire timestamp reader. It shares the calendar with the v1 decoder.
fn compare(bytes: &[u8], encoded: &[u8], reference: &OrderReference, at: SystemTime) {
    let mut raw: Value = from_slice(bytes).unwrap();
    let mut saved: Value = from_slice(encoded).unwrap();
    let intent = reference.intent();
    exact(
        raw["replaces"].as_str(),
        Some(intent.predecessor().unwrap().identifier().as_str()),
    );
    assert!(raw["url"] == LOCATION && raw["dialect"] == "classic");
    exact(
        raw["directory"].as_str(),
        Some(intent.account().scope().directory().as_str()),
    );
    assert!(raw["generation"] == 9 && raw["schema"] == 1);
    assert!(raw["parent_revision"] == 5 && raw.get("requested_profile").is_none());
    // RFC 4648 §§3.5 and 5. Check every ID against independent caller coordinates.
    for (field, expected) in [
        ("id", &[91; 16]),
        ("parent_id", &[90; 16]),
        ("scope", &[0xfb; 16]),
        ("intent", intent.operation().as_bytes()),
        ("creation_journal", intent.creation().journal().as_bytes()),
        ("creation_attempt", intent.creation().attempt().as_bytes()),
    ] {
        assert!(octets(raw[field].as_str().unwrap()) == expected);
    }
    let names = raw["expected_names"].as_array().unwrap();
    assert!(names.len() == NAMES.len() && NAMES.iter().all(|n| names.iter().any(|name| name == n)));
    raw["expected_names"] = json!(NAMES);
    let details = reference.details();
    if let Some(fields) = details {
        assert!(raw["kind"] == "order" && raw["revision"] == 7);
        exact(raw["status"].as_str(), Some(fields.status().as_str()));
        exact(raw["finalize"].as_str(), Some(fields.finalize().as_str()));
        exact(raw["selected_profile"].as_str(), fields.selected_profile());
        exact(
            raw["certificate"].as_str(),
            fields.certificate().map(Target::as_str),
        );
        let urls = raw["authorizations"].as_array().unwrap();
        assert!(
            fields
                .authorizations()
                .iter()
                .map(Target::as_str)
                .eq(urls.iter().map(|url| url.as_str().unwrap()))
        );
    } else {
        assert!(raw["kind"] == "provisional_order" && raw["revision"] == 6);
    }
    for (key, expected) in [
        ("observed_at", Some(at)),
        ("expires", details.and_then(OrderDetails::expires)),
        ("not_before", details.and_then(OrderDetails::not_before)),
        ("not_after", details.and_then(OrderDetails::not_after)),
    ] {
        for object in [&mut raw, &mut saved] {
            let time = object.as_object_mut().unwrap().remove(key).map(|field| {
                let text = field.as_str().unwrap();
                assert!(text.contains('T') && text.ends_with('Z'));
                timestamp(text).unwrap()
            });
            assert_eq!(time, expected);
        }
    }
    assert!(raw == saved, "different order projection");
}

// Return the two raw dispositions to the deterministic boundary tests. Only
// a projection of this script's own successful creation can reach the live read.
pub(super) fn exercise(
    s: &Session<'_>,
    prior: &Predecessor,
    created: &OrderSnapshot,
    input: &[u8],
) -> (OrderReference, [Result<(), ResumeError>; 2]) {
    let history = History::new(s, prior, created);
    let raw = [Kind::Provisional, Kind::Complete].map(|kind| history.raw(kind, input));
    let provisional = measured(|| {
        ProvisionalOrderRecord::new(
            Kind::Provisional.version(),
            &history.parent,
            &history.original,
            Frozen.utc(),
            history.routes,
            &history.limits,
        )
        .unwrap()
        .encode()
        .unwrap()
    });
    history.projected(Kind::Provisional, provisional.as_bytes());
    let complete = measured(|| {
        OrderRecord::from_observation(
            Kind::Complete.version(),
            &history.parent,
            created.observation(),
            history.routes,
            &history.limits,
        )
        .unwrap()
        .encode()
        .unwrap()
    });
    let restored = history.projected(Kind::Complete, complete.as_bytes());
    assert_eq!(restored.details(), created.reference().details());
    (restored, raw)
}
