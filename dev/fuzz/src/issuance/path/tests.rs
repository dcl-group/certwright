//! RFC 8555 §7.4.2, RFC 8259 §§4–7 and design §§8 and 10.1.

use serde_json::{json, to_vec};

use super::*;

#[test]
fn both_seeds_round_trip_and_keep_independent_utc_observations() {
    with_history(b"", |h| {
        let edge = h.check_path(PATH).unwrap();
        let collection = h.check_collection(COLLECTION).unwrap();
        assert!(h.check_collection(PATH).is_err() && h.check_path(COLLECTION).is_err());
        let escaped = str::from_utf8(PATH)
            .unwrap()
            .replace("%2f", r"%2\u0066")
            .replace("00Z", "00.000Z");
        assert!(h.check_path(escaped.as_bytes()).unwrap().as_bytes() == edge.as_bytes());
        let mut record: Value = from_slice(COLLECTION).unwrap();
        record["observed_at"] = json!("1969-12-31T23:59:59.5000Z");
        let earlier = h.check_collection(&to_vec(&record).unwrap()).unwrap();
        assert!(earlier.as_bytes() != collection.as_bytes());
    });
    for input in [PATH, COLLECTION, b"", &[0xff]] {
        path(input);
    }
}

#[test]
fn exact_destination_ordered_relations_and_publisher_survive_a_later_fetch() {
    with_history(b"", |h| {
        let original: Value = from_slice(PATH).unwrap();
        // RFC 4648 §5. This independently encoded ID names the destination fetch.
        let fetch = "KSkpKSkpKSkpKSkpKSkpKQ";
        assert!(
            crate::ari::octets(fetch)
                .as_slice()
                .eq(h.fields[1].source_attempt.attempt().as_bytes())
        );
        for (key, value) in [
            ("url", json!(h.fields[1].url.as_str())),
            ("relations", json!(["alternate", "up"])),
            ("relations", json!(["up", "alternate", "up"])),
            ("source_attempt", json!(fetch)),
            ("observed_at", json!("2026-12-18T00:00:01Z")),
            ("collection", original["issuance"].clone()),
        ] {
            let mut changed = original.clone();
            changed[key] = value;
            assert_eq!(
                h.check_path(&to_vec(&changed).unwrap()).unwrap_err(),
                ResumeError::BindingMismatch
            );
        }
        h.check_path(PATH).unwrap();
    });
}

#[test]
fn collection_joins_require_the_original_receipts_bodies_and_debits() {
    for selector in 0..8 {
        path(&[selector]);
    }
}

#[test]
fn collection_rejects_reordered_publications_targets_and_changed_grants() {
    with_history(b"", |h| {
        let original: Value = from_slice(COLLECTION).unwrap();
        let reject = |doc| assert!(h.check_collection(&to_vec(&doc).unwrap()).is_err());
        for key in ["edges", "targets", "artifacts"] {
            let mut changed = original.clone();
            changed[key].as_array_mut().unwrap().reverse();
            reject(changed);
        }
        for (key, value) in [
            ("pending", json!([{}])),
            ("ledger_revision", json!(11)),
            ("byte_limit", json!(131_073)),
            ("attempt_limit", json!(3)),
            ("path_limit", json!(1)),
        ] {
            let mut changed = original.clone();
            changed[key] = value;
            reject(changed);
        }
        for key in ["edges", "artifacts"] {
            let mut changed = original.clone();
            changed[key][1]["revision"] = json!(5);
            reject(changed);
        }
    });
}

#[test]
fn both_decoders_reject_escaped_duplicates_and_count_whitespace() {
    fn check(seed: &[u8], decode: impl Fn(&[u8]) -> Result<EncodedRecord, ResumeError>) {
        let mut raw = to_vec(&from_slice::<Value>(seed).unwrap()).unwrap();
        let duplicate = [br#"{"sch\u0065ma":1,"#.as_slice(), &raw[1..]].concat();
        assert_eq!(decode(&duplicate).unwrap_err(), ResumeError::InvalidRecord);
        for size in [MAX_INPUT - 1, MAX_INPUT, MAX_INPUT + 1] {
            raw.resize(size, b' ');
            let expected = (size <= MAX_INPUT)
                .then_some(())
                .ok_or(ResumeError::LimitExceeded);
            assert_eq!(decode(&raw).map(drop), expected);
        }
    }
    with_history(b"", |h| {
        check(PATH, |bytes| h.check_path(bytes));
        check(COLLECTION, |bytes| h.check_collection(bytes));
        let nested = str::from_utf8(COLLECTION)
            .unwrap()
            .replace(r#""revision": 7"#, r#""revision": 7, "revis\u0069on": 7"#);
        assert_eq!(
            h.check_collection(nested.as_bytes()).unwrap_err(),
            ResumeError::InvalidRecord
        );
    });
}
