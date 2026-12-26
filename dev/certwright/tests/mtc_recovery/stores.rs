//! Design §§8.2, 10.1 and 15.2. Only the single-writer supervisor survives. It keeps
//! authentication and freshness evidence outside the worker and its private pipes.
//! Each cut exercises both stores with the same original independent journal rows.

use std::{
    collections::BTreeMap,
    env,
    io::{self, BufReader, Read as _},
    process::{Command, Stdio},
    sync::mpsc,
    thread,
    time::Duration,
};

use aws_lc_rs::{
    hmac::{self, HMAC_SHA256},
    rand::SystemRandom,
};
use certwright::{CollectionRecord, Digest, Formats, MtcSnapshot, MtcVisitOutcome, RecordVersion};
use serde_json::{Value, from_slice, to_vec};

use super::{Case, Context, at, hash, version};

// This bounded private framing helper ships in the restart example in both package layouts.
#[path = "../../examples/restart/service/pipe.rs"]
mod pipe;
#[path = "stores/rows.rs"]
mod rows;

// TAI-08 §§4 and 7. A one-component anchor hint and an unrecognized type with opaque octets.
const HINTS: &[u8] = &[0, 11, 0, 0, 0, 1, 7, 0xfe, 0x01, 0, 2, 0, 255];
const CHILD: &str = "CERTWRIGHT_MTC_STORE_WORKER";
const TEST: &str = "graph::stores::two_stores_recover_on_both_sides_of_the_shared_path_commit";

trait Store: Default + Send {
    fn stage(&mut self, snapshot: &Value);
    fn commit(&mut self);
    fn load(&self, revision: u64) -> Option<Value>;
    fn flip_byte(&mut self);
}

// Damage one original PEM boundary without breaking the JSON syntax. Applying the same
// change twice recovers the original stored bytes, without updating any authentication.
fn flip_pem(bytes: &mut [u8]) {
    let offset = bytes
        .windows(6)
        .position(|part| part.ends_with(b"BEGIN"))
        .unwrap();
    bytes[offset] ^= 1;
    assert!(from_slice::<Value>(bytes).is_ok());
}

// Store A replaces an entire authenticated image with one pointer assignment.
// A fresh verification key belongs to each committed revision (RFC 2104 §2).
#[derive(Default)]
struct Images {
    current: Option<Image>,
    staged: Option<Image>,
}

struct Image {
    key: hmac::Key,
    tag: Vec<u8>,
    bytes: Vec<u8>,
}

impl Store for Images {
    fn stage(&mut self, snapshot: &Value) {
        let bytes = to_vec(snapshot).unwrap();
        let key = hmac::Key::generate(HMAC_SHA256, &SystemRandom::new()).unwrap();
        let tag = hmac::sign(&key, &bytes).as_ref().to_vec();
        self.staged = Some(Image { key, tag, bytes });
    }

    fn commit(&mut self) {
        self.current = self.staged.take();
    }

    fn load(&self, revision: u64) -> Option<Value> {
        let image = self.current.as_ref()?;
        hmac::verify(&image.key, &image.bytes, &image.tag).ok()?;
        let rows: Value = from_slice(&image.bytes).ok()?;
        (rows["revision"] == revision).then_some(rows)
    }

    fn flip_byte(&mut self) {
        flip_pem(&mut self.current.as_mut().unwrap().bytes);
    }
}

// Store B appends immutable rows. The supervisor pins the revision and each named row's
// expected digest together. Staged rows are unreachable until this index is replaced.
#[derive(Default)]
struct Indexed {
    rows: BTreeMap<(u64, String), Vec<u8>>,
    head: (u64, BTreeMap<String, Digest>),
    staged: Option<(u64, BTreeMap<String, Digest>)>,
}

impl Store for Indexed {
    fn stage(&mut self, snapshot: &Value) {
        let revision = snapshot["revision"].as_u64().unwrap();
        assert!(revision > self.head.0);
        let mut index = BTreeMap::new();
        for (name, value) in snapshot.as_object().unwrap() {
            let bytes = to_vec(value).unwrap();
            index.insert(name.clone(), hash(&bytes));
            assert!(self.rows.insert((revision, name.clone()), bytes).is_none());
        }
        self.staged = Some((revision, index));
    }

    fn commit(&mut self) {
        self.head = self.staged.take().unwrap();
    }

    fn load(&self, revision: u64) -> Option<Value> {
        if revision != self.head.0 {
            return None;
        }
        let mut rows = serde_json::Map::new();
        for (name, digest) in &self.head.1 {
            let bytes = self.rows.get(&(revision, name.clone()))?;
            if hash(bytes) != *digest {
                return None;
            }
            rows.insert(name.clone(), from_slice(bytes).ok()?);
        }
        Some(Value::Object(rows))
    }

    fn flip_byte(&mut self) {
        flip_pem(
            self.rows
                .get_mut(&(self.head.0, "body-10".to_owned()))
                .unwrap(),
        );
    }
}

fn coordinate(revision: u64) -> RecordVersion {
    RecordVersion::new(version(9).id(), revision)
}

// No client, transport or signing service is available to this worker. The private channel
// admits one message, the exact encoded checkpoint, before the worker waits for acknowledgment.
fn worker() {
    pipe::connect().unwrap();
    let mut input = io::stdin().lock();
    let packet = pipe::read(&mut input, pipe::FRAME).unwrap();
    let rows = from_slice(&packet).unwrap();
    let record = rows::restore(&rows);
    pipe::write(
        &mut io::stdout().lock(),
        record.encode().unwrap().as_bytes(),
        pipe::FRAME,
    )
    .unwrap();
    assert!(pipe::read(&mut input, 1).unwrap().as_slice() == [1]);
}

fn run(rows: &Value, interrupt: bool, receive: impl FnOnce(&[u8]) + Send) {
    let mut child = Command::new(env::current_exe().unwrap())
        .args(["--exact", TEST, "--nocapture", "--test-threads=1"])
        .env_clear()
        .env(CHILD, "1")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut output = child.stdin.take().unwrap();
    let mut input = BufReader::new(child.stdout.take().unwrap());
    thread::scope(|scope| {
        let (send, wait) = mpsc::sync_channel(1);
        let handler = scope.spawn(move || {
            pipe::invite(&mut input, &mut output).unwrap();
            pipe::write(&mut output, &to_vec(rows).unwrap(), pipe::FRAME).unwrap();
            receive(&pipe::read(&mut input, pipe::FRAME).unwrap());
            if !interrupt {
                pipe::write(&mut output, &[1], 1).unwrap();
                // Only the test harness summary may follow. Every bounded application
                // frame would start with a zero byte, including any request for more work.
                let mut tail = Vec::new();
                input.take(2048).read_to_end(&mut tail).unwrap();
                assert!(tail.len() < 2048 && !tail.contains(&0));
            }
            let _ = send.send(());
            // Withhold the acknowledgment and keep stdin open across the cut.
            output
        });
        let boundary = wait.recv_timeout(Duration::from_secs(30));
        if interrupt || boundary.is_err() {
            child.kill().unwrap();
        }
        let status = child.wait().unwrap();
        handler.join().unwrap();
        assert!(boundary.is_ok());
        assert_eq!(status.success(), !interrupt);
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        {
            use std::os::unix::process::ExitStatusExt;
            assert_eq!(status.signal(), interrupt.then_some(9));
        }
    });
}

fn exercise<S: Store>(prior: &Value, next: &Value, publish: bool) {
    let mut store = S::default();
    store.stage(prior);
    store.commit();
    let mut proposed = next.clone();
    proposed.as_object_mut().unwrap().remove("collection");
    run(&proposed, true, |bytes| {
        // Check the worker's projection against the supervisor's independent expected record.
        assert!(bytes == rows::text(&next["collection"]).as_bytes());
        let mut staged = proposed.clone();
        staged["collection"] = Value::String(std::str::from_utf8(bytes).unwrap().to_owned());
        store.stage(&staged);
        assert!(store.load(1).is_some());
        assert!(store.load(2).is_none());
        if publish {
            store.commit();
        }
    });
    let (current, stale) = if publish { (next, 1) } else { (prior, 2) };
    let revision = current["revision"].as_u64().unwrap();
    assert!(store.load(stale).is_none());
    store.flip_byte();
    assert!(store.load(revision).is_none());
    store.flip_byte();
    let reopened = store.load(revision).unwrap();
    assert!(reopened.eq(current));
    run(&reopened, false, |bytes| {
        assert!(bytes == rows::text(&current["collection"]).as_bytes());
    });
    assert!(store.load(revision).unwrap().eq(current));
}

fn image(cx: &Context, snapshot: &MtcSnapshot<'_>, revision: u64) -> Value {
    let record = CollectionRecord::new_mtc(
        coordinate(revision),
        &cx.parent,
        snapshot,
        at(61),
        &cx.routing,
        &cx.limits,
        &certwright::AwsLcCrypto,
    )
    .unwrap();
    let mut rows = rows::capture(cx, snapshot, revision);
    rows["collection"] = rows::document(&record.encode().unwrap());
    rows
}

#[test]
fn two_stores_recover_on_both_sides_of_the_shared_path_commit() {
    if env::var_os(CHILD).is_some() {
        worker();
        return;
    }
    let cx = Context::new(Formats::MtcFlexible);
    let case = Case {
        left_properties: Some(HINTS),
        ..Case::default()
    };
    cx.exercise(&case, |snapshot| {
        let next = image(&cx, snapshot, 2);
        // The shared destination's bytes already settled. Publication atomically adds
        // its body, artifact, reverse reference and ordinary edge to the pending target.
        let mut before = *snapshot;
        let mut attempts = before.paths.attempts.to_vec();
        attempts[2].alternate = None;
        before.paths.attempts = &attempts;
        before.paths.alternates = &snapshot.paths.alternates[..1];
        before.paths.paths = &snapshot.paths.paths[..4];
        let mut visits = snapshot.visits.to_vec();
        visits[3].outcome = MtcVisitOutcome::Unchanged;
        before.visits = &visits;
        let prior = image(&cx, &before, 1);
        for publish in [false, true] {
            exercise::<Images>(&prior, &next, publish);
            exercise::<Indexed>(&prior, &next, publish);
        }
    });
}

// Design §§10.1 and 15.2. These mismatches are inside the store's trust boundary.
// Even valid authentication cannot make inconsistent rows a complete checkpoint.
fn check(
    cx: &Context,
    snapshot: &MtcSnapshot<'_>,
    revision: RecordVersion,
    bytes: &[u8],
) -> CollectionRecord {
    let decode = |key, input: &MtcSnapshot<'_>| {
        CollectionRecord::decode_mtc(
            bytes,
            key,
            &cx.parent,
            input,
            &cx.routing,
            &cx.limits,
            &certwright::AwsLcCrypto,
        )
    };
    let current = decode(revision, snapshot).unwrap();
    let committed = revision.revision() == 2;
    assert!(decode(coordinate(if committed { 1 } else { 2 }), snapshot).is_err());
    let mut bad = *snapshot;
    bad.paths.collection.formats = Formats::MtcStrict;
    assert!(decode(revision, &bad).is_err());
    bad = *snapshot;
    bad.paths.collection.body = None;
    assert!(decode(revision, &bad).is_err());
    let mut debits = snapshot.paths.collection.debits.to_vec();
    debits.swap(1, 2);
    bad = *snapshot;
    bad.paths.collection.debits = &debits;
    assert!(decode(revision, &bad).is_err());
    let first = snapshot.paths.alternates[0];
    let mut edited = first.body.1.to_vec();
    edited[40] ^= 1;
    let mut swapped = first;
    swapped.artifact.fetch = first.receipt.advertised_by.unwrap();
    swapped.receipt.advertised_by = Some(first.artifact.fetch);
    let mut redirected = first;
    redirected.artifact.media_type = snapshot.paths.collection.formats.accept();
    let mut stale = first;
    stale.artifact.version = RecordVersion::new(first.artifact.version.id(), 99);
    for changed in [
        swapped,
        redirected,
        stale,
        super::AlternateArtifact {
            body: (first.body.0, &edited),
            ..first
        },
    ] {
        let mut alternates = snapshot.paths.alternates.to_vec();
        alternates[0] = changed;
        let mut altered = *snapshot;
        altered.paths.alternates = &alternates;
        assert!(decode(revision, &altered).is_err());
    }
    if committed {
        let mut alternates = snapshot.paths.alternates.to_vec();
        alternates.swap(0, 1);
        let mut altered = *snapshot;
        altered.paths.alternates = &alternates;
        assert!(decode(revision, &altered).is_err());
    }
    let intact = decode(revision, snapshot).unwrap();
    verify(&intact, snapshot, committed);
    assert!(intact.encode().unwrap().as_bytes() == bytes);
    assert_eq!(intact.spent_bytes(), current.spent_bytes());
    assert_eq!(intact.attempts_used(), current.attempts_used());
    intact
}

fn verify(record: &CollectionRecord, snapshot: &MtcSnapshot<'_>, committed: bool) {
    use super::{EMPTY, envelope, observation};
    let collection = snapshot.paths.collection;
    assert_eq!(record.budget(), &collection.budget);
    assert_eq!(record.ledger(), version(80));
    assert_eq!(record.attempts_used(), 5);
    assert_eq!(record.targets().len(), 4);
    assert_eq!(record.outstanding(), 0);
    let charged = collection
        .debits
        .iter()
        .map(|row| match row.charge {
            certwright::CollectionCharge::Settled(n) => n,
            _ => panic!("missing settlement"),
        })
        .sum::<usize>();
    assert_eq!(record.spent_bytes(), charged);
    let primary = record.primary().unwrap();
    assert!(primary.pem() == collection.body.unwrap().1);
    assert!(primary.properties().is_none());
    assert_eq!(primary.artifact().acceptance, Some(version(70)));
    assert_eq!(primary.artifact().version.revision(), 2);
    assert_eq!(
        primary.artifact().media_type,
        "application/pem-certificate-chain"
    );
    let issuer = envelope::example();
    assert!(
        primary
            .certificates()
            .eq([envelope::leaf(&[7], &[1]).as_slice(), issuer])
    );
    assert_eq!(record.alternates().len(), if committed { 2 } else { 1 });
    for (item, expected) in record.alternates().iter().zip(snapshot.paths.alternates) {
        assert_eq!(
            item.artifact().media_type,
            "application/pem-certificate-chain-with-properties"
        );
        assert!(item.artifact().acceptance.is_none());
        assert!(item.pem() == expected.body.1);
        assert!(
            item.certificates()
                .eq([envelope::leaf(&[7], &[2]).as_slice(), issuer])
        );
    }
    let hints = record.alternates()[0].properties().unwrap();
    assert!(hints.as_bytes() == HINTS);
    assert!(hints.trust_anchor_id().unwrap().as_bytes() == [7]);
    let opaque = hints.opaque_properties().next().unwrap();
    assert_eq!(opaque.property_type(), 0xfe01);
    assert!(opaque.data() == [0, 255]);
    let shared = record.paths()[1].url();
    assert_eq!(
        record
            .paths()
            .iter()
            .filter(|edge| edge.url() == shared)
            .count(),
        2
    );
    assert_eq!(
        record
            .alternates()
            .iter()
            .filter(|row| row.source() == shared)
            .count(),
        usize::from(committed)
    );
    if committed {
        assert!(record.alternates()[1].properties().unwrap().as_bytes() == EMPTY);
    }
    assert_eq!(record.paths().len(), if committed { 5 } else { 4 });
    let [timer] = record.pending() else {
        panic!("expected one timer")
    };
    assert_eq!(timer.target(), snapshot.pending[0].target);
    assert_eq!(timer.observed_by(), observation(30));
    assert_eq!(timer.next_poll(), Some(at(30)));
}
