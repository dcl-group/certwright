//! Signed interruption and restart at design sections 4.1, 5.2, 5.5 and 10.2.
//! This is a serial, one-intent test projection. All inputs are synthetic. Durable stores
//! must also authenticate and coordinate workers and handle torn records and storage faults.

use std::{
    env,
    fs::{self, File, OpenOptions},
    io::{self, BufRead, Read, Write},
    path::PathBuf,
    process::{self, Child, Command, Stdio},
    sync::{
        atomic::{AtomicUsize, Ordering::SeqCst},
        mpsc,
    },
    thread,
    time::Duration,
};

use crate::{
    AccountClaim, AccountId, AccountRole, AttemptId, FailureKind, IsolatedRegistry, OperationId,
    PinBinding, PinIntent, PinReservation, Registry, RegistryError, ReleaseProof,
};

use super::{ENDPOINTS, Fixture, Log, Mark, Reply, Script, claim, delay, drive, journal_id, setup};

const RECORD: &str = "signed.events";
const CHILD: &str = "CERTWRIGHT_TEST_SIGNED_PREFIX";
const REOPEN: &str = "CERTWRIGHT_TEST_REOPEN_SIGNED";
const WORKER: &str = "exchange::tests::signing::recovery::worker";

// The signed parent is allocated first. HEAD spends the first credit. Each POST
// spends one more. A new reservation requires rejection, settlement and release.
const TRACE: &[u8] = b"APGAGDHSKVDWHBRSLAPGKVDWHBSL";
const PAUSED: &str = "AT-SIGNED-CUT";
const PIN_REQUEST: &str = "RESERVE-FIXTURE-ONE";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Cut {
    Recorded(usize),
    LostPinReply,
    FencedPin,
}

impl Cut {
    fn argument(self) -> String {
        match self {
            Self::Recorded(n) => n.to_string(),
            Self::LostPinReply => String::from("pin"),
            Self::FencedPin => String::from("fenced"),
        }
    }

    fn prefix(self) -> &'static [u8] {
        match self {
            Self::Recorded(n) => &TRACE[..n],
            Self::LostPinReply => b"A",
            Self::FencedPin => b"AX",
        }
    }

    fn signal(self) -> &'static str {
        match self {
            Self::Recorded(_) => PAUSED,
            Self::LostPinReply | Self::FencedPin => PIN_REQUEST,
        }
    }
}

fn pause(signal: &str) -> ! {
    let mut out = io::stdout().lock();
    writeln!(out, "\n{signal}").unwrap();
    out.flush().unwrap();
    drop(out);
    loop {
        thread::park();
    }
}

pub(super) struct Disk {
    cut: Cut,
    prior: Vec<u8>,
    refusals: AtomicUsize,
}

impl Disk {
    pub(super) fn fenced(&self, operation: OperationId) -> bool {
        let refuse = operation.as_bytes() == &1_u128.to_be_bytes() && self.prior.starts_with(b"A");
        if refuse {
            self.refusals.fetch_add(1, SeqCst);
        }
        refuse
    }

    pub(super) fn before_reservation(&self, claim: &AccountClaim, binding: &PinBinding) {
        if self.cut == Cut::LostPinReply {
            // The one possible request has an exact shared definition. No sensitive field
            // crosses stdout. The parent owns the selected inventory and withholds its reply.
            assert_eq!(self.prior.len(), 0);
            assert_eq!(binding, &first_request());
            assert_eq!(binding.intent().claim(), claim);
            pause(PIN_REQUEST);
        }
    }

    pub(super) fn record(&self, mark: Mark) {
        let byte = match mark {
            Mark::Allocate => b'A',
            Mark::Reserve => b'P',
            Mark::Admit => b'G',
            Mark::Debit => b'D',
            Mark::Head => b'H',
            Mark::Sign => b'K',
            Mark::Verify => b'V',
            Mark::Write => b'W',
            Mark::Body => b'B',
            Mark::Reject => b'R',
            Mark::Settle => b'S',
            Mark::Release => b'L',
            Mark::Close => b'X',
            Mark::Mac => b'M',
        };
        let mut file = OpenOptions::new().append(true).open(RECORD).unwrap();
        file.write_all(&[byte]).unwrap();
        file.sync_all().unwrap();
        let size = usize::try_from(file.metadata().unwrap().len()).unwrap();
        if self.cut == Cut::Recorded(size) {
            pause(PAUSED);
        }
    }
}

fn read(file: File) -> Vec<u8> {
    let mut bytes = Vec::new();
    file.take(64).read_to_end(&mut bytes).unwrap();
    bytes
}

#[test]
fn worker() {
    let Ok(value) = env::var(CHILD) else { return };
    let cut = if value == "pin" {
        Cut::LostPinReply
    } else if value == "fenced" {
        assert!(env::var_os(REOPEN).is_some());
        Cut::FencedPin
    } else {
        let n = value.parse::<usize>().unwrap();
        assert!((1..=TRACE.len()).contains(&n));
        Cut::Recorded(n)
    };
    let prior = read(File::open(RECORD).unwrap());
    let reopen = env::var_os(REOPEN).is_some();
    let replies = if reopen {
        assert_eq!(prior.as_slice(), cut.prefix());
        vec![]
    } else {
        assert_eq!(prior.len(), 0);
        vec![
            Reply::head(204, Some("AA")),
            Reply::rejection("AA", Some("AQ")),
            Reply::success("AQ", None),
        ]
    };
    let h = setup(
        Log {
            disk: Some(Disk {
                cut,
                prior,
                refusals: AtomicUsize::new(0),
            }),
            ..Log::default()
        },
        replies,
    );
    let result = h.register(1, 3);
    assert!(
        reopen,
        "first worker must be killed at the requested boundary"
    );
    let refusal = result.unwrap_err();
    assert_eq!(refusal.kind, FailureKind::PolicyDenied);
    assert_eq!(refusal.evidence.attempts.len(), 0);
    // A refusal earlier in preflight would not demonstrate a durable allocation fence.
    assert_eq!(h.log.disk.as_ref().unwrap().refusals.load(SeqCst), 1);
    // No new allocation, role transition, signature, debit or wire effect on reopening.
    assert_eq!(h.log.marks.lock().unwrap().len(), 0);
}

struct Workspace {
    path: PathBuf,
    cut: Cut,
}
struct Running(Child);

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

impl Drop for Workspace {
    fn drop(&mut self) {
        let _ = fs::remove_file(self.path.join(RECORD));
        let _ = fs::remove_dir(&self.path);
    }
}

impl Workspace {
    fn new(cut: Cut) -> Self {
        let path = env::temp_dir().join(format!(
            "certwright-signed-{}-{}",
            process::id(),
            cut.argument()
        ));
        fs::create_dir(&path).unwrap();
        let workspace = Self { path, cut };
        File::create_new(workspace.path.join(RECORD))
            .unwrap()
            .sync_all()
            .unwrap();
        workspace
    }

    // Only the parent owns the surviving inventory. All workers have exited. In this serial
    // scenario the only allocated attempt had not received its reservation or any admission.
    // Model a caller's authoritative sweep. A missing reply alone would not justify release.
    fn fence_lost_pin(&mut self, binding: &PinBinding) -> ReleaseProof {
        assert_eq!(self.cut, Cut::LostPinReply);
        assert_eq!(binding, &first_request());
        let path = self.path.join(RECORD);
        assert_eq!(read(File::open(&path).unwrap()), b"A");
        let mut file = OpenOptions::new().append(true).open(&path).unwrap();
        file.write_all(b"X").unwrap();
        file.sync_all().unwrap();
        drop(file);
        self.cut = Cut::FencedPin;
        assert_eq!(read(File::open(path).unwrap()), self.cut.prefix());
        ReleaseProof::fenced(binding.clone())
    }

    fn run(&self, reopen: bool, while_paused: impl FnOnce()) {
        let cut = self.cut;
        let mut command = Command::new(env::current_exe().unwrap());
        command
            .current_dir(&self.path)
            .args(["--exact", WORKER, "--nocapture"])
            .env(CHILD, cut.argument())
            .env_remove(REOPEN)
            .stdin(Stdio::null())
            .stdout(Stdio::piped());
        if reopen {
            command.env(REOPEN, "1");
        }
        let mut running = Running(command.spawn().unwrap());
        let output = running.0.stdout.take().unwrap();
        let (send, receive) = mpsc::sync_channel(1);
        let reader = thread::spawn(move || {
            let paused = io::BufReader::new(output)
                .lines()
                .any(|line| line.is_ok_and(|text| text == cut.signal()));
            let _ = send.send(paused);
        });
        let result = receive.recv_timeout(Duration::from_secs(30));
        if result == Ok(true) && !reopen {
            assert_eq!(
                read(File::open(self.path.join(RECORD)).unwrap()),
                cut.prefix()
            );
            while_paused();
        }
        if result != Ok(false) {
            let _ = running.0.kill();
        }
        let status = running.0.wait().unwrap();
        reader.join().unwrap();
        assert_eq!(result, Ok(!reopen), "boundary {cut:?}");
        assert_eq!(
            status.success(),
            reopen,
            "worker status at boundary {cut:?}"
        );
        let bytes = read(File::open(self.path.join(RECORD)).unwrap());
        assert_eq!(bytes.as_slice(), cut.prefix());
    }
}

#[test]
fn a_new_worker_cannot_replay_an_interrupted_registration_or_its_retry() {
    for index in 1..=TRACE.len() {
        let workspace = Workspace::new(Cut::Recorded(index));
        workspace.run(false, || {});
        for _ in 0..2 {
            workspace.run(true, || {});
        }
    }
}

// One synthetic request has the same value in the parent and the child. No private state,
// clock or process-local reference is reconstructed. The pin lives only in the parent.
fn first_request() -> PinBinding {
    let source = Fixture::new(Script::default());
    let scope = source.client.scope();
    let target = source.client.install_fixture(ENDPOINTS).unwrap();
    let intent = PinIntent::registration(
        scope.clone(),
        OperationId::new(1_u128.to_be_bytes()).unwrap(),
        claim(scope),
        target.data().new_account().clone(),
    )
    .unwrap();
    PinBinding::new(
        journal_id(),
        AttemptId::new(1_u128.to_be_bytes()).unwrap(),
        intent,
    )
}

#[test]
fn the_registry_keeps_its_pin_when_the_worker_dies_before_the_reply() {
    let mut workspace = Workspace::new(Cut::LostPinReply);
    let binding = first_request();
    let intent = binding.intent();
    let owner = intent.claim();
    let scope = intent.scope();
    let registry =
        IsolatedRegistry::new(scope.clone(), owner.clone(), journal_id(), delay()).unwrap();
    let mut reserved = None;
    workspace.run(false, || {
        reserved = Some(drive(registry.reserve_account_key(owner, &binding)).unwrap());
    });
    let Some(PinReservation::Pinned(witness)) = reserved else {
        panic!("registration must pin the selected key");
    };
    assert_eq!(witness.binding(), &binding);
    for repeat in 0..2_u128 {
        workspace.run(true, || {});
        assert_eq!(
            drive(registry.account_role(scope, owner)),
            Ok(AccountRole::Pending)
        );
        drive(registry.revalidate_pin(&witness)).unwrap();
        // Rechecking the original reservation is idempotent. A new attempt cannot
        // take over, and the same public key cannot migrate to a different owner.
        assert_eq!(
            drive(registry.reserve_account_key(owner, &binding)),
            Ok(PinReservation::Pinned(witness.clone()))
        );
        let other = AccountClaim::new(
            owner.registry(),
            scope,
            AccountId::new([10; 16]).unwrap(),
            owner.fingerprint(),
        );
        for (number, candidate) in [(2_u128, owner), (4, &other)] {
            let id = number.checked_add(repeat).unwrap().to_be_bytes();
            let pending = PinIntent::registration(
                scope.clone(),
                OperationId::new(id).unwrap(),
                candidate.clone(),
                intent.target().clone(),
            )
            .unwrap();
            let competing = PinBinding::new(journal_id(), AttemptId::new(id).unwrap(), pending);
            let result = drive(registry.reserve_account_key(candidate, &competing));
            if candidate == owner {
                assert_eq!(result, Ok(PinReservation::Deferred(delay())));
            } else {
                assert_eq!(result, Err(RegistryError::KeyConflict));
            }
        }
        drive(registry.revalidate_pin(&witness)).unwrap();
    }

    // Design §5.5. Simulate loss of the first release reply and replay only the durable fence.
    let proof = workspace.fence_lost_pin(&binding);
    for _ in 0..2 {
        drive(registry.release_pin(&binding, &proof)).unwrap();
        workspace.run(true, || {});
        assert_eq!(
            drive(registry.revalidate_pin(&witness)),
            Err(RegistryError::InvalidBinding)
        );
        assert_eq!(
            drive(registry.reserve_account_key(owner, &binding)),
            Err(RegistryError::InvalidBinding)
        );
        assert_eq!(
            drive(registry.account_role(scope, owner)),
            Ok(AccountRole::Pending)
        );
    }
    // A distinct, newly authorized allocation can pin again. A delayed cleanup for the old
    // allocation cannot release this pin. No account request is sent by the sweep.
    let fresh = PinIntent::registration(
        scope.clone(),
        OperationId::new([7; 16]).unwrap(),
        owner.clone(),
        intent.target().clone(),
    )
    .unwrap();
    let next = PinBinding::new(journal_id(), AttemptId::new([8; 16]).unwrap(), fresh);
    let PinReservation::Pinned(successor) =
        drive(registry.reserve_account_key(owner, &next)).unwrap()
    else {
        panic!("the closed allocation cannot keep the live pin");
    };
    assert_ne!(witness.pin(), successor.pin());
    assert_eq!(
        drive(registry.release_pin(&next, &proof)),
        Err(RegistryError::InvalidBinding)
    );
    drive(registry.release_pin(&binding, &proof)).unwrap();
    drive(registry.revalidate_pin(&successor)).unwrap();
}
