//! Signed interruption and restart at design sections 4.1, 5.2, 5.5 and 10.2.
//! This is a serial, one-intent test projection. All inputs are synthetic. Durable stores
//! must also authenticate and coordinate workers and handle torn records and storage faults.

use std::{
    env,
    fs::{self, File, OpenOptions},
    io::{self, BufRead, Read, Write},
    path::PathBuf,
    process::{self, Child, Command, Stdio},
    sync::mpsc,
    thread,
    time::Duration,
};

use crate::{FailureKind, OperationId};

use super::{Log, Mark, Reply, setup};

const RECORD: &str = "signed.events";
const CHILD: &str = "CERTWRIGHT_TEST_SIGNED_PREFIX";
const REOPEN: &str = "CERTWRIGHT_TEST_REOPEN_SIGNED";
const WORKER: &str = "exchange::tests::signing::recovery::worker";

// The signed parent is allocated first. HEAD spends the first credit. Each POST
// spends one more. A new reservation requires rejection, settlement and release.
const TRACE: &[u8] = b"APGAGDHSKVDWHBRSLAPGKVDWHBSL";
const CUTS: [usize; 12] = [2, 6, 9, 11, 12, 15, 16, 17, 19, 23, 24, 27];

pub(super) struct Disk {
    cut: usize,
    prior: Vec<u8>,
}

impl Disk {
    pub(super) fn fenced(&self, operation: OperationId) -> bool {
        operation.as_bytes() == &1_u128.to_be_bytes() && self.prior.starts_with(b"A")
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
        if file.metadata().unwrap().len() == u64::try_from(self.cut).unwrap() {
            let mut out = io::stdout().lock();
            out.write_all(b"\nAT-SIGNED-CUT\n").unwrap();
            out.flush().unwrap();
            drop(out);
            loop {
                thread::park();
            }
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
    let cut = value.parse::<usize>().unwrap();
    assert!(CUTS.contains(&cut));
    let prior = read(File::open(RECORD).unwrap());
    let reopen = env::var_os(REOPEN).is_some();
    let replies = if reopen {
        assert_eq!(prior.as_slice(), &TRACE[..cut]);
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
            disk: Some(Disk { cut, prior }),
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
    // No new allocation, role transition, signature, debit or wire effect on reopening.
    assert_eq!(h.log.marks.lock().unwrap().len(), 0);
}

struct Workspace(PathBuf);
struct Running(Child);

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

impl Drop for Workspace {
    fn drop(&mut self) {
        let _ = fs::remove_file(self.0.join(RECORD));
        let _ = fs::remove_dir(&self.0);
    }
}

impl Workspace {
    fn new(cut: usize) -> Self {
        let dir = env::temp_dir().join(format!("certwright-signed-{}-{cut}", process::id()));
        fs::create_dir(&dir).unwrap();
        let workspace = Self(dir);
        File::create_new(workspace.0.join(RECORD))
            .unwrap()
            .sync_all()
            .unwrap();
        workspace
    }

    fn run(&self, cut: usize, reopen: bool) {
        let mut command = Command::new(env::current_exe().unwrap());
        command
            .current_dir(&self.0)
            .args(["--exact", WORKER, "--nocapture"])
            .env(CHILD, cut.to_string())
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
                .any(|line| line.is_ok_and(|text| text == "AT-SIGNED-CUT"));
            let _ = send.send(paused);
        });
        let result = receive.recv_timeout(Duration::from_secs(30));
        if result != Ok(false) {
            let _ = running.0.kill();
        }
        let status = running.0.wait().unwrap();
        reader.join().unwrap();
        assert_eq!(result, Ok(!reopen), "boundary {cut}");
        assert_eq!(status.success(), reopen, "worker status at boundary {cut}");
        let bytes = read(File::open(self.0.join(RECORD)).unwrap());
        assert_eq!(bytes.as_slice(), &TRACE[..cut]);
    }
}

#[test]
fn a_new_worker_cannot_replay_an_interrupted_registration_or_its_retry() {
    for cut in CUTS {
        let workspace = Workspace::new(cut);
        workspace.run(cut, false);
        workspace.run(cut, true);
    }
}
