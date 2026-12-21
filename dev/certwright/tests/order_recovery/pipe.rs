//! One synchronous transaction at a time on inherited pipes. The outer watchdog covers
//! startup, callbacks and exit. Never include a pipe frame in a diagnostic.

use std::{
    env,
    io::{self, BufRead, BufReader, Read, Write},
    process::{Child, ChildStdin, ChildStdout, Command, Stdio},
    sync::mpsc,
    thread,
};

use certwright::{
    AccountKey, AttemptId, AwsLcCrypto, AwsLcSigner, Durability, JournalId, ObservationId,
    OperationId, OrderReference, Signature, Signer, Target,
};
use certwright_mock::MockServer;
use tokio::runtime::Builder;
use zeroize::Zeroizing;

use super::{CHILD, CREATION, Fact, Run, WAIT, fixture::Bindings};

const READY: &[u8] = b"order-worker-ready\n";
const LIMIT: usize = 4096;

fn write(out: &mut impl Write, data: &[u8]) {
    assert!(data.len() <= LIMIT);
    out.write_all(&u16::try_from(data.len()).unwrap().to_be_bytes())
        .unwrap();
    out.write_all(data).unwrap();
    out.flush().unwrap();
}

fn fixed<const N: usize>(input: &mut impl Read) -> [u8; N] {
    let mut bytes = [0; N];
    input.read_exact(&mut bytes).unwrap();
    bytes
}

fn read(input: &mut impl Read) -> Zeroizing<Vec<u8>> {
    let len = usize::from(u16::from_be_bytes(fixed(input)));
    assert!(len <= LIMIT);
    let mut bytes = Zeroizing::new(vec![0; len]);
    input.read_exact(&mut bytes).unwrap();
    bytes
}

pub(super) struct Startup {
    pub run: Run,
    pub worker: u8,
    pub durability: Durability,
    pub utc: u64,
    pub port: u16,
    pub root: Zeroizing<Vec<u8>>,
    pub key: AccountKey,
}

pub(super) fn start() -> Startup {
    let mut input = io::stdin().lock();
    let [scenario, worker, durable] = fixed(&mut input);
    let run = [
        Run::LocatedHead,
        Run::Truncated,
        Run::MissingHead,
        Run::Missing,
        Run::Resolve,
        Run::Preloaded,
        Run::PreloadedLocation,
        Run::Conflict,
        Run::QuarantineCut,
        Run::LocationQuarantineCut,
        Run::ReadLocationCut,
        Run::Blocked,
        Run::Submit,
        Run::SubmitHead,
        Run::SubmitLocationCut,
        Run::Held,
        Run::Reread,
        Run::Acknowledge,
        Run::AcknowledgeHead,
        Run::AcknowledgeParentCut,
        Run::ReconcilePending,
        Run::ReconcileProcessing,
        Run::DispatchCut,
        Run::RetryEffect,
        Run::Retry,
        Run::Volatile,
        Run::Reapprove,
        Run::PrimaryHead,
        Run::PrimaryDecoded,
        Run::PrimarySettled,
        Run::PrimaryResume,
        Run::InspectionHead,
        Run::InspectionSettled,
        Run::Inspect,
    ]
    .into_iter()
    .chain(Run::UNSENT_RETRY_CUTS)
    .chain(Run::REPLY_CUTS)
    .find(|r| *r as u8 == scenario)
    .unwrap();
    let startup = Startup {
        run,
        worker,
        durability: match durable {
            0 => Durability::Volatile,
            1 => Durability::Durable,
            _ => panic!("unexpected journal mode"),
        },
        utc: u64::from_be_bytes(fixed(&mut input)),
        port: u16::from_be_bytes(fixed(&mut input)),
        root: read(&mut input),
        key: AccountKey::from_spki_der(&read(&mut input), &AwsLcCrypto).unwrap(),
    };
    let mut output = io::stdout().lock();
    output.write_all(b"\n").unwrap();
    output.write_all(READY).unwrap();
    output.flush().unwrap();
    startup
}

fn send(fact: Fact, fields: &[&[u8]]) {
    let mut out = io::stdout().lock();
    write(&mut out, format!("{fact:?}").as_bytes());
    for bytes in fields {
        write(&mut out, bytes);
    }
}

pub(super) fn ask(fact: Fact, fields: &[&[u8]]) -> bool {
    send(fact, fields);
    match fixed(&mut io::stdin().lock()) {
        [0] => false,
        [1] => true,
        _ => panic!("invalid supervisor decision"),
    }
}

pub(super) fn commit(fact: Fact) {
    assert!(ask(fact, &[]), "uncommitted {fact:?}");
}

pub(super) fn text() -> Zeroizing<String> {
    let bytes = read(&mut io::stdin().lock());
    Zeroizing::new(str::from_utf8(&bytes).unwrap().to_owned())
}

pub(super) fn sign(bytes: &[u8]) -> Signature {
    send(Fact::Sign, &[bytes]);
    Signature::try_from(read(&mut io::stdin().lock()).as_slice()).unwrap()
}

pub(super) fn load(bindings: &Bindings) -> Option<OrderReference> {
    if !ask(Fact::Load, &[]) {
        return None;
    }
    let mut input = io::stdin().lock();
    let intent = OperationId::new(fixed(&mut input)).unwrap();
    let journal = JournalId::new(fixed(&mut input)).unwrap();
    let attempt = AttemptId::new(fixed(&mut input)).unwrap();
    assert_eq!(intent, CREATION.operation());
    assert_eq!(ObservationId::new(journal, attempt), CREATION.observation());
    let saved = read(&mut input);
    drop(input);
    let target = Target::parse(str::from_utf8(&saved).unwrap(), &bindings.limits).unwrap();
    let reference = bindings.located(&target);
    assert!(reference.details().is_none());
    commit(Fact::Loaded);
    Some(reference)
}

pub(super) struct Channel {
    input: BufReader<ChildStdout>,
    output: ChildStdin,
}

impl Channel {
    pub fn start(
        &mut self,
        run: Run,
        worker: u8,
        durability: Durability,
        utc: u64,
        peer: &MockServer,
        key: &AccountKey,
    ) {
        let durable = u8::from(durability == Durability::Durable);
        self.output
            .write_all(&[run as u8, worker, durable])
            .unwrap();
        self.output.write_all(&utc.to_be_bytes()).unwrap();
        self.output
            .write_all(&peer.addr().port().to_be_bytes())
            .unwrap();
        write(&mut self.output, peer.root_der());
        write(&mut self.output, key.public_key().spki_der());
        let mut banner = (&mut self.input).take(1024);
        let mut line = Vec::new();
        while banner.read_until(b'\n', &mut line).unwrap() > 0 {
            if line == READY {
                return;
            }
            line.clear();
        }
        panic!("missing order worker handshake");
    }

    pub fn expect(&mut self, fact: Fact) {
        let data = read(&mut self.input);
        assert!(
            data.as_slice() == format!("{fact:?}").as_bytes(),
            "expected {fact:?}"
        );
    }

    pub fn record(&mut self) -> Zeroizing<Vec<u8>> {
        read(&mut self.input)
    }

    pub fn target(&mut self, bindings: &Bindings) -> Target {
        let data = read(&mut self.input);
        Target::parse(str::from_utf8(&data).unwrap(), &bindings.limits).unwrap()
    }

    pub fn check(&mut self, expected: &[u8]) {
        assert!(
            read(&mut self.input).as_slice() == expected,
            "mismatched transaction field"
        );
    }

    pub fn check_observation(&mut self, expected: ObservationId) {
        self.check(expected.journal().as_bytes());
        self.check(expected.attempt().as_bytes());
    }

    pub fn send_text(&mut self, value: &str) {
        write(&mut self.output, value.as_bytes());
    }

    pub fn reply(&mut self, yes: bool) {
        self.output.write_all(&[u8::from(yes)]).unwrap();
        self.output.flush().unwrap();
    }

    pub fn restore(&mut self, order: Option<&OrderReference>) {
        self.expect(Fact::Load);
        self.reply(order.is_some());
        if let Some(order) = order {
            let creation = order.intent().creation();
            self.output
                .write_all(order.intent().operation().as_bytes())
                .unwrap();
            self.output
                .write_all(creation.journal().as_bytes())
                .unwrap();
            self.output
                .write_all(creation.attempt().as_bytes())
                .unwrap();
            write(&mut self.output, order.url().as_str().as_bytes());
            self.expect(Fact::Loaded);
            self.reply(true);
        }
    }

    pub fn sign(&mut self, signer: &AwsLcSigner) {
        let input = read(&mut self.input);
        let signature = Builder::new_current_thread()
            .build()
            .unwrap()
            .block_on(signer.sign(&input))
            .unwrap();
        write(&mut self.output, signature.as_bytes());
    }

    pub fn finish(&mut self) {
        self.expect(Fact::Done);
        self.reply(true);
        // Keep the worker under the watchdog until EOF, including its harness summary.
        let tail = io::copy(&mut (&mut self.input).take(2048), &mut io::sink()).unwrap();
        assert!(tail < 2048);
    }
}

struct Worker(Child);

impl Drop for Worker {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

pub(super) fn run(
    run: Run,
    supervise: impl FnOnce(&mut Channel) + Send,
) -> std::process::ExitStatus {
    let mut child = Worker(
        Command::new(env::current_exe().unwrap())
            .args(["--exact", "order_worker", "--nocapture", "--test-threads=1"])
            .env(CHILD, "1")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let mut channel = Channel {
        input: BufReader::new(child.0.stdout.take().unwrap()),
        output: child.0.stdin.take().unwrap(),
    };
    thread::scope(|scope| {
        let (done, ready) = mpsc::sync_channel(1);
        let handler = scope.spawn(move || {
            supervise(&mut channel);
            let _ = done.send(());
            // Keep the pipe open until the supervisor actually kills a waiting worker.
            channel
        });
        let boundary = ready.recv_timeout(WAIT);
        if boundary.is_err() || run.interrupted() {
            assert!(
                child.0.try_wait().unwrap().is_none(),
                "worker exited before the cut"
            );
            child.0.kill().unwrap();
        }
        let status = child.0.wait().unwrap();
        handler.join().unwrap();
        assert_eq!(boundary, Ok(()), "worker deadline at {run:?}");
        #[cfg(unix)]
        assert_eq!(status.code().is_none(), run.interrupted());
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        {
            use std::os::unix::process::ExitStatusExt;
            // Child::kill sends SIGKILL on these hosts. A crash must not count as a cut.
            assert_eq!(status.signal(), run.interrupted().then_some(9));
        }
        assert_eq!(
            status.success(),
            !run.interrupted(),
            "worker exit at {run:?}"
        );
        status
    })
}
