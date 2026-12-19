//! Single outstanding transaction on two private, inherited pipes. The supervisor bounds
//! the whole worker lifetime, including blocked reads. Neither endpoint logs the stream.

use std::{
    io::{self, BufRead, BufReader, Read, Write},
    process::{ChildStdin, ChildStdout},
};

use certwright::{AccountKey, AwsLcCrypto, AwsLcSigner, Signature, Signer};
use certwright_mock::MockServer;
use tokio::runtime::Builder;
use zeroize::Zeroizing;

use super::{Call, Fact, Run};

const READY: &[u8] = b"account-worker-ready\n";
const MAX_BLOCK: usize = 4096;

fn write_block(output: &mut impl Write, data: &[u8]) {
    assert!(data.len() <= MAX_BLOCK);
    output
        .write_all(&u16::try_from(data.len()).unwrap().to_be_bytes())
        .unwrap();
    output.write_all(data).unwrap();
    output.flush().unwrap();
}

fn block(input: &mut impl Read) -> Zeroizing<Vec<u8>> {
    let mut size = [0; 2];
    input.read_exact(&mut size).unwrap();
    let len = usize::from(u16::from_be_bytes(size));
    assert!(len <= MAX_BLOCK);
    let mut bytes = Zeroizing::new(vec![0; len]);
    input.read_exact(&mut bytes).unwrap();
    bytes
}

// The only possible URL, key, generation, pin, location and set of intents have fixed
// aliases in this scenario. No worker reconstructs a registry from a missing record.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub(super) enum Role {
    Fresh,
    Pending,
    Located,
    Active,
    Quarantined,
}

pub(super) struct Startup {
    pub run: Run,
    pub port: u16,
    pub role: Role,
    pub root: Zeroizing<Vec<u8>>,
    pub key: AccountKey,
    pub utc: u64,
    pub record: Zeroizing<Vec<u8>>,
}

pub(super) fn start() -> Startup {
    let mut input = io::stdin().lock();
    let mut header = [0; 12];
    input.read_exact(&mut header).unwrap();
    let [scenario, state, hi, lo, time @ ..] = header;
    let run = [
        Run::Lost,
        Run::Headers,
        Run::Truncated,
        Run::Uncommitted,
        Run::Queued,
        Run::Update,
        Run::LostUpdate,
        Run::DelayedUpdate,
        Run::Held,
        Run::Miss,
        Run::Lookup,
        Run::Conflict,
        Run::Quarantined,
        Run::Read,
    ]
    .into_iter()
    .find(|r| *r as u8 == scenario)
    .unwrap();
    let role = [
        Role::Fresh,
        Role::Pending,
        Role::Located,
        Role::Active,
        Role::Quarantined,
    ]
    .into_iter()
    .find(|r| *r as u8 == state)
    .unwrap();
    let root = block(&mut input);
    let key = AccountKey::from_spki_der(&block(&mut input), &AwsLcCrypto).unwrap();
    let record = block(&mut input);
    assert_eq!(record.is_empty(), role != Role::Active);
    let mut output = io::stdout().lock();
    output.write_all(b"\n").unwrap();
    output.write_all(READY).unwrap();
    output.flush().unwrap();
    Startup {
        run,
        port: u16::from_be_bytes([hi, lo]),
        role,
        root,
        key,
        record,
        utc: u64::from_be_bytes(time),
    }
}

fn decision() -> bool {
    let mut ack = [0];
    io::stdin().read_exact(&mut ack).unwrap();
    match ack {
        [0] => false,
        [1] => true,
        _ => panic!("invalid supervisor decision"),
    }
}

pub(super) fn ask(event: Fact) -> bool {
    write_block(&mut io::stdout().lock(), format!("{event:?}").as_bytes());
    decision()
}

pub(super) fn confirm(call: Call, record: &[u8]) {
    let mut output = io::stdout().lock();
    write_block(&mut output, format!("{:?}", Fact::Confirm(call)).as_bytes());
    write_block(&mut output, record);
    assert!(decision());
}

pub(super) fn commit(event: Fact) {
    assert!(ask(event), "supervisor refused {event:?}");
}

// Only the dedicated signer gets this bounded input. The public key crosses on startup,
// the signature on reply. The private key never leaves the supervisor.
pub(super) fn sign(input: &[u8]) -> Signature {
    commit(Fact::Sign);
    write_block(&mut io::stdout().lock(), input);
    let bytes = block(&mut io::stdin().lock());
    Signature::try_from(bytes.as_slice()).unwrap()
}

pub(super) struct Channel<'a> {
    pub input: BufReader<ChildStdout>,
    pub output: &'a mut ChildStdin,
}

impl Channel<'_> {
    pub fn start(
        &mut self,
        run: Run,
        role: Role,
        peer: &MockServer,
        utc: u64,
        key: &AccountKey,
        record: &[u8],
    ) {
        self.output.write_all(&[run as u8, role as u8]).unwrap();
        self.output
            .write_all(&peer.addr().port().to_be_bytes())
            .unwrap();
        self.output.write_all(&utc.to_be_bytes()).unwrap();
        write_block(self.output, peer.root_der());
        write_block(self.output, key.public_key().spki_der());
        write_block(self.output, record);
        // Skip the test harness banner. No diagnostic ever includes worker output.
        let mut banner = (&mut self.input).take(1024);
        let mut line = Vec::new();
        while banner.read_until(b'\n', &mut line).unwrap() > 0 {
            if line == READY {
                return;
            }
            line.clear();
        }
        panic!("missing account worker handshake");
    }

    pub fn expect(&mut self, event: Fact) {
        let data = block(&mut self.input);
        assert!(
            data.as_slice() == format!("{event:?}").as_bytes(),
            "expected {event:?}"
        );
    }

    pub fn reply(&mut self, accepted: bool) {
        self.output.write_all(&[u8::from(accepted)]).unwrap();
        self.output.flush().unwrap();
    }

    pub fn save(&mut self) -> Zeroizing<Vec<u8>> {
        block(&mut self.input)
    }

    pub fn sign(&mut self, signer: &AwsLcSigner) {
        let input = block(&mut self.input);
        let signature = Builder::new_current_thread()
            .build()
            .unwrap()
            .block_on(signer.sign(&input))
            .unwrap();
        write_block(self.output, signature.as_bytes());
    }

    pub fn finished(&mut self) {
        // Wait for EOF under the same supervisor timeout. The remaining bytes are the
        // harness summary only. An unexpected extra transaction cannot get an acknowledgment.
        let tail = io::copy(&mut (&mut self.input).take(2048), &mut io::sink()).unwrap();
        assert!(tail < 2048);
    }
}
