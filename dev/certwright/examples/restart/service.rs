//! A single-worker scheduler, a separate local store and an ephemeral account signer.
//! Only the supervisor holds private keys. The child receives the latest authenticated
//! history and a single synchronous pipe. No network listener or global configuration.

use std::{
    io::{self, BufReader, Read, Write},
    process::{Child, ChildStdin, ChildStdout, Command, Stdio},
    sync::mpsc,
    thread,
    time::{Duration, Instant},
};

use aws_lc_rs::{
    rand::SystemRandom,
    signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair},
};
use certwright::{AccountKey, AdapterError::Failed, AdapterResult, AwsLcCrypto, Signature};
use serde_json::Value;
use zeroize::Zeroizing;

#[path = "service/pipe.rs"]
pub(crate) mod pipe;
#[path = "service/vault.rs"]
pub(crate) mod vault;

use pipe::FRAME;
use vault::Vault;

const WATCHDOG: Duration = Duration::from_secs(30);
const COMMIT: u8 = 1;
const SIGN: u8 = 2;
const REPORT: u8 = 3;

pub(crate) struct Supervisor {
    vault: Vault,
    key: EcdsaKeyPair,
    public: AccountKey,
    pub(crate) signatures: usize,
}

// The application can stop at an exact transaction boundary without a timing race.
#[derive(Clone, Copy)]
pub(crate) struct Decision {
    pub(crate) commit: bool,
    pub(crate) kill: bool,
    pub(crate) cancel: bool,
}

impl Decision {
    pub(crate) const CONTINUE: Self = Self {
        commit: true,
        kill: false,
        cancel: false,
    };
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Exit {
    Lost,
    Reported(u8),
}

impl Supervisor {
    pub(crate) fn new() -> AdapterResult<Self> {
        use aws_lc_rs::encoding::{AsDer, PublicKeyX509Der};

        let key = EcdsaKeyPair::generate(&ECDSA_P256_SHA256_FIXED_SIGNING).map_err(|_| Failed)?;
        let der: PublicKeyX509Der<'_> = key.public_key().as_der().map_err(|_| Failed)?;
        let public = AccountKey::from_spki_der(der.as_ref(), &AwsLcCrypto).map_err(|_| Failed)?;
        Ok(Self {
            vault: Vault::provision()?,
            key,
            public,
            signatures: 0,
        })
    }

    pub(crate) fn public(&self) -> &AccountKey {
        &self.public
    }

    pub(crate) fn seed(&mut self, seed: &Value) -> AdapterResult<()> {
        self.vault.append(
            0,
            &Zeroizing::new(serde_json::to_vec(seed).map_err(|_| Failed)?),
        )
    }

    pub(crate) fn records(&mut self) -> AdapterResult<Vec<Value>> {
        self.vault
            .load()?
            .iter()
            .map(|bytes| serde_json::from_slice(bytes).map_err(|_| Failed))
            .collect()
    }

    pub(crate) fn run(
        &mut self,
        command: &mut Command,
        job: &Value,
        mut gate: impl FnMut(&Value) -> Decision + Send,
    ) -> AdapterResult<Exit> {
        // Only a private inherited pipe conveys the synthetic job. Drop ambient configuration.
        let mut child = command
            .env_clear()
            .env("CERTWRIGHT_RESTART_WORKER", "1")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|_| Failed)?;
        let mut input = BufReader::new(child.stdout.take().ok_or(Failed)?);
        let mut out = child.stdin.take().ok_or(Failed)?;
        let began = Instant::now();
        let (send, receive) = mpsc::sync_channel(1);
        thread::scope(|scope| {
            scope.spawn(|| {
                let result = self.serve(&mut input, &mut out, job, &mut gate);
                let _ = send.send(result);
            });
            let result = receive.recv_timeout(WATCHDOG).unwrap_or(Err(Failed));
            // Keep the worker blocked on its reply through a hard stop, including after fsync.
            match result {
                Ok(Exit::Reported(status)) if finished(&mut child, began) => {
                    Ok(Exit::Reported(status))
                }
                other => {
                    let interrupted = child.kill().is_ok();
                    let status = child.wait().map_err(|_| Failed)?;
                    #[cfg(unix)]
                    let stopped = std::os::unix::process::ExitStatusExt::signal(&status) == Some(9);
                    #[cfg(not(unix))]
                    let stopped = !status.success();
                    match other {
                        Ok(Exit::Lost) if interrupted && stopped => Ok(Exit::Lost),
                        _ => Err(Failed),
                    }
                }
            }
        })
    }

    fn serve(
        &mut self,
        input: &mut BufReader<ChildStdout>,
        out: &mut ChildStdin,
        job: &Value,
        gate: &mut impl FnMut(&Value) -> Decision,
    ) -> AdapterResult<Exit> {
        pipe::invite(input, out)?;
        let saved = self.vault.load()?;
        let mut next = u32::try_from(saved.len()).map_err(|_| Failed)?;
        pipe::write(out, self.public.public_key().spki_der(), FRAME)?;
        pipe::write(
            out,
            &Zeroizing::new(serde_json::to_vec(job).map_err(|_| Failed)?),
            FRAME,
        )?;
        out.write_all(&next.to_be_bytes()).map_err(|_| Failed)?;
        for record in saved {
            pipe::write(out, &record, FRAME)?;
        }
        // Independent limits on messages and the size of the stored transcript.
        for _ in 0..512 {
            let mut action = [0];
            input.read_exact(&mut action).map_err(|_| Failed)?;
            let data = pipe::read(input, FRAME)?;
            match action {
                [SIGN] => {
                    let signature = self
                        .key
                        .sign(&SystemRandom::new(), &data)
                        .map_err(|_| Failed)?;
                    self.signatures = self.signatures.checked_add(1).ok_or(Failed)?;
                    pipe::write(out, signature.as_ref(), FRAME)?;
                }
                [COMMIT] => {
                    let event = serde_json::from_slice(&data).map_err(|_| Failed)?;
                    let decision = gate(&event);
                    if decision.commit {
                        self.vault.append(next, &data)?;
                        next = next.checked_add(1).ok_or(Failed)?;
                    }
                    if decision.kill {
                        return Ok(Exit::Lost);
                    }
                    if !decision.commit {
                        return Err(Failed);
                    }
                    pipe::write(out, &[u8::from(decision.cancel)], FRAME)?;
                }
                [REPORT] => {
                    let [status] = data.as_slice() else {
                        return Err(Failed);
                    };
                    return Ok(Exit::Reported(*status));
                }
                _ => return Err(Failed),
            }
        }
        Err(Failed)
    }
}

pub(crate) fn finished(child: &mut Child, began: Instant) -> bool {
    while began.elapsed() < WATCHDOG {
        match child.try_wait() {
            Ok(Some(status)) => return status.success(),
            Ok(None) => thread::sleep(Duration::from_millis(2)),
            Err(_) => return false,
        }
    }
    false
}

pub(crate) struct Startup {
    pub(crate) key: AccountKey,
    pub(crate) job: Value,
    pub(crate) history: Vec<Value>,
}

pub(crate) fn start() -> AdapterResult<Startup> {
    pipe::connect()?;
    let mut input = io::stdin().lock();
    let spki = pipe::read(&mut input, FRAME)?;
    let key = AccountKey::from_spki_der(&spki, &AwsLcCrypto).map_err(|_| Failed)?;
    let read = |input: &mut io::StdinLock<'_>| {
        let bytes = pipe::read(input, FRAME)?;
        serde_json::from_slice::<Value>(&bytes).map_err(|_| Failed)
    };
    let job = read(&mut input)?;
    let mut count = [0; 4];
    input.read_exact(&mut count).map_err(|_| Failed)?;
    let count = u32::from_be_bytes(count);
    if !(1..=512).contains(&count) {
        return Err(Failed);
    }
    let history = (0..count)
        .map(|_| read(&mut input))
        .collect::<AdapterResult<_>>()?;
    Ok(Startup { key, job, history })
}

fn send(action: u8, data: &[u8]) -> AdapterResult<()> {
    let mut out = io::stdout().lock();
    out.write_all(&[action]).map_err(|_| Failed)?;
    pipe::write(&mut out, data, FRAME)
}

pub(crate) fn sign(input: &[u8]) -> AdapterResult<Signature> {
    send(SIGN, input)?;
    let response = pipe::read(&mut io::stdin().lock(), 64)?;
    Signature::try_from(response.as_slice()).map_err(|_| Failed)
}

pub(crate) fn commit(event: &Value) -> AdapterResult<bool> {
    send(
        COMMIT,
        &Zeroizing::new(serde_json::to_vec(event).map_err(|_| Failed)?),
    )?;
    match pipe::read(&mut io::stdin().lock(), 1)?.as_slice() {
        [0] => Ok(false),
        [1] => Ok(true),
        _ => Err(Failed),
    }
}

pub(crate) fn report(code: u8) -> AdapterResult<()> {
    send(REPORT, &[code])
}
