//! Recover a known order across actual worker exits, entirely offline.
//! Run `cargo run --frozen --example restart --features aws-lc-rs`.
//!
//! The supervisor provisions synthetic history and an encrypted, single-writer journal.
//! It interrupts one download after its headers, then checks a fresh worker's completed
//! artifact. A third worker restores it locally. A fourth selects an alternate and
//! the last worker restores both representations without another HTTP exchange.
//! The caller owns trust. This dialogue never deploys a certificate or contacts an issuer.

use std::{
    env,
    future::pending,
    pin::pin,
    process::Command,
    task::{Context, Poll, Waker},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use certwright::{
    AdapterError::Failed, AwsLcCrypto, Clock, Crypto, Digest, DirectoryUrl, ProviderId, Purpose,
    RoutingPolicy, Scope,
};
use serde_json::{Value, json};

#[path = "../offline/chain.rs"]
mod chain;
#[path = "../offline/peer.rs"]
mod peer;
mod service;
mod session;

use peer::{Script, Step};
use service::{Decision, Exit, Supervisor};
use session::{Binding, Result};

const ORIGIN: &str = "https://ca.example";
const NOW: u64 = Duration::from_hours(499_368).as_secs();
const EXPIRES: u64 = NOW + 3600;

fn policy() -> Result<(RoutingPolicy, Digest)> {
    let directory = DirectoryUrl::new(peer::DIRECTORY, &session::limits()?)?;
    let scope = Scope::new(ProviderId::new([1; 16])?, 1, directory);
    // This offline transport has no TLS configuration. A real caller pins its root set.
    Ok((
        RoutingPolicy::new(scope),
        AwsLcCrypto.sha256(b"synthetic-transcript-v1")?,
    ))
}

fn main() -> Result<()> {
    if env::args_os().nth(1).is_some_and(|v| v == "--worker") {
        return worker().map_err(|_| Failed.into());
    }
    let mut store = Supervisor::new()?;
    let (routes, policy) = policy()?;
    let binding = Binding::new(routes, store.public(), ORIGIN, EXPIRES)?;
    store.seed(&binding.seed(NOW, policy)?)?;

    let mut interrupted = false;
    for (run, expected) in [
        (1, Exit::Lost),
        (2, Exit::Reported(session::COLLECTED)),
        (3, Exit::Reported(session::RECOVERED)),
        (4, Exit::Reported(session::VISITED)),
        (5, Exit::Reported(session::RECOVERED)),
    ] {
        let mut child = Command::new(env::current_exe()?);
        child.arg("--worker");
        let actual = store.run(&mut child, &json!({"run":run,"visit":run>=4}), |event| {
            let kill = event.get("event") == Some(&json!("headers"))
                && event.get("pem") == Some(&Value::Bool(true))
                && !interrupted;
            interrupted |= kill;
            Decision {
                kill,
                ..Decision::CONTINUE
            }
        })?;
        if expected != actual {
            return Err(Failed.into());
        }
    }
    let rows = store.records()?;
    let count = |kind| {
        rows.iter()
            .filter(|v| v.get("event").and_then(Value::as_str) == Some(kind))
            .count()
    };
    // Two primary attempts and one separate alternate. No creation or issuer effect.
    if count("dispatch") != 15
        || count("settle") != 14
        || count("primary") != 1
        || count("alternate") != 1
        || store.signatures != 9
    {
        return Err(Failed.into());
    }
    Ok(())
}

fn worker() -> Result<()> {
    let start = service::start()?;
    let run = start.job.get("run").and_then(Value::as_u64).ok_or(Failed)?;
    let (routes, policy) = policy()?;
    let binding = Binding::new(routes.clone(), &start.key, ORIGIN, EXPIRES)?;
    let script = Script::new(&routes, steps(run)?);
    let at = UNIX_EPOCH
        .checked_add(Duration::from_secs(NOW.checked_add(run).ok_or(Failed)?))
        .ok_or(Failed)?;
    let mut work = pin!(session::run(start, binding, policy, script, Frozen(at)));
    let Poll::Ready(result) = work.as_mut().poll(&mut Context::from_waker(Waker::noop())) else {
        return Err(Failed.into());
    };
    Ok(service::report(result?)?)
}

struct Frozen(SystemTime);

impl Clock for Frozen {
    fn utc(&self) -> SystemTime {
        self.0
    }
    fn now(&self) -> Duration {
        Duration::ZERO
    }
    async fn sleep_until(&self, at: Duration) {
        if at > Duration::ZERO {
            pending::<()>().await;
        }
    }
}

fn steps(run: u64) -> Result<Vec<Step>> {
    // RFC 8555 §§6.5, 7.1.3, 7.2 and 7.4.2. No cached nonce survives the worker.
    let [first, second, third] = match run {
        1 => ["AA", "AQ", "Ag"],
        2 => ["Aw", "BA", "BQ"],
        3 | 5 => return Ok(Vec::new()),
        4 => ["Bg", "Bw", "CA"],
        _ => return Err(Failed.into()),
    };
    let issued = r#"{
        "status":"valid","expires":"2026-12-21T00:00:00Z",
        "identifiers":[{"type":"dns","value":"example.org"},{"type":"dns","value":"*.example.org"}],
        "authorizations":["https://ca.example/auth/apex","https://ca.example/auth/wild"],
        "finalize":"https://ca.example/finalize/1","certificate":"https://ca.example/cert/1"
    }"#;
    let download = if run == 4 {
        // This alternate omits the issuer. The first certificate is identical.
        let (leaf, _) = chain::CHAIN
            .split_once("\n-----BEGIN CERTIFICATE-----")
            .ok_or(Failed)?;
        Step::new(
            Purpose::Download,
            "https://ca.example/cert/%41?issuer=2",
            200,
            format!("{leaf}\n"),
        )
    } else {
        Step::new(
            Purpose::Download,
            "https://ca.example/cert/1",
            200,
            chain::CHAIN,
        )
        .field("Link", r#"</cert/%41?issuer=2>; rel="alternate""#)
    };
    Ok(vec![
        Step::new(Purpose::NewNonce, "https://ca.example/nonce", 200, "")
            .field("Cache-Control", "no-store")
            .field("Replay-Nonce", first),
        Step::new(
            Purpose::ReadAccount,
            "https://ca.example/accounts/1",
            200,
            r#"{"status":"valid"}"#,
        )
        .field("Replay-Nonce", second),
        Step::new(
            Purpose::ReadOrder,
            "https://ca.example/orders/1",
            200,
            issued,
        )
        .field("Replay-Nonce", third),
        download,
    ])
}
