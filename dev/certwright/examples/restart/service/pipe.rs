//! The supervisor and a single worker exchange bounded private messages over inherited pipes.

use std::io::{self, BufRead, Read, Write};

use certwright::{AdapterError::Failed, AdapterResult};
use zeroize::Zeroizing;

pub(crate) const FRAME: usize = 96 * 1024;
pub(crate) type Bytes = Zeroizing<Vec<u8>>;

pub(crate) fn write(out: &mut impl Write, bytes: &[u8], limit: usize) -> AdapterResult<()> {
    if bytes.len() > limit {
        return Err(Failed);
    }
    let len = u32::try_from(bytes.len()).map_err(|_| Failed)?;
    out.write_all(&len.to_be_bytes()).map_err(|_| Failed)?;
    out.write_all(bytes).map_err(|_| Failed)?;
    out.flush().map_err(|_| Failed)
}

pub(crate) fn read(input: &mut impl Read, limit: usize) -> AdapterResult<Bytes> {
    let mut prefix = [0; 4];
    input.read_exact(&mut prefix).map_err(|_| Failed)?;
    let len = usize::try_from(u32::from_be_bytes(prefix)).map_err(|_| Failed)?;
    if len > limit {
        return Err(Failed);
    }
    let mut data = Zeroizing::new(vec![0; len]);
    input.read_exact(&mut data).map_err(|_| Failed)?;
    Ok(data)
}

// Require the supervisor handshake before the worker writes any application data.
const INVITE: &[u8] = b"certwright-demo-v1";
const READY: &[u8] = b"certwright-worker-ready\n";

pub(crate) fn connect() -> AdapterResult<()> {
    if read(&mut io::stdin().lock(), INVITE.len())?.as_slice() != INVITE {
        return Err(Failed);
    }
    let mut out = io::stdout().lock();
    out.write_all(b"\n").map_err(|_| Failed)?;
    out.write_all(READY).map_err(|_| Failed)?;
    out.flush().map_err(|_| Failed)
}

pub(crate) fn invite(input: &mut impl BufRead, out: &mut impl Write) -> AdapterResult<()> {
    write(out, INVITE, FRAME)?;
    // The Rust test executable can emit a short preamble before running its selected worker.
    for line in input.take(1024).split(b'\n') {
        if line.map_err(|_| Failed)? == READY.trim_ascii_end() {
            return Ok(());
        }
    }
    Err(Failed)
}
