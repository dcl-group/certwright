//! Strict, one-shot request decoding. No client code or response decoder.

use httparse::{EMPTY_HEADER, Request, Status};
use tokio::io::{AsyncRead, AsyncReadExt};
use zeroize::Zeroizing;

use super::{Control, Nonces, Outcome, Step};

// Local limits for one connection. The scratch buffer is reused for the body.
pub(super) const MAX_HEAD: usize = 64 * 1024;
pub(super) const MAX_FIELDS: usize = 256;
pub(super) const MAX_BODY: usize = 1024 * 1024;
// RFC 9112 §2.1, with the strict CRLF policy permitted by §2.2.
const DELIMITER: &[u8] = b"\r\n\r\n";

pub(super) async fn read(
    tls: &mut (impl AsyncRead + Unpin),
    control: &Control,
    step: Option<&mut Step>,
    nonces: &mut Nonces,
) -> Result<bool, Outcome> {
    let mut scratch = Zeroizing::new(Vec::new());
    scratch
        .try_reserve_exact(MAX_HEAD)
        .map_err(|_| Outcome::ResourceLimit)?;
    scratch.resize(MAX_HEAD, 0);
    let (end, filled) = read_head(tls, control, &mut scratch).await?;
    let (length, mut matched) = parse(
        scratch.get(..end).ok_or(Outcome::InvalidRequest)?,
        step.as_deref(),
    )?;
    let prefix = scratch.get(end..filled).ok_or(Outcome::InvalidRequest)?;
    // RFC 9112 §6.3. Never interpret surplus as another request. Retain the
    // declared bytes so every complete signed body reaches the same nonce ledger.
    let mut surplus = prefix.len() > length;
    let prefix = prefix
        .get(..prefix.len().min(length))
        .ok_or(Outcome::InvalidRequest)?;

    // Take the single-use verifier after matching the head. Even a canceled
    // read drops its key. Raw comparisons keep their streaming behavior.
    let (signed, expected) = step.map_or((None, None), |s| (s.signed.take(), s.body.as_ref()));
    let mut envelope = Zeroizing::new(Vec::new());
    if signed.is_some() {
        envelope
            .try_reserve_exact(length)
            .map_err(|_| Outcome::ResourceLimit)?;
        envelope.extend_from_slice(prefix);
    }
    matched &= expected.is_none_or(|body| body.len() == length && body.starts_with(prefix));
    let mut consumed = prefix.len();
    while consumed < length {
        let remaining = length.saturating_sub(consumed);
        let buffer = scratch
            .get_mut(..remaining.saturating_add(1).min(MAX_HEAD))
            .ok_or(Outcome::InvalidRequest)?;
        let count = read_some(tls, control, buffer).await?;
        surplus |= count > remaining;
        let count = count.min(remaining);
        let end = consumed.checked_add(count).ok_or(Outcome::InvalidRequest)?;
        matched &= expected.is_none_or(|body| body.get(consumed..end) == buffer.get(..count));
        if signed.is_some() {
            envelope.extend_from_slice(buffer.get(..count).ok_or(Outcome::InvalidRequest)?);
        }
        consumed = end;
    }
    if let Some(signed) = signed {
        // A complete envelope can spend a nonce even on a header mismatch.
        match signed.verify(&envelope, nonces) {
            Ok(()) => {}
            Err(Outcome::Mismatch) => matched = false,
            Err(other) => return Err(other),
        }
        // Hand control back to the worker after bounded synchronous crypto.
        // A pending stop or timeout must win before crossing the effect gate.
        tokio::task::yield_now().await;
    }
    if surplus {
        return Err(Outcome::InvalidRequest);
    }
    // RFC 9112 §§6.3 and 9.3.2. The declared length ends the request. This single-use
    // mock also refuses pipelined plaintext that is ready in another buffer. Never wait
    // for EOF before replying. Dropping a pending AsyncReadExt::read consumes no bytes.
    guard_boundary(tls, control, std::future::ready(Ok(()))).await?;
    Ok(matched)
}

// Keep observing one additional byte during a scripted pre-effect pause. A byte that
// arrived first invalidates the effect, but cannot independently release the barrier.
pub(super) async fn guard_boundary(
    tls: &mut (impl AsyncRead + Unpin),
    control: &Control,
    gate: impl Future<Output = Result<(), Outcome>>,
) -> Result<(), Outcome> {
    let mut probe = Zeroizing::new([0_u8]);
    let mut gate = std::pin::pin!(gate);
    tokio::select! {
        biased;
        result = tls.read(&mut *probe) => {
            if let Ok(n) = result {
                control.record_input(n);
            }
            gate.await?;
            match super::client_end(result) {
                Outcome::ClientClosed => Ok(()),
                outcome => Err(outcome),
            }
        }
        result = &mut gate => result,
    }
}

async fn read_head(
    tls: &mut (impl AsyncRead + Unpin),
    control: &Control,
    scratch: &mut [u8],
) -> Result<(usize, usize), Outcome> {
    let mut used = 0_usize;
    while used < scratch.len() {
        // Inspect only new input and the possible three-byte delimiter overlap.
        // A byte-at-a-time peer cannot force repeated parsing of the entire head.
        let start = used.saturating_sub(DELIMITER.len().saturating_sub(1));
        let available = scratch.get_mut(used..).ok_or(Outcome::InvalidRequest)?;
        let received = read_some(tls, control, available).await?;
        used = used.checked_add(received).ok_or(Outcome::InvalidRequest)?;
        let window = scratch.get(start..used).ok_or(Outcome::InvalidRequest)?;
        if let Some(position) = window.windows(DELIMITER.len()).position(|w| w == DELIMITER) {
            let end = start
                .checked_add(position)
                .and_then(|n| n.checked_add(DELIMITER.len()))
                .ok_or(Outcome::InvalidRequest)?;
            return Ok((end, used));
        }
    }
    Err(Outcome::InvalidRequest)
}

async fn read_some(
    tls: &mut (impl AsyncRead + Unpin),
    control: &Control,
    buffer: &mut [u8],
) -> Result<usize, Outcome> {
    if buffer.is_empty() {
        return Err(Outcome::InvalidRequest);
    }
    match tls.read(buffer).await {
        Ok(n) if n > 0 => {
            control.record_input(n);
            Ok(n)
        }
        end => {
            // RFC 5246 §7.2.1 and RFC 8446 §6.1. On a nonempty read the TLS
            // decoder reports an abrupt EOF as an error.
            control.update(|event| {
                if event.request_bytes == 0 {
                    event.close_notify_before_request = Some(matches!(end, Ok(0)));
                }
            });
            Err(Outcome::Disconnected)
        }
    }
}

fn parse(head: &[u8], step: Option<&Step>) -> Result<(usize, bool), Outcome> {
    if matches!(head.first(), Some(b'\r' | b'\n'))
        || head.windows(2).any(|pair| {
            matches!(pair, [b'\r', b] if *b != b'\n') || matches!(pair, [b, b'\n'] if *b != b'\r')
        })
    {
        return Err(Outcome::InvalidRequest);
    }
    let mut fields = [EMPTY_HEADER; MAX_FIELDS];
    let mut request = Request::new(&mut fields);
    if request.parse(head) != Ok(Status::Complete(head.len())) || request.version != Some(1) {
        return Err(Outcome::InvalidRequest);
    }
    // RFC 9112 §§3.1, 3.2, 3.2.1. Preserve all target octets, including '?'.
    let method = request.method.ok_or(Outcome::InvalidRequest)?;
    let target = request
        .path
        .filter(|p| p.starts_with('/') && p.is_ascii())
        .ok_or(Outcome::InvalidRequest)?;
    let mut host = None;
    let mut length = None;
    for field in request.headers.iter() {
        if field.name.eq_ignore_ascii_case("host") {
            if field.value.is_empty()
                || !field.value.iter().all(u8::is_ascii_graphic)
                || host.replace(field.value).is_some()
            {
                return Err(Outcome::InvalidRequest);
            }
        } else if field.name.eq_ignore_ascii_case("content-length") {
            // RFC 9110 §8.6 and RFC 9112 §6.3. Require a single decimal
            // value, even when two occurrences announce the same length.
            if length.is_some() || !field.value.iter().all(u8::is_ascii_digit) {
                return Err(Outcome::InvalidRequest);
            }
            length = Some(
                std::str::from_utf8(field.value)
                    .ok()
                    .and_then(|text| text.parse::<usize>().ok())
                    .filter(|&n| n <= MAX_BODY)
                    .ok_or(Outcome::InvalidRequest)?,
            );
        } else if field.name.eq_ignore_ascii_case("connection") {
            // RFC 9110 §§5.6.1, 7.6.1 and 7.8. Our local profile rejects an upgrade
            // option even if the corresponding Upgrade field is missing.
            let list = std::str::from_utf8(field.value).map_err(|_| Outcome::InvalidRequest)?;
            for item in list.split(',') {
                let option = item.trim_matches([' ', '\t']);
                if !option.is_empty()
                    && (!super::step::token(option) || option.eq_ignore_ascii_case("upgrade"))
                {
                    return Err(Outcome::InvalidRequest);
                }
            }
        } else if ["transfer-encoding", "trailer", "upgrade"]
            .iter()
            .any(|name| field.name.eq_ignore_ascii_case(name))
        {
            // Local fixed-length profile. No transfer coding (RFC 9112 §6.1),
            // trailers (RFC 9110 §6.5), or switching protocols (§7.8).
            return Err(Outcome::InvalidRequest);
        }
    }
    let host = host.ok_or(Outcome::InvalidRequest)?;
    let matched = step.is_some_and(|s| s.matches_head(method, host, target, request.headers));
    Ok((length.unwrap_or(0), matched))
}

#[cfg(test)]
mod tests {
    use super::{Control, Nonces, Outcome, Step, parse, read};

    #[test]
    fn refuses_ambiguous_request_framing_before_an_effect() {
        // RFC 9112 §§2.1, 3.2, 6.1, 6.3 and RFC 9110 §8.6. This peer
        // accepts only one HTTP/1.1 request with absent or fixed length.
        // RFC 9110 §§7.6.1 and 7.8. Match whole connection options in every list.
        let other = b"GET / HTTP/1.1\r\nHost: a\r\nConnection: , x-upgrade, close,\r\n\r\n";
        assert_eq!(parse(other, None), Ok((0, false)));
        for invalid in [
            "GET / HTTP/1.1\r\nHost: a\r\nConnection: bad option",
            "GET / HTTP/1.0\r\nHost: a",
            "GET https://a/ HTTP/1.1\r\nHost: a",
            "GET / HTTP/1.1",
            "GET / HTTP/1.1\r\nHost:",
            "GET / HTTP/1.1\r\nHost: a\r\nhost: a",
            "GET / HTTP/1.1\nHost: a",
            "GET / HTTP/1.1\r\nHost : a",
            "GET / HTTP/1.1\r\nHost: a\r\n continued",
            "\nGET / HTTP/1.1\r\nHost: a",
            "\r\nGET / HTTP/1.1\r\nHost: a",
            "GET / HTTP/1.1\r\nHost: a\r\nUpgrade: h2c",
            "GET / HTTP/1.1\r\nHost: a\r\nConnection: Upgrade",
            "GET / HTTP/1.1\r\nHost: a\r\nConnection: close, \tUpGrAdE\t, test",
            "GET / HTTP/1.1\r\nHost: a\r\nConnection: close\r\ncONNection: upgrade",
            "GET / HTTP/1.1\r\nHost: a\r\nTrailer: End",
            "POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked",
            "POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 0\r\nTransfer-Encoding: chunked",
            "POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 1\r\ncontent-length: 1",
            "POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 1, 1",
            "POST / HTTP/1.1\r\nHost: a\r\nContent-Length: +1",
            "POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 18446744073709551616",
        ] {
            let head = format!("{invalid}\r\n\r\n");
            assert_eq!(parse(head.as_bytes(), None), Err(Outcome::InvalidRequest));
        }
    }

    #[tokio::test]
    async fn exact_request_head_and_field_limits_include_the_terminator_and_host() {
        // RFC 9112 §2.1. Independent lengths for local 64 KiB and 256-field caps.
        let control = Control::new().unwrap();
        let mut nonces = Nonces::default();
        let mut step = Step::new("GET", "a", "/", b"", b"").unwrap();
        for (size, expected) in [
            (65_535, Ok(true)),
            (65_536, Ok(true)),
            (65_537, Err(Outcome::InvalidRequest)),
        ] {
            let mut raw = b"GET / HTTP/1.1\r\nHost: a\r\nX: ".to_vec();
            raw.resize(size - 4, b'a');
            raw.extend_from_slice(b"\r\n\r\n");
            assert_eq!(
                read(&mut raw.as_slice(), &control, Some(&mut step), &mut nonces).await,
                expected
            );
        }
        for (extra, expected) in [
            (254, Ok(true)),
            (255, Ok(true)),
            (256, Err(Outcome::InvalidRequest)),
        ] {
            let raw = format!(
                "GET / HTTP/1.1\r\nHost: a\r\n{}\r\n",
                "X: a\r\n".repeat(extra)
            );
            assert_eq!(
                read(&mut raw.as_bytes(), &control, Some(&mut step), &mut nonces).await,
                expected
            );
        }
    }

    #[tokio::test]
    async fn buffered_surplus_is_rejected_across_read_boundaries() {
        use tokio::io::AsyncReadExt as _;

        // RFC 9112 §6.3 and design §14.3. Check every split of the final byte pair.
        let control = Control::new().unwrap();
        let mut nonces = Nonces::default();
        let head = b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 1\r\n\r\n";
        let mut step = Step::new("POST", "a", "/", b"", b"")
            .unwrap()
            .expect_body(b"x")
            .unwrap();
        for split in [0, 1, 2] {
            let (first, last) = b"xy".split_at(split);
            let mut input = head.as_slice().chain(first).chain(last);
            assert_eq!(
                read(&mut input, &control, Some(&mut step), &mut nonces).await,
                Err(Outcome::InvalidRequest)
            );
        }
        let mut exact = head.as_slice().chain(b"x".as_slice());
        assert_eq!(
            read(&mut exact, &control, Some(&mut step), &mut nonces).await,
            Ok(true)
        );
    }

    #[tokio::test]
    async fn fixed_length_is_checked_on_declaration_and_streaming() {
        // RFC 9112 §6.3. The 1 MiB cap is local. Compare across scratch
        // buffer reuse and distinguish a mismatched last byte from truncation.
        let control = Control::new().unwrap();
        let mut nonces = Nonces::default();
        for length in [1_048_575, 1_048_576] {
            let body = vec![b'X'; length];
            let mut step = Step::new("POST", "a", "/", b"", b"")
                .unwrap()
                .expect_body(&body)
                .unwrap();
            let mut raw = format!("POST / HTTP/1.1\r\nHost: a\r\nContent-Length: {length}\r\n\r\n")
                .into_bytes();
            raw.extend_from_slice(&body);
            assert_eq!(
                read(&mut raw.as_slice(), &control, Some(&mut step), &mut nonces).await,
                Ok(true)
            );
            *raw.last_mut().unwrap() = b'Y';
            assert_eq!(
                read(&mut raw.as_slice(), &control, Some(&mut step), &mut nonces).await,
                Ok(false)
            );
            raw.pop();
            assert_eq!(
                read(&mut raw.as_slice(), &control, Some(&mut step), &mut nonces).await,
                Err(Outcome::Disconnected)
            );
        }
        for raw in [
            b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 1048577\r\n\r\n".as_slice(),
            b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 0\r\n\r\nsurplus",
        ] {
            assert_eq!(
                read(&mut &*raw, &control, None, &mut nonces).await,
                Err(Outcome::InvalidRequest)
            );
        }
    }
}
