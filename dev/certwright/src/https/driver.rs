//! Poll one Hyper connection in its owner's future. No background task can outlive a dispatch.

use std::{
    fmt,
    future::{Future, poll_fn},
    pin::{Pin, pin},
    sync::Arc,
    task::{Context, Poll, ready},
};

use http_body_util::Full;
use hyper::{
    Request, Response, Version,
    body::{Body as _, Bytes, Incoming},
    client::conn::http1,
    ext, header,
    http::uri::PathAndQuery,
};
use hyper_util::rt::TokioIo;
use tokio::io::{AsyncRead, AsyncWrite};
use zeroize::Zeroizing;

use crate::{AdapterError, AdapterResult, Limits, Method, Target};

use super::input::Input;

// Hyper 1.13.1 Builder::max_buf_size has this minimum even when the caller lowers H.
// The per-head parser bound and the cumulative input gate still use the caller's H.
const MIN_BUFFER: usize = 8_192;

type Payload = Full<Bytes>;
type Pump = dyn FnMut(&mut Context<'_>) -> Poll<hyper::Result<()>> + Send;

// Keep the completed connection (including its I/O) alive until the response owner drops it.
// Hyper may finish a bodyless message in the same poll that publishes its head.
struct Connection {
    poll: Box<Pump>,
    done: bool,
}

/// A suspended response, single-use sender and connection driver.
///
/// Only [`crate::Transport::read`] resumes the driver. Dropping this value closes the
/// connection and discards all read-ahead without any asynchronous cleanup.
pub struct HttpsBody {
    incoming: Incoming,
    _sender: http1::SendRequest<Payload>,
    driver: Connection,
    input: Arc<Input>,
    close_delimited: bool,
}

impl fmt::Debug for HttpsBody {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.debug_struct("HttpsBody").finish_non_exhaustive()
    }
}

pub(super) fn request(
    method: Method,
    target: &Target,
    user_agent: &str,
    payload: &[u8],
    limits: &Limits,
) -> AdapterResult<Request<Payload>> {
    if method == Method::TlsProbe
        || payload.len() > limits.request_body_bytes()
        || (method != Method::Post && !payload.is_empty())
    {
        return Err(AdapterError::PolicyDenied);
    }
    // RFC 9112 §§3.2.1 and 9.6, RFC 8555 §6.1 and RFC 9110 §12.5.3. Never rebuild a query.
    let mut builder = Request::builder()
        .method(method.as_str())
        .version(Version::HTTP_11)
        .uri(target.origin_form())
        .header(header::HOST, target.authority())
        .header(header::CONNECTION, "close")
        .header(header::USER_AGENT, user_agent)
        .header(header::ACCEPT_ENCODING, "identity");
    if method == Method::Post {
        // RFC 8555 §6.2 and RFC 9110 §8.6. A POST carries the exact admitted bytes.
        builder = builder
            .header(header::CONTENT_TYPE, "application/jose+json")
            .header(header::CONTENT_LENGTH, payload.len());
    }
    // Keep a single wiping owner through all Bytes clones, including partial writes.
    let bytes = if payload.is_empty() {
        Bytes::new()
    } else {
        Bytes::from_owner(crate::transport::transient(payload)?)
    };
    let request = builder
        .body(Full::new(bytes))
        .map_err(|_| AdapterError::PolicyDenied)?;
    // Compare the entire origin-form, including any empty query marker, before resolution.
    let uri = request.uri();
    if uri.scheme().is_some()
        || uri.authority().is_some()
        || uri.path_and_query().map(PathAndQuery::as_str) != Some(target.origin_form())
    {
        return Err(AdapterError::PolicyDenied);
    }
    Ok(request)
}

pub(super) async fn send<S>(
    stream: S,
    input: Arc<Input>,
    mut wire: Request<Payload>,
    check: impl Fn() -> AdapterResult<()>,
) -> AdapterResult<Response<HttpsBody>>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (mut sender, mut connection) = http1::Builder::new()
        .max_headers(input.limits.header_fields())
        .max_header_size(input.limits.header_bytes())
        .max_buf_size(input.limits.header_bytes().max(MIN_BUFFER))
        .http09_responses(false)
        .allow_spaces_after_header_name_in_responses(false)
        .ignore_invalid_headers_in_responses(false)
        .allow_obsolete_multiline_headers_in_responses(false)
        .handshake(TokioIo::new(input.plaintext(stream)))
        .await
        .map_err(|_| AdapterError::Failed)?;
    let heads = Arc::clone(&input);
    ext::on_informational(&mut wire, move |reply| {
        heads.interim(reply.version(), reply.headers());
    });
    let mut driver = Connection {
        poll: Box::new(move |cx| connection.poll_without_shutdown(cx)),
        done: false,
    };
    let response = {
        let mut channel = pin!(sender.send_request(wire));
        poll_fn(|cx| {
            poll_channel(
                cx,
                &mut driver,
                |cx| channel.as_mut().poll(cx),
                || {
                    input.turn()?;
                    // Only the driver writes HTTP. Check every turn, including partial writes.
                    check()?;
                    Ok(true)
                },
            )
        })
        .await
    };
    let response = match response {
        Ok(Ok(response)) => response,
        Err(error) if error != AdapterError::InvalidResponse => return Err(error),
        _ if input.write_failed() => return Err(AdapterError::Failed),
        _ => return Err(AdapterError::InvalidResponse),
    };
    // 101 is returned directly, never through on_informational (RFC 9110 §15.2.2).
    if !(200..=599).contains(&response.status().as_u16()) {
        return Err(AdapterError::InvalidResponse);
    }
    let fields = response.headers();
    input.final_head(fields.len())?;
    // RFC 9112 §6.3. The common projection discards forbidden or bodyless streams before read.
    let close_delimited = !fields.contains_key(header::CONTENT_LENGTH)
        && !fields.contains_key(header::TRANSFER_ENCODING);
    Ok(response.map(|incoming| HttpsBody {
        incoming,
        _sender: sender,
        driver,
        input,
        close_delimited,
    }))
}

// A completed driver can leave a response or frame waiting on its channel. Always check that
// channel first and immediately after each turn. In particular, a head ending at H wins before
// another turn can fail for exhausted credit.
fn poll_channel<R>(
    cx: &mut Context<'_>,
    driver: &mut Connection,
    mut channel: impl FnMut(&mut Context<'_>) -> Poll<R>,
    before_turn: impl FnOnce() -> AdapterResult<bool>,
) -> Poll<AdapterResult<R>> {
    if let Poll::Ready(value) = channel(cx) {
        return Poll::Ready(Ok(value));
    }
    if driver.done {
        return Poll::Ready(Err(AdapterError::InvalidResponse));
    }
    if !before_turn()? {
        cx.waker().wake_by_ref();
        return Poll::Pending;
    }
    driver.done = (driver.poll)(cx).is_ready();
    match channel(cx) {
        Poll::Ready(value) => Poll::Ready(Ok(value)),
        Poll::Pending if driver.done => Poll::Ready(Err(AdapterError::InvalidResponse)),
        Poll::Pending => Poll::Pending,
    }
}

impl HttpsBody {
    pub(super) async fn collect(
        mut self,
        cap: usize,
        length: Option<usize>,
    ) -> AdapterResult<Vec<u8>> {
        let expected = length.unwrap_or(cap);
        if expected > cap {
            return Err(AdapterError::InvalidResponse);
        }
        self.input.resume(cap)?;
        let mut bytes = Zeroizing::new(Vec::new());
        bytes
            .try_reserve_exact(expected)
            .map_err(|_| AdapterError::BudgetExhausted)?;
        // RFC 9112 §§6.3, 7.1.2 and 8. Require end of message, even after the expected bytes.
        poll_fn(|cx| {
            // Drain ready channel facts, but always return to the wrapper's stop and deadline
            // checks before another connection turn. No detached driver or background reads.
            let mut drove = false;
            loop {
                let frame = ready!(poll_channel(
                    cx,
                    &mut self.driver,
                    |cx| Pin::new(&mut self.incoming).poll_frame(cx),
                    || {
                        if drove {
                            return Ok(false);
                        }
                        self.input.body_turn()?;
                        drove = true;
                        Ok(true)
                    },
                ))?;
                let Some(frame) = frame else {
                    return Poll::Ready(Ok(()));
                };
                let data = frame
                    .map_err(|_| AdapterError::InvalidResponse)?
                    .into_data()
                    .map_err(|_| AdapterError::InvalidResponse)?;
                if data.len() > expected.saturating_sub(bytes.len()) {
                    return Poll::Ready(Err(AdapterError::InvalidResponse));
                }
                bytes.extend_from_slice(&data);
            }
        })
        .await?;
        if self.close_delimited && !self.input.clean_eof()? {
            return Err(AdapterError::InvalidResponse);
        }
        // Transfer directly to BodyLimits::finish. Errors and interrupted reads wipe here.
        Ok(std::mem::take(&mut *bytes))
    }
}
