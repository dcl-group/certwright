//! Poll one Hyper connection in its owner's future. No background task can outlive a dispatch.

use std::{
    fmt,
    future::{Future, poll_fn},
    pin::{Pin, pin},
    sync::Arc,
    task::Poll,
};

use http_body_util::{BodyExt as _, Full};
use hyper::{
    Request, Response, Version,
    body::{Bytes, Incoming},
    client::conn::http1,
    ext, header,
    http::uri::PathAndQuery,
};
use hyper_util::rt::TokioIo;
use tokio::io::{AsyncRead, AsyncWrite};

use crate::{AdapterError, AdapterResult, Limits, Method, Target};

use super::input::Input;

// Hyper 1.13.1 Builder::max_buf_size has this minimum even when the caller lowers H.
// The per-head parser bound and the cumulative input gate still use the caller's H.
const MIN_BUFFER: usize = 8_192;

type Payload = Full<Bytes>;
type Connection = Pin<Box<dyn Future<Output = hyper::Result<()>> + Send>>;

/// A suspended response, single-use sender and connection driver.
///
/// Only [`crate::Transport::read`] resumes the driver. Dropping this value closes the
/// connection and discards all read-ahead without any asynchronous cleanup.
pub struct HttpsBody {
    incoming: Incoming,
    _sender: http1::SendRequest<Payload>,
    driver: Option<Connection>,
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
    if payload.len() > limits.request_body_bytes()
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
    let request = builder
        .body(Full::new(Bytes::copy_from_slice(payload)))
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
    let (mut sender, connection) = http1::Builder::new()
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
    let mut driver: Option<Connection> = Some(Box::pin(connection));
    let response = drive(&mut driver, sender.send_request(wire), || {
        input.turn()?;
        // Only polling the driver can write HTTP. Recheck before the first such poll and
        // every later turn, including resumption after a partial or blocked write.
        check()
    })
    .await?
    .map_err(|_| AdapterError::InvalidResponse)?;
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
async fn drive<F: Future>(
    driver: &mut Option<Connection>,
    future: F,
    before_turn: impl Fn() -> AdapterResult<()>,
) -> AdapterResult<F::Output> {
    let mut future = pin!(future);
    poll_fn(|cx| {
        if let Poll::Ready(value) = future.as_mut().poll(cx) {
            return Poll::Ready(Ok(value));
        }
        let Some(connection) = driver else {
            return Poll::Ready(Err(AdapterError::InvalidResponse));
        };
        before_turn()?;
        if connection.as_mut().poll(cx).is_ready() {
            *driver = None;
        }
        match future.as_mut().poll(cx) {
            Poll::Ready(value) => Poll::Ready(Ok(value)),
            Poll::Pending if driver.is_none() => Poll::Ready(Err(AdapterError::InvalidResponse)),
            Poll::Pending => Poll::Pending,
        }
    })
    .await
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
        let mut bytes = Vec::new();
        bytes
            .try_reserve_exact(expected)
            .map_err(|_| AdapterError::BudgetExhausted)?;
        // RFC 9112 §§6.3, 7.1.2 and 8. Require end of message, even after the expected bytes.
        while let Some(frame) = drive(&mut self.driver, self.incoming.frame(), || Ok(())).await? {
            let data = frame
                .map_err(|_| AdapterError::InvalidResponse)?
                .into_data()
                .map_err(|_| AdapterError::InvalidResponse)?;
            if data.len() > expected.saturating_sub(bytes.len()) {
                return Err(AdapterError::InvalidResponse);
            }
            bytes.extend_from_slice(&data);
        }
        if self.close_delimited && !self.input.clean_eof()? {
            return Err(AdapterError::InvalidResponse);
        }
        Ok(bytes)
    }
}
