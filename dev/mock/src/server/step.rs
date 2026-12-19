use std::{fmt, time::Duration};

use aws_lc_rs::hmac;
use zeroize::Zeroizing;

use super::{DEFAULT_TIMEOUT, MAX_TIMEOUT, MockError, nonce, request::MAX_BODY, signed::Signed};

// Local limits allow deliberately oversized responses for client boundary tests.
const MAX_REPLY: usize = 4 * 1024 * 1024;
pub(super) const MAX_FIELD: usize = 8 * 1024;
const MAX_EXPECTATIONS: usize = 16;
const MAX_PAUSES: usize = 16;
// RFC 8446 §5.1 and RFC 5246 §6.2.1 bound a plaintext fragment to 2^14 bytes.
const WRITE_SIZE: usize = 16 * 1024;

/// One point in a connection. Offsets count raw bytes within the specified part.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
#[non_exhaustive]
pub enum Barrier {
    /// TCP accepted, before TLS.
    BeforeHandshake,
    /// TLS established, before reading HTTP.
    BeforeRequest,
    /// A matching HTTP request is complete, before any effect. Additional plaintext observed
    /// during the pause prevents the effect once the controller releases the barrier.
    BeforeEffect,
    /// After the optional synthetic effect, before the first response byte.
    AfterEffect,
    /// Strictly inside the head, including any informational replies.
    AfterHeadBytes(usize),
    /// After the complete scripted head, before the first suffix byte.
    AfterHead,
    /// After this many suffix bytes, including any chunk framing.
    AfterBody(usize),
}

pub(super) type Bytes = Zeroizing<Vec<u8>>;

pub(super) fn copy(bytes: &[u8], limit: usize) -> Result<Bytes, MockError> {
    if bytes.len() > limit {
        return Err(MockError::Limit);
    }
    let mut buffer = Zeroizing::new(Vec::new());
    buffer
        .try_reserve_exact(bytes.len())
        .map_err(|_| MockError::Limit)?;
    buffer.extend_from_slice(bytes);
    Ok(buffer)
}

pub(super) fn token(value: &str) -> bool {
    // RFC 9110 §5.6.2, used for field names (§5.1) and methods (§9.1).
    !value.is_empty()
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
}

#[derive(Clone, Copy)]
pub(super) enum End {
    Notify,
    Abrupt,
    AwaitClient,
    NotifyThenWait,
}

/// One request expectation and a bounded raw reply. The script owns temporary
/// zeroizing copies of synthetic input. Formatting never exposes those copies.
///
/// The writer preserves every byte, including invalid syntax. It normally
/// coalesces the head and body into writes of up to 16 KiB, then sends a TLS
/// close notification. Script a short suffix to test a truncated HTTP body.
/// Use [`Self::abrupt`] for unauthenticated termination. Flushes and pauses
/// control what the server has sent, without promising client read boundaries.
#[must_use]
pub struct Step {
    method: Bytes,
    host: Bytes,
    target: Bytes,
    headers: Vec<(Bytes, Option<Bytes>)>,
    sni: Option<Bytes>,
    pub(super) body: Option<Bytes>,
    pub(super) signed: Option<Signed>,
    pub(super) issue: Option<Bytes>,
    pub(super) response: Bytes,
    pub(super) head_len: usize,
    pub(super) effect: bool,
    pub(super) end: End,
    pub(super) purpose: u16,
    pub(super) status: Option<u16>,
    pub(super) timeout: Duration,
    pub(super) fragment_size: usize,
    pauses: Vec<Barrier>,
    pub(super) disconnect: Option<Barrier>,
}

impl fmt::Debug for Step {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Step").finish_non_exhaustive()
    }
}

impl Step {
    /// Expect the exact method, Host field value, and origin-form request target.
    ///
    /// `head` includes the final empty line and any preceding informational heads.
    /// `body` is the raw suffix, including any chunk framing and trailers. Either
    /// may be empty. The writer never changes the reply. Only an explicit
    /// [nonce grant](Self::issue_nonce) checks the scripted head.
    ///
    /// # Errors
    ///
    /// Rejects invalid method tokens, empty or non-graphic ASCII authorities,
    /// targets without a leading slash or containing non-graphic ASCII, input
    /// over 8 KiB per expectation or 4 MiB per reply, and allocation failures.
    pub fn new(
        method: &str,
        host: &str,
        target: &str,
        head: &[u8],
        body: &[u8],
    ) -> Result<Self, MockError> {
        if [method, host, target].iter().any(|s| s.len() > MAX_FIELD) {
            return Err(MockError::Limit);
        }
        if !token(method)
            || host.is_empty()
            || !target.starts_with('/')
            || !host
                .bytes()
                .chain(target.bytes())
                .all(|b| b.is_ascii_graphic())
        {
            return Err(MockError::Invalid);
        }
        let size = head
            .len()
            .checked_add(body.len())
            .filter(|&n| n <= MAX_REPLY)
            .ok_or(MockError::Limit)?;
        let mut response = Zeroizing::new(Vec::new());
        response
            .try_reserve_exact(size)
            .map_err(|_| MockError::Limit)?;
        response.extend_from_slice(head);
        response.extend_from_slice(body);
        Ok(Self {
            method: copy(method.as_bytes(), MAX_FIELD)?,
            host: copy(host.as_bytes(), MAX_FIELD)?,
            target: copy(target.as_bytes(), MAX_FIELD)?,
            headers: Vec::new(),
            sni: None,
            body: None,
            signed: None,
            issue: None,
            response,
            head_len: head.len(),
            effect: false,
            end: End::Notify,
            purpose: 0,
            status: None,
            timeout: DEFAULT_TIMEOUT,
            fragment_size: WRITE_SIZE,
            pauses: Vec::new(),
            disconnect: None,
        })
    }

    /// Assign a local numeric purpose alias for the journal.
    pub fn purpose(mut self, alias: u16) -> Self {
        self.purpose = alias;
        self
    }

    /// Label the scenario with an intended HTTP status, without parsing the reply.
    ///
    /// # Errors
    ///
    /// Rejects codes outside 100 through 599 (RFC 9110 §15).
    pub fn status(mut self, code: u16) -> Result<Self, MockError> {
        if !(100..=599).contains(&code) {
            return Err(MockError::Invalid);
        }
        self.status = Some(code);
        Ok(self)
    }

    /// Require one occurrence with this exact field value after removing outer
    /// whitespace (RFC 9110 §5.5). Names are case-insensitive.
    ///
    /// # Errors
    ///
    /// Rejects invalid or repeated names, Host (already checked), more than
    /// 16 fields, names or values over 8 KiB, and allocation failures.
    pub fn expect_header(self, name: &str, value: &[u8]) -> Result<Self, MockError> {
        self.field(name, Some(value))
    }

    /// Require a field to be absent, even with an empty value (RFC 9110 §§5.1 and 5.5).
    /// Use this on an unsigned renewal GET to check that no credentials were sent.
    ///
    /// # Errors
    ///
    /// Applies the same name and shared count limits as [`Self::expect_header`].
    /// A name already selected for either expectation cannot be used twice.
    pub fn expect_no_header(self, name: &str) -> Result<Self, MockError> {
        self.field(name, None)
    }

    fn field(mut self, name: &str, value: Option<&[u8]>) -> Result<Self, MockError> {
        if self.headers.len() >= MAX_EXPECTATIONS || name.len() > MAX_FIELD {
            return Err(MockError::Limit);
        }
        if !token(name)
            || name.eq_ignore_ascii_case("host")
            || self
                .headers
                .iter()
                .any(|(n, _)| n.eq_ignore_ascii_case(name.as_bytes()))
        {
            return Err(MockError::Invalid);
        }
        self.headers.try_reserve(1).map_err(|_| MockError::Limit)?;
        self.headers.push((
            copy(name.as_bytes(), MAX_FIELD)?,
            value.map(|v| copy(v, MAX_FIELD)).transpose()?,
        ));
        Ok(self)
    }

    /// Compare the entire request body without adding it to the journal.
    ///
    /// # Errors
    ///
    /// Rejects bodies over 1 MiB or an allocation failure.
    pub fn expect_body(mut self, body: &[u8]) -> Result<Self, MockError> {
        self.body = Some(copy(body, MAX_BODY)?);
        Ok(self)
    }

    /// Make the final response's single Replay-Nonce available to one signed request.
    ///
    /// Supply the exact unpadded base64url value, excluding HTTP whitespace.
    /// Issuance occurs only after the complete head is flushed. A repeated
    /// value never restores a spent nonce. Use this on a scripted badNonce
    /// reply and require its value on the replacement step (RFC 8555 §6.5).
    /// Without this method even a well-formed raw reply grants nothing.
    ///
    /// # Errors
    ///
    /// Rejects a second grant, a missing, invalid, ambiguous or mismatched
    /// field, an invalid head boundary, or exhausted storage. This check
    /// allows 512 nonce bytes, a 64 KiB head, up to four informational
    /// replies and 256 fields per head.
    pub fn issue_nonce(mut self, nonce: &str) -> Result<Self, MockError> {
        if self.issue.is_some() {
            return Err(MockError::Invalid);
        }
        let head = self
            .response
            .get(..self.head_len)
            .ok_or(MockError::Invalid)?;
        self.issue = Some(nonce::from_head(head, nonce)?);
        Ok(self)
    }

    /// Verify a flattened ES256 POST with an embedded account JWK (RFC 8555 §6.2).
    ///
    /// Supply the exact absolute HTTPS URL, a synthetic uncompressed P-256
    /// public point (65 bytes), the expected [issued nonce](Self::issue_nonce)
    /// and the exact decoded payload. Host and origin-form target must agree
    /// with the URL. The request must have one `application/jose+json` field.
    /// Use [`Self::expect_eab`] to also authenticate a nested binding.
    /// No mismatch can reach [`Barrier::BeforeEffect`] or trigger an effect.
    ///
    /// # Errors
    ///
    /// Rejects a second signature expectation, a non-POST step, an inconsistent
    /// URL, invalid point or nonce, allocation failure, or inputs beyond
    /// 8 KiB for the URL, 512 nonce bytes or 1 MiB for the payload. The
    /// complete encoded request must also fit the 1 MiB request limit.
    pub fn expect_jwk(
        self,
        url: &str,
        point: &[u8],
        nonce: &str,
        payload: &[u8],
    ) -> Result<Self, MockError> {
        self.expect_signed(url, point, None, nonce, payload)
    }

    /// Verify a flattened ES256 POST with an exact account URL in `kid`.
    ///
    /// The public point must belong to that account. The same wire rules
    /// as [`Self::expect_jwk`] apply. Use an empty slice for POST-as-GET
    /// (RFC 8555 §6.3) and `b"{}"` for acknowledgment (RFC 8555 §7.5.1).
    ///
    /// # Errors
    ///
    /// Returns the same errors as [`Self::expect_jwk`]. Also rejects a
    /// missing HTTPS authority or a `kid` over 8 KiB.
    pub fn expect_kid(
        self,
        url: &str,
        point: &[u8],
        kid: &str,
        nonce: &str,
        payload: &[u8],
    ) -> Result<Self, MockError> {
        self.expect_signed(url, point, Some(kid), nonce, payload)
    }

    fn expect_signed(
        mut self,
        url: &str,
        point: &[u8],
        kid: Option<&str>,
        nonce: &str,
        payload: &[u8],
    ) -> Result<Self, MockError> {
        if self.signed.is_some() || self.method.as_slice() != b"POST" {
            return Err(MockError::Invalid);
        }
        let signed = Signed::new(url, point, kid, nonce, payload)?;
        if !signed.matches_target(&self.host, &self.target) {
            return Err(MockError::Invalid);
        }
        self.signed = Some(signed);
        Ok(self)
    }

    /// Require and verify a registration's external account binding (RFC 8555 §7.3.4).
    ///
    /// Call after [`Self::expect_jwk`]. The exact expected payload must
    /// include the binding object. Supply a pre-provisioned synthetic HS256
    /// handle by value for this single step. The caller must attest the true
    /// decoded byte length since the provider cannot recover it from a handle.
    /// Each retry needs its own handle, even for an unchanged payload.
    ///
    /// # Errors
    ///
    /// Rejects a second binding, a missing JWK expectation, a different
    /// algorithm, an attested key shorter than 32 bytes, an external ID
    /// outside 1–1,024 printable ASCII bytes, or allocation failure.
    pub fn expect_eab(
        mut self,
        external_id: &str,
        key: hmac::Key,
        decoded_key_bytes: usize,
    ) -> Result<Self, MockError> {
        self.signed
            .as_mut()
            .ok_or(MockError::Invalid)?
            .require_eab(external_id, key, decoded_key_bytes)?;
        Ok(self)
    }

    /// Require a DNS server name in the TLS handshake, ignoring ASCII case
    /// (RFC 6066 §3).
    ///
    /// # Errors
    ///
    /// Rejects empty names, non-graphic ASCII, names over 253 bytes, or allocation failure.
    pub fn expect_sni(mut self, name: &str) -> Result<Self, MockError> {
        if name.len() > 253 {
            return Err(MockError::Limit);
        }
        if name.is_empty() || !name.bytes().all(|b| b.is_ascii_graphic()) {
            return Err(MockError::Invalid);
        }
        self.sni = Some(copy(name.as_bytes(), 253)?);
        Ok(self)
    }

    /// Count a synthetic effect once a complete request matches. It survives
    /// client loss or cancellation after the effect.
    pub fn effect(mut self) -> Self {
        self.effect = true;
        self
    }

    /// Drop the connection after flushing the reply, omitting TLS `close_notify`.
    pub fn abrupt(mut self) -> Self {
        self.end = End::Abrupt;
        self
    }

    /// Wait for the client to close after flushing the last scripted fragment.
    ///
    /// The reply may be incomplete. A TLS close or disconnected socket yields
    /// [`Outcome::ClientClosed`](crate::Outcome::ClientClosed). Extra plaintext is
    /// invalid. The connection deadline still applies. The last choice of reply
    /// ending wins. A prior scripted cut takes precedence.
    pub fn await_client_close(mut self) -> Self {
        self.end = End::AwaitClient;
        self
    }

    /// Flush a TLS `close_notify` alert, keep TCP open and wait for the requester to close.
    ///
    /// Use this to distinguish authenticated end of message from a TCP half-close.
    /// The last choice of reply ending wins. The connection timeout and earlier cuts apply.
    pub fn notify_then_await_client_close(mut self) -> Self {
        self.end = End::NotifyThenWait;
        self
    }

    /// Set a maximum flushed write size, including a one-byte delivery mode.
    ///
    /// # Errors
    ///
    /// Rejects zero or a size above the 4 MiB script reply limit.
    pub fn fragment_size(mut self, bytes: usize) -> Result<Self, MockError> {
        if !(1..=MAX_REPLY).contains(&bytes) {
            return Err(MockError::Invalid);
        }
        self.fragment_size = bytes.min(WRITE_SIZE);
        Ok(self)
    }

    /// Set the overall deadline from accept, including handshake, all I/O, and
    /// pauses. The default is ten seconds.
    ///
    /// # Errors
    ///
    /// Rejects durations outside one millisecond through sixty seconds.
    pub fn timeout(mut self, duration: Duration) -> Result<Self, MockError> {
        if !(Duration::from_millis(1)..=MAX_TIMEOUT).contains(&duration) {
            return Err(MockError::Invalid);
        }
        self.timeout = duration;
        Ok(self)
    }

    /// Pause until released at a specific checkpoint. Body offsets start at
    /// one. Use [`Barrier::AfterHead`] for the exact head boundary.
    ///
    /// # Errors
    ///
    /// Rejects duplicate, invalid, or unreachable pauses, more than 16 pauses,
    /// or allocation failure.
    pub fn pause_at(mut self, at: Barrier) -> Result<Self, MockError> {
        self.check_point(at)?;
        if self.pauses.len() >= MAX_PAUSES {
            return Err(MockError::Limit);
        }
        if self.disconnect.is_some_and(|end| at > end) || self.pauses.contains(&at) {
            return Err(MockError::Invalid);
        }
        self.pauses.try_reserve(1).map_err(|_| MockError::Limit)?;
        self.pauses.push(at);
        self.pauses.sort_unstable();
        Ok(self)
    }

    /// Close without a TLS close notification at this checkpoint, after any
    /// matching pause has been released.
    ///
    /// # Errors
    ///
    /// Rejects invalid offsets, a second disconnect, or a pause after the cut.
    pub fn disconnect_at(mut self, at: Barrier) -> Result<Self, MockError> {
        self.check_point(at)?;
        if self.disconnect.is_some() || self.pauses.iter().any(|&pause| pause > at) {
            return Err(MockError::Invalid);
        }
        self.disconnect = Some(at);
        Ok(self)
    }

    fn check_point(&self, at: Barrier) -> Result<(), MockError> {
        match at {
            Barrier::AfterHeadBytes(n) if !(1..self.head_len).contains(&n) => {
                Err(MockError::Invalid)
            }
            Barrier::AfterBody(n)
                if !(1..=self.response.len().saturating_sub(self.head_len)).contains(&n) =>
            {
                Err(MockError::Invalid)
            }
            _ => Ok(()),
        }
    }

    pub(super) fn pauses_at(&self, at: Barrier) -> bool {
        self.pauses.contains(&at)
    }

    // Merge the optional final cut with sorted pauses. No barrier means one
    // continuous byte range, even when the head and suffix were supplied separately.
    pub(super) fn writes(&self) -> impl Iterator<Item = (usize, Option<Barrier>)> {
        let cut = self.disconnect.filter(|&point| !self.pauses_at(point));
        self.pauses
            .iter()
            .copied()
            .chain(cut)
            .filter_map(|point| {
                let offset = match point {
                    Barrier::AfterHeadBytes(n) => n,
                    Barrier::AfterHead => self.head_len,
                    Barrier::AfterBody(n) => self.head_len.checked_add(n)?,
                    _ => return None,
                };
                Some((offset, Some(point)))
            })
            .chain(std::iter::once((self.response.len(), None)))
    }

    pub(super) fn matches_sni(&self, name: Option<&str>) -> bool {
        self.sni.as_ref().is_none_or(|expected| {
            name.is_some_and(|s| expected.eq_ignore_ascii_case(s.as_bytes()))
        })
    }

    pub(super) fn matches_head(
        &self,
        method: &str,
        host: &[u8],
        target: &str,
        fields: &[httparse::Header<'_>],
    ) -> bool {
        method.as_bytes() == self.method.as_slice()
            && host == self.host.as_slice()
            && target.as_bytes() == self.target.as_slice()
            && (self.signed.is_none() || Signed::matches_media_type(fields))
            && self.headers.iter().all(|(name, expected)| {
                let mut values = fields
                    .iter()
                    .filter(|h| name.eq_ignore_ascii_case(h.name.as_bytes()))
                    .map(|h| h.value);
                values.next() == expected.as_ref().map(|value| value.as_slice())
                    && values.next().is_none()
            })
    }

    pub(super) fn cost(&self) -> Result<usize, MockError> {
        [&self.method, &self.host, &self.target, &self.response]
            .into_iter()
            .chain(self.body.iter())
            .chain(self.sni.iter())
            .chain(self.issue.iter())
            .chain(
                self.headers
                    .iter()
                    .flat_map(|(name, value)| std::iter::once(name).chain(value.iter())),
            )
            .try_fold(
                self.signed.as_ref().map_or(Ok(0), Signed::cost)?,
                |n, bytes| n.checked_add(bytes.len()).ok_or(MockError::Limit),
            )
    }
}
