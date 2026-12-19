//! An opt-in Replay-Nonce ledger. A raw fault script never enters this parser.

use base64ct::{Base64UrlUnpadded, Encoding};
use httparse::{EMPTY_HEADER, Response, Status};
use zeroize::Zeroizing;

use super::{
    MAX_CONNECTIONS, MockError, Outcome,
    request::{MAX_FIELDS, MAX_HEAD},
    step::{Bytes, copy},
};

// RFC 8555 §§6.5.1–2 and RFC 4648 §3.5. The 512-symbol cap is local.
const MAX_NONCE: usize = 512;

pub(super) fn checked(value: &str) -> Result<Bytes, MockError> {
    if value.len() > MAX_NONCE {
        return Err(MockError::Limit);
    }
    if !canonical(value.as_bytes()) {
        return Err(MockError::Invalid);
    }
    copy(value.as_bytes(), MAX_NONCE)
}

fn canonical(value: &[u8]) -> bool {
    // Encoding::decode checks the final pad bits, unlike decode_in_place.
    let mut scratch = Zeroizing::new([0_u8; MAX_NONCE]);
    (1..=MAX_NONCE).contains(&value.len())
        && Base64UrlUnpadded::decode(value, &mut *scratch).is_ok()
}

pub(super) fn from_head(mut head: &[u8], value: &str) -> Result<Bytes, MockError> {
    let nonce = checked(value)?;
    if head.len() > MAX_HEAD {
        return Err(MockError::Limit);
    }
    // Only the final head can issue a nonce. Bound informational heads and
    // require the scripted boundary to coincide with the final empty line.
    // RFC 9110 §§5.5, 15.2 and RFC 9112 §2.1.
    for _ in 0..=4 {
        let mut fields = [EMPTY_HEADER; MAX_FIELDS];
        let mut response = Response::new(&mut fields);
        let Ok(Status::Complete(end)) = response.parse(head) else {
            return Err(MockError::Invalid);
        };
        let mut values = response
            .headers
            .iter()
            .filter(|field| field.name.eq_ignore_ascii_case("replay-nonce"))
            .map(|field| field.value);
        let code = response.code.ok_or(MockError::Invalid)?;
        head = head.get(end..).ok_or(MockError::Invalid)?;
        if (100..200).contains(&code) && code != 101 && values.next().is_none() {
            continue;
        }
        if (200..=599).contains(&code)
            && head.is_empty()
            && values.next() == Some(nonce.as_slice())
            && values.next().is_none()
        {
            return Ok(nonce);
        }
        return Err(MockError::Invalid);
    }
    Err(MockError::Limit)
}

struct Grant {
    value: Bytes,
    used: bool,
}

#[derive(Default)]
pub(super) struct Nonces(Vec<Grant>);

impl Nonces {
    pub(super) fn issue(&mut self, value: Bytes) -> Result<(), Outcome> {
        // Keep spent values as well, so repeating one in a fault response
        // never grants another use.
        if self.0.iter().any(|grant| grant.value == value) {
            return Ok(());
        }
        self.record(Grant { value, used: false })
    }

    fn record(&mut self, grant: Grant) -> Result<(), Outcome> {
        // Each connection can either reject an unseen value or issue a
        // response nonce. It cannot do both.
        if self.0.len() >= MAX_CONNECTIONS {
            return Err(Outcome::InvalidScript);
        }
        self.0.try_reserve(1).map_err(|_| Outcome::ResourceLimit)?;
        self.0.push(grant);
        Ok(())
    }

    pub(super) fn consume(&mut self, value: &[u8]) -> Result<(), Outcome> {
        // RFC 8555 §6.5. Even a bad signature spends the presented nonce.
        if let Some(grant) = self
            .0
            .iter_mut()
            .find(|grant| grant.value.as_slice() == value)
        {
            if !std::mem::replace(&mut grant.used, true) {
                return Ok(());
            }
        } else if canonical(value) {
            // Do not let later issuance validate a captured early request.
            self.record(Grant {
                value: copy(value, MAX_NONCE).map_err(|_| Outcome::ResourceLimit)?,
                used: true,
            })?;
        }
        Err(Outcome::Mismatch)
    }
}
