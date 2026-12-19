//! RFC 9773 §4.2. Body data and the receipt's polling advice are independent.

use std::{fmt, time::SystemTime};

use serde::de::{Error, IgnoredAny, MapAccess};

use crate::{
    FailureKind, Limits,
    protocol::{
        DisplayReference,
        json::{self, Object, Text},
        timestamp,
    },
};

/// A suggested renewal window and optional operator reference (RFC 9773 §4.2).
///
/// Select a random instant in the window under the caller's scheduling policy.
/// Inspect the response receipt separately for polling advice, even for an urgent window.
#[derive(Clone)]
pub struct RenewalInfo {
    window: Window,
    explanation: Option<DisplayReference>,
}

#[derive(Clone)]
struct Window {
    start: SystemTime,
    end: SystemTime,
}

impl RenewalInfo {
    /// Beginning of the suggested window, as an exact UTC instant.
    #[must_use]
    pub const fn start(&self) -> SystemTime {
        self.window.start
    }

    /// End of the suggested window, strictly later than [the start](Self::start).
    #[must_use]
    pub const fn end(&self) -> SystemTime {
        self.window.end
    }

    /// Untrusted operator metadata. Only [the display URL](DisplayReference::display_url)
    /// is suitable for display as a link. Never fetch it automatically.
    #[must_use]
    pub const fn explanation_url(&self) -> Option<&DisplayReference> {
        self.explanation.as_ref()
    }
}

impl fmt::Debug for RenewalInfo {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.debug_struct("RenewalInfo").finish_non_exhaustive()
    }
}

pub(crate) fn parse_renewal(bytes: &[u8], limits: &Limits) -> Result<RenewalInfo, FailureKind> {
    json::decode(bytes, limits.body_bytes(), limits)
}

impl Object for RenewalInfo {
    fn read<'de, M: MapAccess<'de>>(mut map: M, limits: &Limits) -> Result<Self, M::Error> {
        let (mut window, mut explanation) = (None, None);
        // RFC 9773 §4.2. All decoded keys, including ignored subtrees, passed the
        // shared structural checks before this map-only pass.
        while let Some(key) = map.next_key::<String>()? {
            match key.as_str() {
                "suggestedWindow" => window = Some(map.next_value_seed(json::object(limits))?),
                "explanationURL" => {
                    let text = map.next_value_seed(Text(limits.url_bytes()))?;
                    explanation =
                        Some(DisplayReference::new(text, limits).map_err(M::Error::custom)?);
                }
                _ => {
                    map.next_value::<IgnoredAny>()?;
                }
            }
        }
        Ok(Self {
            window: window.ok_or_else(|| M::Error::custom("missing renewal window"))?,
            explanation,
        })
    }
}

impl Object for Window {
    fn read<'de, M: MapAccess<'de>>(mut map: M, _: &Limits) -> Result<Self, M::Error> {
        // RFC 9773 §4.2 and RFC 3339 §5.6. The local timestamp profile allows
        // at most nine fractional digits and a numeric offset (design §10.1).
        let (mut start, mut end) = (None, None);
        while let Some(key) = map.next_key::<String>()? {
            let field = match key.as_str() {
                "start" => &mut start,
                "end" => &mut end,
                _ => {
                    map.next_value::<IgnoredAny>()?;
                    continue;
                }
            };
            *field = Some(timestamp(&map.next_value_seed(Text(35))?).map_err(M::Error::custom)?);
        }
        match (start, end) {
            (Some(start), Some(end)) if start < end => Ok(Self { start, end }),
            _ => Err(M::Error::custom("invalid renewal interval")),
        }
    }
}
