//! Caller-controlled renewal decisions.
//! Run `cargo run --frozen --example scheduler --features aws-lc-rs` from the crate directory.
//!
//! The provider checks a historical certificate locally. The client itself has no signer,
//! account credentials, or crypto provider. Every GET is a separate caller decision.
//! This script advances a test clock between operations. It never sleeps or starts a worker.

use std::time::{Duration, SystemTime};

use certwright::{
    Client, Clock, CorrelationToken, Failure, FailureKind, JournalId, Limits, OrderInput, Outcome,
    Predecessor, ProductVersion, RenewalInfo, TransportIdentity, VolatileObserver,
};

mod fixture;
#[path = "../offline/mod.rs"]
mod offline;
use offline::{DemoClock, Result, after, operation};

fn main() -> Result<()> {
    offline::run(demonstrate())
}

// RFC 9773 §§4.2–4.3. Preserve the selected renewal time across polling errors.
// Real schedulers keep these facts, order backoff and provider holds in protected storage.
struct Schedule {
    check: SystemTime,
    selected: SystemTime,
    hold_until: SystemTime,
    failures: usize,
}

#[derive(PartialEq, Eq)]
enum Next {
    Check(SystemTime),
    Renew(SystemTime),
    Stop,
}

const LONG_TERM: Duration = Duration::from_hours(6);

impl Schedule {
    // RFC 9773 §4.2. The caller supplies one uniform draw in [0, width) per valid window.
    fn observe(
        &mut self,
        reply: Outcome<RenewalInfo>,
        draw: impl FnOnce(Duration) -> Result<Duration>,
    ) -> Result<()> {
        let result = match reply {
            Ok(observed) => observed,
            Err(failure) => return self.unavailable(failure),
        };
        let width = result.value.end().duration_since(result.value.start())?;
        let offset = draw(width)?;
        if offset >= width {
            return Err("draw outside renewal window".into());
        }
        let selected = after(result.value.start(), offset)?;
        let receipt = result
            .evidence
            .decisive_attempt()
            .and_then(|row| row.metadata.as_ref())
            .ok_or("missing ARI receipt")?;
        // RFC 9773 §§4.3.2–4.3.3. Missing or unusable advice delays the next GET only.
        let delay = receipt.advice().delay().map_or(LONG_TERM, |value| {
            value.clamp(Duration::from_mins(1), Duration::from_hours(24))
        });
        self.check = after(receipt.observed_at(), delay)?;
        self.selected = selected;
        self.failures = 0;
        Ok(())
    }

    // Only this script's settled 503 has a retry policy. Keep every other failure for review.
    fn unavailable(&mut self, failure: Failure) -> Result<()> {
        let Some(row) = failure.evidence.decisive_attempt() else {
            return Err(failure.into());
        };
        if failure.kind != FailureKind::Unavailable
            || row.status != Some(503)
            || !row.headers_recorded
            || !row.settled
            || failure.evidence.cancellation_requested
        {
            return Err(failure.into());
        }
        let receipt = row.metadata.as_ref().ok_or("missing hold receipt")?;
        let hold = receipt
            .advice()
            .earliest()
            .ok_or("unresolved provider hold")?;
        // RFC 9773 §4.3.3. Capped exponential backoff, then the long-term interval.
        let delay = [1, 2, 4]
            .get(self.failures)
            .copied()
            .map_or(LONG_TERM, Duration::from_mins);
        self.check = after(receipt.observed_at(), delay)?;
        self.hold_until = self.hold_until.max(hold);
        self.failures = self.failures.saturating_add(1);
        Ok(())
    }

    fn next(&self, prior: &Predecessor, now: SystemTime, order_backoff: SystemTime) -> Next {
        // RFC 9773 §§4.2–4.3. A hold gates both actions. A successful poll interval
        // does not prevent renewal, and a past draw cannot bypass order backoff.
        let available = now.max(self.hold_until);
        let check = self.check.max(available);
        let renew = self.selected.max(available).max(order_backoff);
        if prior.is_withdrawn() || check.min(renew) >= prior.expires() {
            Next::Stop
        } else if renew <= check {
            Next::Renew(renew)
        } else {
            Next::Check(check)
        }
    }
}

async fn demonstrate() -> Result<()> {
    let limits = Limits::new(Duration::from_secs(1), Duration::from_secs(5))?;
    let routes = offline::routes(&limits)?;
    let clock = DemoClock::new()?;
    let prior = fixture::certificate(&routes, &limits)?;
    let client = Client::new(
        fixture::peer(&routes),
        VolatileObserver::new(JournalId::new([4; 16])?, routes.scope().clone()),
        clock.clone(),
        limits,
        routes,
        TransportIdentity::new(ProductVersion::new("offline/1")?, None),
    );
    let tag = CorrelationToken::new("scheduler-demo")?;
    let op = |id| operation(&client, &tag, id, 1);
    let directory = client
        .directory(&op(1)?, client.scope().directory())
        .await?
        .value;
    let start = clock.utc();
    if directory.data().renewal_info().is_none() || start >= prior.expires() {
        return Err("ARI unavailable, consult local policy".into());
    }
    // The host checked the current inventory for replacement before approving the first GET.
    let approved = prior.approve()?;
    let mut plan = Schedule {
        check: start,
        // A fallback for this fixture until an issuer window is available.
        selected: prior
            .expires()
            .checked_sub(Duration::from_hours(48))
            .ok_or("invalid fallback")?,
        hold_until: start,
        failures: 0,
    };
    // Two prerecorded random offsets make the run reproducible. An application samples
    // against the supplied width and stores its choice with the corresponding window.
    let mut samples = [Duration::from_mins(18), Duration::from_mins(7)].into_iter();
    let mut draw = |_width| samples.next().ok_or_else(|| "unexpected draw".into());
    let first = client.renewal_info(&op(2)?, &directory, &approved).await;
    plan.observe(first, &mut draw)?;

    // This issuer asks for a check before the selected time. The second GET returns 503.
    let Next::Check(at) = plan.next(&prior, clock.utc(), start) else {
        return Err("unexpected first decision".into());
    };
    clock.advance_to(at)?;
    let second = client.renewal_info(&op(3)?, &directory, &approved).await;
    plan.observe(second, &mut draw)?;

    // The two-minute provider hold outlasts the first minute of local backoff.
    let Next::Check(at) = plan.next(&prior, clock.utc(), start) else {
        return Err("no further check permitted".into());
    };
    clock.advance_to(at)?;
    let urgent = client.renewal_info(&op(4)?, &directory, &approved).await;
    plan.observe(urgent, draw)?;
    let now = clock.utc();
    if plan.check != after(now, LONG_TERM)? || plan.next(&prior, now, start) != Next::Renew(now) {
        return Err("urgent renewal lost to missing polling advice".into());
    }

    // Independent order backoff still applies. Prepare an explicit RFC 9773 §5 request
    // only when due. Sending it needs a confirmed account, signer and separate admission.
    let order_backoff = after(now, Duration::from_mins(10))?;
    let Next::Renew(at) = plan.next(&prior, now, order_backoff) else {
        return Err("renewal not scheduled".into());
    };
    if at != order_backoff || plan.next(&prior, prior.expires(), order_backoff) != Next::Stop {
        return Err("order backoff or certificate expiry ignored".into());
    }
    clock.advance_to(at)?;
    let intent = OrderInput::new(prior.names().clone()).replacing(&prior.approve()?);
    let linked = intent.predecessor().ok_or("missing predecessor")?;

    // This separate inventory event models a replacement committed by the host.
    prior.withdraw();
    if plan.next(&prior, clock.utc(), order_backoff) != Next::Stop
        || !linked.certificate().is_withdrawn()
    {
        return Err("replacement did not withdraw all approvals".into());
    }
    Ok(())
}
