//! Public limits for slots, scripted bytes, and controller inputs.

use std::{error::Error, net::TcpStream, time::Duration};

use certwright_mock::{Barrier, MockError, MockServer, Outcome, Step};

fn step() -> Result<Step, MockError> {
    Step::new("GET", "a", "/", b"head", b"body")
}

#[test]
fn invalid_controls_and_unreachable_cuts_are_refused() -> Result<(), MockError> {
    for point in [
        Barrier::AfterHeadBytes(0),
        Barrier::AfterHeadBytes(4),
        Barrier::AfterBody(0),
        Barrier::AfterBody(5),
        Barrier::AfterBody(usize::MAX),
    ] {
        assert_eq!(step()?.pause_at(point).unwrap_err(), MockError::Invalid);
        assert_eq!(
            step()?.disconnect_at(point).unwrap_err(),
            MockError::Invalid
        );
    }
    let pause = Barrier::AfterHead;
    let cut = Barrier::BeforeEffect;
    assert!(step()?.pause_at(pause)?.pause_at(pause).is_err());
    assert!(step()?.pause_at(pause)?.disconnect_at(cut).is_err());
    assert!(step()?.disconnect_at(cut)?.pause_at(pause).is_err());
    assert!(step()?.disconnect_at(cut)?.disconnect_at(cut).is_err());
    let mut many = Step::new("GET", "a", "/", b"", &[0; 17])?;
    for offset in 1..=16 {
        many = many.pause_at(Barrier::AfterBody(offset))?;
    }
    assert_eq!(
        many.pause_at(Barrier::AfterBody(17)).unwrap_err(),
        MockError::Limit
    );
    assert!(step()?.fragment_size(0).is_err());
    assert!(step()?.fragment_size(usize::MAX).is_err());
    assert!(step()?.status(99).is_err());
    assert!(step()?.status(600).is_err());
    assert!(step()?.expect_header("HOST", b"a").is_err());
    assert!(step()?.expect_no_header("Host").is_err());
    assert!(step()?.expect_no_header("a b").is_err());
    assert!(
        step()?
            .expect_no_header("Y")?
            .expect_header("y", b"")
            .is_err()
    );
    assert!(
        step()?
            .expect_header("X", b"")?
            .expect_no_header("x")
            .is_err()
    );
    let mut fields = step()?.expect_header("expected", b"")?;
    for field in 0..15 {
        fields = fields.expect_no_header(&format!("omit-{field}"))?;
    }
    assert_eq!(
        fields.expect_no_header("more").unwrap_err(),
        MockError::Limit
    );
    assert!(step()?.expect_header("Bad Name", b"a").is_err());
    assert!(
        step()?
            .expect_header("X", b"a")?
            .expect_header("x", b"a")
            .is_err()
    );
    assert!(step()?.expect_sni("").is_err());
    assert!(step()?.expect_body(&vec![0; 1_048_577]).is_err());
    assert!(Step::new("G ET", "a", "/", b"", b"").is_err());
    assert!(Step::new("GET", "a\r\n", "/", b"", b"").is_err());
    assert!(Step::new("GET", "a", &"/".repeat(8193), b"", b"").is_err());
    let peer = MockServer::start()?;
    for wait in [Duration::ZERO, Duration::MAX] {
        assert_eq!(step()?.timeout(wait).unwrap_err(), MockError::Invalid);
        assert_eq!(peer.wait_done(1, wait), Err(MockError::Invalid));
        assert_eq!(peer.wait_request_bytes(1, 1, wait), Err(MockError::Invalid));
    }
    let wait = Duration::from_secs(1);
    assert_eq!(peer.wait_request_bytes(1, 0, wait), Err(MockError::Invalid));
    for id in [0, 129, usize::MAX] {
        assert_eq!(
            peer.wait_request_bytes(id, 1, wait),
            Err(MockError::Invalid)
        );
        assert_eq!(
            peer.wait_done(id, Duration::from_secs(1)),
            Err(MockError::Invalid)
        );
    }
    assert_eq!(peer.shutdown()?.connections, 0);
    Ok(())
}

#[test]
fn individual_and_cumulative_script_limits_are_independent() -> Result<(), MockError> {
    let peer = MockServer::start()?;
    let mut reply = vec![0; 4_194_304];
    assert_eq!(
        Step::new("GET", "a", "/", b"x", &reply).unwrap_err(),
        MockError::Limit
    );
    for id in 1..=3 {
        assert_eq!(peer.enqueue(Step::new("GET", "a", "/", b"", &reply)?)?, id);
    }
    // Three full replies plus one short reply and four 5-byte expectations
    // consume exactly 16 MiB. An unsuccessful insertion must leave credit intact.
    reply.truncate(4_194_285);
    assert_eq!(
        peer.enqueue(Step::new("GET", "a", "/", b"", &reply)?),
        Err(MockError::Limit)
    );
    reply.pop();
    assert_eq!(peer.enqueue(Step::new("GET", "a", "/", b"", &reply)?)?, 4);
    assert_eq!(peer.enqueue(step()?), Err(MockError::Limit));
    assert_eq!(peer.shutdown()?.events.len(), 0);
    Ok(())
}

#[test]
fn connections_and_journal_share_a_finite_lifetime() -> Result<(), Box<dyn Error>> {
    let peer = MockServer::start()?;
    for id in 1..=128 {
        assert_eq!(
            peer.enqueue(step()?.disconnect_at(Barrier::BeforeHandshake)?)?,
            id
        );
    }
    assert_eq!(peer.enqueue(step()?), Err(MockError::Limit));
    let wait = Duration::from_secs(5);
    for id in 1..=128 {
        let socket = TcpStream::connect_timeout(&peer.addr(), wait)?;
        assert_eq!(peer.wait_done(id, wait)?.outcome, Outcome::Abrupt);
        drop(socket);
    }
    assert!(matches!(
        peer.enqueue(step()?),
        Err(MockError::Stopped | MockError::Limit)
    ));
    let journal = peer.shutdown()?;
    assert_eq!((journal.connections, journal.events.len()), (128, 128));
    assert_eq!(
        (journal.requests, journal.effects, journal.response_bytes),
        (0, 0, 0)
    );
    Ok(())
}
