//! Hard drop, request writes and suspended responses, design §§4.1, 4.5 and 15.2.

use std::{
    future::Future,
    task::{Context, Waker},
};

use crate::{AdapterError, Method};

use super::{End, HEAD, Peer, limits, run};

#[test]
fn cancellation_before_a_possible_write_and_after_partial_progress() {
    run(async {
        let config = limits();
        let mut cx = Context::from_waker(Waker::noop());
        for after in [0_usize, 1, 13, 128] {
            let mut peer = Peer::new(format!("{HEAD}ok"));
            let trace = peer.trace();
            peer.write_step = 3;
            peer.block_after = after;
            let mut start = Box::pin(peer.send(Method::Post, b"opaque", &config, 2));
            assert!(start.as_mut().poll(&mut cx).is_pending());
            assert_eq!(trace.lock().unwrap().request.len(), after);
            let polls = trace.lock().unwrap().write_polls;
            assert_ne!(polls, 0);
            trace.lock().unwrap().stop = Some(AdapterError::Cancelled);
            assert_eq!(start.await.unwrap_err(), AdapterError::Cancelled);
            let state = trace.lock().unwrap();
            assert_eq!(state.request.len(), after);
            assert_eq!(state.write_polls, polls);
            assert!(state.dropped);
        }
        let peer = Peer::new(format!("{HEAD}ok"));
        let trace = peer.trace();
        trace.lock().unwrap().stop = Some(AdapterError::Deadline);
        assert_eq!(
            peer.get(&config, 2).await.unwrap_err(),
            AdapterError::Deadline
        );
        assert_eq!(trace.lock().unwrap().write_polls, 0);
    });
}

#[test]
fn one_failed_write_or_hard_drop_has_no_second_send() {
    run(async {
        let config = limits();
        let mut cx = Context::from_waker(Waker::noop());
        for after in [0_usize, 17, 93] {
            let mut peer = Peer::new(format!("{HEAD}ok"));
            peer.fail_after = after;
            let trace = peer.trace();
            assert_eq!(
                peer.send(Method::Post, b"opaque", &config, 2)
                    .await
                    .unwrap_err(),
                AdapterError::Failed
            );
            assert_eq!(trace.lock().unwrap().request.len(), after);
            assert!(trace.lock().unwrap().dropped);

            let mut peer = Peer::new(format!("{HEAD}ok"));
            peer.block_after = after;
            let trace = peer.trace();
            let mut start = Box::pin(peer.send(Method::Post, b"opaque", &config, 2));
            assert!(start.as_mut().poll(&mut cx).is_pending());
            drop(start);
            tokio::task::yield_now().await;
            let state = trace.lock().unwrap();
            assert_eq!(state.request.len(), after);
            assert!(state.dropped);
        }
    });
}

#[test]
fn acknowledgment_wait_leaves_driver_and_coalesced_bytes_untouched() {
    run(async {
        for per_read in [1_usize, 11, 8_192] {
            let config = limits().with_pre_ack_read_bytes(per_read).unwrap();
            let head = "HTTP/1.1 200 OK\r\nContent-Length: 9000\r\n\r\n";
            let peer = Peer::new(format!("{head}{}", "x".repeat(9_000)));
            let trace = peer.trace();
            let body = peer.get(&config, 9_000).await.unwrap();
            let snapshot = || {
                let state = trace.lock().unwrap();
                (
                    state.reads,
                    state.delivered,
                    state.checks,
                    state.write_polls,
                )
            };
            let at_head = snapshot();
            assert!(at_head.1 >= head.len());
            assert!(trace.lock().unwrap().largest_read <= per_read);
            if per_read == 8_192 {
                assert_eq!(at_head.1, 8_192);
            }
            for _ in 0..4 {
                tokio::task::yield_now().await;
                assert_eq!(snapshot(), at_head);
            }
            drop(body);
            assert_eq!(snapshot(), at_head);
            assert!(trace.lock().unwrap().dropped);
        }
    });
}

#[test]
fn hard_drop_during_a_partial_head_or_body_releases_the_io() {
    run(async {
        let config = limits();
        let mut cx = Context::from_waker(Waker::noop());
        let mut peer = Peer::new("HTTP/1.1 200 OK\r\nX:");
        peer.end = End::Pending;
        let trace = peer.trace();
        let mut start = Box::pin(peer.get(&config, 2));
        for _ in 0..3 {
            assert!(start.as_mut().poll(&mut cx).is_pending());
        }
        assert!(trace.lock().unwrap().delivered > 0);
        drop(start);
        assert!(trace.lock().unwrap().dropped);

        let mut peer = Peer::new(format!("{HEAD}a"));
        peer.end = End::Pending;
        let trace = peer.trace();
        let body = peer.get(&config, 2).await.unwrap();
        trace.lock().unwrap().admitted = true;
        let mut read = Box::pin(body.collect(2, Some(2)));
        for _ in 0..3 {
            assert!(read.as_mut().poll(&mut cx).is_pending());
        }
        drop(read);
        assert!(trace.lock().unwrap().dropped);
    });
}

#[test]
fn a_due_connect_timer_wins_before_the_next_resolver_or_socket_poll() {
    use std::{cell::Cell, future::poll_fn, task::Poll};
    use tokio::time::Instant;

    run(async {
        let polls = Cell::new(0_usize);
        let work = poll_fn(|_| {
            polls.set(polls.get().checked_add(1).unwrap());
            Poll::Ready(Ok(()))
        });
        let result = crate::https::connect_before(Instant::now(), work).await;
        assert_eq!(result, Err(AdapterError::Deadline));
        assert_eq!(polls.get(), 0);

        let deadline = Instant::now()
            .checked_add(std::time::Duration::from_millis(5))
            .unwrap();
        let work = poll_fn(|_| {
            polls.set(polls.get().checked_add(1).unwrap());
            Poll::<crate::AdapterResult<()>>::Pending
        });
        let result = crate::https::connect_before(deadline, work).await;
        assert_eq!(result, Err(AdapterError::Deadline));
        assert!(Instant::now() >= deadline);

        // Keep the same absolute cap through a ready result and a late
        // handoff. The operation's clock is independent of this timer.
        let cap = Instant::now()
            .checked_add(std::time::Duration::from_secs(1))
            .unwrap();
        let connected = crate::https::connect_before(cap, std::future::ready(Ok(()))).await;
        assert_eq!(connected, Ok(()));
        assert_eq!(crate::https::check_connection(cap, connected), Ok(()));
        assert_eq!(
            crate::https::check_connection(cap, Err(AdapterError::Cancelled)),
            Err(AdapterError::Cancelled)
        );
        tokio::time::sleep_until(cap).await;
        assert_eq!(
            crate::https::check_connection(cap, connected),
            Err(AdapterError::Deadline)
        );
    });
}

#[test]
fn ready_frames_cannot_start_a_second_body_turn_in_one_guarded_poll() {
    use crate::{CancelSignal, FailureKind, TokioClock, clock::Time};
    use std::{
        sync::atomic::{AtomicBool, Ordering::SeqCst},
        task::Poll,
        time::Duration,
    };

    struct Stop(AtomicBool);
    impl CancelSignal for Stop {
        fn is_cancelled(&self) -> bool {
            self.0.load(SeqCst)
        }
        fn poll_cancelled(&self, _: &mut Context<'_>) -> Poll<()> {
            if self.is_cancelled() {
                Poll::Ready(())
            } else {
                Poll::Pending
            }
        }
    }

    run(async {
        let config = limits();
        let head = "HTTP/1.1 200 OK\r\nContent-Length: 256\r\n\r\n";
        let mut peer = Peer::new(format!("{head}{}", "x".repeat(256)));
        peer.step = 1;
        let trace = peer.trace();
        let body = peer.get(&config, 256).await.unwrap();
        trace.lock().unwrap().admitted = true;
        let time = Time::new(TokioClock::new());
        let end = time.deadline_after(Duration::from_secs(2)).unwrap();
        let stop = Stop(AtomicBool::new(false));
        let mut read = Box::pin(time.wait(&end, &stop, body.collect(256, Some(256))));
        let mut cx = Context::from_waker(Waker::noop());
        assert!(read.as_mut().poll(&mut cx).is_pending());
        let delivered = trace.lock().unwrap().delivered;
        assert_eq!(delivered, head.len() + 1);
        stop.0.store(true, SeqCst);
        assert_eq!(
            read.as_mut().poll(&mut cx),
            Poll::Ready(Err(FailureKind::Cancelled))
        );
        drop(read);
        let state = trace.lock().unwrap();
        assert_eq!(state.delivered, delivered);
        assert!(state.dropped);
    });
}
