//! Cumulative input and independent grants, design §§4.3, 4.5 and 15.2.

use std::{
    future::Future,
    pin::pin,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering::Relaxed},
    },
    task::{Context, Poll, Wake, Waker},
};

use tokio::io::{AsyncReadExt as _, repeat};

use crate::AdapterError;

use super::{HEAD, HINT, Input, Peer, limits, run};

#[test]
fn exact_head_gets_priority_over_the_next_read() {
    run(async {
        for cap in [119_usize, 8_192, 65_536] {
            for interim in ["", HINT] {
                for n in [
                    cap.checked_sub(1).unwrap(),
                    cap,
                    cap.checked_add(1).unwrap(),
                ] {
                    let prefix = format!("{interim}HTTP/1.1 200 OK\r\nX-Pad: ");
                    let suffix = "\r\nContent-Length: 2\r\n\r\n";
                    let pad = n
                        .checked_sub(prefix.len())
                        .unwrap()
                        .checked_sub(suffix.len())
                        .unwrap();
                    let peer = Peer::new(format!("{prefix}{}{suffix}ok", "a".repeat(pad)));
                    let trace = peer.trace();
                    let result = peer
                        .read(&limits().with_header_bytes(cap).unwrap(), 2)
                        .await;
                    if n > cap {
                        assert_eq!(result, Err(AdapterError::InvalidResponse));
                        assert_eq!(trace.lock().unwrap().delivered, cap);
                    } else {
                        assert_eq!(result.unwrap(), b"ok");
                        assert_eq!(trace.lock().unwrap().delivered, n.checked_add(2).unwrap());
                    }
                    assert!(trace.lock().unwrap().dropped);
                }
            }
        }
        let peer = Peer::new(format!("{HEAD}ok"));
        assert_eq!(
            peer.read(&limits().with_header_bytes(1).unwrap(), 2).await,
            Err(AdapterError::InvalidResponse)
        );
    });
}

#[test]
fn every_split_around_interim_heads_and_body_start_is_bounded() {
    run(async {
        for count in [3_usize, 4, 5] {
            let prefix = HINT.repeat(count);
            let wire = format!("{prefix}{HEAD}ok");
            for cut in 0..=wire.len() {
                let mut peer = Peer::new(wire.as_bytes());
                peer.split_at = cut;
                let result = peer.read(&limits(), 2).await;
                assert_eq!(result.is_ok(), count <= 4, "count {count}, split {cut}");
            }
            let mut peer = Peer::new(wire);
            peer.step = 1;
            let trace = peer.trace();
            let result = peer.read(&limits(), 2).await;
            assert_eq!(result.is_ok(), count <= 4);
            if count > 4 {
                assert_eq!(trace.lock().unwrap().delivered, prefix.len());
            }
        }
    });
}

#[test]
fn every_exposed_occurrence_counts_across_heads() {
    run(async {
        for total in [255_usize, 256, 257] {
            // One Link on the 103 and one Content-Length on the final head.
            let fields = "X: y\r\n".repeat(total.checked_sub(2).unwrap());
            let wire = format!("{HINT}HTTP/1.1 200 OK\r\n{fields}Content-Length: 2\r\n\r\nok");
            let result = Peer::new(wire).read(&limits(), 2).await;
            assert_eq!(result.is_ok(), total <= 256);
        }
        let lowered = limits().with_header_fields(1).unwrap();
        assert!(
            Peer::new(format!("{HINT}{HEAD}ok"))
                .get(&lowered, 2)
                .await
                .is_err()
        );
        let lowered = limits().with_informational_responses(1).unwrap();
        assert!(
            Peer::new(format!("{HINT}{HINT}{HEAD}ok"))
                .get(&lowered, 2)
                .await
                .is_err()
        );
    });
}

#[test]
fn plaintext_and_ciphertext_preserve_every_byte_when_credit_grows() {
    run(async {
        for (debit, grant, total_plain, total_tls) in [
            (1, 1, 131_073_usize, 524_290_usize),
            (65_536, 16, 131_088, 524_320),
            (65_536, 32_768, 163_840, 589_824),
            (65_536, 65_536, 196_608, 655_360),
            (1_048_576, 1_048_576, 1_179_648, 2_621_440),
        ] {
            let input = Input::new(&limits(), debit).unwrap();
            let mut socket = input.socket(repeat(1));
            let mut plain = input.plaintext(repeat(2));
            let mut byte = [0];
            // Handshake and HTTP use the same raw counter. No read can request the extra byte.
            let mut scratch = vec![0; 393_215];
            socket.read_exact(&mut scratch).await.unwrap();
            input.turn().unwrap();
            assert_eq!(socket.read(&mut byte).await.unwrap(), 1);
            let mut buf = vec![0; 8_193];
            for _ in 0..8 {
                input.turn().unwrap();
                assert_eq!(plain.read(&mut buf).await.unwrap(), 8_192);
            }
            let mut cx = Context::from_waker(Waker::noop());
            assert!(pin!(plain.read(&mut byte)).poll(&mut cx).is_pending());
            assert!(pin!(socket.read(&mut byte)).poll(&mut cx).is_pending());
            assert_eq!(input.turn(), Err(AdapterError::InvalidResponse));
            input.final_head(1).unwrap();
            assert!(input.resume(0).is_err());
            assert!(input.resume(debit + 1).is_err());
            input.resume(grant).unwrap();
            assert!(input.resume(grant).is_err());
            scratch.resize(total_plain.checked_sub(65_536).unwrap(), 0);
            plain.read_exact(&mut scratch).await.unwrap();
            assert!(plain.read(&mut byte).await.is_err());
            scratch.resize(total_tls.checked_sub(393_216).unwrap(), 0);
            socket.read_exact(&mut scratch).await.unwrap();
            assert!(socket.read(&mut byte).await.is_err());
        }
    });
}

#[test]
fn handshake_exhaustion_and_no_body_grant_never_create_eof() {
    run(async {
        let input = Input::new(&limits(), 0).unwrap();
        let mut socket = input.socket(repeat(1));
        assert_eq!(socket.read(&mut vec![0; 393_217]).await.unwrap(), 393_216);
        assert!(socket.read(&mut [0]).await.is_err());
        input.turn().unwrap();
        assert!(input.resume(0).is_err());
        assert!(input.resume(1).is_err());
        assert!(!input.clean_eof().unwrap());
    });
}

#[test]
fn decoded_data_and_serialized_framing_have_independent_limits() {
    run(async {
        for cap in [7_usize, 65_536, 1_048_576] {
            for n in [
                cap.checked_sub(1).unwrap(),
                cap,
                cap.checked_add(1).unwrap(),
            ] {
                let raw = format!(
                    "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n{n:x}\r\n{}\r\n0\r\n\r\n",
                    "a".repeat(n)
                );
                let data = Peer::new(raw).read(&limits(), cap).await;
                if n <= cap {
                    assert_eq!(data.unwrap().len(), n);
                } else {
                    assert_eq!(data, Err(AdapterError::InvalidResponse));
                }
            }
        }
    });
}

// Every input byte is already available in memory. Require an actual wake before each
// repoll and bound the work by wire size, independently of time spent off the CPU.
fn drive_buffered<F: Future>(work: F, credit: usize) -> F::Output {
    struct Notified(AtomicBool);

    impl Wake for Notified {
        fn wake(self: Arc<Self>) {
            self.0.store(true, Relaxed);
        }
    }

    let flag = Arc::new(Notified(AtomicBool::new(false)));
    let waker = Waker::from(Arc::clone(&flag));
    let mut cx = Context::from_waker(&waker);
    let mut work = pin!(work);
    for _ in 0..=credit {
        flag.0.store(false, Relaxed);
        if let Poll::Ready(result) = work.as_mut().poll(&mut cx) {
            return result;
        }
        assert!(
            flag.0.load(Relaxed),
            "buffered driver stalled without a wake"
        );
    }
    panic!("buffered driver exceeded the poll budget");
}

#[test]
fn serialized_body_limit_counts_tiny_chunks_extensions_and_the_last_delimiter() {
    let head = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n";
    let chunk = "1\r\na\r\n";
    let last = "0;pad=";
    let end = "\r\n\r\n";
    let cap = 33_000;
    let credit = limits().plaintext_bytes(Some(cap)).unwrap();
    let count = credit
        .checked_div(chunk.len())
        .unwrap()
        .checked_sub(20)
        .unwrap();
    let prefix = format!("{head}{}{last}", chunk.repeat(count));
    for n in [
        credit.checked_sub(1).unwrap(),
        credit,
        credit.checked_add(1).unwrap(),
    ] {
        let pad = n
            .checked_sub(prefix.len())
            .unwrap()
            .checked_sub(end.len())
            .unwrap();
        let peer = Peer::new(format!("{prefix}{}{end}", "a".repeat(pad)));
        let trace = peer.trace();
        let result = drive_buffered(peer.read(&limits(), cap), credit);
        if n <= credit {
            assert_eq!(result.unwrap().len(), count);
        } else {
            assert_eq!(result, Err(AdapterError::InvalidResponse));
        }
        assert_eq!(trace.lock().unwrap().delivered, n.min(credit));
    }
}
