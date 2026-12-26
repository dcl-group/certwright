//! HTTP/1.1 wire and framing vectors, RFC 8555 §§6.1–6.2 and RFC 9112 §§2, 3, 6, 7 and 9.

use hyper::header;

use crate::{AdapterError, Method, Target};

use super::{AGENT, End, HEAD, HINT, Peer, driver, limits, run};

#[test]
fn a_tls_probe_is_never_an_http_method() {
    let limits = limits();
    let target = Target::parse(super::TARGET, &limits).unwrap();
    assert_eq!(Method::TlsProbe.as_str(), "TLS probe");
    assert!(matches!(
        driver::request(Method::TlsProbe, &target, AGENT, &[], &limits),
        Err(AdapterError::PolicyDenied)
    ));
}

#[test]
fn exact_origin_form_host_and_post_payload_survive_short_writes() {
    run(async {
        for method in [Method::Get, Method::Head, Method::Post] {
            let payload: &[u8] = if method == Method::Post {
                b"opaque"
            } else {
                &[]
            };
            let mut peer = Peer::new(format!("{HEAD}ok"));
            peer.write_step = 1;
            let trace = peer.trace();
            let response = peer.send(method, payload, &limits(), 2).await.unwrap();
            drop(response);
            let state = trace.lock().unwrap();
            let wire = std::str::from_utf8(&state.request).unwrap();
            let (head, bytes) = wire.split_once("\r\n\r\n").unwrap();
            let mut lines = head.split("\r\n");
            let first = format!("{} /path?x=%2f&x=%2F&y= HTTP/1.1", method.as_str());
            assert_eq!(lines.next(), Some(first.as_str()));
            let fields = lines.collect::<Vec<_>>();
            assert!(fields.contains(&"host: CA.example:00443"));
            assert!(fields.contains(&"connection: close"));
            assert!(fields.contains(&"accept-encoding: identity"));
            assert!(fields.contains(&format!("user-agent: {AGENT}").as_str()));
            if method == Method::Post {
                assert!(fields.contains(&"content-type: application/jose+json"));
                assert!(fields.contains(&"content-length: 6"));
                assert_eq!(fields.len(), 6);
            } else {
                assert_eq!(fields.len(), 4);
            }
            assert_eq!(bytes.as_bytes(), payload);
            assert!(state.dropped);
        }
    });
}

#[test]
fn the_single_request_frame_owns_its_bytes_until_the_last_slice_is_released() {
    use std::{future::poll_fn, pin::Pin};

    use hyper::body::Body;

    run(async {
        let limits = limits();
        let target = Target::parse("https://ca.example/post", &limits).unwrap();
        let mut source = b"one-use".to_vec();
        let request = driver::request(Method::Post, &target, AGENT, &source, &limits).unwrap();
        source.fill(0);
        let mut body = request.into_body();
        let frame = poll_fn(|cx| Pin::new(&mut body).poll_frame(cx))
            .await
            .unwrap()
            .unwrap();
        let bytes = frame.into_data().unwrap();
        assert!(body.is_end_stream());
        let last = bytes.slice(4..);
        drop(bytes);
        drop(body);
        assert_eq!(last.as_ref(), b"use");
    });
}

#[test]
fn empty_query_and_empty_path_survive_serialization_and_payloads_are_bounded() {
    let limits = limits().with_request_body_bytes(1).unwrap();
    let target = Target::parse("https://ca.example?", &limits).unwrap();
    let request = driver::request(Method::Get, &target, AGENT, &[], &limits).unwrap();
    assert_eq!(request.uri().to_string(), "/?");
    assert!(driver::request(Method::Post, &target, AGENT, b"a", &limits).is_ok());
    for (method, bytes) in [
        (Method::Get, "a"),
        (Method::Head, "a"),
        (Method::Post, "ab"),
    ] {
        assert!(driver::request(method, &target, AGENT, bytes.as_bytes(), &limits).is_err());
    }
}

#[test]
fn interim_refusal_is_sticky_even_with_a_coalesced_valid_final_head() {
    run(async {
        for invalid in [
            "HTTP/1.0 100 Continue\r\n\r\n",
            "HTTP/1.1 101 Switching Protocols\r\n\r\n",
            "HTTP/1.1 100 Continue\r\nContent-Length: 0\r\n\r\n",
            "HTTP/1.1 103 Early Hints\r\nTransfer-Encoding: chunked\r\n\r\n",
            "HTTP/1.1 103 Early Hints\r\nTrailer: X\r\n\r\n",
            "HTTP/1.1 103 Early Hints\r\nUpgrade: h2c\r\n\r\n",
            "HTTP/1.1 103 Early Hints\r\nConnection: keep-alive, uPgRaDe\r\n\r\n",
        ] {
            for step in [1, 8_192] {
                let mut peer = Peer::new(format!("{invalid}{HINT}{HEAD}ok"));
                peer.step = step;
                let trace = peer.trace();
                assert_eq!(
                    peer.get(&limits(), 2).await.unwrap_err(),
                    AdapterError::InvalidResponse
                );
                if step == 1 {
                    assert_eq!(trace.lock().unwrap().delivered, invalid.len());
                }
                assert!(trace.lock().unwrap().dropped);
            }
        }
    });
}

#[test]
fn normalized_chunked_exposure_in_both_field_orders() {
    run(async {
        let coding = "Transfer-Encoding: CHuNkED\r\n";
        let length = "Content-Length: 9\r\n";
        for fields in [
            coding.to_owned(),
            format!("{length}{coding}"),
            format!("{coding}{length}"),
        ] {
            let raw = format!("HTTP/1.1 200 OK\r\n{fields}\r\n2\r\nok\r\n0\r\n\r\n");
            let peer = Peer::new(raw);
            let trace = peer.trace();
            let response = peer.send(Method::Get, &[], &limits(), 2).await.unwrap();
            assert!(!response.headers().contains_key(header::CONTENT_LENGTH));
            assert_eq!(response.headers().len(), 1);
            assert_eq!(response.headers()[header::TRANSFER_ENCODING], "CHuNkED");
            trace.lock().unwrap().admitted = true;
            assert_eq!(response.into_body().collect(2, None).await.unwrap(), b"ok");
        }
    });
}

#[test]
fn bodyless_metadata_does_not_read_admit_or_wait_for_socket_close() {
    run(async {
        for (method, status) in [
            (Method::Head, 200),
            (Method::Head, 204),
            (Method::Get, 204),
            (Method::Get, 304),
        ] {
            for field in [
                "",
                "Content-Length: 999999999\r\n",
                "Transfer-Encoding: chunked\r\n",
            ] {
                let wire = format!("HTTP/1.1 {status} Status\r\n{field}\r\n");
                let mut peer = Peer::new(wire.as_bytes());
                peer.end = End::Pending;
                let trace = peer.trace();
                let response = peer.send(method, &[], &limits(), 0).await.unwrap();
                assert_eq!(response.status(), status);
                // Even forbidden 204 fields reach the shared projection for a refusal receipt.
                assert_eq!(response.headers().len(), usize::from(!field.is_empty()));
                {
                    let state = trace.lock().unwrap();
                    assert!(!state.dropped, "{method:?} {status}");
                    assert_eq!(state.shutdown_polls, 0, "{method:?} {status}");
                }
                drop(response);
                let state = trace.lock().unwrap();
                assert_eq!(state.delivered, wire.len());
                assert!(state.dropped && !state.admitted);
            }
        }
    });
}

#[test]
fn decoder_errors_never_invent_a_status() {
    run(async {
        for raw in [
            "raw body only",
            "HTTP/1.1 xyz Bad\r\n\r\n",
            "HTTP/1.1 600 Invalid\r\n\r\n",
            "HTTP/1.1 503 Busy\r\nContent-Length: nope\r\n\r\n",
            "HTTP/1.1 429 Busy\r\nContent-Length: 1\r\nContent-Length: 2\r\n\r\n",
            "HTTP/1.1 200 OK\r\nContent-Length : 1\r\n\r\n",
            "HTTP/1.1 200 OK\r\nX: one\r\n folded\r\n\r\n",
            "HTTP/1.1 200 OK\r\nBad@Name: value\r\n\r\n",
        ] {
            assert!(Peer::new(raw).get(&limits(), 2).await.is_err());
        }
    });
}

#[test]
fn a_complete_prefix_cannot_hide_a_trailer_or_unauthenticated_end() {
    run(async {
        let chunked = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n";
        for suffix in [
            "2\r\nok\r\n0\r\nX: private-marker\r\n\r\n",
            "2\r\nok\r\n",
            "3\r\nok",
            "2\r\nok\r\nZ\r\n",
        ] {
            let peer = Peer::new(format!("{chunked}{suffix}"));
            assert_eq!(
                peer.read(&limits(), 2).await,
                Err(AdapterError::InvalidResponse)
            );
        }
        let close = "HTTP/1.1 200 OK\r\nConnection: close\r\n\r\nok";
        assert_eq!(Peer::new(close).read(&limits(), 2).await.unwrap(), b"ok");
        let mut peer = Peer::new(close);
        peer.end = End::Truncated;
        assert!(peer.read(&limits(), 2).await.is_err());
        assert!(
            Peer::new(format!("{HEAD}o"))
                .read(&limits(), 2)
                .await
                .is_err()
        );
    });
}
