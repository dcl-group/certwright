//! Independent DNS-01 propagation checks in the isolated Pebble namespace.
//! RFC 1035 §§3.3.14 and 4.1. The peer serves a small, untruncated synthetic TXT record set.

use std::{
    io::{Cursor, Read},
    net::UdpSocket,
};

use serde_json::{Value, json};

use super::fixture::{HOST, WAIT, manage};

fn take<const N: usize>(data: &mut Cursor<&[u8]>) -> [u8; N] {
    let mut buffer = [0; N];
    data.read_exact(&mut buffer).unwrap();
    buffer
}

fn name(data: &mut Cursor<&[u8]>, owner: &[u8]) {
    // The test peer emits either the question name or a pointer to that question.
    let [first] = take(data);
    if first == 0xc0 {
        assert_eq!(take::<1>(data), [12]);
    } else {
        assert_eq!(first, owner[0]);
        for byte in &owner[1..] {
            assert_eq!(take::<1>(data), [*byte]);
        }
    }
}

pub(super) fn query(owner: &str) -> Vec<String> {
    assert!(owner.starts_with("_acme-challenge.") && owner.ends_with(".example"));
    let socket = UdpSocket::bind((HOST, 0)).unwrap();
    socket.connect((HOST, 8053)).unwrap();
    socket.set_write_timeout(Some(WAIT)).unwrap();
    socket.set_read_timeout(Some(WAIT)).unwrap();
    let mut encoded = Vec::new();
    for label in owner.split('.') {
        assert!((1..=63).contains(&label.len()));
        encoded.push(u8::try_from(label.len()).unwrap());
        encoded.extend_from_slice(label.as_bytes());
    }
    encoded.push(0);
    // ID, RD, one IN TXT question. No EDNS or configured system resolver.
    let mut packet = vec![0x4a, 0x37, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
    packet.extend_from_slice(&encoded);
    packet.extend_from_slice(&[0, 16, 0, 1]);
    assert_eq!(socket.send(&packet).unwrap(), packet.len());
    let mut bytes = [0; 513];
    let len = socket.recv(&mut bytes).unwrap();
    assert!(len <= 512);
    let mut data = Cursor::new(&bytes[..len]);
    assert_eq!(take::<2>(&mut data), [0x4a, 0x37]);
    let [flags, code] = take(&mut data);
    assert_eq!(flags & 0x82, 0x80);
    assert_eq!(code & 15, 0);
    assert_eq!(take::<2>(&mut data), [0, 1]);
    let count = u16::from_be_bytes(take(&mut data));
    assert!(count <= 2);
    let _tail_counts = take::<4>(&mut data);
    name(&mut data, &encoded);
    assert_eq!(take::<4>(&mut data), [0, 16, 0, 1]);
    let mut output = Vec::new();
    for _ in 0..count {
        name(&mut data, &encoded);
        assert_eq!(take::<4>(&mut data), [0, 16, 0, 1]);
        let _ttl = take::<4>(&mut data);
        let size = u16::from_be_bytes(take(&mut data));
        assert_eq!(size, 44);
        assert_eq!(take::<1>(&mut data), [43]);
        output.push(String::from_utf8(take::<43>(&mut data).to_vec()).unwrap());
    }
    output.sort();
    output
}

pub(super) fn publish(owner: &str, values: &[&str]) {
    assert!((1..=2).contains(&values.len()));
    assert_eq!(query(owner).len(), 0);
    let host = format!("{owner}.");
    for value in values {
        assert_eq!(value.len(), 43);
        manage("set-txt", &json!({"host":host,"value":value}));
    }
    let mut expected = values.to_vec();
    expected.sort_unstable();
    expected.dedup();
    assert_eq!(expected.len(), values.len());
    assert!(query(owner).iter().eq(expected.iter()));
}

pub(super) fn clear(owner: &str) {
    // All values here belong to this isolated test, and all siblings have finished.
    manage("clear-txt", &json!({"host":format!("{owner}.")}));
    assert_eq!(query(owner).len(), 0);
}

pub(super) fn count(owner: &str) -> usize {
    let data = manage("dns-request-history", &json!({"host": owner}));
    let entries: Value = serde_json::from_slice(&data).unwrap();
    let fqdn = format!("{owner}.");
    entries
        .as_array()
        .unwrap()
        .iter()
        .filter(|event| {
            let q = &event["Question"];
            q["Qtype"] == 16 && q["Qclass"] == 1 && q["Name"] == fqdn
        })
        .count()
}
