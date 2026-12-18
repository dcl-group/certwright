//! Conservative special-purpose address exclusions from design §4.2.

use std::{collections::BTreeSet, net::IpAddr};

pub(super) fn allowed(ip: IpAddr, pins: Option<&BTreeSet<IpAddr>>) -> bool {
    // RFC 4291 §2.5.5.2. Only the mapped form takes the IPv4 path.
    let ip = ip.to_canonical();
    pins.map_or_else(|| public(ip), |set| set.contains(&ip))
}

pub(super) fn can_pin(ip: IpAddr) -> bool {
    // The only nonpublic exceptions are loopback, RFC 1918 §3 and RFC 4193 §3.1.
    public(ip)
        || ip.is_loopback()
        || match ip {
            IpAddr::V4(v4) => v4.is_private(),
            IpAddr::V6(v6) => v6.is_unique_local(),
        }
}

// Local exclusions cover whole blocks, including globally reachable assignments within them.
// IANA IPv4 and IPv6 Special-Purpose Address Registries (RFC 6890 §2.2), the IPv6 Address
// Space registry (2000::/3) and IPv4 multicast (RFC 1112 §4).
fn public(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => !matches!(
            v4.octets(),
            [0 | 10 | 127 | 224..=255, ..]
                | [100, 64..=127, ..]
                | [169, 254, ..]
                | [172, 16..=31, ..]
                | [192, 168, ..]
                | [192, 0, 0 | 2, _]
                | [192, 31, 196, _]
                | [192, 52, 193, _]
                | [192, 88, 99, _]
                | [192, 175, 48, _]
                | [198, 18 | 19, ..]
                | [198, 51, 100, _]
                | [203, 0, 113, _]
        ),
        IpAddr::V6(v6) => {
            let segments = v6.segments();
            matches!(segments, [0x2000..=0x3fff, ..])
                && !matches!(
                    segments,
                    [0x2001, 0..=0x01ff | 0x0db8, ..]
                        | [0x2002, ..]
                        | [0x2620, 0x004f, 0x8000, ..]
                        | [0x3fff, 0..=0x0fff, ..]
                )
        }
    }
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    use super::{allowed, can_pin};

    fn check_v4(ip: Ipv4Addr, expected: bool) {
        assert_eq!(allowed(IpAddr::V4(ip), None), expected);
        assert_eq!(allowed(IpAddr::V6(ip.to_ipv6_mapped()), None), expected);
    }

    #[test]
    fn ipv4_and_mapped_endpoints_and_public_neighbors() {
        // Independent inclusive endpoints from design §4.2, IANA IPv4 Special-Purpose
        // Address Registry (RFC 6890 §2.2), RFC 1112 §4 and RFC 4291 §2.5.5.2.
        for (lower, upper) in [
            ("0.0.0.0", "0.255.255.255"),
            ("10.0.0.0", "10.255.255.255"),
            ("100.64.0.0", "100.127.255.255"),
            ("127.0.0.0", "127.255.255.255"),
            ("169.254.0.0", "169.254.255.255"),
            ("172.16.0.0", "172.31.255.255"),
            ("192.0.0.0", "192.0.0.255"),
            ("192.0.2.0", "192.0.2.255"),
            ("192.31.196.0", "192.31.196.255"),
            ("192.52.193.0", "192.52.193.255"),
            ("192.88.99.0", "192.88.99.255"),
            ("192.168.0.0", "192.168.255.255"),
            ("192.175.48.0", "192.175.48.255"),
            ("198.18.0.0", "198.19.255.255"),
            ("198.51.100.0", "198.51.100.255"),
            ("203.0.113.0", "203.0.113.255"),
            ("224.0.0.0", "255.255.255.255"),
        ] {
            let first = lower.parse::<Ipv4Addr>().unwrap();
            let last = upper.parse::<Ipv4Addr>().unwrap();
            check_v4(first, false);
            check_v4(last, false);
            if let Some(before) = u32::from(first).checked_sub(1) {
                check_v4(before.into(), true);
            }
            if let Some(after) = u32::from(last).checked_add(1) {
                check_v4(after.into(), true);
            }
        }
        for interior in ["192.0.0.9", "192.0.0.10", "239.255.255.255", "240.0.0.0"] {
            check_v4(interior.parse().unwrap(), false);
        }
    }

    #[test]
    fn ipv6_global_unicast_and_nested_special_ranges() {
        // Independent bounds from design §4.2 and the IANA IPv6 Address Space and IPv6
        // Special-Purpose Address registries (RFC 6890 §2.2).
        for (lower, upper, ordinary) in [
            ("2000::", "3fff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", true),
            ("2001::", "2001:1ff:ffff:ffff:ffff:ffff:ffff:ffff", false),
            (
                "2001:db8::",
                "2001:db8:ffff:ffff:ffff:ffff:ffff:ffff",
                false,
            ),
            ("2002::", "2002:ffff:ffff:ffff:ffff:ffff:ffff:ffff", false),
            (
                "2620:4f:8000::",
                "2620:4f:8000:ffff:ffff:ffff:ffff:ffff",
                false,
            ),
            ("3fff::", "3fff:fff:ffff:ffff:ffff:ffff:ffff:ffff", false),
        ] {
            let first = lower.parse::<Ipv6Addr>().unwrap();
            let last = upper.parse::<Ipv6Addr>().unwrap();
            let before = Ipv6Addr::from(u128::from(first).checked_sub(1).unwrap());
            let after = Ipv6Addr::from(u128::from(last).checked_add(1).unwrap());
            assert_eq!(allowed(first.into(), None), ordinary);
            assert_eq!(allowed(last.into(), None), ordinary);
            assert_eq!(allowed(before.into(), None), !ordinary);
            assert_eq!(allowed(after.into(), None), !ordinary);
        }
    }

    #[test]
    fn direct_pins_cannot_open_reserved_or_translation_paths() {
        // Design §4.2, RFC 6052 §2.1, RFC 8215 §3, RFC 4291 §2.5.5 and RFC 4193 §3.1.
        for raw in [
            "0.0.0.0",
            "100.64.0.1",
            "169.254.169.254",
            "192.0.2.1",
            "224.0.0.1",
            "255.255.255.255",
            "::",
            "::7f00:1",
            "::ffff:0:7f00:1",
            "64:ff9b::7f00:1",
            "64:ff9b:1::1",
            "2001:1::1",
            "2001:db8::1",
            "2002:7f00:1::1",
            "3fff:f::1",
            "5f00::1",
            "fe80::1",
            "ff02::1",
        ] {
            let ip = raw.parse::<IpAddr>().unwrap();
            assert!(!allowed(ip, None));
            assert!(!can_pin(ip));
        }
        for raw in [
            "127.0.0.1",
            "::1",
            "10.2.3.4",
            "172.18.1.1",
            "192.168.0.5",
            "fc00::1",
            "fdff::2",
        ] {
            let ip = raw.parse::<IpAddr>().unwrap();
            assert!(!allowed(ip, None));
            assert!(can_pin(ip));
        }
    }
}
