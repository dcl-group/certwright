//! RFC 3986 §5.2, RFC 9110 §4.3.1 and design sections 4.2–4.3. Keep the approved
//! directory, serialized request target and comparison origin separate.

use certwright::{DirectoryUrl, ProviderId, Purpose, RoutingPolicy, Scope, Target};

use crate::{limits, measured};

const BASE: &str = "hTTps://Ca.Example:0443/d/e//f?x=%2F&x=%2f";

// For references without dot segments RFC 3986 §5.2 needs no path reduction.
// This deliberately uses no URI parser or client path routines. Keep the base
// scheme spelling for network-path references and distinguish '?' from absence.
fn expected(raw: &str) -> Option<String> {
    let path = raw.split_once('?').map_or(raw, |(p, _)| p);
    if path.split('/').any(|piece| matches!(piece, "." | "..")) {
        return None;
    }
    Some(if path.split('/').next()?.contains(':') {
        raw.to_owned()
    } else if raw.starts_with("//") {
        format!("hTTps:{raw}")
    } else if raw.starts_with('/') {
        format!("hTTps://Ca.Example:0443{raw}")
    } else if raw.is_empty() {
        BASE.to_owned()
    } else if raw.starts_with('?') {
        format!("hTTps://Ca.Example:0443/d/e//f{raw}")
    } else {
        format!("hTTps://Ca.Example:0443/d/e//{raw}")
    })
}

fn check_route(directory: &DirectoryUrl, target: &Target) {
    // All default routes lead to this public DNS name at the effective default port.
    let origin = target.host().eq_ignore_ascii_case("ca.example") && target.port() == 443;
    let policy = RoutingPolicy::new(Scope::new(
        ProviderId::new([1; 16]).unwrap(),
        1,
        directory.clone(),
    ));
    let caps = limits();
    assert_eq!(target.same_origin(directory.target()), origin);
    assert_eq!(
        policy.authorize(Purpose::NewOrder, target, &caps).is_ok(),
        origin
    );
    assert_eq!(
        policy.authorize(Purpose::Directory, target, &caps).is_ok(),
        target.as_str() == BASE
    );
    let extra = policy.with_origin(Purpose::NewOrder, target).unwrap();
    // A grant cannot transfer between purposes. IP and localhost restrictions are independent.
    assert_eq!(
        extra.authorize(Purpose::NewNonce, target, &caps).is_ok(),
        origin
    );
    if target.host().eq_ignore_ascii_case("other.example") {
        assert!(extra.authorize(Purpose::NewOrder, target, &caps).is_ok());
    }
    if matches!(target.host(), "127.0.0.1" | "::1")
        || target.host().eq_ignore_ascii_case("localhost")
    {
        assert!(extra.authorize(Purpose::NewOrder, target, &caps).is_err());
    }
}

fn check_limits(base: &Target, raw: &str, result: &Target) {
    let n = result.as_str().len();
    let boundary = raw.len().max(n);
    let exact = limits().with_url_bytes(boundary).unwrap();
    let short = limits().with_url_bytes(boundary - 1).unwrap();
    assert_eq!(&base.resolve(raw, &exact).unwrap(), result);
    assert!(base.resolve(raw, &short).is_err());
    let short = limits().with_url_bytes(n - 1).unwrap();
    assert!(Target::parse(result.as_str(), &short).is_err());
    let directory = DirectoryUrl::new(BASE, &limits()).unwrap();
    let policy = RoutingPolicy::new(Scope::new(ProviderId::new([1; 16]).unwrap(), 1, directory));
    assert!(policy.authorize(Purpose::NewOrder, result, &short).is_err());
}

/// Check exact URL spellings, lowered bounds, relative resolution and route authorization.
///
/// # Panics
///
/// Reports inconsistent spelling, reference resolution, route approval or byte accounting.
pub fn url(input: &[u8]) {
    let Ok(s) = str::from_utf8(input) else { return };
    let caps = limits();
    let directory = DirectoryUrl::new(BASE, &caps).unwrap();
    let base = directory.target();
    measured(|| {
        let direct = Target::parse(s, &caps);
        let as_directory = DirectoryUrl::new(s, &caps);
        assert_eq!(as_directory.is_ok(), direct.is_ok() && s.len() <= 512);
        if let Ok(value) = as_directory {
            assert_eq!(value.as_str(), s);
            let short = limits().with_directory_url_bytes(s.len() - 1).unwrap();
            assert!(DirectoryUrl::new(s, &short).is_err());
            assert!(Target::parse(s, &short).is_ok());
        }
        let resolved = base.resolve(s, &caps);
        if let Ok(target) = direct {
            assert_eq!(target.as_str(), s);
            assert_eq!(resolved.as_ref().unwrap(), &target);
        }
        let reference = expected(s);
        if let Some(full) = &reference {
            // Require acceptance too on a known-valid subset, including empty references.
            if !s.starts_with("//")
                && s.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"/._-~?=&".contains(&b))
            {
                assert_eq!(resolved.is_ok(), full.len() <= 8192);
            }
        }
        if let Ok(target) = resolved {
            if let Some(full) = reference {
                assert_eq!(target.as_str(), full);
            }
            assert_eq!(Target::parse(target.as_str(), &caps).unwrap(), target);
            assert!(target.as_str().len() <= 8192);
            assert!(target.origin_form().starts_with('/'));
            assert!(target.as_str().is_ascii());
            assert!(!target.as_str().contains(['#', '\\', '\0']));
            assert!(!target.authority().is_empty() && !target.authority().contains('@'));
            assert_ne!(target.port(), 0);
            if let Some((_, query)) = s.split_once('?') {
                assert_eq!(target.origin_form().split_once('?').unwrap().1, query);
            }
            check_route(&directory, &target);
            check_limits(base, s, &target);
        }
    });
}

#[cfg(test)]
mod tests {
    use super::{BASE, expected, url};

    #[test]
    fn exact_merge_controls_include_network_path_and_empty_query() {
        // RFC 3986 sections 5.2.2–5.2.3. Absolute paths do not change the origin.
        for (reference, result) in [
            ("", BASE),
            ("?", "hTTps://Ca.Example:0443/d/e//f?"),
            ("x?y=?z", "hTTps://Ca.Example:0443/d/e//x?y=?z"),
            ("/p//a", "hTTps://Ca.Example:0443/p//a"),
            ("//other.example?q", "hTTps://other.example?q"),
            ("HTTPS://CA.EXAMPLE:443", "HTTPS://CA.EXAMPLE:443"),
        ] {
            assert_eq!(expected(reference).unwrap(), result);
            url(reference.as_bytes());
        }
        assert!(expected("/a/../x").is_none());
    }

    #[test]
    fn narrowed_lengths_and_destination_permissions_are_independent() {
        // Design sections 4.2 and 4.3. Include a reference whose unreduced spelling is longer.
        for reference in [
            BASE,
            "//ca.example:444/a",
            "//other.example/",
            "//localhost/",
            "//[::1]/",
            "https://127.0.0.1/",
            "a/../a/../a/../a/../a/../a/../a/../a/../a/..",
        ] {
            url(reference.as_bytes());
        }
        for n in [511, 512, 513, 8191, 8192, 8193] {
            url(format!("{BASE}{}", "x".repeat(n - BASE.len())).as_bytes());
        }
    }
}
