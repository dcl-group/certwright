//! RFC 8288 §§3.2–3.3, RFC 8555 §7.4.2 and MTC draft 09 §9.1.

use certwright::{Formats, IndexStatus, LinkStatus};

use crate::mtc::{FLEXIBLE, LATER, OPTIONAL, Reply, body, grant, mtc, pending, primary, queue};

#[test]
fn a_mixed_index_cannot_leave_an_optional_visit_for_a_202_or_a_different_leaf() {
    // Both spellings resolve to the same target. The exact anchor applies to the primary.
    let mixed = r#"<../later?q=%2f>; rel="INDEX AlTeRnAtE"; anchor="?leaf=%2F""#;
    for (first, last) in [(mixed, OPTIONAL), (OPTIONAL, mixed)] {
        // The script ends at the primary. There is credit for another request but no
        // PathRef with which to admit a pending response or a different leaf.
        mtc(Formats::MtcFlexible, 7, |p, account, capability| {
            let original = body();
            let budget = grant(p, 3, 8192, 3);
            let links = format!("{first}, </side>; rel=alternate, {last}, </docs>; rel=help");
            let main = primary(p, account, &capability, &budget, &original, &links);
            let info = main.metadata().info();
            assert_eq!(info.index(), IndexStatus::Ambiguous);
            assert_eq!(info.link_status(), LinkStatus::Invalid);
            assert!(info.links().is_empty() && main.paths().is_empty());
            assert!(info.help()[0].as_str().eq(&p.url("/docs")));
            assert!(main.pem() == original.as_bytes());
        });
    }
}

#[test]
fn an_index_for_a_different_anchor_cannot_constrain_the_actual_optional_path() {
    // The escape case differs from the primary's exact query. Ignore the entire link.
    mtc(Formats::MtcFlexible, 8, |p, account, capability| {
        let original = body();
        let budget = grant(p, 2, 8192, 2);
        let links = format!(r#"<{LATER}>; rel="index alternate"; anchor="?leaf=%2f", {OPTIONAL}"#);
        let main = primary(p, account, &capability, &budget, &original, &links);
        let info = main.metadata().info();
        assert_eq!(info.index(), IndexStatus::Missing);
        assert_eq!(info.link_status(), LinkStatus::Valid);
        let [path] = main.paths() else {
            panic!("expected the independent optional edge")
        };
        assert!(path.optional_only().unwrap());
        queue(
            p,
            LATER,
            "BQ",
            FLEXIBLE,
            &Reply::json(202, "").field("Retry-After", "5"),
        );
        let timer = pending(p, account, path, None);
        assert_eq!(timer.body_bytes(), 0);
    });
}
