//! Independent, reproducible path comparison for RFC 3986 §§5.2.2–5.2.4.
//!
//! Build this file directly to stream the corpus for a checksum. The integration test
//! uses the same inputs and compares the public resolver with a segment stack.

const BASES: [&str; 6] = [
    "",
    "/",
    "/x//y/item",
    "/segment/item/",
    "/a/b/c/d/e/f/g/h/i/j/k/l/m/item",
    "//a///b",
];
const CASES: usize = 382_338;
const ORIGIN: &str = "HTTPS://Ca.example:443";
const QUERY: &str = "?x=%2f";

fn references() -> impl Iterator<Item = String> {
    // Reset this xorshift sequence for each base. Advance it even through the
    // systematic six-segment prefix to preserve the original comparison corpus.
    let mut state = 0x1234_5678_90AB_CDEF_u64;
    (0..65_536_u64).filter_map(move |index| {
        let systematic = index < 32_768;
        let length = if systematic {
            6
        } else {
            (index % 60).saturating_add(1)
        };
        let mut digits = index;
        let mut path = String::new();
        for place in 0..length {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            let digit = if systematic { digits % 6 } else { state % 6 };
            digits /= 6;
            if place != 0 {
                path.push('/');
            }
            path.push_str(match digit {
                0 => "",
                1 => "a",
                2 => ".",
                3 => "..",
                4 => "p%2eq",
                _ => "%7E",
            });
        }
        // Network-path references have their own authority and separate tests.
        (!path.starts_with("//")).then_some(path)
    })
}

fn expected(base: &str, reference: &str) -> String {
    if reference.is_empty() {
        return format!("{ORIGIN}{base}{QUERY}");
    }
    let merged = if reference.starts_with('/') {
        reference.to_owned()
    } else {
        let directory = base.rsplit_once('/').map_or("", |(dir, _)| dir);
        format!("{directory}/{reference}")
    };
    let mut stack = Vec::new();
    for piece in merged.split('/').skip(1) {
        match piece {
            "." => {}
            ".." => {
                stack.pop();
            }
            ordinary => stack.push(ordinary),
        }
    }
    if merged.ends_with("/.") || merged.ends_with("/..") {
        stack.push("");
    }
    format!("{ORIGIN}/{}", stack.join("/"))
}

#[test]
fn reference_resolution_matches_the_generated_path_corpus() {
    let limits = super::limits();
    let mut count = 0_usize;
    for base in BASES {
        let target = super::target(&format!("{ORIGIN}{base}{QUERY}"));
        for reference in references() {
            count = count.checked_add(1).unwrap();
            let value = target.resolve(&reference, &limits).unwrap();
            assert_eq!(value.as_str(), expected(base, &reference), "case {count}");
        }
    }
    assert_eq!(count, CASES);
}

// The verifier compiles this entry point without the client or any registry packages.
// The alphabet contains neither tabs nor newlines, so empty fields are unambiguous.
#[cfg(not(test))]
fn main() -> std::io::Result<()> {
    use std::io::{BufWriter, Write, stdout};

    let mut sink = BufWriter::new(stdout().lock());
    let mut count = 0_usize;
    for base in BASES {
        for reference in references() {
            let output = expected(base, &reference);
            writeln!(sink, "{ORIGIN}{base}{QUERY}\t{reference}\t{output}")?;
            count = count
                .checked_add(1)
                .ok_or_else(|| std::io::Error::other("too many cases"))?;
        }
    }
    assert_eq!(count, CASES);
    sink.flush()
}
