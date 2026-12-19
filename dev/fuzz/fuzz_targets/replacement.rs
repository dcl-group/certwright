//! RFC 9773 §5 and design §10.1. Classic order echoes and authenticated v1 projections.
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|input: &[u8]| certwright_fuzz::replacement(input));
