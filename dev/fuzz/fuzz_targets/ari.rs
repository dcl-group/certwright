//! RFC 9773 §§4.1–4.2. Pure certificate and renewal information parsing.
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|input: &[u8]| certwright_fuzz::ari(input));
