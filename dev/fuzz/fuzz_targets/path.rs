//! Ordinary v1 path and collection records with independent caller history.
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|input: &[u8]| certwright_fuzz::path(input));
