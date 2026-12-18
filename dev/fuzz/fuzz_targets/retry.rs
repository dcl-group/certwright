//! Bounded offline retry cases.
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|input: &[u8]| certwright_fuzz::retry(input));
