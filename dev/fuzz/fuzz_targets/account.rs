//! Offline projections for generated contacts and protected account records.
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|input: &[u8]| certwright_fuzz::account(input));
