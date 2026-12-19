//! Order and authorization representations with local DNS-01 comparisons.
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|input: &[u8]| certwright_fuzz::order(input));
