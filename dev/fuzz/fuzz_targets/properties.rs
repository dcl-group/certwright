//! Trust Anchor IDs draft 08 binary property lists.
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|input: &[u8]| certwright_fuzz::properties(input));
