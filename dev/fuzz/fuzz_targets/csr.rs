//! Offline checks of PKCS #10 syntax, exact DER and DNS membership.
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|input: &[u8]| certwright_fuzz::csr(input));
