#![no_main]
//! Fuzz target: TokenRecord::decode must never panic on arbitrary input and must
//! round-trip any record it accepts (REQ-TST fuzz depth, REQ-TOK-V2-002).

use libfuzzer_sys::fuzz_target;
use token::TokenRecord;

fuzz_target!(|data: &[u8]| {
    if let Ok(rec) = TokenRecord::decode(data) {
        // anything decoded must re-encode to the same bytes it decoded from.
        assert_eq!(rec.encode(), data);
    }
});
