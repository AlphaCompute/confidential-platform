#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    alpha_attest::fuzz::tcb_info(data);
});
