#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    alpha_tsm::fuzz::boot_events(data);
});
