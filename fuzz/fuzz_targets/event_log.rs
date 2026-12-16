#![no_main]

use alpha_attest::EventLogEntry;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(log) = serde_json::from_slice::<Vec<EventLogEntry>>(data) {
        alpha_attest::fuzz::event_log(&log);
    }
    if let Ok(text) = std::str::from_utf8(data) {
        alpha_tsm::fuzz::runtime_events(text);
    }
});
