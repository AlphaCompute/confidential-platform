#![no_main]

use std::sync::OnceLock;
use std::time::{Duration, UNIX_EPOCH};

use alpha_attest::{GpuEvidence, OcspQuery, device_ocsp_queries};
use libfuzzer_sys::fuzz_target;

fn queries() -> &'static [OcspQuery] {
    static QUERIES: OnceLock<Vec<OcspQuery>> = OnceLock::new();
    QUERIES.get_or_init(|| {
        let gpu = GpuEvidence {
            evidence: Vec::new(),
            certificate_chain: include_bytes!(
                "../../testdata/attest/b300-gpu-595.91.07/certchain.pem"
            )
            .to_vec(),
        };
        device_ocsp_queries(&[gpu]).unwrap_or_default()
    })
}

fuzz_target!(|data: &[u8]| {
    let now = UNIX_EPOCH + Duration::from_secs(1_792_411_200);
    for query in queries() {
        let _ = query.check(data, &[0x5a; 32], now);
    }
});
