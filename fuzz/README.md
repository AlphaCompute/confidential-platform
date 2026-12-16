# Fuzz targets

cargo-fuzz targets for parsers of bytes that a host or peer controls. The crate is outside the
workspace, so `cargo test` and `cargo clippy` do not build it. The `cfg(fuzzing)` entry points in
`alpha-attest` and `alpha-tsm` exist only under `cargo fuzz`.

```sh
cargo install cargo-fuzz
cargo +nightly fuzz run <target> <corpus-dir> -- -max_total_time=150
```

| Target          | Parser                                                       | Seeds in `testdata/attest/`        |
| --------------- | ------------------------------------------------------------ | ---------------------------------- |
| `gpu_spdm`      | SPDM GET_MEASUREMENTS response, then its opaque data         | `*/spdm.bin`, `*/*.spdm.bin`       |
| `gpu_opaque`    | GPU opaque TLV fields                                        | opaque tail of an `spdm.bin`       |
| `gpu_tcb_info`  | TcbInfo DER of a device certificate                          | none                               |
| `ocsp_response` | OCSP response DER walkers, `OcspQuery::check`                | none: no captured response         |
| `rim_xml`       | RIM XML, canonical form and base64                           | `*/*.xml`                          |
| `ccel`          | CCEL (TCG2) boot event log                                   | `*/ccel.bin`                       |
| `http_response` | Guest agent HTTP response, chunked or not                    | none                               |
| `event_log`     | dstack event log JSON, replay, runtime event lines           | `*/event_log.json`, `runtime_events.log` |

Copy the seeds into a scratch corpus directory, so the run does not write into `testdata/`.
