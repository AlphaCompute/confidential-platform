//! The `alpha` binary's commands as library functions: `main` parses flags, prompts for the
//! passphrase and prints; everything that decides lives here so it can run against an
//! in-process KMS in tests.

#![cfg_attr(
    test,
    allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing,
        clippy::arithmetic_side_effects
    )
)]
pub mod call;
pub mod catalog;
pub mod coco;
pub mod deploy;
mod error;
pub mod instances;
pub mod keyfile;
pub mod node;
pub mod platform;
pub mod request;
pub mod sign;
pub mod verify;

pub use error::Error;

use alpha_client::platform::ReleaseKeys;

pub fn release_keys() -> Result<ReleaseKeys, Error> {
    alpha_channel::platform::release_keys().map_err(Error::from)
}
