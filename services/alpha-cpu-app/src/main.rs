//! Thin entrypoint: wait for the runtime to attest, take this Instance's identity, then serve
//! over TLS on `:8443` until SIGTERM, refreshing the leaf every five minutes. A lost identity
//! ends the process: the runtime is gone when the Revision is revoked, and the Endpoint must not
//! go on presenting a leaf it can no longer renew. Every error is a non-zero exit.

use std::error::Error;
use std::sync::Arc;

use alpha_client::runtime::{Clients, Instance, RuntimeIdentity, RuntimeSocket};
use alpha_cpu_app::{AppState, router};
use tokio::net::TcpListener;

const PORT: u16 = 8443;

#[tokio::main]
async fn main() {
    let code = match run().await {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("alpha-cpu-app: {e}");
            1
        }
    };
    std::process::exit(code);
}

/// The leaf is all this App keeps from the runtime.
async fn nothing_else(_: RuntimeIdentity) -> Result<(), alpha_client::Error> {
    Ok(())
}

async fn run() -> Result<(), Box<dyn Error>> {
    let instance = Instance::attested(RuntimeSocket::default()).await?;
    let app = router(Arc::new(AppState::new(
        RuntimeSocket::default(),
        instance.identity(),
    )));

    let listener = TcpListener::bind(("0.0.0.0", PORT)).await?;
    instance
        .serve(listener, Clients::Any, app, nothing_else)
        .await?;
    Ok(())
}
