//! Thin entrypoint: attest, read this Instance's identity and its Secret, then serve over TLS on
//! `:8443`, accepting client certificates that chain to the KMS CA, until SIGTERM, refreshing
//! the leaf and the bearer every five minutes. A failed read of the bearer is retried; a lost
//! identity ends the process: the runtime is gone when the Revision is revoked, and the judge
//! must not go on serving with what it read before. Every error is a non-zero exit.

use std::sync::Arc;

use alpha_client::runtime::{Clients, Instance, RuntimeSocket};
use alpha_guard::{AppState, Config, Error, front_client, router};
use tokio::net::TcpListener;
use zeroize::Zeroizing;

const PORT: u16 = 8443;

#[tokio::main]
async fn main() {
    let code = match run().await {
        Ok(()) => 0,
        Err(e) => {
            alpha_client::error!("exit", error = e.code());
            1
        }
    };
    alpha_client::log::flush();
    std::process::exit(code);
}

async fn read_bearer(runtime: &RuntimeSocket) -> Result<Zeroizing<String>, Error> {
    let bearer = runtime
        .secret("inference-bearer")
        .await
        .map_err(|e| Error::internal(format!("secret inference-bearer: {e}")))?;
    String::from_utf8(bearer.to_vec())
        .map(Zeroizing::new)
        .map_err(|_| Error::internal("inference-bearer is not utf8"))
}

async fn run() -> Result<(), Error> {
    let config = Config::from_env()?;
    let instance = Instance::attested(RuntimeSocket::default())
        .await
        .map_err(|e| Error::internal(e.to_string()))?;
    let runtime = instance.socket();
    let front = front_client(
        instance.kms_ca().clone(),
        config.inference_revisions.clone(),
    )?;

    let state = Arc::new(AppState {
        config,
        inference_bearer: parking_lot::RwLock::new(read_bearer(runtime).await?),
        front,
    });
    let (app, metrics) = alpha_client::metrics::serve(router(state.clone()))
        .await
        .map_err(|e| Error::internal(format!("metrics: {e}")))?;

    let listener = TcpListener::bind(("0.0.0.0", PORT))
        .await
        .map_err(|e| Error::internal(format!("bind :{PORT}: {e}")))?;
    tokio::select! {
        served = instance.serve(listener, Clients::Kms, app, |_| refresh(runtime, &state)) => {
            served.map_err(|e| Error::internal(e.to_string()))
        }
        stopped = metrics => Err(Error::internal(format!("metrics: {stopped}"))),
    }
}

async fn refresh(runtime: &RuntimeSocket, state: &AppState) -> Result<(), Error> {
    *state.inference_bearer.write() = read_bearer(runtime).await?;
    Ok(())
}
