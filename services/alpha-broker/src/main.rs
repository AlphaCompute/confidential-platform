//! A lost identity ends the process: the runtime is gone when the Revision is revoked, and the
//! broker must not go on serving with what it read before.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use alpha_broker::{AppState, Config, Error, Secrets, channel, oauth, router, store};
use alpha_client::runtime::{Clients, Instance, RuntimeIdentity, RuntimeSocket};
use sqlx::postgres::PgPoolOptions;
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

async fn secret(runtime: &RuntimeSocket, name: &str) -> Result<Zeroizing<Vec<u8>>, Error> {
    runtime
        .secret(name)
        .await
        .map_err(|e| Error::internal(format!("secret {name}: {e}")))
}

fn utf8(name: &str, bytes: &[u8]) -> Result<Zeroizing<String>, Error> {
    String::from_utf8(bytes.to_vec())
        .map(Zeroizing::new)
        .map_err(|_| Error::internal(format!("secret {name} is not utf8")))
}

async fn read_secrets(runtime: &RuntimeSocket) -> Result<Secrets, Error> {
    let mut client_secrets = HashMap::new();
    for provider in oauth::PROVIDERS {
        if let oauth::ClientAuth::Public = provider.client_auth {
            continue;
        }
        let name = format!("{}-client-secret", provider.name);
        let value = utf8(&name, &secret(runtime, &name).await?)?;
        client_secrets.insert(provider.name, value);
    }
    let connect_bearer = secret(runtime, "connect-bearer").await?;
    let connectors_key = runtime
        .key("connectors")
        .await
        .map_err(|e| Error::internal(format!("key connectors: {e}")))?;
    Ok(Secrets {
        client_secrets,
        connect_bearer,
        connectors_key,
    })
}

async fn run() -> Result<(), Error> {
    let config = Config::from_env()?;
    let instance = Instance::attested(RuntimeSocket::default())
        .await
        .map_err(|e| Error::internal(e.to_string()))?;
    let runtime = instance.socket();
    let identity = instance.identity();

    let database_url = utf8("database-url", &secret(runtime, "database-url").await?)?;
    let pool = PgPoolOptions::new()
        .max_connections(8)
        .connect(&database_url)
        .await
        .map_err(|e| Error::internal(format!("database: {e}")))?;
    store::migrate(&pool)
        .await
        .map_err(|e| Error::internal(format!("migrate: {e}")))?;
    if std::env::args().nth(1).as_deref() == Some("migrate") {
        return Ok(());
    }

    let http = reqwest::Client::builder()
        .timeout(Duration::from_secs(30))
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|e| Error::internal(format!("http client: {e}")))?;
    let state = Arc::new(AppState {
        config,
        secrets: parking_lot::RwLock::new(read_secrets(runtime).await?),
        pool,
        http,
        tokens: alpha_broker::proxy::TokenCache::default(),
        responder: parking_lot::RwLock::new(channel::responder(identity)?),
        channels: channel::Channels::default(),
    });
    let (app, metrics) = alpha_client::metrics::serve(router(Arc::clone(&state)))
        .await
        .map_err(|e| Error::internal(format!("metrics: {e}")))?;

    let listener = TcpListener::bind(("0.0.0.0", PORT))
        .await
        .map_err(|e| Error::internal(format!("bind :{PORT}: {e}")))?;
    tokio::select! {
        served = instance.serve(listener, Clients::Kms, app, |identity| {
            refresh(runtime, &state, identity)
        }) => served.map_err(|e| Error::internal(e.to_string())),
        stopped = metrics => Err(Error::internal(stopped.to_string())),
    }
}

async fn refresh(
    runtime: &RuntimeSocket,
    state: &AppState,
    identity: RuntimeIdentity,
) -> Result<(), Error> {
    *state.responder.write() = channel::responder(&identity)?;
    *state.secrets.write() = read_secrets(runtime).await?;
    Ok(())
}
