//! Thin entrypoint: attest, read the Secrets, migrate the database, then serve `/v1` over TLS on `:8443` until SIGTERM.
//! All logic lives in `run`, which maps every error to a non-zero exit and never panics.

use std::sync::Arc;
use std::time::Duration;

use alpha_client::runtime::{Clients, Instance, RuntimeSocket};
use alpha_inference::{
    AppState, COMPLETION_TIMEOUT, Config, Error, Secrets, Upstream, keys, org_models, own, router,
};
use sqlx::postgres::PgPoolOptions;
use tokio::net::TcpListener;
use zeroize::Zeroizing;

const PORT: u16 = 8443;
/// Past this, a stalled database cannot hold the exit; the rows still unwritten are lost.
const USAGE_DRAIN: Duration = Duration::from_secs(10);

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

async fn read_secrets(runtime: &RuntimeSocket, external: bool) -> Result<Secrets, Error> {
    let provider_key = if external {
        Some(secret_text(runtime, "redpill-api-key").await?)
    } else {
        None
    };
    Ok(Secrets {
        provider_key,
        caller_bearer: secret(runtime, "caller-bearer").await?,
        admin_bearer: secret(runtime, "admin-bearer").await?,
    })
}

async fn secret(runtime: &RuntimeSocket, name: &str) -> Result<Zeroizing<Vec<u8>>, Error> {
    runtime
        .secret(name)
        .await
        .map_err(|e| Error::internal(format!("secret {name}: {e}")))
}

async fn secret_text(runtime: &RuntimeSocket, name: &str) -> Result<Zeroizing<String>, Error> {
    String::from_utf8(secret(runtime, name).await?.to_vec())
        .map(Zeroizing::new)
        .map_err(|_| Error::internal(format!("{name} is not utf8")))
}

async fn run() -> Result<(), Error> {
    let config = Config::from_env()?;
    let instance = Instance::attested(RuntimeSocket::default())
        .await
        .map_err(|e| Error::internal(e.to_string()))?;
    let runtime = instance.socket();
    let database_url = secret_text(runtime, "inference-database-url").await?;
    let pool = PgPoolOptions::new()
        .max_connections(8)
        .connect(&database_url)
        .await
        .map_err(|e| Error::internal(format!("database: {e}")))?;
    keys::migrate(&pool)
        .await
        .map_err(|e| Error::internal(format!("migrate: {e}")))?;
    if std::env::args().nth(1).as_deref() == Some("migrate") {
        return Ok(());
    }
    let keys_key = runtime
        .key(keys::KEY_PURPOSE)
        .await
        .map_err(|e| Error::internal(format!("key {}: {e}", keys::KEY_PURPOSE)))?;

    let secrets = read_secrets(runtime, config.external.is_some()).await?;
    let upstream = Upstream::new(&config)?;
    let cert = Arc::clone(instance.cert());
    let own_cert = Arc::clone(&cert);
    let own = own::servers(&config.own, instance.kms_ca(), own_cert, COMPLETION_TIMEOUT)?;
    let org_clients = org_models::Clients::new(instance.kms_ca().clone(), cert);
    let state = Arc::new(AppState {
        config,
        secrets: parking_lot::RwLock::new(secrets),
        upstream,
        own,
        org_clients,
        pool,
        keys_key,
        usage_tasks: tokio_util::task::TaskTracker::default(),
        app_slots: parking_lot::Mutex::default(),
    });
    let (app, metrics) = alpha_client::metrics::serve(router(Arc::clone(&state)))
        .await
        .map_err(|e| Error::internal(format!("metrics: {e}")))?;

    let listener = TcpListener::bind(("0.0.0.0", PORT))
        .await
        .map_err(|e| Error::internal(format!("bind :{PORT}: {e}")))?;

    let outcome = tokio::select! {
        served = instance.serve(listener, Clients::Kms, app, |_| refresh(runtime, &state)) => {
            served.map_err(|e| Error::internal(e.to_string()))
        }
        stopped = metrics => Err(Error::internal(stopped.to_string())),
    };
    state.usage_tasks.close();
    if tokio::time::timeout(USAGE_DRAIN, state.usage_tasks.wait())
        .await
        .is_err()
    {
        alpha_client::error!("usage_rows_unwritten_at_exit");
    }
    outcome
}

async fn refresh(runtime: &RuntimeSocket, state: &AppState) -> Result<(), Error> {
    *state.secrets.write() = read_secrets(runtime, state.config.external.is_some()).await?;
    Ok(())
}
