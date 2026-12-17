//! Client for the four routes `alpha-runtime` serves on `/run/alpha/runtime.sock`: the
//! Instance's identity, a named Secret's bytes, the App's derived key for a purpose, and a
//! liveness probe. No route needs a header — access is the right to open the socket, over plain
//! HTTP/1.1.

use std::fmt::Display;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use alpha_attest::AttestationResult;
use alpha_core::{AppId, ComposeHash, OrgId};
use axum::Router;
use http_body_util::{BodyExt, Empty};
use hyper::body::Bytes;
use hyper::{Method, Request, StatusCode};
use hyper_util::rt::TokioIo;
use rustls::pki_types::CertificateDer;
use serde::Deserialize;
use tokio::net::{TcpListener, UnixStream};
use tokio::time::{Instant, timeout};
use zeroize::Zeroizing;

pub use crate::tls::RuntimeIdentity;
use crate::tls::{self, InstanceCert};
use crate::{Error, decode};

pub const SOCKET_PATH: &str = "/run/alpha/runtime.sock";

/// Where `alpha-runtime` terminates TLS for a wrapped compose; the wrap publishes it as the
/// CVM's 443.
pub const TLS_PORT: u16 = 8443;

/// Plain HTTP for the host: `GET /leaf` and `GET /ready` for a kubelet probe. A Kata agent policy
/// refuses exec, and the host cannot present an Instance leaf to a caller-pinned Endpoint.
pub const PROBE_PORT: u16 = 8444;

/// A secret name as it becomes a path segment: no separator, no traversal.
fn valid_secret_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// A client for one `alpha-runtime` unix socket, usually `/run/alpha/runtime.sock`.
#[derive(Debug)]
pub struct RuntimeSocket {
    path: PathBuf,
}

impl RuntimeSocket {
    pub fn at(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }

    async fn get(&self, route: &str) -> Result<(StatusCode, Bytes), Error> {
        let connect = |e: std::io::Error| Error::Connect(format!("{}: {e}", self.path.display()));
        let stream = UnixStream::connect(&self.path).await.map_err(connect)?;
        let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
            .await
            .map_err(|e| Error::Connect(format!("{}: {e}", self.path.display())))?;
        let request = Request::builder()
            .method(Method::GET)
            .uri(route)
            .header(hyper::header::HOST, "runtime")
            .body(Empty::<Bytes>::new())
            .map_err(|e| Error::Invalid(format!("request: {e}")))?;
        let exchange = async move {
            let response = sender
                .send_request(request)
                .await
                .map_err(|e| Error::Connect(format!("{}: {e}", self.path.display())))?;
            let status = response.status();
            let body = response
                .into_body()
                .collect()
                .await
                .map_err(|e| Error::Invalid(format!("body: {e}")))?
                .to_bytes();
            Ok((status, body))
        };
        let (reply, _) = tokio::join!(exchange, conn);
        reply
    }

    /// The Instance's identity and its current TLS key and chain.
    pub async fn identity(&self) -> Result<RuntimeIdentity, Error> {
        #[derive(Deserialize)]
        struct Wire {
            app_id: AppId,
            org_id: OrgId,
            compose_hash: ComposeHash,
            certificate_chain: Vec<String>,
            tls_private_key: String,
            attestation_result: AttestationResult,
            app_compose: Option<String>,
            init_data: Option<String>,
        }

        let (status, body) = self.get("/v1/identity").await?;
        if !status.is_success() {
            return Err(crate::api_error("runtime", status, &body));
        }
        let wire: Wire =
            serde_json::from_slice(&body).map_err(|e| Error::Invalid(format!("identity: {e}")))?;
        Ok(RuntimeIdentity {
            app_id: wire.app_id,
            org_id: wire.org_id,
            compose_hash: wire.compose_hash,
            certificate_chain: wire.certificate_chain.join("\n"),
            tls_private_key: Zeroizing::new(decode("tls_private_key", &wire.tls_private_key)?),
            attestation_result: wire.attestation_result,
            app_compose: wire.app_compose,
            init_data: wire.init_data,
        })
    }

    /// A named Secret's bytes. `name` becomes a path segment, so it is checked before any
    /// request is made.
    pub async fn secret(&self, name: &str) -> Result<Zeroizing<Vec<u8>>, Error> {
        if !valid_secret_name(name) {
            return Err(Error::Invalid(format!("secret name {name:?} is invalid")));
        }
        let (status, body) = self.get(&format!("/v1/secrets/{name}")).await?;
        if !status.is_success() {
            return Err(crate::api_error("runtime", status, &body));
        }
        let secret: crate::Secret =
            serde_json::from_slice(&body).map_err(|e| Error::Invalid(format!("secret: {e}")))?;
        decode("value", &secret.value).map(Zeroizing::new)
    }

    /// The App's 32-byte key for `purpose`, the same for every Revision of the App. `purpose`
    /// becomes a path segment, so it is checked before any request is made.
    pub async fn key(&self, purpose: &str) -> Result<Zeroizing<[u8; 32]>, Error> {
        if !alpha_core::is_key_purpose(purpose) {
            return Err(Error::Invalid(format!(
                "key purpose {purpose:?} is invalid"
            )));
        }
        let (status, body) = self.get(&format!("/v1/keys/{purpose}")).await?;
        if !status.is_success() {
            return Err(crate::api_error("runtime", status, &body));
        }
        let key: crate::DerivedKey =
            serde_json::from_slice(&body).map_err(|e| Error::Invalid(format!("key: {e}")))?;
        key.bytes()?
            .as_slice()
            .try_into()
            .map(Zeroizing::new)
            .map_err(|_| Error::Invalid("key is not 32 bytes".into()))
    }

    /// Polls `/healthz` every two seconds until the runtime reports this Instance attested.
    pub(crate) async fn wait_attested(&self) {
        loop {
            if matches!(self.healthz().await, Ok(health) if health.attested) {
                return;
            }
            tokio::time::sleep(std::time::Duration::from_secs(2)).await;
        }
    }

    pub async fn healthz(&self) -> Result<RuntimeHealth, Error> {
        let (status, body) = self.get("/healthz").await?;
        if !status.is_success() {
            return Err(crate::api_error("runtime", status, &body));
        }
        serde_json::from_slice(&body).map_err(|e| Error::Invalid(format!("healthz: {e}")))
    }
}

impl Default for RuntimeSocket {
    fn default() -> Self {
        Self::at(SOCKET_PATH)
    }
}

const REFRESH_INTERVAL: Duration = Duration::from_secs(300);
const RETRY_AFTER: Duration = Duration::from_secs(30);
/// A call to the runtime, and through it to the KMS, that has not answered by now never will.
const ATTEMPT_TIMEOUT: Duration = Duration::from_secs(30);
/// How long a service goes on with Secrets it could not re-read: a rotated or withdrawn one
/// takes effect, or ends the service, by then.
const GIVE_UP_AFTER: Duration = Duration::from_secs(600);

/// Keeps what a service holds current: every five minutes it takes the identity from the
/// runtime, serves the renewed leaf from `cert`, and hands the identity to `rest`, which
/// re-reads whatever else the service keeps, its Secrets first of all.
///
/// The runtime answers the identity from memory, so that call fails only when the runtime is
/// gone, as after its Revision is revoked, or its leaf has expired. Either ends the loop with
/// the error, and the service must stop. What `rest` reads comes from the KMS through the
/// runtime, where one failed or stuck call must not end a service whose Revision is still
/// allowed: the service keeps what it read and tries again thirty seconds later, and stops
/// only when ten minutes have passed since `rest` last succeeded.
pub(crate) async fn refresh_forever<F, E>(
    runtime: &RuntimeSocket,
    cert: &InstanceCert,
    rest: impl FnMut(RuntimeIdentity) -> F,
) -> Error
where
    F: Future<Output = Result<(), E>>,
    E: Display,
{
    let identity = || async {
        let identity = runtime.identity().await?;
        cert.replace(&identity)?;
        Ok(identity)
    };
    refresh_loop(identity, rest).await
}

async fn refresh_loop<I, A, B, E>(
    mut identity: impl FnMut() -> A,
    mut rest: impl FnMut(I) -> B,
) -> Error
where
    A: Future<Output = Result<I, Error>>,
    B: Future<Output = Result<(), E>>,
    E: Display,
{
    let mut delay = REFRESH_INTERVAL;
    let mut last_good = Instant::now();
    loop {
        tokio::time::sleep(delay).await;
        let identity = match timeout(ATTEMPT_TIMEOUT, identity()).await {
            Ok(Ok(identity)) => identity,
            Ok(Err(e)) => return e,
            Err(_) => return Error::Connect("the runtime did not answer".into()),
        };
        let failure = match timeout(ATTEMPT_TIMEOUT, rest(identity)).await {
            Ok(Ok(())) => {
                last_good = Instant::now();
                delay = REFRESH_INTERVAL;
                continue;
            }
            Ok(Err(e)) => e.to_string(),
            Err(_) => "no answer".to_owned(),
        };
        if last_good.elapsed() >= GIVE_UP_AFTER {
            return Error::Connect(format!("refresh kept failing: {failure}"));
        }
        crate::warn!("refresh_failed");
        delay = RETRY_AFTER;
    }
}

/// Which peers an [`Instance`] Endpoint accepts.
#[derive(Clone, Copy, Debug)]
pub enum Clients {
    /// No client certificate is requested.
    Any,
    /// A client certificate is requested, not required; one that is presented must chain to the
    /// KMS CA.
    Kms,
}

/// An attested Instance: the runtime socket, the identity it served, the Endpoint's leaf and
/// the KMS CA.
#[derive(Debug)]
pub struct Instance {
    socket: RuntimeSocket,
    identity: RuntimeIdentity,
    cert: Arc<InstanceCert>,
    kms_ca: CertificateDer<'static>,
}

impl Instance {
    /// Waits until the runtime reports this Instance attested, then takes its identity.
    ///
    /// # Errors
    /// Returns an error when the runtime does not serve the identity, or when the identity's
    /// leaf or certificate chain is unusable.
    pub async fn attested(socket: RuntimeSocket) -> Result<Self, Error> {
        socket.wait_attested().await;
        let identity = socket
            .identity()
            .await
            .map_err(Error::context("identity"))?;
        crate::info!(
            "attested",
            app_id = identity.app_id,
            revision = &identity.compose_hash,
        );
        let cert = Arc::new(InstanceCert::new(&identity).map_err(Error::context("tls"))?);
        let kms_ca = tls::kms_ca(&identity).map_err(Error::context("kms ca"))?;
        Ok(Self {
            socket,
            identity,
            cert,
            kms_ca,
        })
    }

    #[must_use]
    pub fn socket(&self) -> &RuntimeSocket {
        &self.socket
    }

    #[must_use]
    pub fn identity(&self) -> &RuntimeIdentity {
        &self.identity
    }

    #[must_use]
    pub fn cert(&self) -> &Arc<InstanceCert> {
        &self.cert
    }

    #[must_use]
    pub fn kms_ca(&self) -> &CertificateDer<'static> {
        &self.kms_ca
    }

    /// Serves `app` on `listener` over TLS until SIGTERM or ctrl-c, then drains. Meanwhile
    /// [`refresh_forever`] keeps the leaf current and hands each fresh identity to `rest`.
    ///
    /// # Errors
    /// Returns an error when the TLS configuration or the SIGTERM handler cannot be set up, or
    /// when the refresh loop gives up; the server has drained by then.
    pub async fn serve<F, E>(
        &self,
        listener: TcpListener,
        clients: Clients,
        app: Router,
        rest: impl FnMut(RuntimeIdentity) -> F,
    ) -> Result<(), Error>
    where
        F: Future<Output = Result<(), E>>,
        E: Display,
    {
        let cert = Arc::clone(&self.cert);
        let config = match clients {
            Clients::Any => tls::server_config(cert)?,
            Clients::Kms => tls::mtls_server_config(cert, self.kms_ca.clone())?,
        };
        let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
            .map_err(|e| Error::Connect(format!("sigterm: {e}")))?;
        let mut outcome = Ok(());
        tls::serve(listener, config, app, async {
            tokio::select! {
                _ = term.recv() => {}
                _ = tokio::signal::ctrl_c() => {}
                failed = refresh_forever(&self.socket, &self.cert, rest) => {
                    outcome = Err(Error::Connect(format!("refresh: {failed}")));
                }
            }
        })
        .await;
        outcome
    }
}

#[derive(Debug, Deserialize)]
pub struct RuntimeHealth {
    pub attested: bool,
    pub cert_not_after: Option<String>,
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicU32, Ordering};

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::UnixListener;

    use super::*;

    #[tokio::test(start_paused = true)]
    async fn a_failed_or_stuck_reread_is_retried_and_only_a_lost_identity_ends_the_refresh() {
        let started = Instant::now();
        let identities = AtomicU32::new(0);
        let rereads = AtomicU32::new(0);
        let error = refresh_loop(
            || async {
                match identities.fetch_add(1, Ordering::SeqCst) {
                    3 => Err(Error::Connect("gone".into())),
                    n => Ok(n),
                }
            },
            |n| {
                rereads.fetch_add(1, Ordering::SeqCst);
                async move {
                    match n {
                        0 => Err("the KMS did not answer"),
                        1 => std::future::pending().await,
                        _ => Ok(()),
                    }
                }
            },
        )
        .await;
        assert!(matches!(error, Error::Connect(_)), "{error}");
        // 5:00 a failed re-read, 5:30 a stuck one cut off at 6:00, 6:30 a good one, and the
        // identity is gone five minutes later.
        assert_eq!(started.elapsed(), Duration::from_secs(390 + 300));
        assert_eq!(rereads.load(Ordering::SeqCst), 3);
    }

    #[tokio::test(start_paused = true)]
    async fn a_reread_that_keeps_failing_ends_the_refresh_ten_minutes_after_its_last_success() {
        let started = Instant::now();
        let error = refresh_loop(|| async { Ok(()) }, |()| async { Err("withdrawn") }).await;
        assert!(
            matches!(&error, Error::Connect(m) if m.ends_with("withdrawn")),
            "{error}"
        );
        assert_eq!(started.elapsed(), GIVE_UP_AFTER);
    }

    fn socket_path() -> PathBuf {
        static COUNTER: AtomicU32 = AtomicU32::new(0);
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        std::env::temp_dir().join(format!("ac{:x}-{n}.sock", std::process::id()))
    }

    /// Binds a fresh socket, accepts one connection, answers with `status` and `body` once.
    fn canned(status: u16, body: &'static str) -> PathBuf {
        let path = socket_path();
        let listener = UnixListener::bind(&path).unwrap();
        tokio::spawn(async move {
            let Ok((mut stream, _)) = listener.accept().await else {
                return;
            };
            let mut buf = [0u8; 1024];
            let _ = stream.read(&mut buf).await;
            let reply = format!(
                "HTTP/1.1 {status} x\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = stream.write_all(reply.as_bytes()).await;
            let _ = stream.shutdown().await;
        });
        path
    }

    fn api_code(err: Error) -> String {
        match err {
            Error::Api(e) => e.code,
            other => panic!("expected Error::Api, got {other}"),
        }
    }

    #[tokio::test]
    async fn not_attested_surfaces_as_an_api_error_with_the_runtimes_code() {
        let body =
            r#"{"error":{"code":"not_attested","message":"not attested","request_id":"r1"}}"#;
        let path = canned(503, body);
        let err = RuntimeSocket::at(path).identity().await.unwrap_err();
        assert_eq!(api_code(err), "not_attested");
    }

    #[tokio::test]
    async fn a_missing_secret_surfaces_as_an_api_error_with_the_runtimes_code() {
        let body = r#"{"error":{"code":"not_found","message":"no such secret","request_id":"r2"}}"#;
        let path = canned(404, body);
        let err = RuntimeSocket::at(path).secret("x").await.unwrap_err();
        assert_eq!(api_code(err), "not_found");
    }

    #[tokio::test]
    async fn a_missing_socket_is_a_connect_error_naming_the_path_on_every_route() {
        let path = socket_path();
        let client = RuntimeSocket::at(&path);
        let want = path.display().to_string();
        let assert_connect = |err: Error| match err {
            Error::Connect(msg) => assert!(msg.contains(&want), "{msg}"),
            other => panic!("expected Error::Connect, got {other}"),
        };
        assert_connect(client.identity().await.unwrap_err());
        assert_connect(client.secret("x").await.unwrap_err());
        assert_connect(client.healthz().await.unwrap_err());
    }

    // Nothing is listening at this path in either test below: a connect attempt would surface
    // as `Error::Connect`, not `Error::Invalid` — that is how each proves the client never tries.

    #[tokio::test]
    async fn a_secret_name_with_a_path_separator_is_refused_before_any_request() {
        let client = RuntimeSocket::at(socket_path());
        match client.secret("../x").await {
            Err(Error::Invalid(_)) => {}
            other => panic!("expected Error::Invalid, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn a_malformed_key_purpose_is_refused_before_any_request() {
        let client = RuntimeSocket::at(socket_path());
        for purpose in ["../x", "", "A"] {
            match client.key(purpose).await {
                Err(Error::Invalid(_)) => {}
                other => panic!("{purpose:?}: expected Error::Invalid, got {other:?}"),
            }
        }
    }

    #[tokio::test]
    async fn a_key_of_any_length_but_32_bytes_is_refused() {
        let path = canned(
            200,
            r#"{"key":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}"#,
        );
        match RuntimeSocket::at(path).key("connectors").await {
            Err(Error::Invalid(_)) => {}
            other => panic!("expected Error::Invalid, got {other:?}"),
        }
        let path = canned(
            200,
            r#"{"key":"BQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQU"}"#,
        );
        assert_eq!(
            *RuntimeSocket::at(path).key("connectors").await.unwrap(),
            [5u8; 32]
        );
    }

    #[tokio::test]
    async fn an_empty_secret_name_is_refused_before_any_request() {
        let client = RuntimeSocket::at(socket_path());
        match client.secret("").await {
            Err(Error::Invalid(_)) => {}
            other => panic!("expected Error::Invalid, got {other:?}"),
        }
    }
}
