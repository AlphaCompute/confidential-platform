use std::future::Future;
use std::future::IntoFuture;
use std::path::PathBuf;
use std::sync::Arc;

use tokio::net::UnixListener;

use crate::{Exit, Runtime, inference, proxy, socket};

/// Serves the socket, renews the leaf, keeps the declared Secret files under
/// `secrets_root` current, given `tls` and an upstream, proxies the Endpoint and, given
/// `inference`, forwards to the inference front until `shutdown` resolves, the Revision is
/// revoked or the leaf expires behind a stuck quote. Socket connections drain, except after
/// a stuck quote; proxied and forwarded ones drain on shutdown and are cut otherwise.
pub async fn run(
    runtime: Arc<Runtime>,
    listener: UnixListener,
    secrets_root: PathBuf,
    tls: Option<proxy::Endpoint>,
    inference: Option<inference::Forwarder>,
    shutdown: impl Future<Output = ()>,
) -> Exit {
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let server = tokio::spawn(
        axum::serve(listener, socket::router(Arc::clone(&runtime)))
            .with_graceful_shutdown(async move {
                let _ = stopped.await;
            })
            .into_future(),
    );
    let delivery = tokio::spawn({
        let runtime = Arc::clone(&runtime);
        async move { runtime.deliver_forever(secrets_root).await }
    });
    let (stop_proxy, proxy_stopped) = tokio::sync::oneshot::channel::<Exit>();
    let proxy = tls.map(|endpoint| {
        tokio::spawn(endpoint.serve(async move { proxy_stopped.await.unwrap_or(Exit::Revoked) }))
    });
    let (stop_inference, inference_stopped) = tokio::sync::oneshot::channel::<Exit>();
    let inference = inference.map(|forwarder| {
        tokio::spawn(
            forwarder.serve(async move { inference_stopped.await.unwrap_or(Exit::Revoked) }),
        )
    });
    let exit = tokio::select! {
        () = shutdown => Exit::Drained,
        () = runtime.wait_revoked() => Exit::Revoked,
        exit = runtime.renew_forever() => exit,
    };
    delivery.abort();
    let _ = stop.send(());
    let _ = stop_proxy.send(exit);
    let _ = stop_inference.send(exit);
    if exit == Exit::QuoteStuck {
        server.abort();
    } else {
        let _ = server.await;
    }
    if let Some(proxy) = proxy {
        let _ = proxy.await;
    }
    if let Some(inference) = inference {
        let _ = inference.await;
    }
    exit
}
