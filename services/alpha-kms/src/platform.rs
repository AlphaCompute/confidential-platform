//! The platform document, the one release-signed input. Fetched on start and every five minutes, verified
//! here and nowhere else, kept in `platform_document` and in memory.

use std::sync::Arc;
use std::time::Duration;

use alpha_attest::PlatformDocument;
use serde_json::json;

use crate::error::ApiError;
use crate::{Node, audit};

pub(crate) const RELOAD_EVERY: Duration = Duration::from_secs(300);

use alpha_client::platform::SignedDocument;

#[derive(Debug)]
pub struct Verified {
    pub document: PlatformDocument,
    pub signed: SignedDocument,
}

/// The stored row, re-verified: a swapped row must not become the reference values. A row stored
/// before signatures were a list has none; the URL then supplies the document, and `apply` still
/// holds it to the stored version.
pub async fn load_stored(node: &Node) -> Result<Option<Verified>, ApiError> {
    let row = sqlx::query!("select document, signatures from platform_document")
        .fetch_optional(node.executor())
        .await?;
    let Some((document, Some(signatures))) = row.map(|r| (r.document, r.signatures)) else {
        return Ok(None);
    };
    let signed = SignedDocument {
        document,
        signatures: serde_json::from_value(signatures)
            .map_err(|e| ApiError::internal(format!("stored platform document: {e}")))?,
    };
    let document = node
        .verify_platform(&signed)
        .map_err(|e| ApiError::internal(format!("stored platform document: {e}")))?;
    Ok(Some(Verified { document, signed }))
}

/// Applies a verified document: the row moves only to a higher version (with a
/// `platform.reload` audit row), memory follows the row. The same version is accepted only with the
/// same document; its signatures may differ.
pub(crate) async fn apply(node: &Node, verified: Verified) -> Result<(), ApiError> {
    let version = i32::try_from(verified.document.version)
        .map_err(|_| ApiError::internal("platform document version overflows"))?;
    let mut tx = node.begin().await?;
    let row = sqlx::query!("select version, document from platform_document for update")
        .fetch_optional(&mut *tx)
        .await?;
    let stored = row.as_ref().map(|r| r.version);
    let changed = row.is_some_and(|r| r.document != verified.signed.document);
    match stored {
        Some(stored) if stored > version => {
            audit::node(
                "platform.reload",
                "denied",
                json!({ "version": version, "stored": stored }),
            )
            .insert(&mut *tx)
            .await?;
            tx.commit().await?;
            return Err(ApiError::internal(format!(
                "platform document version {version} is below the stored {stored}"
            )));
        }
        Some(stored) if stored == version && changed => {
            audit::node(
                "platform.reload",
                "denied",
                json!({ "version": version, "stored": stored, "reason": "document differs at the stored version" }),
            )
            .insert(&mut *tx)
            .await?;
            tx.commit().await?;
            return Err(ApiError::internal(format!(
                "platform document version {version} differs from the stored one"
            )));
        }
        Some(stored) if stored == version => {}
        _ => {
            let signatures = serde_json::to_value(&verified.signed.signatures)
                .map_err(|e| ApiError::internal(format!("platform document signatures: {e}")))?;
            sqlx::query!(
                "insert into platform_document (one, version, document, signatures) values (1, $1, $2, $3)
                 on conflict (one) do update
                 set version = $1, document = $2, signatures = $3, signature = null, verified_at = now()",
                version,
                verified.signed.document,
                signatures,
            )
            .execute(&mut *tx)
            .await?;
            audit::node(
                "platform.reload",
                "ok",
                json!({ "version": version, "previous": stored }),
            )
            .insert(&mut *tx)
            .await?;
        }
    }
    tx.commit().await?;
    node.remember_platform(verified.document);
    Ok(())
}

pub async fn reload(node: &Node) -> Result<(), ApiError> {
    let (signed, document) = node
        .fetch_platform()
        .await
        .map_err(|e| ApiError::internal(format!("platform document: {e}")))?;
    if !node.has_database() {
        node.remember_platform(document);
        return Ok(());
    }
    apply(node, Verified { document, signed }).await
}

/// Start: the stored row, then the URL; afterwards one tick every five minutes. A Kata node runs
/// it again once it has the database, so the stored version bounds what it fetched while sealed.
pub async fn start(node: &Node) {
    if node.has_database() {
        match load_stored(node).await {
            Ok(Some(stored)) => node.remember_platform(stored.document),
            Ok(None) => {}
            Err(e) => alpha_client::error!("platform_document_load_failed", error = e.code),
        }
    }
    if let Err(e) = reload(node).await {
        alpha_client::warn!("platform_document_reload_failed", error = e.code);
    }
}

/// Renewal keeps its own timer: a stalled document server or database must not let the node's
/// one-hour leaf lapse.
pub async fn run(node: Arc<Node>) {
    let renew = async {
        loop {
            tokio::time::sleep(RELOAD_EVERY).await;
            renew_leaf(&node);
        }
    };
    let refetch = async {
        loop {
            tokio::time::sleep(RELOAD_EVERY).await;
            if let Err(e) = reload(&node).await {
                alpha_client::warn!("platform_document_reload_failed", error = e.code);
            }
        }
    };
    tokio::join!(renew, refetch);
}

/// The node's own one-hour leaf is simply reissued on every tick.
fn renew_leaf(node: &Node) {
    if let Ok(keys) = node.intermediates()
        && let Err(e) = node.issue_own_leaf(&keys)
    {
        alpha_client::error!("leaf_renewal_failed", error = e.code);
    }
}

#[cfg(test)]
mod tests {
    use std::time::SystemTime;

    use ed25519_dalek::SigningKey;
    use sqlx::postgres::PgPoolOptions;
    use zeroize::Zeroizing;

    use super::*;
    use crate::{CollateralSource, Config, Intermediates, certs};

    #[tokio::test(start_paused = true)]
    async fn a_stalled_document_server_neither_holds_up_start_nor_lets_the_leaf_lapse() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/platform.json", listener.local_addr().unwrap());
        tokio::spawn(async move {
            let mut held = Vec::new();
            loop {
                held.push(listener.accept().await.unwrap());
            }
        });
        let config = Config {
            substrate: alpha_tsm::Substrate::Kata,
            kms_endpoints: vec![],
            platform_document_url: url,
            #[cfg(feature = "dev-root")]
            dev_root_kek: None,
        };
        let node = Node::new(
            PgPoolOptions::new()
                .connect_lazy("postgres://unused@127.0.0.1/unused")
                .unwrap(),
            config,
            Arc::new(SystemTime::now),
            CollateralSource::Pccs(String::new()),
            [0; 32],
            [0; 32].into(),
            SigningKey::from_bytes(&[42; 32]).verifying_key().into(),
        )
        .unwrap();

        let started = tokio::time::Instant::now();
        start(&node).await;
        assert!(started.elapsed() < Duration::from_secs(120));

        let (ca_key_der, ca_cert_der) = certs::new_ca(node.now()).unwrap();
        node.start_serving(Intermediates {
            tenant_kek_root: Zeroizing::new([0; 32]),
            ca_key_der: Zeroizing::new(ca_key_der),
            ca_cert_der,
        })
        .unwrap();
        let leaf = node.server_cert.leaf_der().unwrap();
        tokio::spawn(run(Arc::clone(&node)));
        tokio::time::sleep(RELOAD_EVERY + Duration::from_secs(1)).await;
        assert_ne!(node.server_cert.leaf_der().unwrap(), leaf);
    }
}
