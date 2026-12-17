//! `alpha instances`: an App's copies through shroud-go, under the organization's API key.

use crate::Error;
use std::time::{Duration, Instant};

use alpha_client::Probe;
use alpha_core::{AppId, ComposeHash};
use reqwest::Method;
use serde_json::{Value, json};
use uuid::Uuid;

pub struct Shroud {
    pub url: String,
    pub api_key: String,
}

/// How often the Endpoint is probed while waiting; a CVM takes minutes to boot, so there is
/// nothing to gain from asking faster.
pub(crate) const POLL: Duration = Duration::from_secs(5);

/// Polls the App's Endpoint until an Instance answers under `expected`. Success is a handshake
/// whose chain ends at the KMS CA and whose leaf names that Revision, so it proves the Instance
/// attested within its certificate's hour. The previous Instance
/// answering under its own Revision is the normal middle of an in-place deploy, not an error.
pub async fn wait_for_attestation(
    url: &str,
    kms_ca_pem: &str,
    expected: ComposeHash,
    deadline: Duration,
) -> Result<Value, Error> {
    let started = Instant::now();
    loop {
        let last = match alpha_client::probe_instance(
            url,
            kms_ca_pem,
            &expected,
            alpha_client::system_time_provider(),
        )
        .await
        {
            Ok(Probe::Attested(sans)) => {
                return Ok(json!({
                    "url": url,
                    "compose_hash": sans.compose_hash.to_string(),
                    "app_id": sans.app_id.to_string(),
                    "runtime_pubkey_sha256": sans.runtime_pubkey_sha256_hex,
                }));
            }
            Ok(Probe::OtherRevision(sans)) => {
                format!("another Revision is still serving: {}", sans.compose_hash)
            }
            Ok(Probe::Silent(why)) => why,
            Err(e) => return Err(Error::context("probe")(e)),
        };
        if started.elapsed() >= deadline {
            return Err(Error::invalid(format!(
                "{url} did not attest under {expected} within {}s: {last}. The reason a KMS \
                 refused, if it did, is in the Instance's log",
                deadline.as_secs()
            )));
        }
        tokio::time::sleep(POLL).await;
    }
}

/// An App's Instance list is the largest reply.
const SHROUD_REPLY_CAP: usize = 1 << 20;

/// One shroud-go route; a reply outside 2xx is an error carrying shroud-go's body.
pub(crate) async fn shroud_call(
    shroud: &Shroud,
    method: Method,
    path: &str,
    body: Option<Value>,
) -> Result<Value, Error> {
    let http = alpha_client::http()
        .build()
        .map_err(Error::context("http client"))?;
    let mut request = http
        .request(
            method,
            format!("{}{path}", shroud.url.trim_end_matches('/')),
        )
        .bearer_auth(&shroud.api_key);
    if let Some(body) = body {
        request = request.json(&body);
    }
    let response = request.send().await.map_err(Error::context("shroud-go"))?;
    let status = response.status();
    let bytes = alpha_client::read_capped(response, SHROUD_REPLY_CAP)
        .await
        .map_err(|e| Error::invalid(format!("shroud-go {path}: {e}")))?;
    let body = serde_json::from_slice(&bytes)
        .unwrap_or_else(|_| Value::String(String::from_utf8_lossy(&bytes).into_owned()));
    if !status.is_success() {
        return Err(Error::invalid(format!(
            "shroud-go {path}: {status}: {body}"
        )));
    }
    Ok(body)
}

pub async fn list(shroud: &Shroud, app: AppId) -> Result<Value, Error> {
    shroud_call(
        shroud,
        Method::GET,
        &format!("/v1/apps/{app}/instances"),
        None,
    )
    .await
}

/// Adds a copy of the App's current Revision. With `wait`, returns only once the copy's
/// Endpoint presents a leaf from the KMS CA naming the Revision shroud-go says it runs.
pub async fn add(
    shroud: &Shroud,
    app: AppId,
    resources: Option<Value>,
    wait: Option<(Duration, &str)>,
) -> Result<Value, Error> {
    let body = resources.map_or_else(|| json!({}), |r| json!({ "resources": r }));
    let path = format!("/v1/apps/{app}/instances");
    let instance = shroud_call(shroud, Method::POST, &path, Some(body)).await?;
    let Some((deadline, kms_ca_pem)) = wait else {
        return Ok(instance);
    };
    let field = |name: &str| {
        instance.get(name).and_then(Value::as_str).ok_or_else(|| {
            Error::invalid(format!(
                "shroud-go {path}: no {name} to wait on in {instance}"
            ))
        })
    };
    let expected: ComposeHash = field("compose_hash")?
        .parse()
        .map_err(Error::context(format!("shroud-go {path}: compose_hash")))?;
    let attested = wait_for_attestation(field("url")?, kms_ca_pem, expected, deadline).await?;
    // The Revision came from shroud-go too, so only the leaf's App tells this copy apart from
    // another App's Instance.
    if attested.get("app_id").and_then(Value::as_str) != Some(app.to_string().as_str()) {
        return Err(Error::invalid(format!(
            "{attested} is not an Instance of App {app}"
        )));
    }
    Ok(json!({ "instance": instance, "attested": attested }))
}

/// Drains the copy by default: it stops once it signals it is done or at the drain deadline.
/// `force` deletes it now.
pub async fn stop(
    shroud: &Shroud,
    app: AppId,
    instance: Uuid,
    force: bool,
    drain_seconds: Option<u64>,
) -> Result<Value, Error> {
    let query = match (force, drain_seconds) {
        (true, _) => "?force=true".to_owned(),
        (false, Some(seconds)) => format!("?drain_seconds={seconds}"),
        (false, None) => String::new(),
    };
    let path = format!("/v1/apps/{app}/instances/{instance}{query}");
    shroud_call(shroud, Method::DELETE, &path, None).await
}
