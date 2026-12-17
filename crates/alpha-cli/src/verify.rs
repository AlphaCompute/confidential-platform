//! `alpha verify`: what a relying party can check about an Endpoint with nothing but the
//! release-signed platform document. An Instance serves no evidence of its own: its leaf from
//! the KMS CA is the KMS's verdict, so that verdict is what is reported, not a local appraisal.

use crate::Error;
use std::time::SystemTime;

use alpha_attest::PlatformDocument;
use alpha_channel::binding::{self, SignedBinding};
use alpha_channel::cert;
use alpha_client::log::rfc3339;
use alpha_client::tls::{self, InstanceSans};
use alpha_client::{Client, Pin, system_time_provider};
use alpha_core::{AppId, InitData, Openings};
use serde_json::{Value, json};

use crate::node;

/// The leaf `url` presents must chain to the document's KMS CA, be valid now and belong to
/// `app`; with `init_data`, that file must be the leaf's Revision and pass the document's
/// `kata_policy`; with `public`, the browser-trusted certificate on `url`'s name must be bound
/// to an Instance of that Revision. The report lists the init-data's network openings, and has no `network` key without it.
pub async fn instance(
    url: &str,
    app: AppId,
    init_data: Option<&InitData>,
    public: bool,
    doc: &PlatformDocument,
) -> Result<Value, Error> {
    let (sans, leaf) = app_leaf(url, app, &doc.kms_ca_pem).await?;
    let network = init_data
        .map(|init_data| check_init_data(&sans, init_data, doc))
        .transpose()?;
    let public = if public {
        Some(public_binding(url, &sans, doc).await?)
    } else {
        None
    };
    let mut report = json!({
        "public": public,
        "platform_document_version": doc.version,
        "org_id": sans.org_id,
        "app_id": sans.app_id,
        "revision": sans.compose_hash,
        "runtime_pubkey_sha256": sans.runtime_pubkey_sha256_hex,
        "appraisal": appraisal(&leaf, &doc.kms_ca_pem)?,
    });
    // Absent, not null, without `--init-data`: "not checked" must differ from "checked, none".
    if let (Some(network), Some(report)) = (network, report.as_object_mut()) {
        report.insert("network".to_owned(), json!(network));
    }
    Ok(report)
}

/// The KMS appraised the Instance when it issued the leaf, under the platform document it held
/// then; a leaf from a KMS before the appraisal extension says `absent`.
fn appraisal(leaf: &[u8], kms_ca_pem: &str) -> Result<Value, Error> {
    let Some(appraisal) = cert::leaf_appraisal(leaf).map_err(Error::other)? else {
        return Ok(json!("absent"));
    };
    let ca = tls::cert_from_pem(kms_ca_pem).map_err(Error::other)?;
    let (appraised_at, not_after) =
        cert::verify_leaf(leaf, &ca, SystemTime::now()).map_err(Error::other)?;
    let mut out = serde_json::to_value(&appraisal).map_err(Error::other)?;
    if let Some(object) = out.as_object_mut() {
        object.insert("appraised_at".into(), rfc3339(appraised_at).into());
        object.insert("not_after".into(), rfc3339(not_after).into());
    }
    Ok(out)
}

/// Most of a binding is its two PEM certificates.
const MAX_BINDING: usize = 64 << 10;

/// A certificate the system trusts proves only control of the zone, which the operator has; it
/// passes only with a binding, read over the same connection, by an Instance of `sans`'s App and
/// Revision under the document's KMS CA.
async fn public_binding(
    url: &str,
    sans: &InstanceSans,
    doc: &PlatformDocument,
) -> Result<Value, Error> {
    let mut url = reqwest::Url::parse(url).map_err(Error::context(url))?;
    let name = url
        .host_str()
        .ok_or_else(|| Error::invalid("the URL names no host"))?
        .to_owned();
    url.set_path(binding::PATH);
    url.set_query(None);
    let response = alpha_client::http()
        .tls_info(true)
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(Error::other)?
        .get(url)
        .send()
        .await
        .map_err(Error::context(format!(
            "{name} has no browser-trusted certificate"
        )))?;
    let served = response
        .extensions()
        .get::<reqwest::tls::TlsInfo>()
        .and_then(reqwest::tls::TlsInfo::peer_certificate)
        .ok_or_else(|| Error::invalid("no certificate on the connection"))?
        .to_vec();
    let status = response.status();
    let body = alpha_client::read_capped(response, MAX_BINDING)
        .await
        .map_err(Error::invalid)?;
    let signed: SignedBinding = serde_json::from_slice(&body)
        .ok()
        .filter(|_| status.is_success())
        .ok_or_else(|| Error::invalid(format!("{name} serves no binding (status {status}): nothing ties its certificate to an Instance")))?;
    let ca = tls::cert_from_pem(&doc.kms_ca_pem).map_err(Error::other)?;
    let (signer, binding) = binding::verify(&signed, &name, &served, &ca, SystemTime::now())
        .map_err(Error::context("binding"))?;
    if signer.app_id != sans.app_id || signer.compose_hash != sans.compose_hash {
        return Err(Error::invalid(format!(
            "the binding is signed by App {} at Revision {}, not the Endpoint's",
            signer.app_id, signer.compose_hash
        )));
    }
    Ok(json!({
        "name": name,
        "spki_sha256": binding.spki_sha256,
        "not_after": binding.not_after,
    }))
}

/// The SANs and the DER of the Instance leaf `url` presents under the KMS CA, refused unless the
/// SANs name `app`.
pub(crate) async fn app_leaf(
    url: &str,
    app: AppId,
    kms_ca_pem: &str,
) -> Result<(InstanceSans, Vec<u8>), Error> {
    let (sans, leaf) = alpha_client::instance_leaf(url, kms_ca_pem, system_time_provider())
        .await
        .map_err(Error::context("probe"))?
        .map_err(|why| Error::invalid(format!("no Instance leaf from the KMS CA: {why}")))?;
    if sans.app_id != app {
        return Err(Error::invalid(format!(
            "the Endpoint presents App {}, not {app}",
            sans.app_id
        )));
    }
    Ok((sans, leaf))
}

fn check_init_data(
    sans: &InstanceSans,
    init_data: &InitData,
    doc: &PlatformDocument,
) -> Result<Openings, Error> {
    if init_data.digest() != sans.compose_hash {
        return Err(Error::invalid(format!(
            "the init-data is Revision {}, the leaf names {}",
            init_data.digest(),
            sans.compose_hash
        )));
    }
    let policy = doc
        .kata_policy
        .as_ref()
        .ok_or_else(|| Error::invalid("the platform document pins no kata_policy"))?;
    init_data
        .check_policy(policy, &doc.kms_ca_pem)
        .and_then(|()| init_data.openings())
        .map_err(Error::context("init-data"))
}

/// A KMS node proves itself with fresh evidence, appraised here as a custodian would, and must
/// be serving: `/ready` answers over a leaf from the document's KMS CA naming one of its
/// `kms_revisions`, held by the key the evidence attested, so a name that balances across
/// nodes cannot pair one node's quote with another's readiness.
pub async fn kms_node(
    url: &str,
    pccs_url: &str,
    doc: &PlatformDocument,
    now: SystemTime,
) -> Result<Value, Error> {
    let (identity, _) = node::attested_node(url, pccs_url, doc, None, now).await?;
    let ca = tls::cert_from_pem(&doc.kms_ca_pem).map_err(Error::other)?;
    let revisions = doc.kms_revisions.iter().map(|r| r.compose_hash).collect();
    let pin = Pin::CaRevisionsAndSpki(ca, revisions, identity.runtime_spki.clone());
    Client::new(vec![url.to_owned()], pin)
        .map_err(Error::other)?
        .ready()
        .await
        .map_err(Error::context("not serving under the KMS CA"))?;
    Ok(json!({
        "platform_document_version": doc.version,
        "runtime_pubkey_sha256": hex::encode(identity.aad()),
        "appraisal": "the node's quote appraised here against this platform document",
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    const K3: &str = include_str!("../../../testdata/attest/b300-kata-4.0.0/k3-app.toml");

    fn doc() -> PlatformDocument {
        serde_json::from_str(include_str!(
            "../../../testdata/attest/b300-kata-4.0.0/platform-document.json"
        ))
        .unwrap()
    }

    fn leaf(init_data: &InitData) -> InstanceSans {
        InstanceSans {
            org_id: "0199e000-0000-7000-8000-0000000000aa".parse().unwrap(),
            app_id: init_data.app_id().unwrap(),
            runtime_pubkey_sha256_hex: "00".repeat(32),
            compose_hash: init_data.digest(),
        }
    }

    #[test]
    fn the_init_data_must_be_the_leafs_revision_within_the_policy() {
        let init_data = InitData::parse(K3.into()).unwrap();
        let sans = leaf(&init_data);
        let network = check_init_data(&sans, &init_data, &doc()).unwrap();
        assert_eq!(network, Openings::default());

        let other = InitData::parse(K3.replacen("(c) 2023", "(c) 2024", 1)).unwrap();
        let err = check_init_data(&sans, &other, &doc()).unwrap_err();
        assert!(err.to_string().contains("the leaf names"), "{err}");

        let err = check_init_data(&leaf(&other), &other, &doc()).unwrap_err();
        assert!(err.to_string().contains("pinned rules"), "{err}");

        let mut unpinned = doc();
        unpinned.kata_policy = None;
        let err = check_init_data(&sans, &init_data, &unpinned).unwrap_err();
        assert!(err.to_string().contains("no kata_policy"), "{err}");
    }
}
