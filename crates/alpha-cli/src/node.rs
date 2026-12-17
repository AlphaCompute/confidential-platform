//! `alpha bootstrap` and `alpha unseal`: nothing is sealed to a node the CLI has not verified.
//! [`verify_node`] is the whole decision, pure over its arguments; the two commands only
//! move bytes once it has said yes.

use crate::Error;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use alpha_attest::{Collateral, PlatformDocument};
use alpha_client::{
    BootstrapBody, BootstrapRequest, Client, NodeEvidence, Pin, UnsealReply, UnsealRequest,
    fetch_node_evidence,
};
use alpha_crypto::{INFO_NODE_BOOTSTRAP, INFO_UNSEAL_SHARE, PublicKey, Sealed, random};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use alpha_channel::sha256_label;

/// A node the CLI may seal to: its attested runtime key and X-Wing key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NodeIdentity {
    pub runtime_spki: Vec<u8>,
    pub xwing: PublicKey,
}

impl NodeIdentity {
    pub fn aad(&self) -> [u8; 32] {
        Sha256::digest(&self.runtime_spki).into()
    }
}

/// The custodian-side checks, in order: the document is not older than the one
/// remembered, the evidence appraises with the X-Wing key bound in `report_data`, the node's
/// Revision is in `kms_revisions`, and the TLS server the evidence came from holds the attested
/// runtime key.
pub(crate) fn verify_node(
    evidence: &NodeEvidence,
    nonce: &[u8; 32],
    server_spki: &[u8],
    doc: &PlatformDocument,
    remembered_version: Option<u64>,
    collateral: &Collateral,
    now: SystemTime,
) -> Result<NodeIdentity, Error> {
    if let Some(remembered) = remembered_version
        && doc.version < remembered
    {
        return Err(Error::invalid(format!(
            "platform document version {} is below the remembered {remembered}",
            doc.version
        )));
    }
    let runtime_spki = evidence.runtime_spki().map_err(Error::other)?;
    evidence
        .evidence
        .appraise(
            nonce,
            &runtime_spki,
            Some(evidence.xwing_pubkey.as_bytes()),
            doc,
            collateral,
            now,
        )
        .map_err(|e| Error::context(e.code())(e))?;
    if server_spki != runtime_spki {
        return Err(Error::invalid(
            "server TLS key is not the attested runtime_pubkey",
        ));
    }
    Ok(NodeIdentity {
        runtime_spki,
        xwing: evidence.xwing_pubkey.clone(),
    })
}

/// Fetches and verifies a sealed node's evidence and returns a client pinned to its runtime key.
pub async fn attested_node(
    endpoint: &str,
    pccs_url: &str,
    doc: &PlatformDocument,
    remembered_version: Option<u64>,
    now: SystemTime,
) -> Result<(NodeIdentity, Client), Error> {
    let nonce = random::<32>().map_err(Error::other)?;
    let (evidence, server_spki) = fetch_node_evidence(endpoint, &nonce)
        .await
        .map_err(Error::other)?;
    let collateral = alpha_attest::fetch_collateral(pccs_url, evidence.evidence.quote())
        .await
        .map_err(Error::other)?;
    let identity = verify_node(
        &evidence,
        &nonce,
        &server_spki,
        doc,
        remembered_version,
        &collateral,
        now,
    )?;
    let client = Client::new(
        vec![endpoint.to_owned()],
        Pin::Spki(identity.runtime_spki.clone()),
    )
    .map_err(Error::other)?;
    Ok((identity, client))
}

pub(crate) const SHARE_FORMAT: &str = "alphacompute-share/1";

/// What a custodian keeps: their share sealed to their X-Wing key, the SPKI hash of the node
/// that sealed it (the HPKE aad), and the highest platform-document version they have verified.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ShareFile {
    pub format: String,
    pub share_hpke: Sealed,
    pub kms_node_spki_sha256: String,
    pub platform_document_version: u64,
}

impl ShareFile {
    pub fn read(path: &Path) -> Result<Self, Error> {
        let text = fs::read(path).map_err(Error::io(path))?;
        let file: Self =
            serde_json::from_slice(&text).map_err(Error::json(path.display().to_string()))?;
        if file.format != SHARE_FORMAT {
            return Err(Error::invalid(format!(
                "share file: unsupported format {:?}",
                file.format
            )));
        }
        Ok(file)
    }

    pub(crate) fn write(&self, path: &Path) -> Result<(), Error> {
        let text = serde_json::to_string_pretty(self).map_err(Error::other)? + "\n";
        fs::write(path, text).map_err(Error::io(path))
    }

    fn aad(&self) -> Result<[u8; 32], Error> {
        self.kms_node_spki_sha256
            .strip_prefix("sha256:")
            .and_then(alpha_core::hex_bytes)
            .ok_or_else(|| Error::invalid("share file: kms_node_spki_sha256 is not sha256:<hex>"))
    }
}

/// Seals the bootstrap body to the verified node, checks the reply's signature under the
/// node's runtime key, writes `share-1.json` … `share-3.json` into `out_dir` and returns
/// `kms_ca_pem` with its SPKI hash.
pub async fn bootstrap(
    client: &Client,
    node: &NodeIdentity,
    custodians: [PublicKey; 3],
    database_password: Option<String>,
    doc_version: u64,
    out_dir: &Path,
) -> Result<Value, Error> {
    let body = BootstrapBody {
        custodians,
        database_password,
    };
    let body_hpke = alpha_crypto::seal(
        &node.xwing,
        INFO_NODE_BOOTSTRAP,
        &node.aad(),
        &serde_json::to_vec(&body).map_err(Error::other)?,
    )
    .map_err(Error::other)?;
    let payload = client
        .bootstrap(&BootstrapRequest { body_hpke }, &node.runtime_spki)
        .await
        .map_err(Error::other)?;
    if payload.shares_hpke.len() != 3 {
        return Err(Error::invalid(format!(
            "bootstrap reply: {} shares instead of 3",
            payload.shares_hpke.len()
        )));
    }
    let mut paths: Vec<PathBuf> = Vec::new();
    for (i, share_hpke) in (1..).zip(payload.shares_hpke) {
        let path = out_dir.join(format!("share-{i}.json"));
        ShareFile {
            format: SHARE_FORMAT.into(),
            share_hpke,
            kms_node_spki_sha256: sha256_label(&node.runtime_spki),
            platform_document_version: doc_version,
        }
        .write(&path)?;
        paths.push(path);
    }
    Ok(json!({
        "kms_ca_pem": payload.kms_ca_pem,
        "kms_ca_spki_sha256": crate::sign::ca_spki_sha256(&payload.kms_ca_pem)?,
        "shares": paths,
    }))
}

/// Opens the custodian's share under their key, seals it to the verified node and posts it;
/// the share file then remembers the document version the node was verified against.
pub async fn unseal(
    client: &Client,
    node: &NodeIdentity,
    share_path: &Path,
    custodian: &alpha_crypto::PrivateKey,
    doc_version: u64,
) -> Result<UnsealReply, Error> {
    let mut file = ShareFile::read(share_path)?;
    let share = alpha_crypto::open(custodian, INFO_UNSEAL_SHARE, &file.aad()?, &file.share_hpke)
        .map_err(Error::context("share file"))?;
    let share_hpke = alpha_crypto::seal(&node.xwing, INFO_UNSEAL_SHARE, &node.aad(), &share)
        .map_err(Error::other)?;
    if doc_version > file.platform_document_version {
        file.platform_document_version = doc_version;
        file.write(share_path)?;
    }
    client
        .unseal(&UnsealRequest { share_hpke })
        .await
        .map_err(Error::other)
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;
    use std::time::{Duration, UNIX_EPOCH};

    use base64::Engine;
    use base64::prelude::BASE64_URL_SAFE_NO_PAD;

    use super::*;

    const KEYED: &str = "phala-0.5.9-1c-2g-keyed";

    fn read(name: &str) -> Vec<u8> {
        let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../testdata/attest")
            .join(KEYED)
            .join(name);
        fs::read(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
    }

    struct Capture {
        evidence: NodeEvidence,
        nonce: [u8; 32],
        doc: PlatformDocument,
        collateral: Collateral,
        now: SystemTime,
    }

    fn capture() -> Capture {
        let quote = hex::decode(String::from_utf8(read("quote.node.hex")).unwrap().trim()).unwrap();
        // As a node from before Kata answers: no `format`.
        let xwing = PublicKey::try_from(read("node_xwing_pubkey.bin").as_slice()).unwrap();
        let evidence: NodeEvidence = serde_json::from_value(json!({
            "quote": BASE64_URL_SAFE_NO_PAD.encode(quote),
            "event_log": serde_json::from_slice::<Value>(&read("event_log.json")).unwrap(),
            "runtime_pubkey": BASE64_URL_SAFE_NO_PAD.encode(read("runtime_spki.der")),
            "xwing_pubkey": xwing,
            "compose_hash": alpha_core::compose_hash("ignored: the measured one is used"),
        }))
        .unwrap();
        let captured_at = String::from_utf8(read("captured_at.txt")).unwrap();
        let t = chrono::DateTime::parse_from_rfc3339(captured_at.trim()).unwrap();
        Capture {
            evidence,
            nonce: read("nonce.bin").try_into().unwrap(),
            doc: serde_json::from_slice(&read("platform-document.json")).unwrap(),
            collateral: serde_json::from_slice(&read("collateral.json")).unwrap(),
            now: UNIX_EPOCH + Duration::from_secs(t.timestamp() as u64),
        }
    }

    fn verify(
        c: &Capture,
        evidence: &NodeEvidence,
        server_spki: &[u8],
        remembered: Option<u64>,
    ) -> Result<NodeIdentity, Error> {
        verify_node(
            evidence,
            &c.nonce,
            server_spki,
            &c.doc,
            remembered,
            &c.collateral,
            c.now,
        )
    }

    #[test]
    fn genuine_node_evidence_over_its_own_key_is_accepted() {
        let c = capture();
        let spki = read("runtime_spki.der");
        let node = verify(&c, &c.evidence, &spki, Some(1)).unwrap();
        assert_eq!(node.runtime_spki, spki);
        assert_eq!(node.xwing, c.evidence.xwing_pubkey);
        assert_eq!(node.aad(), <[u8; 32]>::from(Sha256::digest(&spki)));
    }

    #[test]
    fn substituted_key_old_document_foreign_server_or_unlisted_revision_is_refused() {
        let mut c = capture();
        let spki = read("runtime_spki.der");
        let mut evidence = c.evidence.clone();
        evidence.xwing_pubkey = alpha_crypto::PrivateKey::generate().unwrap().public();
        let err = verify(&c, &evidence, &spki, None).unwrap_err();
        assert!(err.to_string().starts_with("attestation_failed"), "{err}");
        let err = verify(&c, &c.evidence, &spki, Some(2)).unwrap_err();
        assert!(err.to_string().contains("below the remembered 2"), "{err}");
        let err = verify(&c, &c.evidence, b"someone else's key", None).unwrap_err();
        assert!(
            err.to_string().contains("not the attested runtime_pubkey"),
            "{err}"
        );
        c.doc.kms_revisions.clear();
        let err = verify(&c, &c.evidence, &spki, None).unwrap_err();
        assert!(err.to_string().starts_with("attestation_unknown"), "{err}");
    }

    /// A real Kata quote is appraised as Kata evidence, and one bound to an Instance key
    /// (no X-Wing half in `report_data`) cannot pass for a node.
    #[test]
    fn kata_instance_quote_is_no_node_evidence() {
        let dir =
            PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../testdata/attest/b300-kata-4.0.0");
        let kata = |name: &str| fs::read(dir.join(name)).unwrap();
        let spki = kata("runtime_spki.der");
        let evidence: NodeEvidence = serde_json::from_value(json!({
            "format": alpha_attest::KATA_EVIDENCE_FORMAT,
            "quote": BASE64_URL_SAFE_NO_PAD.encode(kata("k3-app.quote.bin")),
            "runtime_pubkey": BASE64_URL_SAFE_NO_PAD.encode(&spki),
            "xwing_pubkey": alpha_crypto::PrivateKey::generate().unwrap().public(),
            "compose_hash": alpha_core::compose_hash("k3"),
        }))
        .unwrap();
        let captured_at = String::from_utf8(kata("captured_at.txt")).unwrap();
        let err = verify_node(
            &evidence,
            &kata("nonce.bin").try_into().unwrap(),
            &spki,
            &serde_json::from_slice(&kata("platform-document.json")).unwrap(),
            None,
            &serde_json::from_slice(&kata("collateral.json")).unwrap(),
            chrono::DateTime::parse_from_rfc3339(captured_at.trim())
                .unwrap()
                .into(),
        )
        .unwrap_err();
        assert!(
            err.to_string().starts_with("attestation_failed")
                && err.to_string().contains("report_data"),
            "{err}"
        );
    }

    #[test]
    fn share_file_round_trips_and_needs_its_format() {
        let dir = std::env::temp_dir().join(format!("alpha-share-{}", alpha_core::KeyId::mint()));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("share-1.json");
        let file = ShareFile {
            format: SHARE_FORMAT.into(),
            share_hpke: Sealed {
                kem: "x-wing".into(),
                enc: "e".into(),
                ct: "c".into(),
            },
            kms_node_spki_sha256: sha256_label(b"node"),
            platform_document_version: 3,
        };
        file.write(&path).unwrap();
        let back = ShareFile::read(&path).unwrap();
        assert_eq!(back.platform_document_version, 3);
        assert_eq!(
            back.aad().unwrap(),
            <[u8; 32]>::from(Sha256::digest(b"node"))
        );
        fs::write(&path, r#"{"format":"other/1","share_hpke":{"kem":"x-wing","enc":"","ct":""},"kms_node_spki_sha256":"x","platform_document_version":1}"#).unwrap();
        assert!(ShareFile::read(&path).is_err());
        fs::remove_dir_all(&dir).unwrap();
    }
}
