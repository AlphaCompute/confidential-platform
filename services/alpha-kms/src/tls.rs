//! The one listener: TLS 1.3 with `X25519MLKEM768`, a server certificate that follows the
//! node's phase, and a client certificate that is requested but checked by the route.

use std::sync::Arc;

use parking_lot::RwLock;
use std::time::SystemTime;

use alpha_client::tls::{certified as client_certified, provider};
use rustls::client::danger::HandshakeSignatureValid;
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, UnixTime};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use rustls::{DigitallySignedStruct, DistinguishedName, ServerConfig, SignatureScheme};

use crate::certs;
use crate::error::ApiError;

fn certified(
    chain: Vec<CertificateDer<'static>>,
    pkcs8: &[u8],
) -> Result<Arc<CertifiedKey>, ApiError> {
    client_certified(chain, pkcs8).map_err(|e| ApiError::internal(e.to_string()))
}

#[derive(Debug)]
pub struct ServerCert(RwLock<Arc<CertifiedKey>>);

impl ServerCert {
    pub fn sealed(runtime_pkcs8: &[u8], now: SystemTime) -> Result<Self, ApiError> {
        let cert = certs::self_signed(&certs::key_pair(runtime_pkcs8)?, now)?;
        Ok(Self(RwLock::new(certified(
            vec![CertificateDer::from(cert)],
            runtime_pkcs8,
        )?)))
    }

    pub fn serve(
        &self,
        runtime_pkcs8: &[u8],
        leaf_der: Vec<u8>,
        ca_der: Vec<u8>,
    ) -> Result<(), ApiError> {
        *self.0.write() = certified(
            vec![CertificateDer::from(leaf_der), CertificateDer::from(ca_der)],
            runtime_pkcs8,
        )?;
        Ok(())
    }

    pub fn leaf_der(&self) -> Result<Vec<u8>, ApiError> {
        Ok(self
            .0
            .read()
            .end_entity_cert()
            .map_err(|e| ApiError::internal(format!("server leaf: {e}")))?
            .to_vec())
    }
}

impl ResolvesServerCert for ServerCert {
    fn resolve(&self, _: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        Some(self.0.read().clone())
    }
}

/// Requests a client certificate and accepts any chain the peer proves possession of; the
/// route that needs a chain to `ca` or to a runtime key checks it in its extractor.
#[derive(Debug)]
struct AcceptAnyClient(Arc<CryptoProvider>);

impl ClientCertVerifier for AcceptAnyClient {
    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &[]
    }

    fn client_auth_mandatory(&self) -> bool {
        false
    }

    fn verify_client_cert(
        &self,
        _: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: UnixTime,
    ) -> Result<ClientCertVerified, rustls::Error> {
        Ok(ClientCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::PeerIncompatible(
            rustls::PeerIncompatible::Tls12NotOffered,
        ))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

pub fn server_config(server_cert: Arc<ServerCert>) -> Result<Arc<ServerConfig>, ApiError> {
    let provider = provider();
    let mut config = ServerConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| ApiError::internal(format!("tls: {e}")))?
        .with_client_cert_verifier(Arc::new(AcceptAnyClient(provider)))
        .with_cert_resolver(server_cert);
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(Arc::new(config))
}
