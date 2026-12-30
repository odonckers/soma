//! Strict TLS 1.3 connector with optional leaf DER SHA-256 pinning and client mTLS.

use std::fs;
use std::path::Path;
use std::sync::Arc;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::{
    ClientConfig as RustlsClientConfig, DigitallySignedStruct, Error as TlsError, RootCertStore,
    SignatureScheme,
};
use sha2::{Digest, Sha256};
use synapse::ids::CertFingerprint;
use tokio_rustls::TlsConnector;

use crate::config::TlsClientConfig;

/// Computes lowercase hex SHA-256 of DER certificate bytes.
pub fn cert_sha256_hex(der: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let digest = Sha256::digest(der);
    let mut out = String::with_capacity(64);
    for b in digest {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Builds a `tokio_rustls::TlsConnector` enforcing TLS 1.3, optional pinning, and optional mTLS.
pub fn build_tls_connector(cfg: &TlsClientConfig) -> Result<TlsConnector, String> {
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let builder = RustlsClientConfig::builder_with_provider(Arc::clone(&provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| format!("tls versions: {e}"))?;

    let with_verifier = if let Some(pin) = &cfg.pinned_fingerprint {
        builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(PinnedCertVerifier {
                expected: pin.clone(),
                provider: Arc::clone(&provider),
            }))
    } else if let Some(ca_path) = &cfg.ca_cert_path {
        let ca_certs = load_certs(ca_path)?;
        let mut roots = RootCertStore::empty();
        for c in ca_certs {
            roots.add(c).map_err(|e| format!("add CA cert: {e}"))?;
        }
        builder.with_root_certificates(roots)
    } else {
        return Err("TcpTls requires either pinned_fingerprint or ca_cert_path".to_owned());
    };

    let client_cfg = match (&cfg.client_cert_path, &cfg.client_key_path) {
        (Some(cert_path), Some(key_path)) => {
            let certs = load_certs(cert_path)?;
            let key = load_private_key(key_path)?;
            with_verifier
                .with_client_auth_cert(certs, key)
                .map_err(|e| format!("client mTLS cert/key: {e}"))?
        }
        (None, None) => with_verifier.with_no_client_auth(),
        _ => {
            return Err(
                "both client_cert_path and client_key_path must be set together".to_owned(),
            );
        }
    };

    Ok(TlsConnector::from(Arc::new(client_cfg)))
}

#[derive(Debug)]
struct PinnedCertVerifier {
    expected: CertFingerprint,
    provider: Arc<rustls::crypto::CryptoProvider>,
}

impl ServerCertVerifier for PinnedCertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, TlsError> {
        let actual = cert_sha256_hex(end_entity.as_ref());
        if constant_time_eq(&actual, self.expected.as_str()) {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(TlsError::General(format!(
                "TLS leaf certificate fingerprint mismatch (expected {}, got {actual})",
                self.expected.as_str()
            )))
        }
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        Err(TlsError::General(
            "TLS 1.2 is disabled; TLS 1.3 required".to_owned(),
        ))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

fn constant_time_eq(a: &str, b: &str) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.bytes().zip(b.bytes()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn load_certs(path: &Path) -> Result<Vec<CertificateDer<'static>>, String> {
    let bytes = fs::read(path).map_err(|e| format!("read cert {}: {e}", path.display()))?;
    if path.extension().and_then(|s| s.to_str()) == Some("der") {
        return Ok(vec![CertificateDer::from(bytes)]);
    }
    CertificateDer::pem_slice_iter(&bytes)
        .collect::<Result<_, _>>()
        .map_err(|e| format!("parse cert PEM: {e}"))
}

fn load_private_key(path: &Path) -> Result<PrivateKeyDer<'static>, String> {
    let bytes = fs::read(path).map_err(|e| format!("read key {}: {e}", path.display()))?;
    if path.extension().and_then(|s| s.to_str()) == Some("pk8") {
        return PrivateKeyDer::try_from(bytes).map_err(|e| format!("parse pk8 key: {e}"));
    }
    PrivateKeyDer::from_pem_slice(&bytes).map_err(|e| format!("parse key PEM: {e}"))
}
