//! TLS connector construction with SHA-256 certificate pinning, pairing capture, and CA roots.

use std::sync::{Arc, Mutex};

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{
    ClientConfig, DigitallySignedStruct, Error as TlsError, RootCertStore, SignatureScheme,
};
use sha2::{Digest, Sha256};
use synapse::ids::CertFingerprint;
use tokio_rustls::TlsConnector;

use crate::config::TlsClientConfig;
use crate::error::ClientError;

/// Shared slot populated with the SHA-256 digest of the peer's raw DER leaf certificate.
#[derive(Debug, Clone, Default)]
pub struct CapturedCertDigest(Arc<Mutex<Option<[u8; 32]>>>);

impl CapturedCertDigest {
    /// Returns the captured raw SHA-256 digest, if a TLS handshake completed.
    pub fn get(&self) -> Option<[u8; 32]> {
        *self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Returns the captured digest formatted as a Synapse [`CertFingerprint`].
    pub fn fingerprint(&self) -> Option<CertFingerprint> {
        self.get()
            .and_then(|digest| CertFingerprint::parse(&hex_encode(&digest)).ok())
    }

    fn set(&self, digest: [u8; 32]) {
        *self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(digest);
    }
}

/// Prepared TLS connector paired with the peer leaf certificate digest handle.
pub struct PreparedTls {
    pub connector: TlsConnector,
    pub server_name: ServerName<'static>,
    pub peer_digest: CapturedCertDigest,
}

/// Builds a fail-closed `tokio_rustls::TlsConnector` from [`TlsClientConfig`].
pub fn build_tls_connector(cfg: &TlsClientConfig) -> Result<PreparedTls, ClientError> {
    let server_name = ServerName::try_from(cfg.server_name.clone())
        .map_err(|_| ClientError::Tls(format!("invalid TLS server name '{}'", cfg.server_name)))?;

    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let peer_digest = CapturedCertDigest::default();

    let client_config = if let Some(pinned) = cfg.pinned_cert_sha256 {
        let verifier = Arc::new(FingerprintVerifier {
            expected: Some(pinned),
            capture: peer_digest.clone(),
            provider: Arc::clone(&provider),
        });
        ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|err| ClientError::Tls(err.to_string()))?
            .dangerous()
            .with_custom_certificate_verifier(verifier)
            .with_no_client_auth()
    } else if cfg.pairing_mode {
        let verifier = Arc::new(FingerprintVerifier {
            expected: None,
            capture: peer_digest.clone(),
            provider: Arc::clone(&provider),
        });
        ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|err| ClientError::Tls(err.to_string()))?
            .dangerous()
            .with_custom_certificate_verifier(verifier)
            .with_no_client_auth()
    } else if let Some(ca_pem) = &cfg.ca_pem {
        let roots = load_root_store(ca_pem)?;
        let inner = rustls::client::WebPkiServerVerifier::builder_with_provider(
            Arc::new(roots),
            Arc::clone(&provider),
        )
        .build()
        .map_err(|err| ClientError::Tls(err.to_string()))?;
        let verifier = Arc::new(CapturingWebPkiVerifier {
            inner,
            capture: peer_digest.clone(),
        });
        ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|err| ClientError::Tls(err.to_string()))?
            .dangerous()
            .with_custom_certificate_verifier(verifier)
            .with_no_client_auth()
    } else {
        return Err(ClientError::Tls(
            "TLS config requires pinned_cert_sha256, ca_pem, or pairing_mode".to_owned(),
        ));
    };

    Ok(PreparedTls {
        connector: TlsConnector::from(Arc::new(client_config)),
        server_name,
        peer_digest,
    })
}

fn load_root_store(pem: &[u8]) -> Result<RootCertStore, ClientError> {
    let mut store = RootCertStore::empty();
    let mut cursor = pem;
    let mut count = 0usize;
    for item in rustls_pki_types::pem::PemObject::pem_slice_iter(cursor) {
        let cert: CertificateDer<'static> =
            item.map_err(|err| ClientError::Tls(format!("invalid CA PEM certificate: {err}")))?;
        store
            .add(cert)
            .map_err(|err| ClientError::Tls(format!("failed to add CA cert: {err}")))?;
        count += 1;
    }
    let _ = &mut cursor;
    if count == 0 {
        return Err(ClientError::Tls(
            "CA PEM bundle contained no certificates".to_owned(),
        ));
    }
    Ok(store)
}

#[derive(Debug)]
struct FingerprintVerifier {
    expected: Option<[u8; 32]>,
    capture: CapturedCertDigest,
    provider: Arc<rustls::crypto::CryptoProvider>,
}

impl ServerCertVerifier for FingerprintVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, TlsError> {
        let digest = sha256_bytes(end_entity.as_ref());
        if let Some(expected) = self.expected
            && !constant_time_eq(&expected, &digest)
        {
            return Err(TlsError::General(
                "server certificate SHA-256 fingerprint mismatch".to_owned(),
            ));
        }
        self.capture.set(digest);
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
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

#[derive(Debug)]
struct CapturingWebPkiVerifier {
    inner: Arc<dyn ServerCertVerifier>,
    capture: CapturedCertDigest,
}

impl ServerCertVerifier for CapturingWebPkiVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, TlsError> {
        let verified = self.inner.verify_server_cert(
            end_entity,
            intermediates,
            server_name,
            ocsp_response,
            now,
        )?;
        self.capture.set(sha256_bytes(end_entity.as_ref()));
        Ok(verified)
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}

/// Computes the raw SHA-256 digest of a byte slice.
pub fn sha256_bytes(bytes: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hasher.finalize().into()
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn constant_time_eq(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}
