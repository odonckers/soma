//! TLS 1.3 `PairedTls` listener with Crockford pairing codes, mutual HMAC proofs,
//! source/global lockout protection, and `0600` SHA-256-hashed `sdt_` device token storage.

use std::collections::BTreeMap;
use std::fs;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use rand::RngCore;
use rand::rngs::OsRng;
use rcgen::generate_simple_self_signed;
use rustls::ServerConfig;
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use serde::{Deserialize, Serialize};
use synapse::handshake::{
    PAIRING_ALPHABET, client_pairing_proof, normalize_pairing_code, server_pairing_proof,
    verify_pairing_proof,
};
use synapse::ids::CertFingerprint;
use synapse::visibility::ConnectionRole;
use tokio::sync::{Mutex, Semaphore};
use uuid::Uuid;

use crate::fs_util::{
    constant_time_eq, format_unix_secs, hex_encode, now_unix_secs, read_json_optional,
    sha256_bytes, sha256_hex, write_json_atomic, write_private_atomic,
};

/// Maximum concurrent pre-authentication TCP connections.
pub const MAX_PRE_AUTH_CONNECTIONS: usize = 64;

/// Pairing code lifetime (5 minutes).
pub const PAIRING_CODE_TTL_SECS: i64 = 300;

/// Per-source failure threshold before 5-minute lockout.
pub const SOURCE_LOCKOUT_THRESHOLD: u32 = 10;

/// Per-source lockout duration (5 minutes).
pub const SOURCE_LOCKOUT_DURATION: Duration = Duration::from_secs(300);

/// Global failure threshold before all open pairing codes are voided.
pub const GLOBAL_VOID_THRESHOLD: u32 = 1000;

/// Loaded TLS 1.3 host certificate and private key material (`0600` on disk).
#[derive(Clone)]
pub struct HostTlsIdentity {
    pub cert_der: CertificateDer<'static>,
    pub key_der: Vec<u8>,
    pub cert_sha256: [u8; 32],
    pub spki_sha256: [u8; 32],
    pub fingerprint: CertFingerprint,
}

impl HostTlsIdentity {
    /// Loads `host.der`/`host.pk8` or generates a fresh self-signed certificate with `0600` permissions.
    pub fn load_or_generate(
        cert_path: &Path,
        key_path: &Path,
        daemon_name: &str,
    ) -> std::io::Result<Self> {
        let (cert_bytes, key_bytes) = if cert_path.exists() && key_path.exists() {
            (fs::read(cert_path)?, fs::read(key_path)?)
        } else {
            let san = vec![
                daemon_name.to_owned(),
                format!("{daemon_name}.local"),
                "localhost".to_owned(),
                "127.0.0.1".to_owned(),
            ];
            let certified = generate_simple_self_signed(san)
                .map_err(|e| std::io::Error::other(format!("rcgen failed: {e}")))?;
            let cert_bytes = certified.cert.der().to_vec();
            let key_bytes = certified.key_pair.serialize_der();
            write_private_atomic(cert_path, &cert_bytes)?;
            write_private_atomic(key_path, &key_bytes)?;
            (cert_bytes, key_bytes)
        };
        let cert_sha256 = sha256_bytes(&cert_bytes);
        let spki_sha256 = extract_spki_sha256(&cert_bytes);
        let fingerprint = CertFingerprint::parse(&hex_encode(&cert_sha256))
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
        Ok(Self {
            cert_der: CertificateDer::from(cert_bytes),
            key_der: key_bytes,
            cert_sha256,
            spki_sha256,
            fingerprint,
        })
    }

    /// Builds a strict TLS 1.3-only `rustls::ServerConfig` with `0-RTT` disabled.
    pub fn server_config(&self) -> std::io::Result<Arc<ServerConfig>> {
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(self.key_der.clone()));
        let mut cfg = ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|e| std::io::Error::other(format!("rustls TLS 1.3 config failed: {e}")))?
            .with_no_client_auth()
            .with_single_cert(vec![self.cert_der.clone()], key)
            .map_err(|e| std::io::Error::other(format!("rustls cert config failed: {e}")))?;
        cfg.max_early_data_size = 0;
        Ok(Arc::new(cfg))
    }

    /// Returns a `TlsAcceptor` wrapping [`Self::server_config`].
    pub fn acceptor(&self) -> std::io::Result<tokio_rustls::TlsAcceptor> {
        Ok(tokio_rustls::TlsAcceptor::from(self.server_config()?))
    }

    pub fn spki_sha256_hex(&self) -> String {
        hex_encode(&self.spki_sha256)
    }
}

/// Computes SHA-256 of the `SubjectPublicKeyInfo` bytes (falls back to full DER hash if parsing fails).
pub fn extract_spki_sha256(cert_der: &[u8]) -> [u8; 32] {
    // Simple DER extraction of tbsCertificate -> subjectPublicKeyInfo;
    // falls back cleanly to sha256(cert_der) for non-standard encodings.
    if let Some(spki) = try_extract_spki_slice(cert_der) {
        sha256_bytes(spki)
    } else {
        sha256_bytes(cert_der)
    }
}

fn read_der_tlv(data: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let &tag = data.first()?;
    let &len_byte = data.get(1)?;
    let (len, header_len) = if len_byte & 0x80 == 0 {
        (len_byte as usize, 2usize)
    } else {
        let count = (len_byte & 0x7f) as usize;
        if count == 0 || count > 4 || data.len() < 2 + count {
            return None;
        }
        let mut len = 0usize;
        for &b in &data[2..2 + count] {
            len = (len << 8) | (b as usize);
        }
        (len, 2 + count)
    };
    let end = header_len.checked_add(len)?;
    if end > data.len() {
        return None;
    }
    Some((tag, &data[..end], &data[header_len..end]))
}

fn try_extract_spki_slice(cert_der: &[u8]) -> Option<&[u8]> {
    let (tag, _, cert_body) = read_der_tlv(cert_der)?;
    if tag != 0x30 {
        return None;
    }
    let (tbs_tag, _, mut tbs_body) = read_der_tlv(cert_body)?;
    if tbs_tag != 0x30 {
        return None;
    }
    // Skip optional [0] EXPLICIT version.
    if let Some((0xa0, full, _)) = read_der_tlv(tbs_body) {
        tbs_body = &tbs_body[full.len()..];
    }
    // Skip serialNumber, signature, issuer, validity, subject (5 fields).
    for _ in 0..5 {
        let (_, full, _) = read_der_tlv(tbs_body)?;
        tbs_body = &tbs_body[full.len()..];
    }
    // Next element is SubjectPublicKeyInfo (SEQUENCE).
    let (spki_tag, spki_full, _) = read_der_tlv(tbs_body)?;
    (spki_tag == 0x30).then_some(spki_full)
}

/// Persisted paired-device entry (`<state_dir>/devices.json`, `0600`).
/// Stores **only** the SHA-256 digest of the `sdt_<64-hex>` bearer token.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PairedDeviceRecord {
    pub device_id: String,
    pub label: String,
    pub token_sha256: String,
    pub role: ConnectionRole,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub person_id: Option<Uuid>,
    pub paired_at: String,
}

#[derive(Debug, Clone)]
struct OpenPairingCode {
    normalized: String,
    label: String,
    person_id: Option<Uuid>,
    role: Option<ConnectionRole>,
    expires_at_unix: i64,
}

#[derive(Debug, Default)]
struct SourcePenalty {
    failures: u32,
    locked_until: Option<Instant>,
}

/// Canonical rate-limit bucket key: IPv4 exact address or IPv6 `/64` prefix.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum SourceBucket {
    V4([u8; 4]),
    V6Prefix64([u8; 8]),
}

impl SourceBucket {
    pub fn from_ip(ip: IpAddr) -> Self {
        match ip {
            IpAddr::V4(v4) => Self::V4(v4.octets()),
            IpAddr::V6(v6) => {
                let octets = v6.octets();
                let mut prefix = [0u8; 8];
                prefix.copy_from_slice(&octets[..8]);
                Self::V6Prefix64(prefix)
            }
        }
    }
}

struct PairingState {
    open_codes: Vec<OpenPairingCode>,
    devices: BTreeMap<String, PairedDeviceRecord>,
    penalties: BTreeMap<SourceBucket, SourcePenalty>,
    global_failures: u32,
}

/// Manages single-use pairing codes, rate-limit lockouts, and SHA-256-digested `sdt_` tokens.
#[derive(Clone)]
pub struct PairingRegistry {
    devices_path: PathBuf,
    default_role: ConnectionRole,
    failure_delay: Duration,
    pre_auth_sem: Arc<Semaphore>,
    inner: Arc<Mutex<PairingState>>,
}

impl PairingRegistry {
    pub fn open(
        state_dir: &Path,
        default_role: ConnectionRole,
        failure_delay: Duration,
    ) -> std::io::Result<Self> {
        let devices_path = state_dir.join("devices.json");
        let devices: BTreeMap<String, PairedDeviceRecord> =
            read_json_optional(&devices_path)?.unwrap_or_default();
        Ok(Self {
            devices_path,
            default_role,
            failure_delay,
            pre_auth_sem: Arc::new(Semaphore::new(MAX_PRE_AUTH_CONNECTIONS)),
            inner: Arc::new(Mutex::new(PairingState {
                open_codes: Vec::new(),
                devices,
                penalties: BTreeMap::new(),
                global_failures: 0,
            })),
        })
    }

    pub fn try_acquire_pre_auth(&self) -> Option<tokio::sync::OwnedSemaphorePermit> {
        self.pre_auth_sem.clone().try_acquire_owned().ok()
    }

    /// Generates a formatted 16-character Crockford base32 pairing code (`XXXX-XXXX-XXXX-XXXX`).
    pub async fn create_code(
        &self,
        label: String,
        person_id: Option<Uuid>,
        role: Option<ConnectionRole>,
    ) -> (String, String) {
        let mut raw = [0u8; 16];
        OsRng.fill_bytes(&mut raw);
        let mut chars = String::with_capacity(16);
        for b in raw {
            chars.push(PAIRING_ALPHABET[(b as usize) % PAIRING_ALPHABET.len()] as char);
        }
        let formatted = format!(
            "{}-{}-{}-{}",
            &chars[0..4],
            &chars[4..8],
            &chars[8..12],
            &chars[12..16]
        );
        let now = now_unix_secs();
        let expires = now + PAIRING_CODE_TTL_SECS;
        let mut guard = self.inner.lock().await;
        guard.open_codes.retain(|c| c.expires_at_unix > now);
        guard.open_codes.push(OpenPairingCode {
            normalized: chars,
            label,
            person_id,
            role,
            expires_at_unix: expires,
        });
        (formatted, format_unix_secs(expires).as_str().to_owned())
    }

    /// Verifies a client HMAC-SHA256 pairing proof and issues a new `sdt_<64-hex>` device token.
    pub async fn redeem_proof(
        &self,
        source_ip: IpAddr,
        device_name: &str,
        client_proof: &str,
        cert_sha256: &[u8; 32],
    ) -> Result<(String, String, String, ConnectionRole), &'static str> {
        let bucket = SourceBucket::from_ip(source_ip);
        let now = now_unix_secs();
        let now_inst = Instant::now();

        let (matched_code, role, device_id, bearer_token, server_proof) = {
            let mut guard = self.inner.lock().await;
            if let Some(penalty) = guard.penalties.get(&bucket)
                && let Some(until) = penalty.locked_until
                && now_inst < until
            {
                return Err("source temporarily locked out");
            }
            guard.open_codes.retain(|c| c.expires_at_unix > now);

            let mut matched_idx = None;
            for (idx, code) in guard.open_codes.iter().enumerate() {
                if let Ok(expected) = client_pairing_proof(&code.normalized, cert_sha256)
                    && verify_pairing_proof(&expected, client_proof)
                {
                    matched_idx = Some(idx);
                    break;
                }
            }

            let Some(idx) = matched_idx else {
                guard.global_failures = guard.global_failures.saturating_add(1);
                if guard.global_failures >= GLOBAL_VOID_THRESHOLD {
                    guard.open_codes.clear();
                    guard.global_failures = 0;
                }
                let entry = guard.penalties.entry(bucket).or_default();
                entry.failures = entry.failures.saturating_add(1);
                if entry.failures >= SOURCE_LOCKOUT_THRESHOLD {
                    entry.locked_until = Some(now_inst + SOURCE_LOCKOUT_DURATION);
                    entry.failures = 0;
                }
                drop(guard);
                if !self.failure_delay.is_zero() {
                    tokio::time::sleep(self.failure_delay).await;
                }
                return Err("invalid or expired pairing proof");
            };

            let code = guard.open_codes.remove(idx);
            let mut token_bytes = [0u8; 32];
            OsRng.fill_bytes(&mut token_bytes);
            let bearer_token = format!("sdt_{}", hex_encode(&token_bytes));
            let token_sha256 = sha256_hex(bearer_token.as_bytes());
            let device_id = Uuid::now_v7().to_string();
            let role = code
                .role
                .clone()
                .unwrap_or_else(|| self.default_role.clone());
            let person_id = code.person_id;
            let server_proof =
                server_pairing_proof(&code.normalized, cert_sha256).map_err(|_| "proof error")?;

            let record = PairedDeviceRecord {
                device_id: device_id.clone(),
                label: if device_name.is_empty() {
                    code.label
                } else {
                    device_name.to_owned()
                },
                token_sha256,
                role: role.clone(),
                person_id,
                paired_at: format_unix_secs(now).as_str().to_owned(),
            };
            guard.devices.insert(device_id.clone(), record);
            write_json_atomic(&self.devices_path, &guard.devices)
                .map_err(|_| "failed to persist paired device")?;
            (code.normalized, role, device_id, bearer_token, server_proof)
        };
        let _ = matched_code;
        Ok((device_id, bearer_token, server_proof, role))
    }

    /// Authenticates an existing `sdt_<64-hex>` bearer token by constant-time SHA-256 comparison.
    pub async fn authenticate_token(&self, token: &str) -> Option<PairedDeviceRecord> {
        if !token.starts_with("sdt_") {
            return None;
        }
        let digest = sha256_hex(token.as_bytes());
        let guard = self.inner.lock().await;
        for record in guard.devices.values() {
            if constant_time_eq(record.token_sha256.as_bytes(), digest.as_bytes()) {
                return Some(record.clone());
            }
        }
        None
    }

    /// Helper to normalize a pairing code before proof computation.
    pub fn normalize_code(raw: &str) -> Result<String, &'static str> {
        normalize_pairing_code(raw).map_err(|_| "invalid pairing code")
    }
}
