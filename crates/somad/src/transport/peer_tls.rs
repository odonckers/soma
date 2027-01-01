//! Pairwise mTLS 1.3 `PeerTls` transport (`ALPN synapse-peer/1`), pinned leaf SPKI verification,
//! RFC 9266 `EXPORTER-Channel-Binding` Ed25519 transcript proofs, atomic `UUIDv5` deduplication,
//! and the 6-step `revoke_enrollment` fail-closed tear-down (`INV-AUTH-09`, `INV-AUTH-10`).

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use rand::RngCore;
use rand::rngs::OsRng;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::{ClientConfig, DigitallySignedStruct, ServerConfig, SignatureScheme};
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use serde::{Deserialize, Serialize};
use synapse::error::ErrorCode;
use synapse::ids::{CommandId, HostId, SERVER_COMMAND_NAMESPACE};
use tokio::sync::Mutex;
use uuid::Uuid;

use crate::authz::{HostSigningKey, PolicyEpochStore};
use crate::fs_util::{
    constant_time_eq, hex_decode, hex_encode, read_json_optional, sha256_hex, write_json_atomic,
};
use crate::transport::paired_tls::{HostTlsIdentity, extract_spki_sha256};

/// ALPN identifier required on all `PeerTls` connections.
pub const PEER_ALPN: &[u8] = b"synapse-peer/1";

/// ALPN identifier for pre-enrollment invite bootstrap and post-revocation receipt-only recovery.
pub const INVITE_ALPN: &[u8] = b"synapse-invite/1";

/// Maximum concurrent unauthenticated connections accepted on `ALPN synapse-invite/1`.
pub const MAX_PRE_AUTH_INVITE_CONNECTIONS: usize = 64;

/// RFC 9266 TLS exporter label for channel binding.
pub const CHANNEL_BINDING_LABEL: &[u8] = b"EXPORTER-Channel-Binding";

/// Maximum concurrent inbound `PeerTls` handlers.
pub const MAX_PEER_HANDLERS: usize = 16;

/// Persisted peer enrollment entry (`<state_dir>/peers.json`, `0600`).
/// Stores **only** the SHA-256 digest of the one-time `spt_<64-hex>` enrollment secret.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PeerEnrollmentRecord {
    pub alias: String,
    pub host_id: Uuid,
    pub daemon_name: String,
    pub endpoint: String,
    pub enrollment_id: Uuid,
    pub grant_revision: u64,
    pub tls_spki_sha256: String,
    pub ed25519_pubkey_hex: String,
    pub ed25519_pubkey_sha256: String,
    pub spt_sha256: String,
}

/// Wire frame exchanged immediately after mTLS handshake on `synapse-peer/1`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PeerAuthProof {
    pub host_id: Uuid,
    pub daemon_name: String,
    pub enrollment_id: Uuid,
    pub spt_proof_sha256: String,
    pub channel_binding_sig_hex: String,
}

/// Application-level federated handoff request carried over verified mTLS 1.3 `synapse-peer/1`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PeerHandoffRequest {
    pub auth: PeerAuthProof,
    pub sender_command_id: CommandId,
    pub sender_kind: crate::config::PrincipalKind,
    pub sender_id: Uuid,
    pub target_bot_slug: String,
    pub issue_id: synapse::ids::IssueId,
    pub hops: u8,
}

/// Application-level federated `GroupRoom` chat message carried over verified mTLS 1.3 `synapse-peer/1`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PeerGroupChatRequest {
    pub auth: PeerAuthProof,
    pub sender_command_id: CommandId,
    pub sender_id: Uuid,
    pub sender_slug: String,
    pub thread_id: synapse::ids::ThreadId,
    pub text: String,
    pub expected_roster_revision: u64,
    pub expected_settings_revision: u64,
    #[serde(default)]
    pub human_only: bool,
    #[serde(default)]
    pub hops: u8,
}

/// Untagged inbound message union preserving backwards compatibility with `PeerHandoffRequest`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(untagged)]
pub enum PeerInboundMessage {
    GroupChat(PeerGroupChatRequest),
    Handoff(PeerHandoffRequest),
}

/// Application-level receipt returned by a receiving `somad` over `synapse-peer/1`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PeerHandoffResponse {
    pub ok: bool,
    pub code: Option<ErrorCode>,
    pub dedup_id: Uuid,
    pub receipt_hash: Option<String>,
}

/// Peer revocation acknowledgement target (typically `engramd` via `engram_bridge`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RevokeOutcome {
    /// All 6 steps completed and `engramd` durably acknowledged the new generation floor.
    Completed { new_generation: u64 },
    /// Step 5 failed/timed out; `pending_invalidation` remains durably set on disk.
    PendingEngramAck { new_generation: u64 },
    /// Step 1 `fsync` failed; peer subsystem forced offline fail-closed.
    OfflineFailClosed,
}

/// Durable peer registry supporting offline fail-closed mode on uncertain `fsync`,
/// coordinating concurrent writers across processes via `<state_dir>/peers.lock`.
#[derive(Clone)]
pub struct PeerRegistry {
    path: PathBuf,
    lock_path: PathBuf,
    offline_fail_closed: Arc<AtomicBool>,
    entries: Arc<Mutex<BTreeMap<String, PeerEnrollmentRecord>>>,
    live_pinned_spkis: Arc<std::sync::RwLock<BTreeSet<String>>>,
}

impl PeerRegistry {
    pub fn open(state_dir: &Path) -> std::io::Result<Self> {
        let path = state_dir.join("peers.json");
        let lock_path = state_dir.join("peers.lock");
        let entries: BTreeMap<String, PeerEnrollmentRecord> =
            read_json_optional(&path)?.unwrap_or_default();
        let initial_spkis = entries
            .values()
            .map(|r| r.tls_spki_sha256.clone())
            .collect();
        Ok(Self {
            path,
            lock_path,
            offline_fail_closed: Arc::new(AtomicBool::new(false)),
            entries: Arc::new(Mutex::new(entries)),
            live_pinned_spkis: Arc::new(std::sync::RwLock::new(initial_spkis)),
        })
    }

    async fn mutate_locked<T, F>(&self, f: F) -> std::io::Result<T>
    where
        F: FnOnce(&mut BTreeMap<String, PeerEnrollmentRecord>) -> (T, bool),
    {
        let mut guard = self.entries.lock().await;
        let lock_file = std::fs::OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(&self.lock_path)
            .inspect_err(|_| self.mark_offline_fail_closed())?;
        lock_file
            .lock()
            .inspect_err(|_| self.mark_offline_fail_closed())?;
        let mut latest: BTreeMap<String, PeerEnrollmentRecord> =
            match read_json_optional(&self.path) {
                Ok(Some(map)) => map,
                Ok(None) => BTreeMap::new(),
                Err(err) => {
                    let _ = lock_file.unlock();
                    self.mark_offline_fail_closed();
                    return Err(err);
                }
            };
        let (out, dirty) = f(&mut latest);
        if dirty && let Err(err) = write_json_atomic(&self.path, &latest) {
            let _ = lock_file.unlock();
            self.mark_offline_fail_closed();
            return Err(err);
        }
        let updated_spkis: BTreeSet<String> =
            latest.values().map(|r| r.tls_spki_sha256.clone()).collect();
        if let Ok(mut live) = self.live_pinned_spkis.write() {
            *live = updated_spkis;
        }
        *guard = latest;
        let _ = lock_file.unlock();
        Ok(out)
    }

    pub fn is_offline_fail_closed(&self) -> bool {
        self.offline_fail_closed.load(Ordering::SeqCst)
    }

    pub fn mark_offline_fail_closed(&self) {
        self.offline_fail_closed.store(true, Ordering::SeqCst);
    }

    /// Enrolls a new peer with `grant_revision = 1` and a freshly minted `spt_<64-hex>` secret.
    pub async fn enroll(
        &self,
        alias: String,
        host_id: Uuid,
        daemon_name: String,
        endpoint: String,
        tls_spki_sha256: String,
        ed25519_pubkey_hex: String,
    ) -> std::io::Result<(PeerEnrollmentRecord, String)> {
        let mut spt_raw = [0u8; 32];
        OsRng.fill_bytes(&mut spt_raw);
        let spt_secret = format!("spt_{}", hex_encode(&spt_raw));
        let spt_sha256 = sha256_hex(spt_secret.as_bytes());
        let pubkey_bytes = hex_decode(&ed25519_pubkey_hex)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
        let ed25519_pubkey_sha256 = sha256_hex(&pubkey_bytes);
        let record = PeerEnrollmentRecord {
            alias: alias.clone(),
            host_id,
            daemon_name,
            endpoint,
            enrollment_id: Uuid::now_v7(),
            grant_revision: 1,
            tls_spki_sha256,
            ed25519_pubkey_hex,
            ed25519_pubkey_sha256,
            spt_sha256,
        };
        let rec_clone = record.clone();
        self.mutate_locked(|map| {
            map.insert(alias, rec_clone);
            ((), true)
        })
        .await?;
        Ok((record, spt_secret))
    }

    pub async fn list(&self) -> Vec<PeerEnrollmentRecord> {
        self.entries.lock().await.values().cloned().collect()
    }

    pub async fn get(&self, alias: &str) -> Option<PeerEnrollmentRecord> {
        self.entries.lock().await.get(alias).cloned()
    }

    /// Reloads fresh `peers.json` under the cross-process lock, refreshes the in-memory cache,
    /// and returns the current enrollment record for `alias`.
    pub async fn reload_and_get(
        &self,
        alias: &str,
    ) -> std::io::Result<Option<PeerEnrollmentRecord>> {
        self.mutate_locked(|map| (map.get(alias).cloned(), false))
            .await
    }

    pub async fn get_by_enrollment(&self, enrollment_id: Uuid) -> Option<PeerEnrollmentRecord> {
        self.entries
            .lock()
            .await
            .values()
            .find(|r| r.enrollment_id == enrollment_id)
            .cloned()
    }

    pub async fn remove_and_persist(
        &self,
        alias: &str,
    ) -> std::io::Result<Option<PeerEnrollmentRecord>> {
        self.mutate_locked(|map| {
            let removed = map.remove(alias);
            let dirty = removed.is_some();
            (removed, dirty)
        })
        .await
    }

    /// Removes only the entry matching `enrollment_id` (preserving any newer enrollment for the
    /// same alias) and persists atomically with `fsync`.
    pub async fn remove_enrollment_and_persist(
        &self,
        enrollment_id: Uuid,
    ) -> std::io::Result<Option<PeerEnrollmentRecord>> {
        self.mutate_locked(|map| {
            let alias = map
                .iter()
                .find(|(_, r)| r.enrollment_id == enrollment_id)
                .map(|(k, _)| k.clone());
            let Some(alias) = alias else {
                return (None, false);
            };
            let removed = map.remove(&alias);
            let dirty = removed.is_some();
            (removed, dirty)
        })
        .await
    }

    /// Returns a live shared handle to the pinned SPKI SHA-256 set updated atomically on
    /// every enrollment, removal, and reload.
    pub fn live_pinned_spkis(&self) -> Arc<std::sync::RwLock<BTreeSet<String>>> {
        Arc::clone(&self.live_pinned_spkis)
    }

    pub async fn pinned_spkis(&self) -> Vec<String> {
        self.entries
            .lock()
            .await
            .values()
            .map(|r| r.tls_spki_sha256.clone())
            .collect()
    }
}

/// Computes the deterministic cross-server deduplication `UUIDv5` (`UUIDv5(sender_host_id, sender_command_id)`).
pub fn peer_dedup_command_id(sender_host_id: HostId, sender_command_id: CommandId) -> Uuid {
    let mut key = Vec::with_capacity(32);
    key.extend_from_slice(sender_host_id.as_uuid().as_bytes());
    key.extend_from_slice(sender_command_id.as_uuid().as_bytes());
    let _ = SERVER_COMMAND_NAMESPACE;
    Uuid::new_v5(&sender_host_id.as_uuid(), &key)
}

/// Exports 32-byte RFC 9266 `EXPORTER-Channel-Binding` material from an active TLS 1.3 connection.
pub fn export_channel_binding(
    conn: &rustls::ConnectionCommon<impl rustls::SideData>,
) -> std::io::Result<[u8; 32]> {
    let mut out = [0u8; 32];
    conn.export_keying_material(&mut out, CHANNEL_BINDING_LABEL, None)
        .map_err(|e| std::io::Error::other(format!("export_keying_material failed: {e}")))?;
    Ok(out)
}

/// Builds a `PeerAuthProof` signing the 32-byte RFC 9266 channel binding with the host Ed25519 key.
pub fn build_peer_auth_proof(
    host_id: Uuid,
    daemon_name: &str,
    enrollment_id: Uuid,
    signing_key: &HostSigningKey,
    channel_binding: &[u8; 32],
    spt_secret: &str,
) -> PeerAuthProof {
    let spt_sha256 = sha256_hex(spt_secret.as_bytes());
    let mut transcript = Vec::with_capacity(32 + spt_sha256.len());
    transcript.extend_from_slice(channel_binding);
    transcript.extend_from_slice(spt_sha256.as_bytes());
    let sig = signing_key.sign(&transcript);
    PeerAuthProof {
        host_id,
        daemon_name: daemon_name.to_owned(),
        enrollment_id,
        spt_proof_sha256: spt_sha256,
        channel_binding_sig_hex: hex_encode(&sig),
    }
}

/// Verifies an inbound `PeerAuthProof` against pinned enrollment record and channel binding.
pub fn verify_peer_auth_proof(
    record: &PeerEnrollmentRecord,
    proof: &PeerAuthProof,
    channel_binding: &[u8; 32],
) -> Result<(), ErrorCode> {
    if proof.host_id != record.host_id || proof.enrollment_id != record.enrollment_id {
        return Err(ErrorCode::Unauthenticated);
    }
    if !constant_time_eq(
        proof.spt_proof_sha256.as_bytes(),
        record.spt_sha256.as_bytes(),
    ) {
        return Err(ErrorCode::Unauthenticated);
    }
    let pubkey_bytes = hex_decode(&record.ed25519_pubkey_hex).map_err(|_| ErrorCode::Malformed)?;
    let pubkey_arr: [u8; 32] = pubkey_bytes.try_into().map_err(|_| ErrorCode::Malformed)?;
    let vk = VerifyingKey::from_bytes(&pubkey_arr).map_err(|_| ErrorCode::Unauthenticated)?;

    let sig_bytes = hex_decode(&proof.channel_binding_sig_hex).map_err(|_| ErrorCode::Malformed)?;
    let sig_arr: [u8; 64] = sig_bytes.try_into().map_err(|_| ErrorCode::Malformed)?;
    let sig = Signature::from_bytes(&sig_arr);

    let mut transcript = Vec::with_capacity(32 + proof.spt_proof_sha256.len());
    transcript.extend_from_slice(channel_binding);
    transcript.extend_from_slice(proof.spt_proof_sha256.as_bytes());
    vk.verify(&transcript, &sig)
        .map_err(|_| ErrorCode::Unauthenticated)
}

/// Executes the exact 6-step `revoke_enrollment` tear-down (`INV-AUTH-10`, §5.3).
///
/// 1. `fsync` updated registry + bumped `policy_generation` + `pending_invalidation = true`.
/// 2. Close active `PeerTls` sockets bound to `enrollment_id`.
/// 3. Emit `ResyncFrame { reason: VisibilityRevoked }` on affected client streams.
/// 4. Cancel queued/staged unstarted peer turns.
/// 5. Push `InvalidatePolicyGeneration` to `engramd` and await durable ack.
/// 6. Clear `pending_invalidation` with `fsync` and acknowledge completion.
#[allow(clippy::too_many_arguments)]
pub async fn revoke_enrollment<FClose, FResync, FCancel, FNotify>(
    registry: &PeerRegistry,
    epoch_store: &Mutex<PolicyEpochStore>,
    alias: &str,
    enrollment_id: Uuid,
    close_sockets: FClose,
    emit_resync: FResync,
    cancel_queued_turns: FCancel,
    notify_engram: FNotify,
) -> RevokeOutcome
where
    FClose: FnOnce(Uuid),
    FResync: FnOnce(Uuid),
    FCancel: FnOnce(Uuid),
    FNotify: Future<Output = bool>,
{
    // Step 1: persist registry removal + bumped policy_generation + pending_invalidation = true.
    let removed = registry.remove_and_persist(alias).await;
    if removed.is_err() {
        registry.mark_offline_fail_closed();
        return RevokeOutcome::OfflineFailClosed;
    }
    let new_gen = {
        let mut guard = epoch_store.lock().await;
        if let Ok(g) = guard.begin_revocation(enrollment_id) {
            g
        } else {
            registry.mark_offline_fail_closed();
            return RevokeOutcome::OfflineFailClosed;
        }
    };

    // Step 2: immediately drop active PeerTls sockets bound to enrollment_id.
    close_sockets(enrollment_id);

    // Step 3: emit ResyncFrame { reason: VisibilityRevoked }.
    emit_resync(enrollment_id);

    // Step 4: cancel queued/staged unstarted peer turns.
    cancel_queued_turns(enrollment_id);

    // Step 5: push InvalidatePolicyGeneration to engramd and wait for durable ack.
    let engram_acked = notify_engram.await;
    if !engram_acked {
        return RevokeOutcome::PendingEngramAck {
            new_generation: new_gen,
        };
    }

    // Step 6: clear pending_invalidation with fsync.
    {
        let mut guard = epoch_store.lock().await;
        if guard.complete_revocation(enrollment_id).is_err() {
            registry.mark_offline_fail_closed();
            return RevokeOutcome::OfflineFailClosed;
        }
    }
    RevokeOutcome::Completed {
        new_generation: new_gen,
    }
}

/// Builds a strict TLS 1.3 mTLS `ServerConfig` enforcing ALPN `synapse-peer/1` and pinned client SPKIs.
pub fn build_peer_server_config(
    identity: &HostTlsIdentity,
    pinned_client_spkis: Vec<String>,
) -> std::io::Result<Arc<ServerConfig>> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let verifier = Arc::new(PinnedSpkiClientVerifier {
        pinned_spkis: pinned_client_spkis,
        provider: provider.clone(),
    });
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(identity.key_der.clone()));
    let mut cfg = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| std::io::Error::other(format!("peer TLS 1.3 config failed: {e}")))?
        .with_client_cert_verifier(verifier)
        .with_single_cert(vec![identity.cert_der.clone()], key)
        .map_err(|e| std::io::Error::other(format!("peer TLS cert config failed: {e}")))?;
    cfg.alpn_protocols = vec![PEER_ALPN.to_vec()];
    cfg.max_early_data_size = 0;
    Ok(Arc::new(cfg))
}

/// Builds a strict TLS 1.3 mTLS `ClientConfig` enforcing ALPN `synapse-peer/1` and pinned server SPKI.
pub fn build_peer_client_config(
    identity: &HostTlsIdentity,
    expected_server_spki_hex: String,
) -> std::io::Result<Arc<ClientConfig>> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let verifier = Arc::new(PinnedSpkiServerVerifier {
        expected_spki_hex: expected_server_spki_hex,
        provider: provider.clone(),
    });
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(identity.key_der.clone()));
    let mut cfg = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| std::io::Error::other(format!("peer client TLS 1.3 config failed: {e}")))?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_client_auth_cert(vec![identity.cert_der.clone()], key)
        .map_err(|e| std::io::Error::other(format!("peer client cert config failed: {e}")))?;
    cfg.alpn_protocols = vec![PEER_ALPN.to_vec()];
    cfg.enable_early_data = false;
    Ok(Arc::new(cfg))
}

/// Builds a strict TLS 1.3 mTLS `ServerConfig` backed by a live `RwLock<BTreeSet<String>>`
/// so enrollments and revocations take effect immediately without restarting `somad`.
pub fn build_peer_server_config_dynamic(
    identity: &HostTlsIdentity,
    pinned_client_spkis: Arc<std::sync::RwLock<BTreeSet<String>>>,
) -> std::io::Result<Arc<ServerConfig>> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let verifier = Arc::new(DynamicPinnedSpkiClientVerifier {
        pinned_spkis: pinned_client_spkis,
        provider: provider.clone(),
    });
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(identity.key_der.clone()));
    let mut cfg = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| std::io::Error::other(format!("peer TLS 1.3 config failed: {e}")))?
        .with_client_cert_verifier(verifier)
        .with_single_cert(vec![identity.cert_der.clone()], key)
        .map_err(|e| std::io::Error::other(format!("peer TLS cert config failed: {e}")))?;
    cfg.alpn_protocols = vec![PEER_ALPN.to_vec()];
    cfg.max_early_data_size = 0;
    Ok(Arc::new(cfg))
}

/// Builds a TLS 1.3 `ServerConfig` for `ALPN synapse-invite/1` (server-pinned invite bootstrap
/// and post-revocation receipt-only recovery; no client cert required at TLS layer).
pub fn build_invite_server_config(
    identity: &HostTlsIdentity,
) -> std::io::Result<Arc<ServerConfig>> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(identity.key_der.clone()));
    let mut cfg = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| std::io::Error::other(format!("invite TLS 1.3 config failed: {e}")))?
        .with_no_client_auth()
        .with_single_cert(vec![identity.cert_der.clone()], key)
        .map_err(|e| std::io::Error::other(format!("invite TLS cert config failed: {e}")))?;
    cfg.alpn_protocols = vec![INVITE_ALPN.to_vec()];
    cfg.max_early_data_size = 0;
    Ok(Arc::new(cfg))
}

/// Builds a TLS 1.3 `ClientConfig` for `ALPN synapse-invite/1` pinning the host's leaf SPKI.
pub fn build_invite_client_config(
    expected_server_spki_hex: String,
) -> std::io::Result<Arc<ClientConfig>> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let verifier = Arc::new(PinnedSpkiServerVerifier {
        expected_spki_hex: expected_server_spki_hex,
        provider: provider.clone(),
    });
    let mut cfg = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| std::io::Error::other(format!("invite client TLS 1.3 config failed: {e}")))?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    cfg.alpn_protocols = vec![INVITE_ALPN.to_vec()];
    cfg.enable_early_data = false;
    Ok(Arc::new(cfg))
}

#[derive(Debug)]
struct DynamicPinnedSpkiClientVerifier {
    pinned_spkis: Arc<std::sync::RwLock<BTreeSet<String>>>,
    provider: Arc<rustls::crypto::CryptoProvider>,
}

impl ClientCertVerifier for DynamicPinnedSpkiClientVerifier {
    fn root_hint_subjects(&self) -> &[rustls::DistinguishedName] {
        &[]
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _now: UnixTime,
    ) -> Result<ClientCertVerified, rustls::Error> {
        let actual_hex = hex_encode(&extract_spki_sha256(end_entity.as_ref()));
        let guard = self
            .pinned_spkis
            .read()
            .map_err(|_| rustls::Error::General("peer SPKI lock poisoned".to_owned()))?;
        if guard
            .iter()
            .any(|pin| constant_time_eq(pin.as_bytes(), actual_hex.as_bytes()))
        {
            Ok(ClientCertVerified::assertion())
        } else {
            Err(rustls::Error::General(
                "client leaf SPKI does not match any pinned peer enrollment".to_owned(),
            ))
        }
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::General(
            "TLS 1.2 forbidden on PeerTls".to_owned(),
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
struct PinnedSpkiClientVerifier {
    pinned_spkis: Vec<String>,
    provider: Arc<rustls::crypto::CryptoProvider>,
}

impl ClientCertVerifier for PinnedSpkiClientVerifier {
    fn root_hint_subjects(&self) -> &[rustls::DistinguishedName] {
        &[]
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _now: UnixTime,
    ) -> Result<ClientCertVerified, rustls::Error> {
        let actual_hex = hex_encode(&extract_spki_sha256(end_entity.as_ref()));
        if self
            .pinned_spkis
            .iter()
            .any(|pin| constant_time_eq(pin.as_bytes(), actual_hex.as_bytes()))
        {
            Ok(ClientCertVerified::assertion())
        } else {
            Err(rustls::Error::General(
                "client leaf SPKI does not match any pinned peer enrollment".to_owned(),
            ))
        }
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::General(
            "TLS 1.2 forbidden on PeerTls".to_owned(),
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
struct PinnedSpkiServerVerifier {
    expected_spki_hex: String,
    provider: Arc<rustls::crypto::CryptoProvider>,
}

impl ServerCertVerifier for PinnedSpkiServerVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let actual_hex = hex_encode(&extract_spki_sha256(end_entity.as_ref()));
        if constant_time_eq(self.expected_spki_hex.as_bytes(), actual_hex.as_bytes()) {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(rustls::Error::General(
                "server leaf SPKI does not match pinned peer enrollment".to_owned(),
            ))
        }
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::General(
            "TLS 1.2 forbidden on PeerTls".to_owned(),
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
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}
