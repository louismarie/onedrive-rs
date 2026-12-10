use crate::audit_log::{record_compliance_event, ComplianceAction};
use crate::auth::REDACTED_MARKER;
use crate::cas::{CasKey, ContentAddressedStore};
use crate::cdc::{
    load_chunked_manifest, reconstruct_bytes, reconstruct_to_file, CdcFileManifest,
    CDC_CHUNK_REF_PREFIX, CDC_MANIFEST_REF_PREFIX,
};
use crate::crypt::constant_time_eq;
use crate::db::SyncDb;
use crate::quickxorhash::hex_encode;
use crate::vault::{hkdf_sha256_32, hmac_sha256, Sha256};
use crate::CoreError;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::Path;
use std::sync::atomic::{compiler_fence, AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Wire protocol identifier for Authenticated LAN Peer-to-Peer FastCDC Block Sync (`ODLP1`).
pub const LAN_SYNC_PROTOCOL_VERSION: &str = "ODLP1";

/// Default TCP port for `onedrive-rs lan-serve`.
pub const DEFAULT_LAN_SYNC_PORT: u16 = 47_821;

/// Default workspace identifier when none is explicitly configured.
pub const DEFAULT_LAN_WORKSPACE_ID: &str = "default";

/// Default TCP read/write timeout for LAN peer connections (10 seconds — generous for slow runners).
pub const DEFAULT_LAN_IO_TIMEOUT_MS: u64 = 10_000;

/// Strict upper bound on any single framed TCP message (16 MiB) to prevent OOM on malformed peers.
pub const MAX_LAN_FRAME_BYTES: usize = 16 * 1024 * 1024;

/// Nonce byte length used in mutual HMAC-SHA256 challenge-response handshakes (256 bits).
pub const LAN_AUTH_NONCE_LEN: usize = 32;

const FRAME_HELLO: u8 = 0x01;
const FRAME_CHALLENGE: u8 = 0x02;
const FRAME_AUTH: u8 = 0x03;
const FRAME_AUTH_OK: u8 = 0x04;
const FRAME_LIST_MANIFESTS: u8 = 0x10;
const FRAME_MANIFEST_LIST: u8 = 0x11;
const FRAME_GET_MANIFEST: u8 = 0x12;
const FRAME_MANIFEST_RESP: u8 = 0x13;
const FRAME_HAVE: u8 = 0x14;
const FRAME_HAVE_ACK: u8 = 0x15;
const FRAME_WANT: u8 = 0x16;
const FRAME_CHUNK: u8 = 0x17;
const FRAME_CHUNK_MISSING: u8 = 0x18;
const FRAME_WANT_DONE: u8 = 0x19;
const FRAME_BYE: u8 = 0x1F;
const FRAME_ERROR: u8 = 0xFF;

static LAN_NONCE_COUNTER: AtomicU64 = AtomicU64::new(1);

/// 256-bit pre-shared workspace key used for mutual HMAC-SHA256 challenge-response authentication
/// between LAN peers. Never transmitted on the wire; redacted in `Debug` and zeroized on `Drop`.
#[derive(Clone)]
pub struct LanWorkspaceKey {
    bytes: [u8; 32],
}

impl fmt::Debug for LanWorkspaceKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("LanWorkspaceKey")
            .field(&REDACTED_MARKER)
            .finish()
    }
}

impl PartialEq for LanWorkspaceKey {
    fn eq(&self, other: &Self) -> bool {
        constant_time_eq(&self.bytes, &other.bytes)
    }
}

impl Eq for LanWorkspaceKey {}

impl Drop for LanWorkspaceKey {
    fn drop(&mut self) {
        self.bytes.fill(0);
        compiler_fence(Ordering::SeqCst);
    }
}

impl LanWorkspaceKey {
    /// Constructs a workspace PSK directly from 32 raw bytes.
    #[must_use]
    pub const fn from_raw(bytes: [u8; 32]) -> Self {
        Self { bytes }
    }

    /// Deterministically derives a 256-bit workspace PSK from `(workspace_id, passphrase)` via HKDF-SHA256.
    pub fn from_passphrase(workspace_id: &str, passphrase: &str) -> Result<Self, CoreError> {
        let ws = workspace_id.trim();
        if ws.is_empty() {
            return Err(CoreError::LanPeerAuth {
                reason: "workspace_id must not be empty".to_string(),
            });
        }
        if passphrase.is_empty() {
            return Err(CoreError::LanPeerAuth {
                reason: "workspace PSK passphrase must not be empty".to_string(),
            });
        }
        let info = format!("onedrive-rs-lan-workspace-psk-v1:{ws}");
        let derived = hkdf_sha256_32(
            b"onedrive-rs-lan-psk-salt-v1",
            passphrase.as_bytes(),
            info.as_bytes(),
        );
        Ok(Self { bytes: derived })
    }

    /// Parses a PSK specification: `hex:<64hex>`, `file:<path>`, or a raw passphrase string.
    pub fn parse_spec(workspace_id: &str, spec: &str) -> Result<Self, CoreError> {
        let trimmed = spec.trim();
        if trimmed.is_empty() {
            return Err(CoreError::LanPeerAuth {
                reason: "LAN workspace PSK must not be empty".to_string(),
            });
        }
        if let Some(hex_str) = trimmed.strip_prefix("hex:") {
            let bytes = decode_hex_32(hex_str.trim())?;
            return Ok(Self { bytes });
        }
        if let Some(path_str) = trimmed.strip_prefix("file:") {
            let content = fs::read_to_string(path_str.trim())?;
            let line = content.trim();
            if let Some(hex_inner) = line.strip_prefix("hex:") {
                let bytes = decode_hex_32(hex_inner.trim())?;
                return Ok(Self { bytes });
            }
            return Self::from_passphrase(workspace_id, line);
        }
        Self::from_passphrase(workspace_id, trimmed)
    }

    /// Returns a 16-char non-sensitive key fingerprint for diagnostics (never exposes raw key material).
    #[must_use]
    pub fn key_fingerprint_hex(&self) -> String {
        let mut h = Sha256::new();
        h.update(b"onedrive-rs-lan-key-fp-v1\0");
        h.update(&self.bytes);
        let digest = h.finalize();
        let full = hex_encode(&digest);
        full.get(..16).unwrap_or(&full).to_string()
    }

    fn as_bytes(&self) -> &[u8; 32] {
        &self.bytes
    }
}

/// Client connection configuration pointing to an authenticated LAN FastCDC peer.
#[derive(Clone, PartialEq, Eq)]
pub struct LanPeerEndpoint {
    pub peer_addr: String,
    pub workspace_id: String,
    pub psk: LanWorkspaceKey,
    pub peer_id: String,
    pub io_timeout_ms: u64,
}

impl fmt::Debug for LanPeerEndpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LanPeerEndpoint")
            .field("peer_addr", &self.peer_addr)
            .field("workspace_id", &self.workspace_id)
            .field("psk", &REDACTED_MARKER)
            .field("peer_id", &self.peer_id)
            .field("io_timeout_ms", &self.io_timeout_ms)
            .finish()
    }
}

impl LanPeerEndpoint {
    /// Creates a new authenticated LAN peer endpoint using default timeout and client peer ID.
    #[must_use]
    pub fn new(
        peer_addr: impl Into<String>,
        workspace_id: impl Into<String>,
        psk: LanWorkspaceKey,
    ) -> Self {
        Self {
            peer_addr: peer_addr.into(),
            workspace_id: workspace_id.into(),
            psk,
            peer_id: "lan-peer-client".to_string(),
            io_timeout_ms: DEFAULT_LAN_IO_TIMEOUT_MS,
        }
    }
}

/// Configuration for `LanPeerServer`.
#[derive(Clone)]
pub struct LanPeerServerConfig {
    pub bind_addr: String,
    pub workspace_id: String,
    pub psk: LanWorkspaceKey,
    pub peer_id: String,
    pub io_timeout_ms: u64,
    /// Optional deterministic cap on total accepted connections (used by CLI `--max-requests` & tests).
    pub max_connections: Option<usize>,
    /// Optional fault-injection hook (for testing): flips 1 bit in the N-th served chunk on the wire.
    pub corrupt_wire_chunk_index: Option<usize>,
}

impl fmt::Debug for LanPeerServerConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LanPeerServerConfig")
            .field("bind_addr", &self.bind_addr)
            .field("workspace_id", &self.workspace_id)
            .field("psk", &REDACTED_MARKER)
            .field("peer_id", &self.peer_id)
            .field("io_timeout_ms", &self.io_timeout_ms)
            .field("max_connections", &self.max_connections)
            .field("corrupt_wire_chunk_index", &self.corrupt_wire_chunk_index)
            .finish()
    }
}

impl LanPeerServerConfig {
    /// Constructs a default `LanPeerServerConfig` bound to `bind_addr` with the given PSK.
    #[must_use]
    pub fn new(
        bind_addr: impl Into<String>,
        workspace_id: impl Into<String>,
        psk: LanWorkspaceKey,
    ) -> Self {
        Self {
            bind_addr: bind_addr.into(),
            workspace_id: workspace_id.into(),
            psk,
            peer_id: "lan-peer-server".to_string(),
            io_timeout_ms: DEFAULT_LAN_IO_TIMEOUT_MS,
            max_connections: None,
            corrupt_wire_chunk_index: None,
        }
    }
}

/// Snapshot of live atomic counters exported by `LanPeerServer`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct LanPeerServerStats {
    pub connections_accepted: u64,
    pub auth_succeeded: u64,
    pub auth_rejected: u64,
    pub unauthenticated_rejected: u64,
    pub protocol_errors: u64,
    pub have_queries: u64,
    pub manifests_served: u64,
    pub chunks_served: u64,
    pub bytes_served: u64,
}

#[derive(Default)]
struct ServerCounters {
    connections_accepted: AtomicU64,
    auth_succeeded: AtomicU64,
    auth_rejected: AtomicU64,
    unauthenticated_rejected: AtomicU64,
    protocol_errors: AtomicU64,
    have_queries: AtomicU64,
    manifests_served: AtomicU64,
    chunks_served: AtomicU64,
    bytes_served: AtomicU64,
    wire_chunk_seq: AtomicUsize,
}

impl ServerCounters {
    fn snapshot(&self) -> LanPeerServerStats {
        LanPeerServerStats {
            connections_accepted: self.connections_accepted.load(Ordering::Relaxed),
            auth_succeeded: self.auth_succeeded.load(Ordering::Relaxed),
            auth_rejected: self.auth_rejected.load(Ordering::Relaxed),
            unauthenticated_rejected: self.unauthenticated_rejected.load(Ordering::Relaxed),
            protocol_errors: self.protocol_errors.load(Ordering::Relaxed),
            have_queries: self.have_queries.load(Ordering::Relaxed),
            manifests_served: self.manifests_served.load(Ordering::Relaxed),
            chunks_served: self.chunks_served.load(Ordering::Relaxed),
            bytes_served: self.bytes_served.load(Ordering::Relaxed),
        }
    }
}

/// Summary of a FastCDC file manifest advertised by a LAN peer.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
pub struct LanManifestSummary {
    pub drive_id: String,
    pub logical_path: String,
    pub total_size: u64,
    pub chunk_count: usize,
    pub file_quickxorhash: String,
    pub file_sha256_hex: String,
}

/// Result of a `HAVE` chunk availability query against a LAN peer.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct LanHaveResponse {
    pub present: Vec<CasKey>,
    pub missing: Vec<String>,
}

/// Result of an authenticated mutual HMAC-SHA256 handshake.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct LanHandshakeInfo {
    pub protocol: String,
    pub workspace_id: String,
    pub server_peer_id: String,
    pub client_nonce_hex: String,
    pub server_nonce_hex: String,
    pub available_manifests: usize,
}

/// Detailed telemetry report returned by `LanPeerClient::pull_file` / `onedrive-rs lan-pull`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct LanPullReport {
    pub peer_addr: String,
    pub server_peer_id: String,
    pub workspace_id: String,
    pub drive_id: String,
    pub logical_path: String,
    pub total_size: u64,
    pub total_chunks: usize,
    pub unique_chunks: usize,
    pub local_reused_chunks: usize,
    pub local_reused_bytes: u64,
    pub lan_pulled_chunks: usize,
    pub lan_pulled_bytes: u64,
    pub wan_bytes_needed: u64,
    pub wan_offload_pct: f64,
    pub complete: bool,
    pub file_quickxorhash: String,
    pub file_sha256_hex: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub missing_on_peer_keys: Vec<CasKey>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub output_path: Option<String>,
}

// ---------------------------------------------------------------------------
// Wire message payloads
// ---------------------------------------------------------------------------

#[derive(Debug, Serialize, Deserialize)]
struct HelloMsg {
    protocol: String,
    workspace_id: String,
    client_peer_id: String,
    client_nonce_hex: String,
}

#[derive(Debug, Serialize, Deserialize)]
struct ChallengeMsg {
    server_peer_id: String,
    workspace_id: String,
    server_nonce_hex: String,
    server_mac_hex: String,
}

#[derive(Debug, Serialize, Deserialize)]
struct AuthMsg {
    client_mac_hex: String,
}

#[derive(Debug, Serialize, Deserialize)]
struct AuthOkMsg {
    server_peer_id: String,
    workspace_id: String,
    manifest_count: usize,
}

#[derive(Debug, Serialize, Deserialize)]
struct ManifestListMsg {
    manifests: Vec<LanManifestSummary>,
}

#[derive(Debug, Serialize, Deserialize)]
struct GetManifestMsg {
    drive_id: String,
    logical_path: String,
}

#[derive(Debug, Serialize, Deserialize)]
struct ManifestRespMsg {
    manifest: CdcFileManifest,
    manifest_mac_hex: String,
}

#[derive(Debug, Serialize, Deserialize)]
struct HaveMsg {
    sha256_list: Vec<String>,
}

#[derive(Debug, Serialize, Deserialize)]
struct WantMsg {
    keys: Vec<CasKey>,
}

#[derive(Debug, Serialize, Deserialize)]
struct ChunkMissingMsg {
    sha256_hex: String,
}

#[derive(Debug, Serialize, Deserialize)]
struct ErrorMsg {
    code: String,
    message: String,
}

// ---------------------------------------------------------------------------
// Pure-Rust HMAC-SHA256 Challenge-Response & Framing Helpers
// ---------------------------------------------------------------------------

fn generate_nonce_32() -> [u8; LAN_AUTH_NONCE_LEN] {
    let mut os_entropy = [0u8; 32];
    #[cfg(unix)]
    {
        if let Ok(mut f) = fs::File::open("/dev/urandom") {
            let _ = f.read_exact(&mut os_entropy);
        }
    }
    let seq = LAN_NONCE_COUNTER.fetch_add(1, Ordering::Relaxed);
    let now_ns = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let mut h = Sha256::new();
    h.update(b"onedrive-rs-lan-nonce-v1\0");
    h.update(&os_entropy);
    h.update(&seq.to_be_bytes());
    h.update(&now_ns.to_be_bytes());
    h.update(&std::process::id().to_be_bytes());
    h.finalize()
}

fn compute_server_auth_mac(
    psk: &LanWorkspaceKey,
    workspace_id: &str,
    client_nonce: &[u8; 32],
    server_nonce: &[u8; 32],
    client_peer_id: &str,
    server_peer_id: &str,
) -> [u8; 32] {
    let mut msg =
        Vec::with_capacity(128 + workspace_id.len() + client_peer_id.len() + server_peer_id.len());
    msg.extend_from_slice(b"ODLP1-SERVER-AUTH\0");
    push_lp(&mut msg, workspace_id.as_bytes());
    msg.extend_from_slice(client_nonce);
    msg.extend_from_slice(server_nonce);
    push_lp(&mut msg, client_peer_id.as_bytes());
    push_lp(&mut msg, server_peer_id.as_bytes());
    hmac_sha256(psk.as_bytes(), &msg)
}

fn compute_client_auth_mac(
    psk: &LanWorkspaceKey,
    workspace_id: &str,
    server_nonce: &[u8; 32],
    client_nonce: &[u8; 32],
    server_peer_id: &str,
    client_peer_id: &str,
) -> [u8; 32] {
    let mut msg =
        Vec::with_capacity(128 + workspace_id.len() + client_peer_id.len() + server_peer_id.len());
    msg.extend_from_slice(b"ODLP1-CLIENT-AUTH\0");
    push_lp(&mut msg, workspace_id.as_bytes());
    msg.extend_from_slice(server_nonce);
    msg.extend_from_slice(client_nonce);
    push_lp(&mut msg, server_peer_id.as_bytes());
    push_lp(&mut msg, client_peer_id.as_bytes());
    hmac_sha256(psk.as_bytes(), &msg)
}

fn derive_session_key(
    psk: &LanWorkspaceKey,
    client_nonce: &[u8; 32],
    server_nonce: &[u8; 32],
) -> [u8; 32] {
    let mut salt = [0u8; 64];
    if let Some(s1) = salt.get_mut(0..32) {
        s1.copy_from_slice(client_nonce);
    }
    if let Some(s2) = salt.get_mut(32..64) {
        s2.copy_from_slice(server_nonce);
    }
    hkdf_sha256_32(&salt, psk.as_bytes(), b"ODLP1-SESSION-v1")
}

fn compute_manifest_mac(
    session_key: &[u8; 32],
    manifest: &CdcFileManifest,
) -> Result<String, CoreError> {
    let canonical = serde_json::to_vec(manifest)?;
    let mut msg = Vec::with_capacity(24 + canonical.len());
    msg.extend_from_slice(b"ODLP1-MANIFEST-v1\0");
    msg.extend_from_slice(&canonical);
    Ok(hex_encode(&hmac_sha256(session_key, &msg)))
}

fn push_lp(buf: &mut Vec<u8>, slice: &[u8]) {
    let len = u32::try_from(slice.len()).unwrap_or(u32::MAX);
    buf.extend_from_slice(&len.to_be_bytes());
    buf.extend_from_slice(slice);
}

fn decode_hex_32(hex_str: &str) -> Result<[u8; 32], CoreError> {
    if hex_str.len() != 64 {
        return Err(CoreError::LanPeerAuth {
            reason: format!(
                "expected 64-char hex digest/key, got {} chars",
                hex_str.len()
            ),
        });
    }
    let bytes = hex_str.as_bytes();
    let mut out = [0u8; 32];
    for i in 0..32usize {
        let hi = bytes
            .get(i * 2)
            .copied()
            .and_then(hex_nibble)
            .ok_or_else(|| CoreError::LanPeerAuth {
                reason: "invalid hex digit in key or MAC".to_string(),
            })?;
        let lo = bytes
            .get(i * 2 + 1)
            .copied()
            .and_then(hex_nibble)
            .ok_or_else(|| CoreError::LanPeerAuth {
                reason: "invalid hex digit in key or MAC".to_string(),
            })?;
        if let Some(slot) = out.get_mut(i) {
            *slot = (hi << 4) | lo;
        }
    }
    Ok(out)
}

const fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn write_frame(stream: &mut TcpStream, kind: u8, payload: &[u8]) -> Result<(), CoreError> {
    if payload.len() > MAX_LAN_FRAME_BYTES {
        return Err(CoreError::LanPeerProtocol {
            reason: format!(
                "outgoing frame payload {} bytes exceeds limit {}",
                payload.len(),
                MAX_LAN_FRAME_BYTES
            ),
        });
    }
    let len_u32 = u32::try_from(payload.len()).map_err(|_| CoreError::LanPeerProtocol {
        reason: "frame length overflow".to_string(),
    })?;
    let mut hdr = [0u8; 5];
    if let Some(s) = hdr.get_mut(0..4) {
        s.copy_from_slice(&len_u32.to_be_bytes());
    }
    if let Some(k) = hdr.get_mut(4) {
        *k = kind;
    }
    stream.write_all(&hdr)?;
    if !payload.is_empty() {
        stream.write_all(payload)?;
    }
    stream.flush()?;
    Ok(())
}

fn write_json_frame<T: Serialize>(
    stream: &mut TcpStream,
    kind: u8,
    value: &T,
) -> Result<(), CoreError> {
    let payload = serde_json::to_vec(value)?;
    write_frame(stream, kind, &payload)
}

fn read_frame(stream: &mut TcpStream) -> Result<(u8, Vec<u8>), CoreError> {
    let mut hdr = [0u8; 5];
    stream.read_exact(&mut hdr)?;
    let len_bytes = [
        hdr.first().copied().unwrap_or(0),
        hdr.get(1).copied().unwrap_or(0),
        hdr.get(2).copied().unwrap_or(0),
        hdr.get(3).copied().unwrap_or(0),
    ];
    let payload_len = usize::try_from(u32::from_be_bytes(len_bytes)).unwrap_or(usize::MAX);
    let kind = hdr.get(4).copied().unwrap_or(0);
    if payload_len > MAX_LAN_FRAME_BYTES {
        return Err(CoreError::LanPeerProtocol {
            reason: format!(
                "incoming frame size {payload_len} exceeds MAX_LAN_FRAME_BYTES ({MAX_LAN_FRAME_BYTES})"
            ),
        });
    }
    let mut payload = vec![0u8; payload_len];
    if payload_len > 0 {
        stream.read_exact(&mut payload)?;
    }
    Ok((kind, payload))
}

fn encode_chunk_payload(key: &CasKey, data: &[u8]) -> Result<Vec<u8>, CoreError> {
    let sha_b = key.sha256_hex.as_bytes();
    let qxh_b = key.quickxorhash.as_bytes();
    let total = 12usize
        .saturating_add(sha_b.len())
        .saturating_add(qxh_b.len())
        .saturating_add(data.len());
    if total > MAX_LAN_FRAME_BYTES {
        return Err(CoreError::LanPeerProtocol {
            reason: format!("chunk payload ({total} bytes) exceeds max frame limit"),
        });
    }
    let mut buf = Vec::with_capacity(total);
    push_lp(&mut buf, sha_b);
    push_lp(&mut buf, qxh_b);
    push_lp(&mut buf, data);
    Ok(buf)
}

fn decode_chunk_payload(payload: &[u8]) -> Result<(CasKey, Vec<u8>), CoreError> {
    let mut cursor = 0usize;
    let sha_bytes = read_lp(payload, &mut cursor)?;
    let qxh_bytes = read_lp(payload, &mut cursor)?;
    let data_bytes = read_lp(payload, &mut cursor)?;
    if cursor != payload.len() {
        return Err(CoreError::LanPeerProtocol {
            reason: "trailing bytes in binary CHUNK frame".to_string(),
        });
    }
    let sha256_hex = std::str::from_utf8(sha_bytes)
        .map_err(|_| CoreError::LanPeerProtocol {
            reason: "non-UTF-8 sha256 in CHUNK frame".to_string(),
        })?
        .to_ascii_lowercase();
    let quickxorhash = std::str::from_utf8(qxh_bytes)
        .map_err(|_| CoreError::LanPeerProtocol {
            reason: "non-UTF-8 quickxorhash in CHUNK frame".to_string(),
        })?
        .to_string();
    let key = CasKey {
        quickxorhash,
        sha256_hex,
    };
    key.validate()?;
    Ok((key, data_bytes.to_vec()))
}

fn read_lp<'a>(buf: &'a [u8], cursor: &mut usize) -> Result<&'a [u8], CoreError> {
    let hdr =
        buf.get(*cursor..cursor.saturating_add(4))
            .ok_or_else(|| CoreError::LanPeerProtocol {
                reason: "truncated length prefix in binary frame".to_string(),
            })?;
    let len = usize::try_from(u32::from_be_bytes([
        hdr.first().copied().unwrap_or(0),
        hdr.get(1).copied().unwrap_or(0),
        hdr.get(2).copied().unwrap_or(0),
        hdr.get(3).copied().unwrap_or(0),
    ]))
    .unwrap_or(usize::MAX);
    *cursor = cursor.saturating_add(4);
    let end = cursor.saturating_add(len);
    let slice = buf
        .get(*cursor..end)
        .ok_or_else(|| CoreError::LanPeerProtocol {
            reason: "truncated field in binary frame".to_string(),
        })?;
    *cursor = end;
    Ok(slice)
}

fn send_error(stream: &mut TcpStream, code: &str, message: &str) {
    let _ = write_json_frame(
        stream,
        FRAME_ERROR,
        &ErrorMsg {
            code: code.to_string(),
            message: message.to_string(),
        },
    );
}

fn enumerate_cas_manifests(
    cas: &ContentAddressedStore,
) -> Result<Vec<LanManifestSummary>, CoreError> {
    let refs = cas.list_refs()?;
    let mut out = Vec::new();
    for r in refs {
        let Some(logical_path) = r.logical_path.strip_prefix(CDC_MANIFEST_REF_PREFIX) else {
            continue;
        };
        let key = CasKey {
            quickxorhash: r.quickxorhash,
            sha256_hex: r.sha256_hex,
        };
        if let Ok(raw) = cas.get_bytes(&key) {
            if let Ok(manifest) = serde_json::from_slice::<CdcFileManifest>(&raw) {
                out.push(LanManifestSummary {
                    drive_id: r.drive_id,
                    logical_path: logical_path.to_string(),
                    total_size: manifest.total_size,
                    chunk_count: manifest.chunks.len(),
                    file_quickxorhash: manifest.file_quickxorhash,
                    file_sha256_hex: manifest.file_sha256_hex,
                });
            }
        }
    }
    out.sort();
    Ok(out)
}

// ---------------------------------------------------------------------------
// Authenticated LAN Peer TCP Server
// ---------------------------------------------------------------------------

/// Pure-Rust authenticated TCP FastCDC chunk peer server backed by a `ContentAddressedStore`.
///
/// Strictly enforces mutual HMAC-SHA256 PSK challenge-response authentication before serving any
/// `LIST_MANIFESTS`, `GET_MANIFEST`, `HAVE`, or `WANT` commands.
pub struct LanPeerServer {
    addr: SocketAddr,
    stop: Arc<AtomicBool>,
    counters: Arc<ServerCounters>,
    handle: Option<JoinHandle<()>>,
}

impl LanPeerServer {
    /// Starts the authenticated LAN peer TCP server in a background thread serving `cas`.
    pub fn start(
        config: LanPeerServerConfig,
        cas: Arc<ContentAddressedStore>,
    ) -> Result<Self, CoreError> {
        let listener = TcpListener::bind(&config.bind_addr)?;
        listener.set_nonblocking(true)?;
        let addr = listener.local_addr()?;
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);
        let counters = Arc::new(ServerCounters::default());
        let counters_bg = Arc::clone(&counters);

        let handle = thread::spawn(move || {
            let mut workers: Vec<JoinHandle<()>> = Vec::new();
            let mut accepted_count = 0usize;

            while !stop_bg.load(Ordering::Relaxed) {
                if let Some(max_c) = config.max_connections {
                    if accepted_count >= max_c {
                        break;
                    }
                }
                match listener.accept() {
                    Ok((stream, _peer_sock)) => {
                        accepted_count += 1;
                        counters_bg
                            .connections_accepted
                            .fetch_add(1, Ordering::Relaxed);
                        let cfg_clone = config.clone();
                        let cas_clone = Arc::clone(&cas);
                        let ctr_clone = Arc::clone(&counters_bg);
                        let jh = thread::spawn(move || {
                            handle_peer_connection(stream, &cfg_clone, &cas_clone, &ctr_clone);
                        });
                        workers.push(jh);
                        // Reap completed worker threads to keep thread count bounded.
                        workers.retain(|w| !w.is_finished());
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }

            for w in workers {
                let _ = w.join();
            }
        });

        Ok(Self {
            addr,
            stop,
            counters,
            handle: Some(handle),
        })
    }

    /// Returns the bound local TCP socket address (resolving ephemeral port `0`).
    #[must_use]
    pub const fn addr(&self) -> SocketAddr {
        self.addr
    }

    /// Returns a live snapshot of authenticated/rejected/served peer statistics.
    #[must_use]
    pub fn stats(&self) -> LanPeerServerStats {
        self.counters.snapshot()
    }

    /// Blocks until the server finishes (useful when `max_connections` is set in CLI `lan-serve`).
    pub fn wait(mut self) -> LanPeerServerStats {
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
        self.counters.snapshot()
    }

    /// Gracefully stops the server listener and joins all active worker threads.
    pub fn shutdown(mut self) -> LanPeerServerStats {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
        self.counters.snapshot()
    }
}

impl Drop for LanPeerServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

fn handle_peer_connection(
    mut stream: TcpStream,
    config: &LanPeerServerConfig,
    cas: &ContentAddressedStore,
    counters: &ServerCounters,
) {
    let _ = stream.set_nonblocking(false);
    let timeout = Duration::from_millis(config.io_timeout_ms.max(100));
    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(timeout));
    let _ = stream.set_nodelay(true);

    // -----------------------------------------------------------------------
    // Phase 1: Mandatory Mutual HMAC-SHA256 Challenge-Response Authentication
    // -----------------------------------------------------------------------
    let (first_kind, first_payload) = match read_frame(&mut stream) {
        Ok(f) => f,
        Err(_) => {
            counters.protocol_errors.fetch_add(1, Ordering::Relaxed);
            return;
        }
    };

    if first_kind != FRAME_HELLO {
        counters
            .unauthenticated_rejected
            .fetch_add(1, Ordering::Relaxed);
        send_error(
            &mut stream,
            "AUTH_REQUIRED",
            "unauthenticated peer rejected: must complete ODLP1 HMAC-SHA256 handshake first",
        );
        return;
    }

    let hello: HelloMsg = match serde_json::from_slice(&first_payload) {
        Ok(h) => h,
        Err(_) => {
            counters.protocol_errors.fetch_add(1, Ordering::Relaxed);
            send_error(&mut stream, "BAD_HELLO", "malformed HELLO payload");
            return;
        }
    };

    if hello.protocol != LAN_SYNC_PROTOCOL_VERSION {
        counters.auth_rejected.fetch_add(1, Ordering::Relaxed);
        send_error(
            &mut stream,
            "PROTOCOL_MISMATCH",
            "unsupported LAN sync protocol version",
        );
        return;
    }

    if hello.workspace_id != config.workspace_id {
        counters.auth_rejected.fetch_add(1, Ordering::Relaxed);
        send_error(
            &mut stream,
            "WORKSPACE_MISMATCH",
            "workspace_id does not match peer workspace",
        );
        return;
    }

    let client_nonce = match decode_hex_32(&hello.client_nonce_hex) {
        Ok(n) => n,
        Err(_) => {
            counters.auth_rejected.fetch_add(1, Ordering::Relaxed);
            send_error(&mut stream, "BAD_NONCE", "invalid 32-byte client nonce");
            return;
        }
    };

    let server_nonce = generate_nonce_32();
    let server_mac = compute_server_auth_mac(
        &config.psk,
        &config.workspace_id,
        &client_nonce,
        &server_nonce,
        &hello.client_peer_id,
        &config.peer_id,
    );

    let challenge = ChallengeMsg {
        server_peer_id: config.peer_id.clone(),
        workspace_id: config.workspace_id.clone(),
        server_nonce_hex: hex_encode(&server_nonce),
        server_mac_hex: hex_encode(&server_mac),
    };
    if write_json_frame(&mut stream, FRAME_CHALLENGE, &challenge).is_err() {
        return;
    }

    let (auth_kind, auth_payload) = match read_frame(&mut stream) {
        Ok(f) => f,
        Err(_) => {
            // Client likely rejected server MAC (wrong key) and closed immediately.
            counters.auth_rejected.fetch_add(1, Ordering::Relaxed);
            return;
        }
    };

    if auth_kind != FRAME_AUTH {
        counters
            .unauthenticated_rejected
            .fetch_add(1, Ordering::Relaxed);
        send_error(
            &mut stream,
            "AUTH_REQUIRED",
            "expected AUTH frame to complete HMAC-SHA256 challenge-response",
        );
        return;
    }

    let auth_msg: AuthMsg = match serde_json::from_slice(&auth_payload) {
        Ok(a) => a,
        Err(_) => {
            counters.auth_rejected.fetch_add(1, Ordering::Relaxed);
            send_error(&mut stream, "AUTH_FAILED", "malformed AUTH payload");
            return;
        }
    };

    let got_client_mac = match decode_hex_32(&auth_msg.client_mac_hex) {
        Ok(m) => m,
        Err(_) => {
            counters.auth_rejected.fetch_add(1, Ordering::Relaxed);
            send_error(&mut stream, "AUTH_FAILED", "invalid client MAC encoding");
            return;
        }
    };

    let expected_client_mac = compute_client_auth_mac(
        &config.psk,
        &config.workspace_id,
        &server_nonce,
        &client_nonce,
        &config.peer_id,
        &hello.client_peer_id,
    );

    if !constant_time_eq(&got_client_mac, &expected_client_mac) {
        counters.auth_rejected.fetch_add(1, Ordering::Relaxed);
        send_error(
            &mut stream,
            "AUTH_FAILED",
            "HMAC-SHA256 workspace PSK verification failed",
        );
        return;
    }

    counters.auth_succeeded.fetch_add(1, Ordering::Relaxed);
    let session_key = derive_session_key(&config.psk, &client_nonce, &server_nonce);
    let manifest_count = enumerate_cas_manifests(cas).map(|m| m.len()).unwrap_or(0);
    if write_json_frame(
        &mut stream,
        FRAME_AUTH_OK,
        &AuthOkMsg {
            server_peer_id: config.peer_id.clone(),
            workspace_id: config.workspace_id.clone(),
            manifest_count,
        },
    )
    .is_err()
    {
        return;
    }

    // -----------------------------------------------------------------------
    // Phase 2: Authenticated FastCDC Manifest / HAVE / WANT Loop
    // -----------------------------------------------------------------------
    loop {
        let (kind, payload) = match read_frame(&mut stream) {
            Ok(f) => f,
            Err(_) => break,
        };

        match kind {
            FRAME_LIST_MANIFESTS => match enumerate_cas_manifests(cas) {
                Ok(manifests) => {
                    if write_json_frame(
                        &mut stream,
                        FRAME_MANIFEST_LIST,
                        &ManifestListMsg { manifests },
                    )
                    .is_err()
                    {
                        break;
                    }
                }
                Err(e) => {
                    send_error(&mut stream, "CAS_ERROR", &e.to_string());
                    break;
                }
            },
            FRAME_GET_MANIFEST => {
                let req: GetManifestMsg = match serde_json::from_slice(&payload) {
                    Ok(r) => r,
                    Err(_) => {
                        counters.protocol_errors.fetch_add(1, Ordering::Relaxed);
                        send_error(&mut stream, "BAD_REQUEST", "malformed GET_MANIFEST");
                        break;
                    }
                };
                match load_chunked_manifest(cas, &req.drive_id, &req.logical_path) {
                    Ok(Some(manifest)) => match compute_manifest_mac(&session_key, &manifest) {
                        Ok(mac_hex) => {
                            counters.manifests_served.fetch_add(1, Ordering::Relaxed);
                            if write_json_frame(
                                &mut stream,
                                FRAME_MANIFEST_RESP,
                                &ManifestRespMsg {
                                    manifest,
                                    manifest_mac_hex: mac_hex,
                                },
                            )
                            .is_err()
                            {
                                break;
                            }
                        }
                        Err(e) => {
                            send_error(&mut stream, "INTERNAL", &e.to_string());
                            break;
                        }
                    },
                    Ok(None) => {
                        send_error(
                            &mut stream,
                            "NOT_FOUND",
                            &format!(
                                "manifest not found for ({}, {})",
                                req.drive_id, req.logical_path
                            ),
                        );
                    }
                    Err(e) => {
                        send_error(&mut stream, "CAS_ERROR", &e.to_string());
                        break;
                    }
                }
            }
            FRAME_HAVE => {
                let req: HaveMsg = match serde_json::from_slice(&payload) {
                    Ok(r) => r,
                    Err(_) => {
                        counters.protocol_errors.fetch_add(1, Ordering::Relaxed);
                        send_error(&mut stream, "BAD_REQUEST", "malformed HAVE payload");
                        break;
                    }
                };
                counters.have_queries.fetch_add(1, Ordering::Relaxed);
                let index = match cas.index_present_blobs_by_sha256() {
                    Ok(idx) => idx,
                    Err(e) => {
                        send_error(&mut stream, "CAS_ERROR", &e.to_string());
                        break;
                    }
                };
                let mut present = Vec::new();
                let mut missing = Vec::new();
                let mut seen = BTreeSet::new();
                for sha in req.sha256_list {
                    let norm = sha.trim().to_ascii_lowercase();
                    if !seen.insert(norm.clone()) {
                        continue;
                    }
                    if let Some(key) = index.get(&norm) {
                        present.push(key.clone());
                    } else {
                        missing.push(norm);
                    }
                }
                present.sort();
                missing.sort();
                if write_json_frame(
                    &mut stream,
                    FRAME_HAVE_ACK,
                    &LanHaveResponse { present, missing },
                )
                .is_err()
                {
                    break;
                }
            }
            FRAME_WANT => {
                let req: WantMsg = match serde_json::from_slice(&payload) {
                    Ok(r) => r,
                    Err(_) => {
                        counters.protocol_errors.fetch_add(1, Ordering::Relaxed);
                        send_error(&mut stream, "BAD_REQUEST", "malformed WANT payload");
                        break;
                    }
                };
                let mut write_failed = false;
                for key in &req.keys {
                    if key.validate().is_err() {
                        send_error(&mut stream, "BAD_KEY", "invalid CasKey in WANT request");
                        write_failed = true;
                        break;
                    }
                    match cas.get_bytes(key) {
                        Ok(mut bytes) => {
                            let chunk_idx = counters.wire_chunk_seq.fetch_add(1, Ordering::Relaxed);
                            if config.corrupt_wire_chunk_index == Some(chunk_idx) {
                                if let Some(first) = bytes.first_mut() {
                                    *first ^= 0x01;
                                } else {
                                    bytes.push(0xFF);
                                }
                            }
                            match encode_chunk_payload(key, &bytes) {
                                Ok(encoded) => {
                                    if write_frame(&mut stream, FRAME_CHUNK, &encoded).is_err() {
                                        write_failed = true;
                                        break;
                                    }
                                    counters.chunks_served.fetch_add(1, Ordering::Relaxed);
                                    counters
                                        .bytes_served
                                        .fetch_add(bytes.len() as u64, Ordering::Relaxed);
                                }
                                Err(e) => {
                                    send_error(&mut stream, "INTERNAL", &e.to_string());
                                    write_failed = true;
                                    break;
                                }
                            }
                        }
                        Err(_) => {
                            if write_json_frame(
                                &mut stream,
                                FRAME_CHUNK_MISSING,
                                &ChunkMissingMsg {
                                    sha256_hex: key.sha256_hex.clone(),
                                },
                            )
                            .is_err()
                            {
                                write_failed = true;
                                break;
                            }
                        }
                    }
                }
                if write_failed {
                    break;
                }
                if write_frame(&mut stream, FRAME_WANT_DONE, &[]).is_err() {
                    break;
                }
            }
            FRAME_BYE => {
                break;
            }
            _ => {
                counters.protocol_errors.fetch_add(1, Ordering::Relaxed);
                send_error(&mut stream, "UNKNOWN_FRAME", "unsupported ODLP1 frame kind");
                break;
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Authenticated LAN Peer TCP Client
// ---------------------------------------------------------------------------

/// Pure-Rust authenticated TCP FastCDC peer client performing mutual HMAC-SHA256 PSK
/// authentication, `HAVE`/`WANT` delta negotiation, per-chunk SHA-256 + QuickXorHash verification,
/// and lossless full-file QuickXorHash reconstruction.
pub struct LanPeerClient {
    endpoint: LanPeerEndpoint,
    stream: TcpStream,
    session_key: [u8; 32],
    handshake: LanHandshakeInfo,
}

impl LanPeerClient {
    /// Connects to `endpoint.peer_addr` and completes mutual HMAC-SHA256 challenge-response auth.
    ///
    /// Strictly rejects wrong workspace PSKs, wrong workspace IDs, or protocol tampering.
    pub fn connect(endpoint: LanPeerEndpoint) -> Result<Self, CoreError> {
        let mut stream = TcpStream::connect(&endpoint.peer_addr)?;
        let timeout = Duration::from_millis(endpoint.io_timeout_ms.max(100));
        stream.set_read_timeout(Some(timeout))?;
        stream.set_write_timeout(Some(timeout))?;
        let _ = stream.set_nodelay(true);

        let client_nonce = generate_nonce_32();
        let client_nonce_hex = hex_encode(&client_nonce);
        write_json_frame(
            &mut stream,
            FRAME_HELLO,
            &HelloMsg {
                protocol: LAN_SYNC_PROTOCOL_VERSION.to_string(),
                workspace_id: endpoint.workspace_id.clone(),
                client_peer_id: endpoint.peer_id.clone(),
                client_nonce_hex: client_nonce_hex.clone(),
            },
        )?;

        let (kind, payload) = read_frame(&mut stream)?;
        if kind == FRAME_ERROR {
            let err: ErrorMsg = serde_json::from_slice(&payload).unwrap_or(ErrorMsg {
                code: "AUTH_FAILED".into(),
                message: "peer rejected HELLO".into(),
            });
            return Err(CoreError::LanPeerAuth {
                reason: format!("{}: {}", err.code, err.message),
            });
        }
        if kind != FRAME_CHALLENGE {
            return Err(CoreError::LanPeerProtocol {
                reason: format!("expected CHALLENGE frame (0x02), got 0x{kind:02x}"),
            });
        }

        let challenge: ChallengeMsg = serde_json::from_slice(&payload)?;
        if challenge.workspace_id != endpoint.workspace_id {
            return Err(CoreError::LanPeerAuth {
                reason: "peer challenge workspace_id mismatch".to_string(),
            });
        }
        let server_nonce = decode_hex_32(&challenge.server_nonce_hex)?;
        let got_server_mac = decode_hex_32(&challenge.server_mac_hex)?;
        let expected_server_mac = compute_server_auth_mac(
            &endpoint.psk,
            &endpoint.workspace_id,
            &client_nonce,
            &server_nonce,
            &endpoint.peer_id,
            &challenge.server_peer_id,
        );
        if !constant_time_eq(&got_server_mac, &expected_server_mac) {
            return Err(CoreError::LanPeerAuth {
                reason: "mutual auth failed: server HMAC-SHA256 challenge mismatch (wrong workspace PSK)"
                    .to_string(),
            });
        }

        let client_mac = compute_client_auth_mac(
            &endpoint.psk,
            &endpoint.workspace_id,
            &server_nonce,
            &client_nonce,
            &challenge.server_peer_id,
            &endpoint.peer_id,
        );
        write_json_frame(
            &mut stream,
            FRAME_AUTH,
            &AuthMsg {
                client_mac_hex: hex_encode(&client_mac),
            },
        )?;

        let (ok_kind, ok_payload) = read_frame(&mut stream)?;
        if ok_kind == FRAME_ERROR {
            let err: ErrorMsg = serde_json::from_slice(&ok_payload).unwrap_or(ErrorMsg {
                code: "AUTH_FAILED".into(),
                message: "peer rejected AUTH".into(),
            });
            return Err(CoreError::LanPeerAuth {
                reason: format!("{}: {}", err.code, err.message),
            });
        }
        if ok_kind != FRAME_AUTH_OK {
            return Err(CoreError::LanPeerProtocol {
                reason: format!("expected AUTH_OK frame (0x04), got 0x{ok_kind:02x}"),
            });
        }

        let auth_ok: AuthOkMsg = serde_json::from_slice(&ok_payload)?;
        let session_key = derive_session_key(&endpoint.psk, &client_nonce, &server_nonce);
        let handshake = LanHandshakeInfo {
            protocol: LAN_SYNC_PROTOCOL_VERSION.to_string(),
            workspace_id: auth_ok.workspace_id,
            server_peer_id: auth_ok.server_peer_id,
            client_nonce_hex,
            server_nonce_hex: challenge.server_nonce_hex,
            available_manifests: auth_ok.manifest_count,
        };

        Ok(Self {
            endpoint,
            stream,
            session_key,
            handshake,
        })
    }

    /// Returns metadata captured during mutual HMAC-SHA256 authentication.
    #[must_use]
    pub fn handshake_info(&self) -> &LanHandshakeInfo {
        &self.handshake
    }

    /// Lists all FastCDC file manifests advertised by the authenticated LAN peer.
    pub fn list_manifests(&mut self) -> Result<Vec<LanManifestSummary>, CoreError> {
        write_frame(&mut self.stream, FRAME_LIST_MANIFESTS, &[])?;
        let (kind, payload) = read_frame(&mut self.stream)?;
        if kind == FRAME_ERROR {
            return Err(decode_peer_error(&payload));
        }
        if kind != FRAME_MANIFEST_LIST {
            return Err(CoreError::LanPeerProtocol {
                reason: format!("expected MANIFEST_LIST, got 0x{kind:02x}"),
            });
        }
        let resp: ManifestListMsg = serde_json::from_slice(&payload)?;
        Ok(resp.manifests)
    }

    /// Fetches and session-MAC-verifies the `CdcFileManifest` for `(drive_id, logical_path)`.
    pub fn fetch_manifest(
        &mut self,
        drive_id: &str,
        logical_path: &str,
    ) -> Result<CdcFileManifest, CoreError> {
        write_json_frame(
            &mut self.stream,
            FRAME_GET_MANIFEST,
            &GetManifestMsg {
                drive_id: drive_id.to_string(),
                logical_path: logical_path.to_string(),
            },
        )?;
        let (kind, payload) = read_frame(&mut self.stream)?;
        if kind == FRAME_ERROR {
            let err: ErrorMsg = serde_json::from_slice(&payload).unwrap_or(ErrorMsg {
                code: "ERROR".into(),
                message: "peer returned error".into(),
            });
            if err.code == "NOT_FOUND" {
                return Err(CoreError::LanPeerNotFound {
                    path: format!("{drive_id}:{logical_path}"),
                });
            }
            return Err(CoreError::LanPeerProtocol {
                reason: format!("{}: {}", err.code, err.message),
            });
        }
        if kind != FRAME_MANIFEST_RESP {
            return Err(CoreError::LanPeerProtocol {
                reason: format!("expected MANIFEST_RESP, got 0x{kind:02x}"),
            });
        }
        let resp: ManifestRespMsg = serde_json::from_slice(&payload)?;
        let expected_mac = compute_manifest_mac(&self.session_key, &resp.manifest)?;
        if !constant_time_eq(expected_mac.as_bytes(), resp.manifest_mac_hex.as_bytes()) {
            return Err(CoreError::LanPeerAuth {
                reason: "manifest session HMAC verification failed".to_string(),
            });
        }
        Ok(resp.manifest)
    }

    /// Queries the LAN peer for which FastCDC chunk SHA-256 digests it currently holds (`HAVE`).
    pub fn query_have(&mut self, sha256_list: &[String]) -> Result<LanHaveResponse, CoreError> {
        write_json_frame(
            &mut self.stream,
            FRAME_HAVE,
            &HaveMsg {
                sha256_list: sha256_list.to_vec(),
            },
        )?;
        let (kind, payload) = read_frame(&mut self.stream)?;
        if kind == FRAME_ERROR {
            return Err(decode_peer_error(&payload));
        }
        if kind != FRAME_HAVE_ACK {
            return Err(CoreError::LanPeerProtocol {
                reason: format!("expected HAVE_ACK, got 0x{kind:02x}"),
            });
        }
        let ack: LanHaveResponse = serde_json::from_slice(&payload)?;
        Ok(ack)
    }

    /// Pulls ONLY the requested `keys` via `WANT`, strictly verifying BOTH `SHA-256` and
    /// `QuickXorHash` of EVERY received chunk BEFORE storing into `target_cas`.
    ///
    /// Returns `(pulled_chunks, pulled_bytes, missing_keys)`. Any corrupt chunk immediately
    /// aborts with `CoreError::LanPeerCorruptChunk` without polluting `target_cas`.
    pub fn pull_chunks(
        &mut self,
        keys: &[CasKey],
        target_cas: &ContentAddressedStore,
    ) -> Result<(usize, u64, Vec<CasKey>), CoreError> {
        if keys.is_empty() {
            return Ok((0, 0, Vec::new()));
        }
        let expected_by_sha: BTreeMap<String, CasKey> = keys
            .iter()
            .map(|k| (k.sha256_hex.to_ascii_lowercase(), k.clone()))
            .collect();

        write_json_frame(
            &mut self.stream,
            FRAME_WANT,
            &WantMsg {
                keys: keys.to_vec(),
            },
        )?;

        let mut pulled_chunks = 0usize;
        let mut pulled_bytes = 0u64;
        let mut received_shas: BTreeSet<String> = BTreeSet::new();
        let mut missing_keys = Vec::new();

        loop {
            let (kind, payload) = read_frame(&mut self.stream)?;
            match kind {
                FRAME_CHUNK => {
                    let (wire_key, data) = decode_chunk_payload(&payload)?;
                    let Some(expected) = expected_by_sha.get(&wire_key.sha256_hex) else {
                        return Err(CoreError::LanPeerCorruptChunk {
                            sha256_hex: wire_key.sha256_hex,
                            reason: "peer sent unsolicited chunk not present in WANT list"
                                .to_string(),
                        });
                    };
                    let actual = CasKey::from_bytes(&data);
                    if actual.sha256_hex != expected.sha256_hex.to_ascii_lowercase() {
                        return Err(CoreError::LanPeerCorruptChunk {
                            sha256_hex: expected.sha256_hex.clone(),
                            reason: format!(
                                "chunk SHA-256 mismatch: expected {}, got {}",
                                expected.sha256_hex, actual.sha256_hex
                            ),
                        });
                    }
                    if actual.quickxorhash != expected.quickxorhash {
                        return Err(CoreError::LanPeerCorruptChunk {
                            sha256_hex: expected.sha256_hex.clone(),
                            reason: format!(
                                "chunk QuickXorHash mismatch: expected {}, got {}",
                                expected.quickxorhash, actual.quickxorhash
                            ),
                        });
                    }
                    // Verified! Safe to persist into local CAS.
                    target_cas.put_bytes(&data)?;
                    received_shas.insert(actual.sha256_hex);
                    pulled_chunks += 1;
                    pulled_bytes = pulled_bytes.saturating_add(data.len() as u64);
                }
                FRAME_CHUNK_MISSING => {
                    let miss: ChunkMissingMsg = serde_json::from_slice(&payload)?;
                    let norm = miss.sha256_hex.to_ascii_lowercase();
                    if let Some(exp) = expected_by_sha.get(&norm) {
                        missing_keys.push(exp.clone());
                    }
                }
                FRAME_WANT_DONE => break,
                FRAME_ERROR => return Err(decode_peer_error(&payload)),
                other => {
                    return Err(CoreError::LanPeerProtocol {
                        reason: format!("unexpected frame 0x{other:02x} during WANT stream"),
                    });
                }
            }
        }

        // Any requested key that was neither received nor explicitly marked missing is treated as missing.
        for (sha, key) in &expected_by_sha {
            if !received_shas.contains(sha)
                && !missing_keys
                    .iter()
                    .any(|m| m.sha256_hex.eq_ignore_ascii_case(sha))
            {
                missing_keys.push(key.clone());
            }
        }
        missing_keys.sort();
        Ok((pulled_chunks, pulled_bytes, missing_keys))
    }

    /// End-to-end authenticated LAN FastCDC block pull for `(drive_id, logical_path)`:
    ///
    /// 1. Fetches session-MAC-verified `CdcFileManifest` from the LAN peer.
    /// 2. Reuses all matching chunks already present and verified in `target_cas`.
    /// 3. Queries `HAVE` for missing chunk SHA-256 digests and pulls ONLY delta chunks via `WANT`.
    /// 4. Verifies every received chunk's SHA-256 + QuickXorHash and reconstructs & verifies the
    ///    final file's full QuickXorHash + SHA-256 (plus optional `expected_quickxorhash`).
    /// 5. Optionally records a tamper-evident hash-chained `lan_peer_pull` event in `audit_db`.
    #[allow(clippy::too_many_arguments)]
    pub fn pull_file(
        &mut self,
        drive_id: &str,
        logical_path: &str,
        target_cas: &ContentAddressedStore,
        output_path: Option<&Path>,
        expected_quickxorhash: Option<&str>,
        audit_db: Option<&mut SyncDb>,
        actor: Option<&str>,
    ) -> Result<LanPullReport, CoreError> {
        let manifest = self.fetch_manifest(drive_id, logical_path)?;
        self.pull_with_manifest(
            drive_id,
            logical_path,
            &manifest,
            target_cas,
            output_path,
            expected_quickxorhash,
            audit_db,
            actor,
        )
    }

    /// Performs delta `HAVE`/`WANT` pull for a caller-supplied `CdcFileManifest`, verifying every
    /// chunk SHA-256 and final file QuickXorHash.
    #[allow(clippy::too_many_arguments)]
    pub fn pull_with_manifest(
        &mut self,
        drive_id: &str,
        logical_path: &str,
        manifest: &CdcFileManifest,
        target_cas: &ContentAddressedStore,
        output_path: Option<&Path>,
        expected_quickxorhash: Option<&str>,
        audit_db: Option<&mut SyncDb>,
        actor: Option<&str>,
    ) -> Result<LanPullReport, CoreError> {
        if let Some(exp_qxh) = expected_quickxorhash {
            if manifest.file_quickxorhash != exp_qxh {
                return Err(CoreError::HashMismatch {
                    path: logical_path.to_string(),
                    expected: exp_qxh.to_string(),
                    actual: manifest.file_quickxorhash.clone(),
                });
            }
        }

        let unique_keys = manifest.unique_chunk_keys();

        let mut local_present: BTreeSet<String> = BTreeSet::new();
        let mut needed_keys: BTreeMap<String, CasKey> = BTreeMap::new();

        for (sha_hex, key) in &unique_keys {
            let norm = sha_hex.to_ascii_lowercase();
            // Verify local chunk integrity before counting as reusable!
            if target_cas.blob_exists(key)? && target_cas.get_bytes(key).is_ok() {
                local_present.insert(norm);
            } else {
                needed_keys.insert(norm, key.clone());
            }
        }

        let mut local_reused_chunks = 0usize;
        let mut local_reused_bytes = 0u64;
        for c in &manifest.chunks {
            if local_present.contains(&c.key.sha256_hex.to_ascii_lowercase()) {
                local_reused_chunks += 1;
                local_reused_bytes = local_reused_bytes.saturating_add(c.length);
            }
        }

        let mut lan_pulled_chunks = 0usize;
        let mut lan_pulled_bytes = 0u64;
        let mut missing_on_peer_keys: Vec<CasKey> = Vec::new();

        if !needed_keys.is_empty() {
            let query_shas: Vec<String> = needed_keys.keys().cloned().collect();
            let have_ack = self.query_have(&query_shas)?;

            let peer_present_shas: BTreeSet<String> = have_ack
                .present
                .iter()
                .map(|k| k.sha256_hex.to_ascii_lowercase())
                .collect();

            let mut to_want: Vec<CasKey> = Vec::new();
            for (sha, key) in &needed_keys {
                if peer_present_shas.contains(sha) {
                    to_want.push(key.clone());
                } else {
                    missing_on_peer_keys.push(key.clone());
                }
            }

            let (pulled_c, pulled_b, stream_missing) = self.pull_chunks(&to_want, target_cas)?;
            lan_pulled_chunks = pulled_c;
            lan_pulled_bytes = pulled_b;
            for mk in stream_missing {
                if !missing_on_peer_keys
                    .iter()
                    .any(|k| k.sha256_hex.eq_ignore_ascii_case(&mk.sha256_hex))
                {
                    missing_on_peer_keys.push(mk);
                }
            }
        }
        missing_on_peer_keys.sort();

        let missing_shas: BTreeSet<String> = missing_on_peer_keys
            .iter()
            .map(|k| k.sha256_hex.to_ascii_lowercase())
            .collect();
        let mut wan_bytes_needed = 0u64;
        for c in &manifest.chunks {
            if missing_shas.contains(&c.key.sha256_hex.to_ascii_lowercase()) {
                wan_bytes_needed = wan_bytes_needed.saturating_add(c.length);
            }
        }

        let complete = missing_on_peer_keys.is_empty();
        let wan_offload_pct = if manifest.total_size == 0 {
            if complete {
                100.0
            } else {
                0.0
            }
        } else {
            let satisfied = manifest.total_size.saturating_sub(wan_bytes_needed);
            (satisfied as f64) * 100.0 / (manifest.total_size as f64)
        };

        let mut output_str = None;
        if complete {
            // Reconstruct & cryptographically verify full-file QuickXorHash + SHA-256 BEFORE
            // attaching manifest/chunk refs so a forged manifest can never commit!
            if let Some(dest) = output_path {
                let _ = reconstruct_to_file(target_cas, manifest, dest)?;
                output_str = Some(dest.display().to_string());
            } else {
                let _ = reconstruct_bytes(target_cas, manifest)?;
            }

            // Persist chunk refs + manifest ref cleanly in target CAS (detaching obsolete old refs).
            let prev_manifest = load_chunked_manifest(target_cas, drive_id, logical_path)?;
            let mut attached_shas: BTreeSet<String> = BTreeSet::new();
            for (sha_hex, key) in &unique_keys {
                let cref = format!("{CDC_CHUNK_REF_PREFIX}{logical_path}:{sha_hex}");
                target_cas.attach_ref(drive_id, &cref, key)?;
                attached_shas.insert(sha_hex.clone());
            }
            let manifest_bytes = serde_json::to_vec(manifest)?;
            let mref = format!("{CDC_MANIFEST_REF_PREFIX}{logical_path}");
            let _ = target_cas.put_and_attach(drive_id, &mref, &manifest_bytes)?;
            if let Some(prev) = prev_manifest {
                for old_sha in prev.unique_chunk_keys().keys() {
                    if !attached_shas.contains(old_sha) {
                        let old_ref = format!("{CDC_CHUNK_REF_PREFIX}{logical_path}:{old_sha}");
                        let _ = target_cas.detach_ref(drive_id, &old_ref)?;
                    }
                }
            }

            // Record tamper-evident hash-chained `lan_peer_pull` compliance event when DB provided.
            if let Some(db) = audit_db {
                let eff_actor = actor.unwrap_or(&self.endpoint.peer_id);
                let detail = format!(
                    "peer={} server_id={} local_reused_chunks={} lan_pulled_chunks={} lan_pulled_bytes={} wan_offload_pct={:.2}",
                    self.endpoint.peer_addr,
                    self.handshake.server_peer_id,
                    local_reused_chunks,
                    lan_pulled_chunks,
                    lan_pulled_bytes,
                    wan_offload_pct
                );
                let _ = record_compliance_event(
                    db,
                    eff_actor,
                    ComplianceAction::LanPeerPull,
                    logical_path,
                    &manifest.file_quickxorhash,
                    &detail,
                )?;
            }
        }

        Ok(LanPullReport {
            peer_addr: self.endpoint.peer_addr.clone(),
            server_peer_id: self.handshake.server_peer_id.clone(),
            workspace_id: self.handshake.workspace_id.clone(),
            drive_id: drive_id.to_string(),
            logical_path: logical_path.to_string(),
            total_size: manifest.total_size,
            total_chunks: manifest.chunks.len(),
            unique_chunks: unique_keys.len(),
            local_reused_chunks,
            local_reused_bytes,
            lan_pulled_chunks,
            lan_pulled_bytes,
            wan_bytes_needed,
            wan_offload_pct,
            complete,
            file_quickxorhash: manifest.file_quickxorhash.clone(),
            file_sha256_hex: manifest.file_sha256_hex.clone(),
            missing_on_peer_keys,
            output_path: output_str,
        })
    }

    /// Gracefully closes the peer TCP session with a `BYE` frame.
    pub fn close(mut self) {
        let _ = write_frame(&mut self.stream, FRAME_BYE, &[]);
    }
}

fn decode_peer_error(payload: &[u8]) -> CoreError {
    let err: ErrorMsg = serde_json::from_slice(payload).unwrap_or(ErrorMsg {
        code: "PEER_ERROR".into(),
        message: "unknown LAN peer error".into(),
    });
    if err.code == "AUTH_FAILED" || err.code == "AUTH_REQUIRED" || err.code == "WORKSPACE_MISMATCH"
    {
        CoreError::LanPeerAuth {
            reason: format!("{}: {}", err.code, err.message),
        }
    } else if err.code == "NOT_FOUND" {
        CoreError::LanPeerNotFound { path: err.message }
    } else {
        CoreError::LanPeerProtocol {
            reason: format!("{}: {}", err.code, err.message),
        }
    }
}

/// Low-level helper to write a raw ODLP1 frame onto a TCP stream (used for adversarial protocol tests).
pub fn write_raw_odlp_frame(
    stream: &mut TcpStream,
    kind: u8,
    payload: &[u8],
) -> Result<(), CoreError> {
    write_frame(stream, kind, payload)
}

/// Low-level helper to read a raw ODLP1 frame from a TCP stream (used for adversarial protocol tests).
pub fn read_raw_odlp_frame(stream: &mut TcpStream) -> Result<(u8, Vec<u8>), CoreError> {
    read_frame(stream)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cdc::{store_chunked_bytes, FastCdcConfig};
    use std::path::PathBuf;
    use std::sync::atomic::AtomicU64;

    fn temp_dir(label: &str) -> PathBuf {
        static IDX: AtomicU64 = AtomicU64::new(0);
        let n = IDX.fetch_add(1, Ordering::Relaxed);
        let p = std::env::temp_dir().join(format!(
            "onedrive-rs-lan-unit-{label}-{}-{n}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(&p).expect("mkdir");
        p
    }

    #[test]
    fn lan_sync_auth_and_delta_pull_unit() {
        let dir_a = temp_dir("peer-a");
        let dir_b = temp_dir("peer-b");
        let cas_a = Arc::new(ContentAddressedStore::open_standalone(&dir_a).expect("cas a"));
        let cas_b = ContentAddressedStore::open_standalone(&dir_b).expect("cas b");

        let mut payload = vec![0u8; 256 * 1024];
        for (i, b) in payload.iter_mut().enumerate() {
            *b = ((i.wrapping_mul(31) ^ (i >> 3)) & 0xFF) as u8;
        }
        let cfg_cdc = FastCdcConfig::default();
        store_chunked_bytes(&cas_a, "me", "bin/archive.dat", &payload, &cfg_cdc).expect("store a");

        let psk = LanWorkspaceKey::from_passphrase("office-lan", "super-secret-psk").expect("psk");
        let srv = LanPeerServer::start(
            LanPeerServerConfig::new("127.0.0.1:0", "office-lan", psk.clone()),
            Arc::clone(&cas_a),
        )
        .expect("start");
        let addr = srv.addr().to_string();

        // Wrong key must fail!
        let bad_psk = LanWorkspaceKey::from_passphrase("office-lan", "wrong-psk").expect("bad");
        let bad_res = LanPeerClient::connect(LanPeerEndpoint::new(&addr, "office-lan", bad_psk));
        assert!(matches!(bad_res, Err(CoreError::LanPeerAuth { .. })));

        // Valid key pulls 100% of file with 100% WAN offload!
        let out_file = dir_b.join("restored.dat");
        let mut client =
            LanPeerClient::connect(LanPeerEndpoint::new(&addr, "office-lan", psk)).expect("conn");
        let rep = client
            .pull_file(
                "me",
                "bin/archive.dat",
                &cas_b,
                Some(&out_file),
                None,
                None,
                None,
            )
            .expect("pull");
        client.close();
        let stats = srv.shutdown();

        assert!(rep.complete);
        assert_eq!(rep.wan_bytes_needed, 0);
        assert!((rep.wan_offload_pct - 100.0).abs() < 1e-6);
        assert_eq!(fs::read(&out_file).expect("read"), payload);
        assert!(stats.auth_rejected >= 1);
        assert!(stats.auth_succeeded >= 1);

        let _ = fs::remove_dir_all(&dir_a);
        let _ = fs::remove_dir_all(&dir_b);
    }
}
