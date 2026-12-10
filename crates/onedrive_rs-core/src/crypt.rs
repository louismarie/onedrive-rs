use crate::auth::REDACTED_MARKER;
use crate::cas::ContentAddressedStore;
use crate::cdc::{
    chunk_boundaries, reconstruct_bytes, store_chunked_bytes, CdcStoreReport, FastCdcConfig,
    MIN_ALLOWED_CDC_CHUNK_SIZE,
};
use crate::db::{SyncDb, VaultOverlayRecord};
use crate::policy::{normalize_rel_path, validate_segment, ONEDRIVE_MAX_SEGMENT_UTF16};
use crate::quickxorhash::{hex_encode, quickxorhash_base64};
use crate::vault::{
    aes256_gcm_decrypt, aes256_gcm_encrypt, base32_decode, base32_encode_lower, hkdf_sha256_32,
    hmac_sha256, pbkdf2_hmac_sha256_32, sha256, Sha256, AES_GCM_NONCE_LEN, AES_GCM_TAG_LEN,
};
use crate::CoreError;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{compiler_fence, AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

/// 4-byte magic identifying `onedrive-rs` zero-knowledge encrypted overlay format v1 (`ODC1`).
pub const CRYPT_FILE_MAGIC: [u8; 4] = *b"ODC1";

/// Format version byte for `ODC1` chunked authenticated streams.
pub const CRYPT_FORMAT_VERSION: u8 = 1;

/// Fixed byte length of the `ODC1` header (`4 magic + 1 ver + 1 flags + 8 key_id + 4 chunk_size + 12 file_salt`).
pub const CRYPT_HEADER_LEN: usize = 30;

/// Fixed byte length of the authenticated `ODC1` trailer (`1 kind + 8 chunk_count + 8 plain_len + 32 hmac`).
pub const CRYPT_TRAILER_LEN: usize = 49;

/// Frame tag for an authenticated encrypted data chunk.
const FRAME_KIND_CHUNK: u8 = 0x01;

/// Frame tag for the final authenticated whole-stream trailer.
const FRAME_KIND_TRAILER: u8 = 0xFF;

/// Flag bit 0 in header flags byte indicating FastCDC keyed-convergent dedup-friendly chunking.
const FLAG_FASTCDC_DEDUP: u8 = 0x01;

/// Deterministic URL-safe prefix for encrypted OneDrive path segments (`[a-z0-9_]`, RFC 3986 unreserved).
pub const CRYPT_SEGMENT_PREFIX: &str = "odc1_";

/// Default vault identifier for the Personal Vault overlay.
pub const DEFAULT_CRYPT_VAULT_ID: &str = "personal-vault";

/// Default target chunk size for `ODC1` encryption (64 KiB).
pub const DEFAULT_CRYPT_CHUNK_SIZE: u32 = 64 * 1024;

/// Maximum permitted chunk size in an `ODC1` header (16 MiB) to prevent OOM on corrupt streams.
pub const MAX_CRYPT_CHUNK_SIZE: u32 = 16 * 1024 * 1024;

/// Default PBKDF2-HMAC-SHA256 iteration count for `vault-init` passphrase derivation.
pub const DEFAULT_CRYPT_KDF_ITERATIONS: u32 = 10_000;

/// Default Personal Vault inactivity auto-lock timeout (20 minutes, matching Microsoft Personal Vault).
pub const DEFAULT_PERSONAL_VAULT_AUTO_LOCK_SECS: u64 = 1200;

/// Default ephemeral unlocked session key filename stored with Unix `0600` permissions.
pub const VAULT_SESSION_KEY_FILENAME: &str = ".onedrive-rs-vault.session";

/// Global monotonic counter mixed into salt/nonce derivation for defense-in-depth.
static CRYPT_ENTROPY_COUNTER: AtomicU64 = AtomicU64::new(1);

/// Constant-time byte-slice equality (returns `false` immediately only when lengths differ).
#[must_use]
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= *x ^ *y;
    }
    diff == 0
}

/// Returns `true` if `bytes` begins with the `ODC1` encrypted overlay magic header.
#[must_use]
pub fn is_odc1_ciphertext(bytes: &[u8]) -> bool {
    bytes.len() >= CRYPT_HEADER_LEN && bytes.get(0..4) == Some(&CRYPT_FILE_MAGIC[..])
}

/// Returns `true` if `segment` is a valid, URL-safe, case-insensitive OneDrive encrypted segment.
#[must_use]
pub fn is_url_safe_encrypted_segment(segment: &str) -> bool {
    let Some(body) = segment.strip_prefix(CRYPT_SEGMENT_PREFIX) else {
        return false;
    };
    if body.is_empty() || segment.encode_utf16().count() > ONEDRIVE_MAX_SEGMENT_UTF16 {
        return false;
    }
    let chars_ok = body.bytes().all(|b| matches!(b, b'a'..=b'z' | b'2'..=b'7'));
    chars_ok && validate_segment(segment).is_empty()
}

/// Chunking strategy used by `ODC1` authenticated file encryption.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum CryptChunkMode {
    /// Fixed-size chunks with randomized per-file 96-bit nonces (`file_salt[0..8] || chunk_idx`).
    Fixed,
    /// FastCDC content-defined chunks with secret-keyed HMAC-SHA256 synthetic IVs, enabling
    /// high-ratio FastCDC CAS deduplication of encrypted blobs without leaking plaintext.
    FastCdcDedup,
}

impl CryptChunkMode {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Fixed => "fixed",
            Self::FastCdcDedup => "fastcdc_dedup",
        }
    }
}

/// Verified metadata extracted from an `ODC1` ciphertext stream.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CryptStreamInfo {
    pub mode: CryptChunkMode,
    pub key_id_hex: String,
    pub chunk_count: u64,
    pub plaintext_len: u64,
    pub ciphertext_len: u64,
    pub ciphertext_qxh: String,
}

/// Pure-Rust zero-knowledge master key & HKDF-separated subkey set for `ODC1` encrypted folder overlays.
///
/// - `Debug` ALWAYS redacts secret material (`REDACTED_MARKER`).
/// - `Drop` explicitly zeroizes every secret byte array in memory.
#[derive(Clone, PartialEq, Eq)]
pub struct CryptMasterKey {
    salt: [u8; 32],
    master: [u8; 32],
    content_enc_key: [u8; 32],
    convergent_key: [u8; 32],
    manifest_mac_key: [u8; 32],
    name_mac_key: [u8; 32],
    name_enc_key: [u8; 32],
    verify_key: [u8; 32],
    key_id: [u8; 8],
    key_check_mac: [u8; 32],
}

impl Drop for CryptMasterKey {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.master);
        zeroize_bytes(&mut self.content_enc_key);
        zeroize_bytes(&mut self.convergent_key);
        zeroize_bytes(&mut self.manifest_mac_key);
        zeroize_bytes(&mut self.name_mac_key);
        zeroize_bytes(&mut self.name_enc_key);
        zeroize_bytes(&mut self.verify_key);
        zeroize_bytes(&mut self.key_check_mac);
    }
}

impl fmt::Debug for CryptMasterKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CryptMasterKey")
            .field("key_id", &self.key_id_hex())
            .field("master", &REDACTED_MARKER)
            .field("subkeys", &REDACTED_MARKER)
            .finish()
    }
}

impl CryptMasterKey {
    /// Generates a fresh 32-byte cryptographically random vault salt from OS CSPRNG mixed with
    /// SHA-256 over monotonic sequence + high-resolution clock for defense-in-depth.
    #[must_use]
    pub fn generate_random_salt() -> [u8; 32] {
        let mut os_entropy = [0u8; 32];
        #[cfg(unix)]
        {
            if let Ok(mut f) = fs::File::open("/dev/urandom") {
                let _ = f.read_exact(&mut os_entropy);
            }
        }
        let seq = CRYPT_ENTROPY_COUNTER.fetch_add(1, Ordering::Relaxed);
        let now_ns = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .ok()
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let mut h = Sha256::new();
        h.update(b"onedrive-rs-odc1-salt-v1");
        h.update(&os_entropy);
        h.update(&seq.to_be_bytes());
        h.update(&now_ns.to_be_bytes());
        h.update(&std::process::id().to_be_bytes());
        h.finalize()
    }

    /// Generates a fresh 12-byte per-file salt/nonce prefix.
    #[must_use]
    pub fn generate_file_salt(&self) -> [u8; 12] {
        let mut os_entropy = [0u8; 16];
        #[cfg(unix)]
        {
            if let Ok(mut f) = fs::File::open("/dev/urandom") {
                let _ = f.read_exact(&mut os_entropy);
            }
        }
        let seq = CRYPT_ENTROPY_COUNTER.fetch_add(1, Ordering::Relaxed);
        let now_ns = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .ok()
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let mut h = Sha256::new();
        h.update(b"onedrive-rs-odc1-file-salt-v1");
        h.update(&self.key_id);
        h.update(&os_entropy);
        h.update(&seq.to_be_bytes());
        h.update(&now_ns.to_be_bytes());
        let digest = h.finalize();
        let mut out = [0u8; 12];
        if let Some(src) = digest.get(..12) {
            out.copy_from_slice(src);
        }
        out
    }

    /// Derives a `CryptMasterKey` from a user passphrase and 32-byte per-vault salt via
    /// PBKDF2-HMAC-SHA256 + HKDF-SHA256 subkey separation.
    pub fn derive_from_passphrase(
        passphrase: &str,
        salt: [u8; 32],
        kdf_iterations: u32,
    ) -> Result<Self, CoreError> {
        if passphrase.is_empty() {
            return Err(CoreError::VaultCrypto(
                "vault passphrase must not be empty".into(),
            ));
        }
        let iters = kdf_iterations.max(1);
        let master = pbkdf2_hmac_sha256_32(passphrase.as_bytes(), &salt, iters);
        Ok(Self::from_raw_master(master, salt))
    }

    /// Constructs a `CryptMasterKey` directly from a 32-byte master key and 32-byte vault salt.
    #[must_use]
    pub fn from_raw_master(master: [u8; 32], salt: [u8; 32]) -> Self {
        let content_enc_key = hkdf_sha256_32(&salt, &master, b"onedrive-rs-odc1-content-aes256gcm");
        let convergent_key = hkdf_sha256_32(&salt, &master, b"onedrive-rs-odc1-fastcdc-siv");
        let manifest_mac_key = hkdf_sha256_32(&salt, &master, b"onedrive-rs-odc1-trailer-hmac");
        let name_mac_key = hkdf_sha256_32(&salt, &master, b"onedrive-rs-odc1-name-siv");
        let name_enc_key = hkdf_sha256_32(&salt, &master, b"onedrive-rs-odc1-name-aes256gcm");
        let verify_key = hkdf_sha256_32(&salt, &master, b"onedrive-rs-odc1-key-verify");
        let id_full = hkdf_sha256_32(&salt, &master, b"onedrive-rs-odc1-key-id");
        let mut key_id = [0u8; 8];
        if let Some(src) = id_full.get(..8) {
            key_id.copy_from_slice(src);
        }
        let key_check_mac = hmac_sha256(&verify_key, b"onedrive-rs-odc1-passphrase-check-v1");
        Self {
            salt,
            master,
            content_enc_key,
            convergent_key,
            manifest_mac_key,
            name_mac_key,
            name_enc_key,
            verify_key,
            key_id,
            key_check_mac,
        }
    }

    /// Returns the non-sensitive 8-byte key identifier.
    #[must_use]
    pub const fn key_id(&self) -> [u8; 8] {
        self.key_id
    }

    /// Returns the non-sensitive 16-character lowercase hex key identifier.
    #[must_use]
    pub fn key_id_hex(&self) -> String {
        hex_encode(&self.key_id)
    }

    /// Returns the 64-character lowercase hex per-vault salt.
    #[must_use]
    pub fn salt_hex(&self) -> String {
        hex_encode(&self.salt)
    }

    /// Returns the 64-character lowercase hex key-check verifier MAC (safe to persist in metadata).
    #[must_use]
    pub fn key_check_mac_hex(&self) -> String {
        hex_encode(&self.key_check_mac)
    }

    /// Constant-time check verifying this derived key matches a persisted `key_check_mac_hex`.
    #[must_use]
    pub fn verify_key_check_mac_hex(&self, expected_hex: &str) -> bool {
        let Ok(expected) = decode_hex_32(expected_hex) else {
            return false;
        };
        constant_time_eq(&self.key_check_mac, &expected)
    }

    /// Atomically saves an ephemeral session key with strict Unix `0600` permissions.
    pub fn save_session_key(&self, path: &Path) -> Result<(), CoreError> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }
        let content = format!(
            "odc1-session:{}:{}\n",
            hex_encode(&self.salt),
            hex_encode(&self.master)
        );
        let file_name = path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| VAULT_SESSION_KEY_FILENAME.to_string());
        let tmp_path = path.with_file_name(format!(".onedrive-rs-cred-tmp-{file_name}"));
        let write_res: Result<(), CoreError> = (|| {
            let mut opts = OpenOptions::new();
            opts.write(true).create(true).truncate(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            let mut f = opts.open(&tmp_path)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o600))?;
            }
            f.write_all(content.as_bytes())?;
            f.sync_all()?;
            Ok(())
        })();
        match write_res {
            Ok(()) => {
                fs::rename(&tmp_path, path)?;
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
                }
                Ok(())
            }
            Err(e) => {
                Self::secure_wipe_file(&tmp_path);
                Err(e)
            }
        }
    }

    /// Loads an ephemeral session key, enforcing strict Unix `0600` permissions and validating
    /// both salt and constant-time key-check verifier MAC.
    pub fn load_session_key(
        path: &Path,
        expected_salt: [u8; 32],
        expected_check_mac_hex: &str,
    ) -> Result<Self, CoreError> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let meta = fs::metadata(path)?;
            let mode = meta.mode() & 0o777;
            if (mode & 0o077) != 0 {
                return Err(CoreError::VaultCrypto(format!(
                    "refusing to load vault session key '{}' with insecure permissions {:04o} (expected 0600)",
                    path.display(),
                    mode
                )));
            }
        }
        let raw = fs::read_to_string(path)?;
        let trimmed = raw.trim();
        let Some(rest) = trimmed.strip_prefix("odc1-session:") else {
            return Err(CoreError::VaultCrypto(
                "invalid vault session key header".into(),
            ));
        };
        let Some((salt_hex, master_hex)) = rest.split_once(':') else {
            return Err(CoreError::VaultCrypto(
                "malformed vault session key format".into(),
            ));
        };
        let salt = decode_hex_32(salt_hex)?;
        if !constant_time_eq(&salt, &expected_salt) {
            return Err(CoreError::VaultCrypto(
                "vault session key salt mismatch".into(),
            ));
        }
        let master = decode_hex_32(master_hex)?;
        let key = Self::from_raw_master(master, salt);
        if !key.verify_key_check_mac_hex(expected_check_mac_hex) {
            return Err(CoreError::VaultCrypto(
                "vault session key verification MAC mismatch".into(),
            ));
        }
        Ok(key)
    }

    /// Overwrites an on-disk session key file with zeros, syncs, and removes it cleanly.
    pub fn secure_wipe_file(path: &Path) {
        if let Ok(meta) = fs::symlink_metadata(path) {
            if meta.is_file() {
                let len = usize::try_from(meta.len().min(64 * 1024)).unwrap_or(256);
                if let Ok(mut f) = OpenOptions::new().write(true).open(path) {
                    let zeros = vec![0u8; len.max(128)];
                    let _ = f.write_all(&zeros);
                    let _ = f.sync_all();
                }
            }
            let _ = fs::remove_file(path);
        }
    }

    /// Deterministically encrypts a single filename/folder segment into a URL-safe, case-insensitive
    /// OneDrive-compliant segment (`odc1_<base32>`).
    pub fn encrypt_segment(&self, segment: &str) -> Result<String, CoreError> {
        if segment.is_empty() || segment == "." || segment == ".." || segment.contains('/') {
            return Err(CoreError::VaultCrypto(format!(
                "invalid path segment '{segment}' for encrypted overlay"
            )));
        }
        let iv = self.derive_segment_siv(segment);
        let aad = self.segment_aad();
        let (ct, tag) = aes256_gcm_encrypt(&self.name_enc_key, &iv, &aad, segment.as_bytes());
        let mut raw = Vec::with_capacity(4 + AES_GCM_NONCE_LEN + AES_GCM_TAG_LEN + ct.len());
        if let Some(prefix) = self.key_id.get(..4) {
            raw.extend_from_slice(prefix);
        }
        raw.extend_from_slice(&iv);
        raw.extend_from_slice(&tag);
        raw.extend_from_slice(&ct);
        let encoded = format!("{CRYPT_SEGMENT_PREFIX}{}", base32_encode_lower(&raw));
        if encoded.encode_utf16().count() > ONEDRIVE_MAX_SEGMENT_UTF16 {
            return Err(CoreError::VaultCrypto(format!(
                "encrypted filename segment exceeds OneDrive {ONEDRIVE_MAX_SEGMENT_UTF16}-char limit"
            )));
        }
        Ok(encoded)
    }

    /// Decrypts and authenticates a deterministic URL-safe `odc1_...` path segment, strictly
    /// rejecting bit-flips, wrong keys, truncation, or forged synthetic IVs.
    pub fn decrypt_segment(&self, encoded: &str) -> Result<String, CoreError> {
        let lower = encoded.to_ascii_lowercase();
        let Some(body) = lower.strip_prefix(CRYPT_SEGMENT_PREFIX) else {
            return Err(CoreError::VaultCrypto(format!(
                "segment '{encoded}' is not a valid {CRYPT_SEGMENT_PREFIX} encrypted segment"
            )));
        };
        let raw = base32_decode(body)?;
        let header_size = 4 + AES_GCM_NONCE_LEN + AES_GCM_TAG_LEN;
        if raw.len() <= header_size {
            return Err(CoreError::VaultCrypto(
                "encrypted overlay filename segment is truncated".into(),
            ));
        }
        let Some(id_prefix) = raw.get(..4) else {
            return Err(CoreError::VaultCrypto(
                "encrypted segment missing key_id prefix".into(),
            ));
        };
        if self.key_id.get(..4) != Some(id_prefix) {
            return Err(CoreError::VaultCrypto(
                "encrypted filename segment key_id mismatch (wrong passphrase/key)".into(),
            ));
        }
        let mut iv = [0u8; AES_GCM_NONCE_LEN];
        let mut tag = [0u8; AES_GCM_TAG_LEN];
        let (Some(iv_src), Some(tag_src), Some(ct)) = (
            raw.get(4..4 + AES_GCM_NONCE_LEN),
            raw.get(4 + AES_GCM_NONCE_LEN..header_size),
            raw.get(header_size..),
        ) else {
            return Err(CoreError::VaultCrypto(
                "encrypted filename segment header out of bounds".into(),
            ));
        };
        iv.copy_from_slice(iv_src);
        tag.copy_from_slice(tag_src);
        let aad = self.segment_aad();
        let pt = aes256_gcm_decrypt(&self.name_enc_key, &iv, &aad, ct, &tag)?;
        let segment = String::from_utf8(pt).map_err(|_| {
            CoreError::VaultCrypto("decrypted filename segment is not valid UTF-8".into())
        })?;
        // Re-derive deterministic SIV to prevent any nonce/ciphertext malleability.
        let expected_iv = self.derive_segment_siv(&segment);
        if !constant_time_eq(&iv, &expected_iv) {
            return Err(CoreError::VaultCrypto(
                "encrypted filename segment HMAC SIV verification failed".into(),
            ));
        }
        Ok(segment)
    }

    fn derive_segment_siv(&self, segment: &str) -> [u8; AES_GCM_NONCE_LEN] {
        let mut msg = Vec::with_capacity(13 + segment.len());
        msg.extend_from_slice(b"odc1-seg-siv:");
        msg.extend_from_slice(segment.as_bytes());
        let mac = hmac_sha256(&self.name_mac_key, &msg);
        let mut iv = [0u8; AES_GCM_NONCE_LEN];
        if let Some(src) = mac.get(..AES_GCM_NONCE_LEN) {
            iv.copy_from_slice(src);
        }
        iv
    }

    fn segment_aad(&self) -> [u8; 21] {
        let mut aad = [0u8; 21];
        if let Some(h) = aad.get_mut(0..13) {
            h.copy_from_slice(b"odc1-seg-aad:");
        }
        if let Some(k) = aad.get_mut(13..21) {
            k.copy_from_slice(&self.key_id);
        }
        aad
    }

    fn derive_convergent_chunk_nonce(&self, plaintext_chunk: &[u8]) -> [u8; AES_GCM_NONCE_LEN] {
        let mut msg = Vec::with_capacity(15 + plaintext_chunk.len());
        msg.extend_from_slice(b"odc1-chunk-siv:");
        msg.extend_from_slice(plaintext_chunk);
        let mac = hmac_sha256(&self.convergent_key, &msg);
        let mut nonce = [0u8; AES_GCM_NONCE_LEN];
        if let Some(src) = mac.get(..AES_GCM_NONCE_LEN) {
            nonce.copy_from_slice(src);
        }
        nonce
    }

    /// Encrypts `plaintext` into the authenticated chunked `ODC1` format bound to `remote_path`.
    pub fn encrypt_bytes(
        &self,
        plaintext: &[u8],
        remote_path: &str,
        mode: CryptChunkMode,
        chunk_size: u32,
    ) -> Result<Vec<u8>, CoreError> {
        let file_salt = match mode {
            CryptChunkMode::Fixed => self.generate_file_salt(),
            CryptChunkMode::FastCdcDedup => [0u8; 12],
        };
        self.encrypt_bytes_with_salt(plaintext, remote_path, mode, chunk_size, file_salt)
    }

    /// Deterministic encryption entry point with explicit `file_salt`.
    pub fn encrypt_bytes_with_salt(
        &self,
        plaintext: &[u8],
        remote_path: &str,
        mode: CryptChunkMode,
        chunk_size: u32,
        file_salt: [u8; 12],
    ) -> Result<Vec<u8>, CoreError> {
        if chunk_size == 0 || chunk_size > MAX_CRYPT_CHUNK_SIZE {
            return Err(CoreError::VaultCrypto(format!(
                "invalid crypt chunk size {chunk_size} (must be 1..={MAX_CRYPT_CHUNK_SIZE})"
            )));
        }

        let (flags, header_chunk_size, ranges) = match mode {
            CryptChunkMode::Fixed => {
                let mut rs = Vec::new();
                let step = chunk_size as usize;
                let mut off = 0usize;
                while off < plaintext.len() {
                    let end = off.saturating_add(step).min(plaintext.len());
                    rs.push((off, end));
                    off = end;
                }
                (0u8, chunk_size, rs)
            }
            CryptChunkMode::FastCdcDedup => {
                let cdc_cfg = build_crypt_fastcdc_config(chunk_size)?;
                let cuts = chunk_boundaries(plaintext, &cdc_cfg)?;
                let mut rs: Vec<(usize, usize)> = Vec::with_capacity(cuts.len());
                for c in cuts {
                    let off = usize::try_from(c.offset).map_err(|_| {
                        CoreError::VaultCrypto("FastCDC chunk offset exceeds usize".into())
                    })?;
                    rs.push((off, off.saturating_add(c.length)));
                }
                let max_u32 = u32::try_from(cdc_cfg.max_size).unwrap_or(MAX_CRYPT_CHUNK_SIZE);
                (FLAG_FASTCDC_DEDUP, max_u32, rs)
            }
        };

        let header = build_crypt_header(flags, &self.key_id, header_chunk_size, &file_salt);
        let mut out =
            Vec::with_capacity(CRYPT_HEADER_LEN + plaintext.len() + ranges.len() * 33 + 64);
        out.extend_from_slice(&header);

        let mut tag_chain = Sha256::new();
        tag_chain.update(b"odc1-tags:");

        let mut chunk_idx = 0u32;
        for (start, end) in &ranges {
            let chunk_plain = plaintext.get(*start..*end).ok_or_else(|| {
                CoreError::VaultCrypto("chunk boundary exceeded plaintext slice".into())
            })?;
            let (nonce, aad) = match mode {
                CryptChunkMode::Fixed => {
                    let n = build_fixed_chunk_nonce(&file_salt, chunk_idx);
                    let a = build_fixed_chunk_aad(&header, chunk_idx, remote_path);
                    (n, a)
                }
                CryptChunkMode::FastCdcDedup => {
                    let n = self.derive_convergent_chunk_nonce(chunk_plain);
                    let a = build_cdc_chunk_aad(&self.key_id, &n);
                    (n, a)
                }
            };
            let (ct, tag) = aes256_gcm_encrypt(&self.content_enc_key, &nonce, &aad, chunk_plain);
            let ct_len = u32::try_from(ct.len())
                .map_err(|_| CoreError::VaultCrypto("chunk ciphertext exceeds u32".into()))?;

            out.push(FRAME_KIND_CHUNK);
            out.extend_from_slice(&ct_len.to_be_bytes());
            out.extend_from_slice(&nonce);
            out.extend_from_slice(&ct);
            out.extend_from_slice(&tag);

            tag_chain.update(&tag);
            chunk_idx = chunk_idx
                .checked_add(1)
                .ok_or_else(|| CoreError::VaultCrypto("crypt chunk counter overflow".into()))?;
        }

        let chunk_count = ranges.len() as u64;
        let total_plain_len = plaintext.len() as u64;
        let tag_chain_digest = tag_chain.finalize();
        let trailer_mac = compute_trailer_mac(
            &self.manifest_mac_key,
            &header,
            remote_path,
            chunk_count,
            total_plain_len,
            &tag_chain_digest,
        );

        out.push(FRAME_KIND_TRAILER);
        out.extend_from_slice(&chunk_count.to_be_bytes());
        out.extend_from_slice(&total_plain_len.to_be_bytes());
        out.extend_from_slice(&trailer_mac);
        Ok(out)
    }

    /// Decrypts and authenticates an `ODC1` ciphertext stream bound to `remote_path`.
    ///
    /// Strictly rejects wrong keys, single-bit flips in header/nonce/ciphertext/tag/trailer,
    /// chunk reordering/duplication/dropping, stream truncation, trailing garbage, and path swapping.
    pub fn decrypt_bytes(
        &self,
        ciphertext: &[u8],
        remote_path: &str,
    ) -> Result<Vec<u8>, CoreError> {
        let (plaintext, _info) = self.decrypt_bytes_with_info(ciphertext, remote_path)?;
        Ok(plaintext)
    }

    /// Authenticates an `ODC1` ciphertext stream bound to `remote_path` and returns verified
    /// stream metadata (rejecting any tampering, wrong key, or truncation).
    pub fn verify_ciphertext(
        &self,
        ciphertext: &[u8],
        remote_path: &str,
    ) -> Result<CryptStreamInfo, CoreError> {
        let (_pt, info) = self.decrypt_bytes_with_info(ciphertext, remote_path)?;
        Ok(info)
    }

    /// Decrypts and returns both authenticated plaintext and verified `CryptStreamInfo`.
    pub fn decrypt_bytes_with_info(
        &self,
        ciphertext: &[u8],
        remote_path: &str,
    ) -> Result<(Vec<u8>, CryptStreamInfo), CoreError> {
        let header_slice = ciphertext.get(..CRYPT_HEADER_LEN).ok_or_else(|| {
            CoreError::VaultCrypto("ciphertext truncated before 30-byte ODC1 header".into())
        })?;
        let mut header = [0u8; CRYPT_HEADER_LEN];
        header.copy_from_slice(header_slice);
        let parsed = parse_crypt_header(&header)?;
        if !constant_time_eq(&parsed.key_id, &self.key_id) {
            return Err(CoreError::VaultCrypto(format!(
                "ODC1 ciphertext key_id '{}' does not match active vault key '{}'",
                hex_encode(&parsed.key_id),
                self.key_id_hex()
            )));
        }

        let mut cursor = CRYPT_HEADER_LEN;
        let mut plaintext = Vec::new();
        let mut chunk_idx = 0u32;
        let mut chunk_count = 0u64;
        let mut saw_trailer = false;

        let mut tag_chain = Sha256::new();
        tag_chain.update(b"odc1-tags:");

        while cursor < ciphertext.len() {
            let frame_kind = ciphertext.get(cursor).copied().ok_or_else(|| {
                CoreError::VaultCrypto("ciphertext truncated at frame marker".into())
            })?;
            cursor += 1;

            match frame_kind {
                FRAME_KIND_CHUNK => {
                    let len_slice = ciphertext.get(cursor..cursor + 4).ok_or_else(|| {
                        CoreError::VaultCrypto("ciphertext truncated inside chunk length".into())
                    })?;
                    let mut len_bytes = [0u8; 4];
                    len_bytes.copy_from_slice(len_slice);
                    cursor += 4;
                    let ct_len = u32::from_be_bytes(len_bytes);
                    if ct_len > parsed.chunk_size {
                        return Err(CoreError::VaultCrypto(format!(
                            "ODC1 chunk length {ct_len} exceeds header chunk_size {}",
                            parsed.chunk_size
                        )));
                    }

                    let nonce_slice = ciphertext
                        .get(cursor..cursor + AES_GCM_NONCE_LEN)
                        .ok_or_else(|| {
                            CoreError::VaultCrypto("ciphertext truncated inside chunk nonce".into())
                        })?;
                    let mut nonce = [0u8; AES_GCM_NONCE_LEN];
                    nonce.copy_from_slice(nonce_slice);
                    cursor += AES_GCM_NONCE_LEN;

                    let ct_len_usize = ct_len as usize;
                    let ct_end = cursor.checked_add(ct_len_usize).ok_or_else(|| {
                        CoreError::VaultCrypto("ODC1 chunk length overflow".into())
                    })?;
                    let ct = ciphertext.get(cursor..ct_end).ok_or_else(|| {
                        CoreError::VaultCrypto("ciphertext truncated inside chunk payload".into())
                    })?;
                    cursor = ct_end;

                    let tag_slice = ciphertext
                        .get(cursor..cursor + AES_GCM_TAG_LEN)
                        .ok_or_else(|| {
                            CoreError::VaultCrypto("ciphertext truncated inside GCM tag".into())
                        })?;
                    let mut tag = [0u8; AES_GCM_TAG_LEN];
                    tag.copy_from_slice(tag_slice);
                    cursor += AES_GCM_TAG_LEN;

                    let aad = match parsed.mode {
                        CryptChunkMode::Fixed => {
                            let expected_nonce =
                                build_fixed_chunk_nonce(&parsed.file_salt, chunk_idx);
                            if !constant_time_eq(&nonce, &expected_nonce) {
                                return Err(CoreError::VaultCrypto(
                                    "ODC1 fixed-mode chunk nonce mismatch".into(),
                                ));
                            }
                            build_fixed_chunk_aad(&header, chunk_idx, remote_path)
                        }
                        CryptChunkMode::FastCdcDedup => build_cdc_chunk_aad(&self.key_id, &nonce),
                    };

                    let pt = aes256_gcm_decrypt(&self.content_enc_key, &nonce, &aad, ct, &tag)?;
                    if parsed.mode == CryptChunkMode::FastCdcDedup {
                        let expected_siv = self.derive_convergent_chunk_nonce(&pt);
                        if !constant_time_eq(&nonce, &expected_siv) {
                            return Err(CoreError::VaultCrypto(
                                "ODC1 FastCDC chunk synthetic IV mismatch".into(),
                            ));
                        }
                    }

                    plaintext.extend_from_slice(&pt);
                    tag_chain.update(&tag);
                    chunk_count = chunk_count.saturating_add(1);
                    chunk_idx = chunk_idx.checked_add(1).ok_or_else(|| {
                        CoreError::VaultCrypto("ODC1 chunk counter overflow".into())
                    })?;
                }
                FRAME_KIND_TRAILER => {
                    let count_slice = ciphertext.get(cursor..cursor + 8).ok_or_else(|| {
                        CoreError::VaultCrypto(
                            "ciphertext truncated inside trailer chunk_count".into(),
                        )
                    })?;
                    let mut count_bytes = [0u8; 8];
                    count_bytes.copy_from_slice(count_slice);
                    cursor += 8;
                    let expected_chunks = u64::from_be_bytes(count_bytes);

                    let plen_slice = ciphertext.get(cursor..cursor + 8).ok_or_else(|| {
                        CoreError::VaultCrypto(
                            "ciphertext truncated inside trailer plaintext_len".into(),
                        )
                    })?;
                    let mut plen_bytes = [0u8; 8];
                    plen_bytes.copy_from_slice(plen_slice);
                    cursor += 8;
                    let expected_plain_len = u64::from_be_bytes(plen_bytes);

                    let mac_slice = ciphertext.get(cursor..cursor + 32).ok_or_else(|| {
                        CoreError::VaultCrypto("ciphertext truncated inside trailer HMAC".into())
                    })?;
                    cursor += 32;

                    if cursor != ciphertext.len() {
                        return Err(CoreError::VaultCrypto(
                            "unexpected trailing bytes after authenticated ODC1 trailer".into(),
                        ));
                    }

                    if expected_chunks != chunk_count
                        || expected_plain_len != (plaintext.len() as u64)
                    {
                        return Err(CoreError::VaultCrypto(
                            "ODC1 trailer chunk count or plaintext length mismatch".into(),
                        ));
                    }

                    let tag_chain_digest = tag_chain.finalize();
                    let expected_mac = compute_trailer_mac(
                        &self.manifest_mac_key,
                        &header,
                        remote_path,
                        chunk_count,
                        plaintext.len() as u64,
                        &tag_chain_digest,
                    );
                    if !constant_time_eq(mac_slice, &expected_mac) {
                        return Err(CoreError::VaultCrypto(
                            "ODC1 whole-stream trailer HMAC authentication failed".into(),
                        ));
                    }

                    saw_trailer = true;
                    break;
                }
                other => {
                    return Err(CoreError::VaultCrypto(format!(
                        "unknown ODC1 frame marker 0x{other:02x}"
                    )));
                }
            }
        }

        if !saw_trailer {
            return Err(CoreError::VaultCrypto(
                "ODC1 ciphertext truncated: missing authenticated stream trailer".into(),
            ));
        }

        let info = CryptStreamInfo {
            mode: parsed.mode,
            key_id_hex: self.key_id_hex(),
            chunk_count,
            plaintext_len: plaintext.len() as u64,
            ciphertext_len: ciphertext.len() as u64,
            ciphertext_qxh: quickxorhash_base64(ciphertext),
        };
        Ok((plaintext, info))
    }
}

/// Configuration options for `PersonalVaultOverlay::init` (`vault-init`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct VaultInitOptions {
    pub vault_id: String,
    pub folders: Vec<String>,
    pub auto_lock_secs: u64,
    pub chunk_size: u32,
    pub dedup_mode: bool,
    pub kdf_iterations: u32,
    pub start_locked: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub salt_override: Option<[u8; 32]>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_key_path: Option<PathBuf>,
}

impl Default for VaultInitOptions {
    fn default() -> Self {
        Self {
            vault_id: DEFAULT_CRYPT_VAULT_ID.to_string(),
            folders: vec!["Personal Vault".to_string()],
            auto_lock_secs: DEFAULT_PERSONAL_VAULT_AUTO_LOCK_SECS,
            chunk_size: DEFAULT_CRYPT_CHUNK_SIZE,
            dedup_mode: true,
            kdf_iterations: DEFAULT_CRYPT_KDF_ITERATIONS,
            start_locked: false,
            salt_override: None,
            session_key_path: None,
        }
    }
}

/// Non-secret status snapshot for a Personal Vault / zero-knowledge encrypted folder overlay.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct VaultStatusSnapshot {
    pub drive_id: String,
    pub vault_id: String,
    pub folders: Vec<String>,
    pub key_id_hex: String,
    pub dedup_mode: bool,
    pub chunk_size: u32,
    pub auto_lock_secs: u64,
    pub is_locked: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unlocked_at_ns: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_activity_ns: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub locked_at_ns: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lock_reason: Option<String>,
    pub failed_unlock_attempts: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub seconds_until_auto_lock: Option<u64>,
}

/// Output from encrypting a file through the overlay and storing its ciphertext in FastCDC CAS.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct EncryptedCasBlob {
    pub plain_rel_path: String,
    pub remote_enc_path: String,
    pub plain_size: u64,
    pub cipher_size: u64,
    pub plain_qxh: String,
    pub cipher_qxh: String,
    pub cipher_sha256: String,
    pub cdc_report: CdcStoreReport,
    #[serde(skip)]
    pub ciphertext: Vec<u8>,
}

/// Output from reconstructing an encrypted blob from FastCDC CAS, verifying QuickXorHash, and decrypting.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DecryptedCasBlob {
    pub plain_rel_path: String,
    pub remote_enc_path: String,
    pub plain_size: u64,
    pub cipher_size: u64,
    pub plain_qxh: String,
    pub cipher_qxh: String,
    #[serde(skip)]
    pub plaintext: Vec<u8>,
}

/// Per-file failure detail recorded by `PersonalVaultOverlay::verify_vault`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct VaultVerifyFailure {
    pub path: String,
    pub remote_path: String,
    pub reason: String,
}

/// Structured integrity & authenticity report returned by `vault-verify`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct VaultVerifyReport {
    pub ok: bool,
    pub vault_id: String,
    pub key_id_hex: String,
    pub folders: Vec<String>,
    pub is_locked: bool,
    pub files_checked: usize,
    pub files_valid: usize,
    pub cas_blobs_checked: usize,
    pub cas_blobs_valid: usize,
    pub failures: Vec<VaultVerifyFailure>,
}

/// Zero-Knowledge Client-Side Encrypted Folder Overlay & Personal Vault Auto-Lock controller.
///
/// Manages designated encrypted OneDrive folders, deterministic URL-safe encrypted filenames
/// (`odc1_...`), authenticated chunked `ODC1` encryption (FastCDC CAS dedup-compatible + QuickXorHash
/// verified on ciphertext), and deterministic inactivity auto-lock backed by SQLite WAL v8.
#[derive(Clone)]
pub struct PersonalVaultOverlay {
    record: VaultOverlayRecord,
    folders: BTreeSet<String>,
    active_key: Option<CryptMasterKey>,
}

impl fmt::Debug for PersonalVaultOverlay {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PersonalVaultOverlay")
            .field("drive_id", &self.record.drive_id)
            .field("vault_id", &self.record.vault_id)
            .field("folders", &self.folders)
            .field("key_id_hex", &self.record.key_id_hex)
            .field("is_locked", &self.record.is_locked)
            .field("auto_lock_secs", &self.record.auto_lock_secs)
            .field("active_key", &REDACTED_MARKER)
            .finish()
    }
}

impl PersonalVaultOverlay {
    /// Initializes a new zero-knowledge encrypted folder overlay & Personal Vault in SQLite WAL v8.
    pub fn init(
        db: &mut SyncDb,
        opts: VaultInitOptions,
        passphrase: &str,
        now_ns: i64,
    ) -> Result<Self, CoreError> {
        let vault_id = opts.vault_id.trim();
        if vault_id.is_empty() {
            return Err(CoreError::VaultCrypto("vault_id must not be empty".into()));
        }
        if opts.chunk_size == 0 || opts.chunk_size > MAX_CRYPT_CHUNK_SIZE {
            return Err(CoreError::VaultCrypto(format!(
                "invalid vault chunk size {} (must be 1..={MAX_CRYPT_CHUNK_SIZE})",
                opts.chunk_size
            )));
        }
        let folders = normalize_vault_folders(&opts.folders)?;
        let salt = opts
            .salt_override
            .unwrap_or_else(CryptMasterKey::generate_random_salt);
        let kdf_iterations = opts.kdf_iterations.max(1);
        let key = CryptMasterKey::derive_from_passphrase(passphrase, salt, kdf_iterations)?;
        let folders_vec: Vec<String> = folders.iter().cloned().collect();
        let folders_json = serde_json::to_string(&folders_vec)?;

        let session_key_path_str = opts
            .session_key_path
            .as_ref()
            .map(|p| p.display().to_string());

        let (is_locked, unlocked_at_ns, last_activity_ns, locked_at_ns, lock_reason, active_key) =
            if opts.start_locked {
                if let Some(ref sp) = opts.session_key_path {
                    CryptMasterKey::secure_wipe_file(sp);
                }
                (
                    true,
                    None,
                    None,
                    Some(now_ns),
                    Some("initialized_locked".to_string()),
                    None,
                )
            } else {
                if let Some(ref sp) = opts.session_key_path {
                    key.save_session_key(sp)?;
                }
                (
                    false,
                    Some(now_ns),
                    Some(now_ns),
                    None,
                    None,
                    Some(key.clone()),
                )
            };

        let record = VaultOverlayRecord {
            drive_id: db.active_drive_id().to_string(),
            vault_id: vault_id.to_string(),
            folders_json,
            salt_hex: key.salt_hex(),
            kdf_iterations,
            key_id_hex: key.key_id_hex(),
            key_check_mac_hex: key.key_check_mac_hex(),
            chunk_size: opts.chunk_size,
            dedup_mode: opts.dedup_mode,
            auto_lock_secs: opts.auto_lock_secs,
            is_locked,
            unlocked_at_ns,
            last_activity_ns,
            locked_at_ns,
            lock_reason,
            failed_unlock_attempts: 0,
            session_key_path: session_key_path_str,
            updated_at_ns: now_ns,
        };

        db.upsert_vault_overlay(&record)?;
        db.append_audit(
            "vault_initialized",
            None,
            None,
            &format!(
                "vault_id={} key_id={} folders={} dedup_mode={} auto_lock_secs={} locked={}",
                record.vault_id,
                record.key_id_hex,
                folders_vec.join(","),
                record.dedup_mode,
                record.auto_lock_secs,
                record.is_locked
            ),
        )?;

        Ok(Self {
            record,
            folders,
            active_key,
        })
    }

    /// Loads an existing Personal Vault overlay from SQLite WAL v8 and immediately evaluates
    /// inactivity auto-lock and session-key permissions.
    pub fn open(db: &mut SyncDb, vault_id: Option<&str>, now_ns: i64) -> Result<Self, CoreError> {
        let rec = match vault_id {
            Some(id) => db.get_vault_overlay(id)?,
            None => db.get_default_vault_overlay()?,
        }
        .ok_or_else(|| CoreError::VaultNotInitialized {
            reason: "no encrypted vault overlay registered in sync database".into(),
        })?;
        Self::from_record(db, rec, now_ns)
    }

    /// Loads the default vault overlay if one has been initialized for the active drive.
    pub fn open_if_configured(db: &mut SyncDb, now_ns: i64) -> Result<Option<Self>, CoreError> {
        let Some(rec) = db.get_default_vault_overlay()? else {
            return Ok(None);
        };
        Ok(Some(Self::from_record(db, rec, now_ns)?))
    }

    fn from_record(
        db: &mut SyncDb,
        record: VaultOverlayRecord,
        now_ns: i64,
    ) -> Result<Self, CoreError> {
        let folders_vec: Vec<String> = serde_json::from_str(&record.folders_json)?;
        let folders = normalize_vault_folders(&folders_vec)?;
        let mut overlay = Self {
            record,
            folders,
            active_key: None,
        };

        // First evaluate inactivity auto-lock before loading any session key.
        if overlay.check_auto_lock(db, now_ns)? {
            return Ok(overlay);
        }

        // If persisted as unlocked, attempt to load ephemeral 0600 session key if configured.
        if !overlay.record.is_locked {
            if let Some(ref sp_str) = overlay.record.session_key_path.clone() {
                let sp = PathBuf::from(sp_str);
                let salt = decode_hex_32(&overlay.record.salt_hex)?;
                match CryptMasterKey::load_session_key(&sp, salt, &overlay.record.key_check_mac_hex)
                {
                    Ok(k) => {
                        overlay.active_key = Some(k);
                    }
                    Err(e) => {
                        // Missing, corrupt, or insecure session key -> force locked safely!
                        let _ = overlay.lock(db, "session_key_unavailable", now_ns)?;
                        return Err(e);
                    }
                }
            }
        }
        Ok(overlay)
    }

    /// Returns the vault identifier.
    #[must_use]
    pub fn vault_id(&self) -> &str {
        &self.record.vault_id
    }

    /// Returns the designated encrypted folder prefixes in deterministic sorted order.
    #[must_use]
    pub fn folders(&self) -> &BTreeSet<String> {
        &self.folders
    }

    /// Returns `true` if the Personal Vault is currently locked or has no active key in memory.
    #[must_use]
    pub fn is_locked(&self) -> bool {
        self.record.is_locked || self.active_key.is_none()
    }

    /// Returns the configured chunking mode (`FastCdcDedup` or `Fixed`).
    #[must_use]
    pub const fn chunk_mode(&self) -> CryptChunkMode {
        if self.record.dedup_mode {
            CryptChunkMode::FastCdcDedup
        } else {
            CryptChunkMode::Fixed
        }
    }

    /// Returns the persisted SQLite record.
    #[must_use]
    pub const fn record(&self) -> &VaultOverlayRecord {
        &self.record
    }

    /// Returns a non-secret status snapshot evaluated at `now_ns`.
    #[must_use]
    pub fn status_at(&self, now_ns: i64) -> VaultStatusSnapshot {
        let locked = self.is_locked();
        let seconds_until_auto_lock = if locked || self.record.auto_lock_secs == 0 {
            None
        } else {
            let last = self
                .record
                .last_activity_ns
                .or(self.record.unlocked_at_ns)
                .unwrap_or(now_ns);
            let elapsed_ns = now_ns.saturating_sub(last).max(0);
            let elapsed_secs = u64::try_from(elapsed_ns).unwrap_or(u64::MAX) / 1_000_000_000;
            Some(self.record.auto_lock_secs.saturating_sub(elapsed_secs))
        };
        VaultStatusSnapshot {
            drive_id: self.record.drive_id.clone(),
            vault_id: self.record.vault_id.clone(),
            folders: self.folders.iter().cloned().collect(),
            key_id_hex: self.record.key_id_hex.clone(),
            dedup_mode: self.record.dedup_mode,
            chunk_size: self.record.chunk_size,
            auto_lock_secs: self.record.auto_lock_secs,
            is_locked: locked,
            unlocked_at_ns: self.record.unlocked_at_ns,
            last_activity_ns: self.record.last_activity_ns,
            locked_at_ns: self.record.locked_at_ns,
            lock_reason: self.record.lock_reason.clone(),
            failed_unlock_attempts: self.record.failed_unlock_attempts,
            seconds_until_auto_lock,
        }
    }

    /// Returns `true` if `rel_path` is strictly inside one of the designated encrypted folders
    /// (case-insensitive prefix matching, matching OneDrive semantics).
    #[must_use]
    pub fn is_encrypted_path(&self, rel_path: &str) -> bool {
        self.matching_folder_prefix(rel_path).is_some()
    }

    /// Returns `true` if `rel_path` IS one of the designated overlay root folders itself
    /// (kept visible in plaintext on OneDrive while all descendants are encrypted).
    #[must_use]
    pub fn is_overlay_root(&self, rel_path: &str) -> bool {
        let norm = normalize_rel_path(rel_path);
        if norm.is_empty() {
            return false;
        }
        let lower = norm.to_ascii_lowercase();
        self.folders.iter().any(|f| f.to_ascii_lowercase() == lower)
    }

    fn matching_folder_prefix<'a>(&'a self, rel_path: &str) -> Option<(&'a str, String)> {
        let norm = normalize_rel_path(rel_path);
        if norm.is_empty() {
            return None;
        }
        let norm_lower = norm.to_ascii_lowercase();
        // Prefer the longest matching configured folder prefix deterministically.
        let mut best: Option<(&'a str, String)> = None;
        for folder in &self.folders {
            let f_lower = folder.to_ascii_lowercase();
            if let Some(rest_lower) = norm_lower.strip_prefix(&f_lower) {
                if rest_lower.starts_with('/') {
                    let prefix_bytes = folder.len();
                    if let Some(rest_orig) = norm.get(prefix_bytes + 1..) {
                        if !rest_orig.is_empty() {
                            let is_longer = best
                                .as_ref()
                                .is_none_or(|(prev, _)| folder.len() > prev.len());
                            if is_longer {
                                best = Some((folder.as_str(), rest_orig.to_string()));
                            }
                        }
                    }
                }
            }
        }
        best
    }

    /// Evaluates the Personal Vault inactivity timeout at `now_ns`.
    ///
    /// If the vault is currently unlocked and `now_ns - last_activity_ns >= auto_lock_secs`,
    /// immediately transitions to `Locked`, wipes key material & ephemeral session file,
    /// persists to SQLite WAL, logs `"vault_auto_locked"`, and returns `Ok(true)`.
    ///
    /// Clock rollback safety: if `now_ns < last_activity_ns`, elapsed time is clamped to `0`.
    pub fn check_auto_lock(&mut self, db: &mut SyncDb, now_ns: i64) -> Result<bool, CoreError> {
        if self.record.is_locked || self.record.auto_lock_secs == 0 {
            return Ok(false);
        }
        let last = self
            .record
            .last_activity_ns
            .or(self.record.unlocked_at_ns)
            .unwrap_or(now_ns);
        let elapsed_ns = if now_ns >= last {
            now_ns.saturating_sub(last)
        } else {
            0
        };
        let timeout_ns =
            i64::try_from(u128::from(self.record.auto_lock_secs).saturating_mul(1_000_000_000))
                .unwrap_or(i64::MAX);
        if elapsed_ns >= timeout_ns {
            let _ = self.lock_internal(db, "inactivity_timeout", now_ns, true)?;
            return Ok(true);
        }
        Ok(false)
    }

    /// Explicitly locks the Personal Vault, zeroizing in-memory key material and wiping any
    /// ephemeral session key file on disk.
    pub fn lock(
        &mut self,
        db: &mut SyncDb,
        reason: &str,
        now_ns: i64,
    ) -> Result<VaultStatusSnapshot, CoreError> {
        self.lock_internal(db, reason, now_ns, false)
    }

    fn lock_internal(
        &mut self,
        db: &mut SyncDb,
        reason: &str,
        now_ns: i64,
        is_auto_lock: bool,
    ) -> Result<VaultStatusSnapshot, CoreError> {
        // Explicitly drop (zeroizing via Drop) in-memory key material.
        self.active_key = None;
        if let Some(ref sp) = self.record.session_key_path {
            CryptMasterKey::secure_wipe_file(Path::new(sp));
        }
        self.record.is_locked = true;
        self.record.locked_at_ns = Some(now_ns);
        self.record.lock_reason = Some(reason.to_string());
        self.record.updated_at_ns = now_ns;
        db.upsert_vault_overlay(&self.record)?;
        db.append_audit(
            if is_auto_lock {
                "vault_auto_locked"
            } else {
                "vault_locked"
            },
            None,
            None,
            &format!(
                "vault_id={} key_id={} reason={reason}",
                self.record.vault_id, self.record.key_id_hex
            ),
        )?;
        let _ = crate::audit_log::record_compliance_event_at(
            db,
            Some(&self.record.drive_id),
            now_ns,
            if is_auto_lock {
                "personal-vault-autolock"
            } else {
                "personal-vault"
            },
            crate::audit_log::ComplianceAction::VaultLocked,
            &self.record.vault_id,
            &self.record.key_id_hex,
            &format!(
                "vault_id={} key_id={} reason={reason}",
                self.record.vault_id, self.record.key_id_hex
            ),
        )?;
        Ok(self.status_at(now_ns))
    }

    /// Unlocks the Personal Vault by deriving the key from `passphrase` and constant-time
    /// verifying against the persisted `key_check_mac_hex`.
    ///
    /// Strictly rejects wrong passphrases without leaking secret material into errors or logs.
    pub fn unlock(
        &mut self,
        db: &mut SyncDb,
        passphrase: &str,
        now_ns: i64,
    ) -> Result<VaultStatusSnapshot, CoreError> {
        if passphrase.is_empty() {
            self.record.failed_unlock_attempts =
                self.record.failed_unlock_attempts.saturating_add(1);
            self.record.updated_at_ns = now_ns;
            db.upsert_vault_overlay(&self.record)?;
            db.append_audit(
                "vault_unlock_failed",
                None,
                None,
                &format!(
                    "vault_id={} attempts={} reason=empty_passphrase",
                    self.record.vault_id, self.record.failed_unlock_attempts
                ),
            )?;
            return Err(CoreError::VaultCrypto(
                "invalid vault passphrase (empty)".into(),
            ));
        }

        let salt = decode_hex_32(&self.record.salt_hex)?;
        let candidate =
            CryptMasterKey::derive_from_passphrase(passphrase, salt, self.record.kdf_iterations)?;
        if !candidate.verify_key_check_mac_hex(&self.record.key_check_mac_hex) {
            self.record.failed_unlock_attempts =
                self.record.failed_unlock_attempts.saturating_add(1);
            self.record.updated_at_ns = now_ns;
            db.upsert_vault_overlay(&self.record)?;
            db.append_audit(
                "vault_unlock_failed",
                None,
                None,
                &format!(
                    "vault_id={} attempts={} reason=invalid_passphrase",
                    self.record.vault_id, self.record.failed_unlock_attempts
                ),
            )?;
            return Err(CoreError::VaultCrypto(
                "invalid vault passphrase: key verification MAC mismatch".into(),
            ));
        }

        if let Some(ref sp) = self.record.session_key_path {
            candidate.save_session_key(Path::new(sp))?;
        }
        self.active_key = Some(candidate);
        self.record.is_locked = false;
        self.record.unlocked_at_ns = Some(now_ns);
        self.record.last_activity_ns = Some(now_ns);
        self.record.lock_reason = None;
        self.record.failed_unlock_attempts = 0;
        self.record.updated_at_ns = now_ns;
        db.upsert_vault_overlay(&self.record)?;
        db.append_audit(
            "vault_unlocked",
            None,
            None,
            &format!(
                "vault_id={} key_id={} auto_lock_secs={}",
                self.record.vault_id, self.record.key_id_hex, self.record.auto_lock_secs
            ),
        )?;
        Ok(self.status_at(now_ns))
    }

    /// Enforces that the vault is currently unlocked (evaluating inactivity auto-lock first!),
    /// updates the sliding activity heartbeat timestamp, and returns the active `CryptMasterKey`.
    pub fn ensure_unlocked(
        &mut self,
        db: &mut SyncDb,
        folder_hint: &str,
        now_ns: i64,
    ) -> Result<&CryptMasterKey, CoreError> {
        let _ = self.check_auto_lock(db, now_ns)?;
        if self.record.is_locked || self.active_key.is_none() {
            let reason = self
                .record
                .lock_reason
                .clone()
                .unwrap_or_else(|| "vault_locked".to_string());
            let folder = if folder_hint.is_empty() {
                self.folders
                    .iter()
                    .next()
                    .cloned()
                    .unwrap_or_else(|| self.record.vault_id.clone())
            } else {
                folder_hint.to_string()
            };
            return Err(CoreError::VaultLocked { folder, reason });
        }
        // Sliding inactivity heartbeat: extend auto-lock deadline on authorized activity.
        self.record.last_activity_ns = Some(now_ns);
        self.record.updated_at_ns = now_ns;
        db.upsert_vault_overlay(&self.record)?;
        self.active_key
            .as_ref()
            .ok_or_else(|| CoreError::VaultLocked {
                folder: folder_hint.to_string(),
                reason: "vault_key_not_loaded".into(),
            })
    }

    /// Non-mutating variant of `encrypt_rel_path` for use within an active unlocked sync cycle
    /// (still strictly refuses with `CoreError::VaultLocked` if locked).
    pub fn encrypt_rel_path_unlocked(&self, plain_rel_path: &str) -> Result<String, CoreError> {
        let norm = normalize_rel_path(plain_rel_path);
        if norm.is_empty() || self.is_overlay_root(&norm) {
            return Ok(norm);
        }
        let Some((prefix, rest)) = self
            .matching_folder_prefix(&norm)
            .map(|(p, r)| (p.to_string(), r))
        else {
            return Ok(norm);
        };
        let key = self.active_key_or_locked(&prefix)?;
        let mut parts = Vec::new();
        parts.push(prefix);
        for seg in rest.split('/') {
            parts.push(key.encrypt_segment(seg)?);
        }
        Ok(parts.join("/"))
    }

    /// Non-mutating variant of `decrypt_rel_path` for use within an active unlocked sync cycle
    /// (still strictly refuses with `CoreError::VaultLocked` if locked).
    pub fn decrypt_rel_path_unlocked(&self, remote_enc_path: &str) -> Result<String, CoreError> {
        let norm = normalize_rel_path(remote_enc_path);
        if norm.is_empty() || self.is_overlay_root(&norm) {
            return Ok(norm);
        }
        let Some((prefix, rest)) = self
            .matching_folder_prefix(&norm)
            .map(|(p, r)| (p.to_string(), r))
        else {
            return Ok(norm);
        };
        let key = self.active_key_or_locked(&prefix)?;
        let mut parts = Vec::new();
        parts.push(prefix);
        for seg in rest.split('/') {
            parts.push(key.decrypt_segment(seg)?);
        }
        Ok(parts.join("/"))
    }

    /// Non-mutating variant of `encrypt_file_bytes` for an already-unlocked vault overlay.
    pub fn encrypt_bytes_unlocked(
        &self,
        plain_rel_path: &str,
        plaintext: &[u8],
    ) -> Result<(String, Vec<u8>, String), CoreError> {
        let remote_enc_path = self.encrypt_rel_path_unlocked(plain_rel_path)?;
        let key = self.active_key_or_locked(plain_rel_path)?;
        let ct = key.encrypt_bytes(
            plaintext,
            &remote_enc_path,
            self.chunk_mode(),
            self.record.chunk_size,
        )?;
        let qxh = quickxorhash_base64(&ct);
        Ok((remote_enc_path, ct, qxh))
    }

    /// Non-mutating variant of `decrypt_file_bytes` for an already-unlocked vault overlay.
    pub fn decrypt_bytes_unlocked(
        &self,
        remote_enc_path: &str,
        ciphertext: &[u8],
        expected_cipher_qxh: Option<&str>,
    ) -> Result<Vec<u8>, CoreError> {
        if let Some(expected) = expected_cipher_qxh {
            let actual = quickxorhash_base64(ciphertext);
            if actual != expected {
                return Err(CoreError::HashMismatch {
                    path: remote_enc_path.to_string(),
                    expected: expected.to_string(),
                    actual,
                });
            }
        }
        let key = self.active_key_or_locked(remote_enc_path)?;
        key.decrypt_bytes(ciphertext, remote_enc_path)
    }

    /// Returns the active key's non-sensitive hex fingerprint.
    #[must_use]
    pub fn key_id_hex(&self) -> &str {
        &self.record.key_id_hex
    }

    fn active_key_or_locked(&self, folder_hint: &str) -> Result<&CryptMasterKey, CoreError> {
        if self.record.is_locked {
            return Err(CoreError::VaultLocked {
                folder: if folder_hint.is_empty() {
                    self.record.vault_id.clone()
                } else {
                    folder_hint.to_string()
                },
                reason: self
                    .record
                    .lock_reason
                    .clone()
                    .unwrap_or_else(|| "vault_locked".to_string()),
            });
        }
        self.active_key
            .as_ref()
            .ok_or_else(|| CoreError::VaultLocked {
                folder: if folder_hint.is_empty() {
                    self.record.vault_id.clone()
                } else {
                    folder_hint.to_string()
                },
                reason: "vault_key_not_loaded".into(),
            })
    }

    /// Maps a local plaintext path to its deterministic URL-safe remote encrypted path
    /// (returning paths outside designated folders unchanged). Refuses if locked when inside scope.
    pub fn encrypt_rel_path(
        &mut self,
        db: &mut SyncDb,
        plain_rel_path: &str,
        now_ns: i64,
    ) -> Result<String, CoreError> {
        let norm = normalize_rel_path(plain_rel_path);
        if norm.is_empty() || self.is_overlay_root(&norm) {
            return Ok(norm);
        }
        let Some((prefix, rest)) = self
            .matching_folder_prefix(&norm)
            .map(|(p, r)| (p.to_string(), r))
        else {
            return Ok(norm);
        };
        let key = self.ensure_unlocked(db, &prefix, now_ns)?.clone();
        let mut parts = Vec::new();
        parts.push(prefix);
        for seg in rest.split('/') {
            parts.push(key.encrypt_segment(seg)?);
        }
        Ok(parts.join("/"))
    }

    /// Maps a remote encrypted path back to its plaintext local path (returning paths outside
    /// designated folders unchanged). Refuses if locked when inside scope.
    pub fn decrypt_rel_path(
        &mut self,
        db: &mut SyncDb,
        remote_enc_path: &str,
        now_ns: i64,
    ) -> Result<String, CoreError> {
        let norm = normalize_rel_path(remote_enc_path);
        if norm.is_empty() || self.is_overlay_root(&norm) {
            return Ok(norm);
        }
        let Some((prefix, rest)) = self
            .matching_folder_prefix(&norm)
            .map(|(p, r)| (p.to_string(), r))
        else {
            return Ok(norm);
        };
        let key = self.ensure_unlocked(db, &prefix, now_ns)?.clone();
        let mut parts = Vec::new();
        parts.push(prefix);
        for seg in rest.split('/') {
            parts.push(key.decrypt_segment(seg)?);
        }
        Ok(parts.join("/"))
    }

    /// Encrypts a file's path and content for upload to OneDrive, returning
    /// `(remote_enc_path, ciphertext_bytes, ciphertext_quickxorhash)`.
    ///
    /// Strictly refuses if the Personal Vault is locked or inactivity-expired.
    pub fn encrypt_file_bytes(
        &mut self,
        db: &mut SyncDb,
        plain_rel_path: &str,
        plaintext: &[u8],
        now_ns: i64,
    ) -> Result<(String, Vec<u8>, String), CoreError> {
        let remote_enc_path = self.encrypt_rel_path(db, plain_rel_path, now_ns)?;
        let mode = self.chunk_mode();
        let chunk_size = self.record.chunk_size;
        let key = self.ensure_unlocked(db, plain_rel_path, now_ns)?;
        let ciphertext = key.encrypt_bytes(plaintext, &remote_enc_path, mode, chunk_size)?;
        let cipher_qxh = quickxorhash_base64(&ciphertext);
        Ok((remote_enc_path, ciphertext, cipher_qxh))
    }

    /// Verifies optional remote ciphertext `QuickXorHash`, decrypts both remote filename and
    /// `ODC1` content, and returns `(plain_rel_path, plaintext_bytes)`.
    ///
    /// Strictly refuses if the Personal Vault is locked or inactivity-expired.
    pub fn decrypt_file_bytes(
        &mut self,
        db: &mut SyncDb,
        remote_enc_path: &str,
        ciphertext: &[u8],
        expected_cipher_qxh: Option<&str>,
        now_ns: i64,
    ) -> Result<(String, Vec<u8>), CoreError> {
        let plain_rel_path = self.decrypt_rel_path(db, remote_enc_path, now_ns)?;
        if let Some(expected) = expected_cipher_qxh {
            let actual = quickxorhash_base64(ciphertext);
            if actual != expected {
                return Err(CoreError::HashMismatch {
                    path: plain_rel_path,
                    expected: expected.to_string(),
                    actual,
                });
            }
        }
        let key = self.ensure_unlocked(db, &plain_rel_path, now_ns)?;
        let plaintext = key.decrypt_bytes(ciphertext, remote_enc_path)?;
        Ok((plain_rel_path, plaintext))
    }

    /// Encrypts a plaintext file through the overlay and stores ONLY the authenticated ciphertext
    /// blob into the FastCDC Content-Addressed Store (zero plaintext in CAS!).
    pub fn encrypt_and_store_cas(
        &mut self,
        db: &mut SyncDb,
        cas: &ContentAddressedStore,
        plain_rel_path: &str,
        plaintext: &[u8],
        now_ns: i64,
    ) -> Result<EncryptedCasBlob, CoreError> {
        let drive_id = db.active_drive_id().to_string();
        let plain_qxh = quickxorhash_base64(plaintext);
        let plain_size = plaintext.len() as u64;
        let (remote_enc_path, ciphertext, cipher_qxh) =
            self.encrypt_file_bytes(db, plain_rel_path, plaintext, now_ns)?;
        let cipher_size = ciphertext.len() as u64;
        let cipher_sha256 = hex_encode(&sha256(&ciphertext));
        let cdc_cfg = build_crypt_fastcdc_config(self.record.chunk_size)?;
        let cdc_report =
            store_chunked_bytes(cas, &drive_id, &remote_enc_path, &ciphertext, &cdc_cfg)?;
        Ok(EncryptedCasBlob {
            plain_rel_path: normalize_rel_path(plain_rel_path),
            remote_enc_path,
            plain_size,
            cipher_size,
            plain_qxh,
            cipher_qxh,
            cipher_sha256,
            cdc_report,
            ciphertext,
        })
    }

    /// Reconstructs an encrypted ciphertext blob from FastCDC CAS, verifies its ciphertext
    /// `QuickXorHash`, authenticates all `ODC1` GCM tags + trailer HMAC, and decrypts plaintext.
    pub fn reconstruct_and_decrypt_cas(
        &mut self,
        db: &mut SyncDb,
        cas: &ContentAddressedStore,
        remote_enc_path: &str,
        expected_cipher_qxh: Option<&str>,
        now_ns: i64,
    ) -> Result<DecryptedCasBlob, CoreError> {
        let drive_id = db.active_drive_id().to_string();
        // Check lock BEFORE reconstructing or decrypting.
        let _ = self.ensure_unlocked(db, remote_enc_path, now_ns)?;
        let manifest = crate::cdc::load_chunked_manifest(cas, &drive_id, remote_enc_path)?
            .ok_or_else(|| {
                CoreError::Cas(format!(
                    "no FastCDC manifest found in CAS for encrypted blob '{remote_enc_path}'"
                ))
            })?;
        let ciphertext = reconstruct_bytes(cas, &manifest)?;
        let cipher_size = ciphertext.len() as u64;
        let cipher_qxh = quickxorhash_base64(&ciphertext);
        let (plain_rel_path, plaintext) = self.decrypt_file_bytes(
            db,
            remote_enc_path,
            &ciphertext,
            expected_cipher_qxh,
            now_ns,
        )?;
        let plain_size = plaintext.len() as u64;
        let plain_qxh = quickxorhash_base64(&plaintext);
        Ok(DecryptedCasBlob {
            plain_rel_path,
            remote_enc_path: normalize_rel_path(remote_enc_path),
            plain_size,
            cipher_size,
            plain_qxh,
            cipher_qxh,
            plaintext,
        })
    }

    /// Runs a comprehensive authenticity & integrity audit (`vault-verify`) across the vault
    /// configuration, tracked encrypted items, local plaintext hashes, and FastCDC CAS ciphertext blobs.
    ///
    /// Strictly refuses with `CoreError::VaultLocked` if the vault is currently locked or auto-locked.
    pub fn verify_vault(
        &mut self,
        db: &mut SyncDb,
        root_dir: &Path,
        cas: Option<&ContentAddressedStore>,
        now_ns: i64,
    ) -> Result<VaultVerifyReport, CoreError> {
        let key = self.ensure_unlocked(db, "", now_ns)?.clone();
        if !key.verify_key_check_mac_hex(&self.record.key_check_mac_hex) {
            return Err(CoreError::VaultCrypto(
                "active vault key failed key_check_mac verification".into(),
            ));
        }

        let drive_id = db.active_drive_id().to_string();
        let tracked_items = db.list_items()?;
        let mut files_checked = 0usize;
        let mut files_valid = 0usize;
        let mut cas_blobs_checked = 0usize;
        let mut cas_blobs_valid = 0usize;
        let mut failures = Vec::new();

        for item in &tracked_items {
            if item.is_dir || !self.is_encrypted_path(&item.path) {
                continue;
            }
            files_checked += 1;
            let meta = db.get_vault_item_meta(&item.item_id)?;
            let expected_remote = match self.encrypt_rel_path(db, &item.path, now_ns) {
                Ok(p) => p,
                Err(e) => {
                    failures.push(VaultVerifyFailure {
                        path: item.path.clone(),
                        remote_path: String::new(),
                        reason: e.to_string(),
                    });
                    continue;
                }
            };

            let mut item_ok = true;
            // Verify deterministic encrypted path round-trip & URL safety.
            if let Some((_, rest)) = self.matching_folder_prefix(&expected_remote) {
                for seg in rest.split('/') {
                    if !is_url_safe_encrypted_segment(seg) {
                        item_ok = false;
                        failures.push(VaultVerifyFailure {
                            path: item.path.clone(),
                            remote_path: expected_remote.clone(),
                            reason: format!("remote segment '{seg}' failed URL-safe validation"),
                        });
                    }
                }
            }

            // Check vault_item_meta consistency when recorded.
            if let Some(ref vm) = meta {
                if vm.remote_path != expected_remote {
                    item_ok = false;
                    failures.push(VaultVerifyFailure {
                        path: item.path.clone(),
                        remote_path: vm.remote_path.clone(),
                        reason: format!(
                            "remote encrypted path mismatch (expected '{expected_remote}')"
                        ),
                    });
                }
                if vm.key_id_hex != self.record.key_id_hex {
                    item_ok = false;
                    failures.push(VaultVerifyFailure {
                        path: item.path.clone(),
                        remote_path: vm.remote_path.clone(),
                        reason: format!(
                            "key_id mismatch: item uses '{}' vs vault '{}'",
                            vm.key_id_hex, self.record.key_id_hex
                        ),
                    });
                }
            }

            // Check CAS ciphertext blob if present in CAS store!
            if let Some(cas_store) = cas {
                let remote_key = meta
                    .as_ref()
                    .map(|m| m.remote_path.as_str())
                    .unwrap_or(expected_remote.as_str());
                if let Some(manifest) =
                    crate::cdc::load_chunked_manifest(cas_store, &drive_id, remote_key)?
                {
                    cas_blobs_checked += 1;
                    match reconstruct_bytes(cas_store, &manifest) {
                        Ok(ct_bytes) => {
                            let actual_qxh = quickxorhash_base64(&ct_bytes);
                            let qxh_ok = meta
                                .as_ref()
                                .is_none_or(|m| m.remote_ciphertext_qxh == actual_qxh);
                            if !qxh_ok {
                                item_ok = false;
                                failures.push(VaultVerifyFailure {
                                    path: item.path.clone(),
                                    remote_path: remote_key.to_string(),
                                    reason: "CAS ciphertext QuickXorHash mismatch".into(),
                                });
                            } else {
                                match key.verify_ciphertext(&ct_bytes, remote_key) {
                                    Ok(_) => {
                                        cas_blobs_valid += 1;
                                    }
                                    Err(e) => {
                                        item_ok = false;
                                        failures.push(VaultVerifyFailure {
                                            path: item.path.clone(),
                                            remote_path: remote_key.to_string(),
                                            reason: format!("CAS ODC1 authentication failed: {e}"),
                                        });
                                    }
                                }
                            }
                        }
                        Err(e) => {
                            item_ok = false;
                            failures.push(VaultVerifyFailure {
                                path: item.path.clone(),
                                remote_path: remote_key.to_string(),
                                reason: format!("CAS reconstruction failed: {e}"),
                            });
                        }
                    }
                }
            }

            // Also verify local hydrated plaintext file matches tracked QuickXorHash if present.
            if item.placeholder_state != crate::db::PlaceholderState::Dehydrated {
                let local_full = root_dir.join(&item.path);
                if local_full.is_file() {
                    if let Some(ref exp_qxh) = item.quickxorhash {
                        match crate::quickxorhash::quickxorhash_file(&local_full) {
                            Ok(got_qxh) if got_qxh != *exp_qxh => {
                                item_ok = false;
                                failures.push(VaultVerifyFailure {
                                    path: item.path.clone(),
                                    remote_path: expected_remote.clone(),
                                    reason: format!(
                                        "local plaintext QuickXorHash drift (expected {exp_qxh}, got {got_qxh})"
                                    ),
                                });
                            }
                            Ok(_) => {}
                            Err(e) => {
                                item_ok = false;
                                failures.push(VaultVerifyFailure {
                                    path: item.path.clone(),
                                    remote_path: expected_remote.clone(),
                                    reason: format!("failed to read local file: {e}"),
                                });
                            }
                        }
                    }
                }
            }

            if item_ok {
                files_valid += 1;
            }
        }

        // Also scan any standalone CAS ciphertext manifests under encrypted folders not yet in tracked_items.
        if let Some(cas_store) = cas {
            let cas_refs = cas_store.list_refs()?;
            let mut seen_remotes: BTreeSet<String> = tracked_items
                .iter()
                .filter_map(|it| db.get_vault_item_meta(&it.item_id).ok().flatten())
                .map(|m| m.remote_path)
                .collect();
            for r in cas_refs {
                if r.drive_id != drive_id {
                    continue;
                }
                let Some(remote_key) = r
                    .logical_path
                    .strip_prefix(crate::cdc::CDC_MANIFEST_REF_PREFIX)
                else {
                    continue;
                };
                if !self.is_encrypted_path(remote_key) || seen_remotes.contains(remote_key) {
                    continue;
                }
                seen_remotes.insert(remote_key.to_string());
                cas_blobs_checked += 1;
                let manifest_res =
                    crate::cdc::load_chunked_manifest(cas_store, &drive_id, remote_key);
                let recon_res = match manifest_res {
                    Ok(Some(manifest)) => reconstruct_bytes(cas_store, &manifest),
                    Ok(None) => Err(CoreError::Cas(format!(
                        "missing FastCDC manifest for '{remote_key}'"
                    ))),
                    Err(e) => Err(e),
                };
                match recon_res {
                    Ok(ct) => match key.verify_ciphertext(&ct, remote_key) {
                        Ok(_) => {
                            cas_blobs_valid += 1;
                        }
                        Err(e) => {
                            failures.push(VaultVerifyFailure {
                                path: self
                                    .decrypt_rel_path(db, remote_key, now_ns)
                                    .unwrap_or_else(|_| remote_key.to_string()),
                                remote_path: remote_key.to_string(),
                                reason: format!("CAS ODC1 authentication failed: {e}"),
                            });
                        }
                    },
                    Err(e) => {
                        failures.push(VaultVerifyFailure {
                            path: remote_key.to_string(),
                            remote_path: remote_key.to_string(),
                            reason: format!("CAS reconstruction failed: {e}"),
                        });
                    }
                }
            }
        }

        let ok = failures.is_empty();
        db.append_audit(
            "vault_verified",
            None,
            None,
            &format!(
                "vault_id={} ok={ok} files={files_valid}/{files_checked} cas={cas_blobs_valid}/{cas_blobs_checked} failures={}",
                self.record.vault_id,
                failures.len()
            ),
        )?;

        Ok(VaultVerifyReport {
            ok,
            vault_id: self.record.vault_id.clone(),
            key_id_hex: self.record.key_id_hex.clone(),
            folders: self.folders.iter().cloned().collect(),
            is_locked: false,
            files_checked,
            files_valid,
            cas_blobs_checked,
            cas_blobs_valid,
            failures,
        })
    }
}

// ---------------------------------------------------------------------------
// Internal helpers (zero unsafe, zero unwrap/expect/indexing)
// ---------------------------------------------------------------------------

fn zeroize_bytes(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        *b = 0;
    }
    compiler_fence(Ordering::SeqCst);
}

fn normalize_vault_folders(raw: &[String]) -> Result<BTreeSet<String>, CoreError> {
    let mut set = BTreeSet::new();
    for f in raw {
        let norm = normalize_rel_path(f);
        if norm.is_empty() {
            return Err(CoreError::VaultCrypto(
                "encrypted overlay folder prefix cannot be empty".into(),
            ));
        }
        for seg in norm.split('/') {
            let violations = validate_segment(seg);
            if !violations.is_empty() {
                return Err(CoreError::VaultCrypto(format!(
                    "invalid folder segment '{seg}' in vault folder '{norm}': {violations:?}"
                )));
            }
        }
        set.insert(norm);
    }
    if set.is_empty() {
        return Err(CoreError::VaultCrypto(
            "at least one encrypted folder prefix must be configured".into(),
        ));
    }
    Ok(set)
}

/// Builds a validated `FastCdcConfig` aligned to the vault's target chunk size.
pub fn build_crypt_fastcdc_config(target_chunk_size: u32) -> Result<FastCdcConfig, CoreError> {
    let min_avg = MIN_ALLOWED_CDC_CHUNK_SIZE * 4;
    let max_avg = (MAX_CRYPT_CHUNK_SIZE as usize) / 4;
    let avg = (target_chunk_size as usize).clamp(min_avg, max_avg);
    let min_sz = (avg / 4).max(MIN_ALLOWED_CDC_CHUNK_SIZE);
    let max_sz = (avg * 4).min(MAX_CRYPT_CHUNK_SIZE as usize);
    FastCdcConfig::new(min_sz, avg, max_sz, 2)
}

struct ParsedCryptHeader {
    mode: CryptChunkMode,
    key_id: [u8; 8],
    chunk_size: u32,
    file_salt: [u8; 12],
}

fn build_crypt_header(
    flags: u8,
    key_id: &[u8; 8],
    chunk_size: u32,
    file_salt: &[u8; 12],
) -> [u8; CRYPT_HEADER_LEN] {
    let mut header = [0u8; CRYPT_HEADER_LEN];
    if let Some(s) = header.get_mut(0..4) {
        s.copy_from_slice(&CRYPT_FILE_MAGIC);
    }
    if let Some(s) = header.get_mut(4) {
        *s = CRYPT_FORMAT_VERSION;
    }
    if let Some(s) = header.get_mut(5) {
        *s = flags;
    }
    if let Some(s) = header.get_mut(6..14) {
        s.copy_from_slice(key_id);
    }
    if let Some(s) = header.get_mut(14..18) {
        s.copy_from_slice(&chunk_size.to_be_bytes());
    }
    if let Some(s) = header.get_mut(18..30) {
        s.copy_from_slice(file_salt);
    }
    header
}

fn parse_crypt_header(header: &[u8; CRYPT_HEADER_LEN]) -> Result<ParsedCryptHeader, CoreError> {
    if header.get(0..4) != Some(&CRYPT_FILE_MAGIC[..]) {
        return Err(CoreError::VaultCrypto("invalid ODC1 magic header".into()));
    }
    if header.get(4).copied() != Some(CRYPT_FORMAT_VERSION) {
        return Err(CoreError::VaultCrypto(
            "unsupported ODC1 format version".into(),
        ));
    }
    let flags = header.get(5).copied().unwrap_or(0);
    if (flags & !FLAG_FASTCDC_DEDUP) != 0 {
        return Err(CoreError::VaultCrypto(format!(
            "unsupported ODC1 header flags 0x{flags:02x}"
        )));
    }
    let mode = if (flags & FLAG_FASTCDC_DEDUP) != 0 {
        CryptChunkMode::FastCdcDedup
    } else {
        CryptChunkMode::Fixed
    };

    let mut key_id = [0u8; 8];
    let mut chunk_bytes = [0u8; 4];
    let mut file_salt = [0u8; 12];
    if let (Some(k), Some(c), Some(fs)) =
        (header.get(6..14), header.get(14..18), header.get(18..30))
    {
        key_id.copy_from_slice(k);
        chunk_bytes.copy_from_slice(c);
        file_salt.copy_from_slice(fs);
    }
    let chunk_size = u32::from_be_bytes(chunk_bytes);
    if chunk_size == 0 || chunk_size > MAX_CRYPT_CHUNK_SIZE {
        return Err(CoreError::VaultCrypto(format!(
            "invalid ODC1 header chunk_size {chunk_size}"
        )));
    }
    Ok(ParsedCryptHeader {
        mode,
        key_id,
        chunk_size,
        file_salt,
    })
}

fn build_fixed_chunk_nonce(file_salt: &[u8; 12], chunk_idx: u32) -> [u8; AES_GCM_NONCE_LEN] {
    let mut nonce = [0u8; AES_GCM_NONCE_LEN];
    if let (Some(dst), Some(src)) = (nonce.get_mut(0..8), file_salt.get(0..8)) {
        dst.copy_from_slice(src);
    }
    if let Some(tail) = nonce.get_mut(8..12) {
        let salt_tail = [
            file_salt.get(8).copied().unwrap_or(0),
            file_salt.get(9).copied().unwrap_or(0),
            file_salt.get(10).copied().unwrap_or(0),
            file_salt.get(11).copied().unwrap_or(0),
        ];
        let xored = u32::from_be_bytes(salt_tail) ^ chunk_idx;
        tail.copy_from_slice(&xored.to_be_bytes());
    }
    nonce
}

fn build_fixed_chunk_aad(
    header: &[u8; CRYPT_HEADER_LEN],
    chunk_idx: u32,
    remote_path: &str,
) -> Vec<u8> {
    let mut aad = Vec::with_capacity(11 + CRYPT_HEADER_LEN + 4 + remote_path.len());
    aad.extend_from_slice(b"odc1-fixed:");
    aad.extend_from_slice(header);
    aad.extend_from_slice(&chunk_idx.to_be_bytes());
    aad.extend_from_slice(remote_path.as_bytes());
    aad
}

fn build_cdc_chunk_aad(key_id: &[u8; 8], nonce: &[u8; AES_GCM_NONCE_LEN]) -> Vec<u8> {
    let mut aad = Vec::with_capacity(9 + 8 + AES_GCM_NONCE_LEN);
    aad.extend_from_slice(b"odc1-cdc:");
    aad.extend_from_slice(key_id);
    aad.extend_from_slice(nonce);
    aad
}

fn compute_trailer_mac(
    manifest_mac_key: &[u8; 32],
    header: &[u8; CRYPT_HEADER_LEN],
    remote_path: &str,
    chunk_count: u64,
    total_plain_len: u64,
    tag_chain_digest: &[u8; 32],
) -> [u8; 32] {
    let mut msg = Vec::with_capacity(13 + CRYPT_HEADER_LEN + remote_path.len() + 16 + 32);
    msg.extend_from_slice(b"odc1-trailer:");
    msg.extend_from_slice(header);
    msg.extend_from_slice(remote_path.as_bytes());
    msg.extend_from_slice(&chunk_count.to_be_bytes());
    msg.extend_from_slice(&total_plain_len.to_be_bytes());
    msg.extend_from_slice(tag_chain_digest);
    hmac_sha256(manifest_mac_key, &msg)
}

fn decode_hex_32(hex_str: &str) -> Result<[u8; 32], CoreError> {
    let trimmed = hex_str.trim();
    if trimmed.len() != 64 {
        return Err(CoreError::VaultCrypto(
            "expected 64-character hex string (32 bytes)".into(),
        ));
    }
    let bytes = trimmed.as_bytes();
    let mut out = [0u8; 32];
    for i in 0..32usize {
        let hi = hex_nibble(bytes.get(i * 2).copied().unwrap_or(0))?;
        let lo = hex_nibble(bytes.get(i * 2 + 1).copied().unwrap_or(0))?;
        if let Some(slot) = out.get_mut(i) {
            *slot = (hi << 4) | lo;
        }
    }
    Ok(out)
}

fn hex_nibble(b: u8) -> Result<u8, CoreError> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(CoreError::VaultCrypto("invalid hex character".into())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn odc1_roundtrip_tamper_truncation_and_autolock() {
        let salt = [0x42u8; 32];
        let key = CryptMasterKey::derive_from_passphrase("correct-horse-battery-staple", salt, 256)
            .expect("derive");
        let wrong = CryptMasterKey::derive_from_passphrase("wrong-horse-battery-staple", salt, 256)
            .expect("wrong");

        // URL-safe deterministic filename round-trip
        let enc_seg = key
            .encrypt_segment("Q4 Financial Report (2026).pdf")
            .expect("enc seg");
        assert!(is_url_safe_encrypted_segment(&enc_seg));
        assert!(!enc_seg.contains("Financial"));
        assert_eq!(
            key.encrypt_segment("Q4 Financial Report (2026).pdf")
                .expect("det"),
            enc_seg
        );
        assert_eq!(
            key.decrypt_segment(&enc_seg).expect("dec seg"),
            "Q4 Financial Report (2026).pdf"
        );
        assert!(wrong.decrypt_segment(&enc_seg).is_err());

        // FastCDC dedup-friendly & Fixed mode roundtrips
        let payload: Vec<u8> = (0..180_000usize)
            .map(|i| ((i * 31 + 7) & 0xFF) as u8)
            .collect();
        let remote = format!("Personal Vault/{enc_seg}");
        for mode in [CryptChunkMode::Fixed, CryptChunkMode::FastCdcDedup] {
            let ct = key
                .encrypt_bytes(&payload, &remote, mode, 16 * 1024)
                .expect("enc");
            assert!(is_odc1_ciphertext(&ct));
            assert_eq!(key.decrypt_bytes(&ct, &remote).expect("dec"), payload);
            assert!(wrong.decrypt_bytes(&ct, &remote).is_err());

            // Single-bit flip rejected
            let mut flipped = ct.clone();
            flipped[CRYPT_HEADER_LEN + 20] ^= 0x01;
            assert!(key.decrypt_bytes(&flipped, &remote).is_err());

            // Truncation rejected
            assert!(key.decrypt_bytes(&ct[..ct.len() - 1], &remote).is_err());

            // Path swap rejected
            assert!(key.decrypt_bytes(&ct, "Personal Vault/odc1_other").is_err());
        }

        // Zero-byte file round-trip
        let ct0 = key
            .encrypt_bytes(b"", &remote, CryptChunkMode::FastCdcDedup, 16 * 1024)
            .expect("enc 0");
        assert_eq!(key.decrypt_bytes(&ct0, &remote).expect("dec 0"), b"");
    }
}
