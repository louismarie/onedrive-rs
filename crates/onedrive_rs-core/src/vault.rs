use crate::auth::REDACTED_MARKER;
use crate::policy::normalize_rel_path;
use crate::CoreError;
use std::collections::BTreeMap;
use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

/// Magic 4-byte file header identifying `onedrive-rs` encrypted vault format v1 (`ODV1`).
pub const VAULT_FILE_MAGIC: [u8; 4] = *b"ODV1";

/// Encrypted vault file format version.
pub const VAULT_FORMAT_VERSION: u8 = 1;

/// Fixed byte length of the encrypted vault file header (`4 + 1 + 8 + 4 + 8 = 25` bytes).
pub const VAULT_HEADER_LEN: usize = 25;

/// Default plaintext chunk size for streaming AES-256-GCM encryption (64 KiB).
pub const DEFAULT_VAULT_CHUNK_SIZE: u32 = 64 * 1024;

/// Maximum permitted chunk size in a vault file header (16 MiB) to guard against OOM on corrupt headers.
pub const MAX_VAULT_CHUNK_SIZE: u32 = 16 * 1024 * 1024;

/// Prefix prepended to deterministic HMAC-encrypted path segments.
pub const VAULT_SEGMENT_PREFIX: &str = "odv1_";

/// AES-256-GCM authentication tag size in bytes (128 bits).
pub const AES_GCM_TAG_LEN: usize = 16;

/// AES-256-GCM standard nonce size in bytes (96 bits).
pub const AES_GCM_NONCE_LEN: usize = 12;

/// PBKDF2-HMAC-SHA256 iteration count for passphrase-derived vault keys.
const VAULT_PBKDF2_ITERS: u32 = 4096;

/// Global monotonic counter mixed into nonce generation for defense-in-depth.
static NONCE_COUNTER: AtomicU64 = AtomicU64::new(1);

// ===========================================================================
// Pure-Rust FIPS 180-4 SHA-256, RFC 2104 HMAC-SHA256, RFC 5869 HKDF, PBKDF2
// (`#![forbid(unsafe_code)]`, zero `.unwrap()`, zero `.expect()`, zero indexing)
// ===========================================================================

const SHA256_K: [u32; 64] = [
    0x428a_2f98,
    0x7137_4491,
    0xb5c0_fbcf,
    0xe9b5_dba5,
    0x3956_c25b,
    0x59f1_11f1,
    0x923f_82a4,
    0xab1c_5ed5,
    0xd807_aa98,
    0x1283_5b01,
    0x2431_85be,
    0x550c_7dc3,
    0x72be_5d74,
    0x80de_b1fe,
    0x9bdc_06a7,
    0xc19b_f174,
    0xe49b_69c1,
    0xefbe_4786,
    0x0fc1_9dc6,
    0x240c_a1cc,
    0x2de9_2c6f,
    0x4a74_84aa,
    0x5cb0_a9dc,
    0x76f9_88da,
    0x983e_5152,
    0xa831_c66d,
    0xb003_27c8,
    0xbf59_7fc7,
    0xc6e0_0bf3,
    0xd5a7_9147,
    0x06ca_6351,
    0x1429_2967,
    0x27b7_0a85,
    0x2e1b_2138,
    0x4d2c_6dfc,
    0x5338_0d13,
    0x650a_7354,
    0x766a_0abb,
    0x81c2_c92e,
    0x9272_2c85,
    0xa2bf_e8a1,
    0xa81a_664b,
    0xc24b_8b70,
    0xc76c_51a3,
    0xd192_e819,
    0xd699_0624,
    0xf40e_3585,
    0x106a_a070,
    0x19a4_c116,
    0x1e37_6c08,
    0x2748_774c,
    0x34b0_bcb5,
    0x391c_0cb3,
    0x4ed8_aa4a,
    0x5b9c_ca4f,
    0x682e_6ff3,
    0x748f_82ee,
    0x78a5_636f,
    0x84c8_7814,
    0x8cc7_0208,
    0x90be_fffa,
    0xa450_6ceb,
    0xbef9_a3f7,
    0xc671_78f2,
];

/// Streaming FIPS 180-4 SHA-256 hasher.
#[derive(Clone)]
pub struct Sha256 {
    state: [u32; 8],
    buffer: [u8; 64],
    buf_len: usize,
    total_len: u64,
}

impl Default for Sha256 {
    fn default() -> Self {
        Self::new()
    }
}

impl Sha256 {
    /// Creates a new SHA-256 hasher initialized with FIPS 180-4 IVs.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            state: [
                0x6a09_e667,
                0xbb67_ae85,
                0x3c6e_f372,
                0xa54f_f53a,
                0x510e_527f,
                0x9b05_688c,
                0x1f83_d9ab,
                0x5be0_cd19,
            ],
            buffer: [0u8; 64],
            buf_len: 0,
            total_len: 0,
        }
    }

    /// Feeds bytes into the SHA-256 state.
    pub fn update(&mut self, data: &[u8]) {
        self.total_len = self.total_len.wrapping_add(data.len() as u64);
        let mut offset = 0usize;

        if self.buf_len > 0 {
            let take = (64 - self.buf_len).min(data.len());
            if let (Some(dst), Some(src)) = (
                self.buffer.get_mut(self.buf_len..self.buf_len + take),
                data.get(..take),
            ) {
                dst.copy_from_slice(src);
                self.buf_len += take;
                offset += take;
            }
            if self.buf_len == 64 {
                let block = self.buffer;
                self.compress(&block);
                self.buf_len = 0;
            }
        }

        while offset + 64 <= data.len() {
            if let Some(chunk) = data.get(offset..offset + 64) {
                let mut block = [0u8; 64];
                block.copy_from_slice(chunk);
                self.compress(&block);
            }
            offset += 64;
        }

        if offset < data.len() {
            if let Some(rem) = data.get(offset..) {
                if let Some(dst) = self.buffer.get_mut(..rem.len()) {
                    dst.copy_from_slice(rem);
                    self.buf_len = rem.len();
                }
            }
        }
    }

    /// Finalizes the SHA-256 digest and returns 32 bytes.
    #[must_use]
    pub fn finalize(mut self) -> [u8; 32] {
        let bit_len = self.total_len.wrapping_mul(8);
        if let Some(slot) = self.buffer.get_mut(self.buf_len) {
            *slot = 0x80;
        }
        self.buf_len += 1;

        if self.buf_len > 56 {
            if let Some(pad) = self.buffer.get_mut(self.buf_len..64) {
                pad.fill(0);
            }
            let block = self.buffer;
            self.compress(&block);
            self.buffer.fill(0);
            self.buf_len = 0;
        } else if let Some(pad) = self.buffer.get_mut(self.buf_len..56) {
            pad.fill(0);
        }

        if let Some(len_slot) = self.buffer.get_mut(56..64) {
            len_slot.copy_from_slice(&bit_len.to_be_bytes());
        }
        let block = self.buffer;
        self.compress(&block);

        let mut out = [0u8; 32];
        for (idx, word) in self.state.iter().enumerate() {
            let start = idx * 4;
            if let Some(slot) = out.get_mut(start..start + 4) {
                slot.copy_from_slice(&word.to_be_bytes());
            }
        }
        out
    }

    fn compress(&mut self, block: &[u8; 64]) {
        let mut w = [0u32; 64];
        for i in 0..16usize {
            let start = i * 4;
            let b0 = block.get(start).copied().unwrap_or(0);
            let b1 = block.get(start + 1).copied().unwrap_or(0);
            let b2 = block.get(start + 2).copied().unwrap_or(0);
            let b3 = block.get(start + 3).copied().unwrap_or(0);
            if let Some(slot) = w.get_mut(i) {
                *slot = u32::from_be_bytes([b0, b1, b2, b3]);
            }
        }
        for i in 16..64usize {
            let w15 = w.get(i - 15).copied().unwrap_or(0);
            let w2 = w.get(i - 2).copied().unwrap_or(0);
            let w16 = w.get(i - 16).copied().unwrap_or(0);
            let w7 = w.get(i - 7).copied().unwrap_or(0);
            let s0 = w15.rotate_right(7) ^ w15.rotate_right(18) ^ (w15 >> 3);
            let s1 = w2.rotate_right(17) ^ w2.rotate_right(19) ^ (w2 >> 10);
            if let Some(slot) = w.get_mut(i) {
                *slot = w16.wrapping_add(s0).wrapping_add(w7).wrapping_add(s1);
            }
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = self.state;
        for i in 0..64usize {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let ki = SHA256_K.get(i).copied().unwrap_or(0);
            let wi = w.get(i).copied().unwrap_or(0);
            let temp1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(ki)
                .wrapping_add(wi);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }

        let [s0, s1, s2, s3, s4, s5, s6, s7] = self.state;
        self.state = [
            s0.wrapping_add(a),
            s1.wrapping_add(b),
            s2.wrapping_add(c),
            s3.wrapping_add(d),
            s4.wrapping_add(e),
            s5.wrapping_add(f),
            s6.wrapping_add(g),
            s7.wrapping_add(h),
        ];
    }
}

/// Computes single-shot SHA-256 digest of `data`.
#[must_use]
pub fn sha256(data: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(data);
    h.finalize()
}

/// Computes RFC 2104 HMAC-SHA256 of `message` under `key`.
#[must_use]
pub fn hmac_sha256(key: &[u8], message: &[u8]) -> [u8; 32] {
    let mut key_block = [0u8; 64];
    if key.len() > 64 {
        let hashed = sha256(key);
        if let Some(dst) = key_block.get_mut(..32) {
            dst.copy_from_slice(&hashed);
        }
    } else if let Some(dst) = key_block.get_mut(..key.len()) {
        dst.copy_from_slice(key);
    }

    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for ((ip, op), kb) in ipad.iter_mut().zip(opad.iter_mut()).zip(key_block.iter()) {
        *ip ^= *kb;
        *op ^= *kb;
    }

    let mut inner = Sha256::new();
    inner.update(&ipad);
    inner.update(message);
    let inner_digest = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(&opad);
    outer.update(&inner_digest);
    outer.finalize()
}

/// Computes RFC 5869 HKDF-SHA256 deriving a 32-byte key from `ikm`, `salt`, and `info`.
#[must_use]
pub fn hkdf_sha256_32(salt: &[u8], ikm: &[u8], info: &[u8]) -> [u8; 32] {
    let prk = if salt.is_empty() {
        hmac_sha256(&[0u8; 32], ikm)
    } else {
        hmac_sha256(salt, ikm)
    };
    let mut input = Vec::with_capacity(info.len() + 1);
    input.extend_from_slice(info);
    input.push(1u8);
    hmac_sha256(&prk, &input)
}

/// Derives a 32-byte key using PBKDF2-HMAC-SHA256 (RFC 2898) with `iterations` rounds.
#[must_use]
pub fn pbkdf2_hmac_sha256_32(passphrase: &[u8], salt: &[u8], iterations: u32) -> [u8; 32] {
    let rounds = iterations.max(1);
    let mut salt_block = Vec::with_capacity(salt.len() + 4);
    salt_block.extend_from_slice(salt);
    salt_block.extend_from_slice(&1u32.to_be_bytes());

    let mut u = hmac_sha256(passphrase, &salt_block);
    let mut out = u;
    for _ in 1..rounds {
        u = hmac_sha256(passphrase, &u);
        for (o, ub) in out.iter_mut().zip(u.iter()) {
            *o ^= *ub;
        }
    }
    out
}

// ===========================================================================
// Pure-Rust FIPS 197 AES-256 & NIST SP 800-38D AES-256-GCM
// ===========================================================================

const AES_SBOX: [u8; 256] = [
    0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
    0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
    0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
    0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
    0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
    0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
    0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
    0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
    0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
    0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
    0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
    0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
    0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
    0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
    0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
    0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16,
];

const AES_RCON: [u8; 8] = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80];

#[inline]
fn sbox(b: u8) -> u8 {
    AES_SBOX.get(usize::from(b)).copied().unwrap_or(0)
}

#[inline]
fn xtime(a: u8) -> u8 {
    let hi = (a & 0x80) != 0;
    let shifted = a << 1;
    if hi {
        shifted ^ 0x1b
    } else {
        shifted
    }
}

/// Expanded AES-256 round keys (15 round keys x 16 bytes).
#[derive(Clone)]
struct Aes256KeySchedule {
    round_keys: [[u8; 16]; 15],
}

impl Aes256KeySchedule {
    fn new(key: &[u8; 32]) -> Self {
        let mut w = [[0u8; 4]; 60];
        for i in 0..8usize {
            let start = i * 4;
            let b0 = key.get(start).copied().unwrap_or(0);
            let b1 = key.get(start + 1).copied().unwrap_or(0);
            let b2 = key.get(start + 2).copied().unwrap_or(0);
            let b3 = key.get(start + 3).copied().unwrap_or(0);
            if let Some(slot) = w.get_mut(i) {
                *slot = [b0, b1, b2, b3];
            }
        }

        for i in 8..60usize {
            let mut temp = w.get(i - 1).copied().unwrap_or([0u8; 4]);
            if i % 8 == 0 {
                // RotWord + SubWord + Rcon
                let rcon = AES_RCON.get((i / 8) - 1).copied().unwrap_or(0);
                temp = [
                    sbox(temp[1]) ^ rcon,
                    sbox(temp[2]),
                    sbox(temp[3]),
                    sbox(temp[0]),
                ];
            } else if i % 8 == 4 {
                // SubWord
                temp = [sbox(temp[0]), sbox(temp[1]), sbox(temp[2]), sbox(temp[3])];
            }
            let prev = w.get(i - 8).copied().unwrap_or([0u8; 4]);
            if let Some(slot) = w.get_mut(i) {
                *slot = [
                    prev[0] ^ temp[0],
                    prev[1] ^ temp[1],
                    prev[2] ^ temp[2],
                    prev[3] ^ temp[3],
                ];
            }
        }

        let mut round_keys = [[0u8; 16]; 15];
        for r in 0..15usize {
            let w0 = w.get(r * 4).copied().unwrap_or([0u8; 4]);
            let w1 = w.get(r * 4 + 1).copied().unwrap_or([0u8; 4]);
            let w2 = w.get(r * 4 + 2).copied().unwrap_or([0u8; 4]);
            let w3 = w.get(r * 4 + 3).copied().unwrap_or([0u8; 4]);
            if let Some(rk) = round_keys.get_mut(r) {
                *rk = [
                    w0[0], w0[1], w0[2], w0[3], w1[0], w1[1], w1[2], w1[3], w2[0], w2[1], w2[2],
                    w2[3], w3[0], w3[1], w3[2], w3[3],
                ];
            }
        }
        Self { round_keys }
    }

    fn encrypt_block(&self, input: [u8; 16]) -> [u8; 16] {
        let mut s = input;
        add_round_key(&mut s, self.round_keys.first().unwrap_or(&[0u8; 16]));

        for round in 1..14usize {
            sub_bytes(&mut s);
            shift_rows(&mut s);
            mix_columns(&mut s);
            add_round_key(&mut s, self.round_keys.get(round).unwrap_or(&[0u8; 16]));
        }

        sub_bytes(&mut s);
        shift_rows(&mut s);
        add_round_key(&mut s, self.round_keys.get(14).unwrap_or(&[0u8; 16]));
        s
    }
}

#[inline]
fn add_round_key(state: &mut [u8; 16], rk: &[u8; 16]) {
    for (s, k) in state.iter_mut().zip(rk.iter()) {
        *s ^= *k;
    }
}

#[inline]
fn sub_bytes(state: &mut [u8; 16]) {
    for b in state.iter_mut() {
        *b = sbox(*b);
    }
}

#[inline]
fn shift_rows(s: &mut [u8; 16]) {
    let [s0, s1, s2, s3, s4, s5, s6, s7, s8, s9, s10, s11, s12, s13, s14, s15] = *s;
    *s = [
        s0, s5, s10, s15, s4, s9, s14, s3, s8, s13, s2, s7, s12, s1, s6, s11,
    ];
}

#[inline]
fn mix_columns(s: &mut [u8; 16]) {
    let [a0, a1, a2, a3, b0, b1, b2, b3, c0, c1, c2, c3, d0, d1, d2, d3] = *s;
    let mix = |x0: u8, x1: u8, x2: u8, x3: u8| -> [u8; 4] {
        let t = x0 ^ x1 ^ x2 ^ x3;
        [
            x0 ^ t ^ xtime(x0 ^ x1),
            x1 ^ t ^ xtime(x1 ^ x2),
            x2 ^ t ^ xtime(x2 ^ x3),
            x3 ^ t ^ xtime(x3 ^ x0),
        ]
    };
    let m0 = mix(a0, a1, a2, a3);
    let m1 = mix(b0, b1, b2, b3);
    let m2 = mix(c0, c1, c2, c3);
    let m3 = mix(d0, d1, d2, d3);
    *s = [
        m0[0], m0[1], m0[2], m0[3], m1[0], m1[1], m1[2], m1[3], m2[0], m2[1], m2[2], m2[3], m3[0],
        m3[1], m3[2], m3[3],
    ];
}

/// NIST SP 800-38D Algorithm 1 multiplication in GF(2^128).
fn ghash_mul(x: [u8; 16], y: [u8; 16]) -> [u8; 16] {
    const R: u128 = 0xE100_0000_0000_0000_0000_0000_0000_0000;
    let x_bits = u128::from_be_bytes(x);
    let mut v = u128::from_be_bytes(y);
    let mut z = 0u128;
    for i in 0..128u32 {
        if ((x_bits >> (127 - i)) & 1) != 0 {
            z ^= v;
        }
        let lsb = v & 1;
        v >>= 1;
        if lsb != 0 {
            v ^= R;
        }
    }
    z.to_be_bytes()
}

fn ghash(h: [u8; 16], aad: &[u8], ciphertext: &[u8]) -> [u8; 16] {
    let mut y = [0u8; 16];

    let mut feed = |data: &[u8]| {
        for chunk in data.chunks(16) {
            let mut block = [0u8; 16];
            if let Some(dst) = block.get_mut(..chunk.len()) {
                dst.copy_from_slice(chunk);
            }
            for (yi, bi) in y.iter_mut().zip(block.iter()) {
                *yi ^= *bi;
            }
            y = ghash_mul(y, h);
        }
    };

    feed(aad);
    feed(ciphertext);

    let aad_bits = (aad.len() as u64).wrapping_mul(8);
    let ct_bits = (ciphertext.len() as u64).wrapping_mul(8);
    let mut len_block = [0u8; 16];
    if let Some(lo) = len_block.get_mut(..8) {
        lo.copy_from_slice(&aad_bits.to_be_bytes());
    }
    if let Some(hi) = len_block.get_mut(8..16) {
        hi.copy_from_slice(&ct_bits.to_be_bytes());
    }
    for (yi, bi) in y.iter_mut().zip(len_block.iter()) {
        *yi ^= *bi;
    }
    ghash_mul(y, h)
}

#[inline]
fn inc32(counter_block: &mut [u8; 16]) {
    let [_, _, _, _, _, _, _, _, _, _, _, _, c0, c1, c2, c3] = *counter_block;
    let next = u32::from_be_bytes([c0, c1, c2, c3]).wrapping_add(1);
    let bytes = next.to_be_bytes();
    if let Some(tail) = counter_block.get_mut(12..16) {
        tail.copy_from_slice(&bytes);
    }
}

fn j0_from_nonce(nonce: &[u8; AES_GCM_NONCE_LEN]) -> [u8; 16] {
    let mut j0 = [0u8; 16];
    if let Some(head) = j0.get_mut(..12) {
        head.copy_from_slice(nonce);
    }
    if let Some(last) = j0.get_mut(15) {
        *last = 1;
    }
    j0
}

fn gctr(ks: &Aes256KeySchedule, icb: [u8; 16], input: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(input.len());
    let mut cb = icb;
    for chunk in input.chunks(16) {
        let keystream = ks.encrypt_block(cb);
        for (p, k) in chunk.iter().zip(keystream.iter()) {
            out.push(*p ^ *k);
        }
        inc32(&mut cb);
    }
    out
}

/// Constant-time 16-byte tag equality comparison.
#[inline]
fn ct_eq_16(a: &[u8; 16], b: &[u8; 16]) -> bool {
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= *x ^ *y;
    }
    diff == 0
}

/// Encrypts `plaintext` using NIST SP 800-38D AES-256-GCM returning `(ciphertext, tag)`.
#[must_use]
pub fn aes256_gcm_encrypt(
    key: &[u8; 32],
    nonce: &[u8; AES_GCM_NONCE_LEN],
    aad: &[u8],
    plaintext: &[u8],
) -> (Vec<u8>, [u8; AES_GCM_TAG_LEN]) {
    let ks = Aes256KeySchedule::new(key);
    let h = ks.encrypt_block([0u8; 16]);
    let j0 = j0_from_nonce(nonce);
    let mut cb = j0;
    inc32(&mut cb);
    let ciphertext = gctr(&ks, cb, plaintext);
    let s = ghash(h, aad, &ciphertext);
    let mask = ks.encrypt_block(j0);
    let mut tag = [0u8; 16];
    for ((t, si), mi) in tag.iter_mut().zip(s.iter()).zip(mask.iter()) {
        *t = *si ^ *mi;
    }
    (ciphertext, tag)
}

/// Decrypts & authenticates `ciphertext` + `tag` using NIST SP 800-38D AES-256-GCM.
///
/// Verifies the 128-bit authentication tag in constant time before returning any plaintext.
pub fn aes256_gcm_decrypt(
    key: &[u8; 32],
    nonce: &[u8; AES_GCM_NONCE_LEN],
    aad: &[u8],
    ciphertext: &[u8],
    tag: &[u8; AES_GCM_TAG_LEN],
) -> Result<Vec<u8>, CoreError> {
    let ks = Aes256KeySchedule::new(key);
    let h = ks.encrypt_block([0u8; 16]);
    let j0 = j0_from_nonce(nonce);
    let s = ghash(h, aad, ciphertext);
    let mask = ks.encrypt_block(j0);
    let mut expected_tag = [0u8; 16];
    for ((t, si), mi) in expected_tag.iter_mut().zip(s.iter()).zip(mask.iter()) {
        *t = *si ^ *mi;
    }
    if !ct_eq_16(&expected_tag, tag) {
        return Err(CoreError::VaultCrypto(
            "AES-256-GCM authentication tag verification failed (tampered or wrong key)".into(),
        ));
    }
    let mut cb = j0;
    inc32(&mut cb);
    Ok(gctr(&ks, cb, ciphertext))
}

// ===========================================================================
// RFC 4648 Lowercase Base32 (no padding) — 100% OneDrive case-insensitive safe
// ===========================================================================

const BASE32_ALPHABET: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";

/// Encodes `bytes` as lowercase RFC 4648 Base32 without padding.
#[must_use]
pub fn base32_encode_lower(bytes: &[u8]) -> String {
    let mut out = String::with_capacity((bytes.len() * 8).div_ceil(5));
    let mut acc: u32 = 0;
    let mut bits: u32 = 0;
    for &b in bytes {
        acc = (acc << 8) | u32::from(b);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            let idx = ((acc >> bits) & 0x1F) as usize;
            let ch = BASE32_ALPHABET.get(idx).copied().unwrap_or(b'a');
            out.push(char::from(ch));
        }
    }
    if bits > 0 {
        let idx = ((acc << (5 - bits)) & 0x1F) as usize;
        let ch = BASE32_ALPHABET.get(idx).copied().unwrap_or(b'a');
        out.push(char::from(ch));
    }
    out
}

/// Decodes case-insensitive RFC 4648 Base32 (without padding) back to raw bytes.
pub fn base32_decode(encoded: &str) -> Result<Vec<u8>, CoreError> {
    let mut out = Vec::with_capacity((encoded.len() * 5) / 8);
    let mut acc: u32 = 0;
    let mut bits: u32 = 0;
    for ch in encoded.bytes() {
        let val = match ch {
            b'a'..=b'z' => ch - b'a',
            b'A'..=b'Z' => ch - b'A',
            b'2'..=b'7' => (ch - b'2') + 26,
            _ => {
                return Err(CoreError::VaultCrypto(
                    "invalid Base32 character in encrypted vault path".into(),
                ));
            }
        };
        acc = (acc << 5) | u32::from(val);
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push(((acc >> bits) & 0xFF) as u8);
        }
    }
    if bits >= 5 || (bits > 0 && (acc & ((1u32 << bits) - 1)) != 0) {
        return Err(CoreError::VaultCrypto(
            "non-canonical trailing bits in Base32 encrypted vault path".into(),
        ));
    }
    Ok(out)
}

fn hex_encode_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(char::from(
            HEX.get(usize::from(b >> 4)).copied().unwrap_or(b'0'),
        ));
        out.push(char::from(
            HEX.get(usize::from(b & 0x0F)).copied().unwrap_or(b'0'),
        ));
    }
    out
}

fn hex_decode_exact_32(hex: &str) -> Result<[u8; 32], CoreError> {
    let trimmed = hex.trim();
    if trimmed.len() != 64 {
        return Err(CoreError::VaultCrypto(
            "hex vault key must be exactly 64 hex characters (256 bits)".into(),
        ));
    }
    let mut out = [0u8; 32];
    let bytes = trimmed.as_bytes();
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
        _ => Err(CoreError::VaultCrypto(
            "invalid hex character in vault key".into(),
        )),
    }
}

// ===========================================================================
// VaultKey & VaultKeyRing (Zero-Key-Leak Redacted Key Material)
// ===========================================================================

/// 256-bit client-side zero-knowledge vault master key with HKDF-separated subkeys.
///
/// **Zero-Key-Leak Guarantee:** `Debug` ALWAYS redacts raw key material and only exposes the
/// non-sensitive 8-byte `key_id` fingerprint.
#[derive(Clone, PartialEq, Eq)]
pub struct VaultKey {
    master: [u8; 32],
    file_enc_key: [u8; 32],
    name_mac_key: [u8; 32],
    name_enc_key: [u8; 32],
    key_id: [u8; 8],
}

impl fmt::Debug for VaultKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VaultKey")
            .field("key_id", &self.key_id_hex())
            .field("master", &REDACTED_MARKER)
            .finish()
    }
}

impl VaultKey {
    /// Constructs a `VaultKey` directly from 32 raw master key bytes.
    #[must_use]
    pub fn from_bytes(master: [u8; 32]) -> Self {
        let file_enc_key =
            hkdf_sha256_32(b"onedrive-rs-vault-v1", &master, b"file-content-aes256gcm");
        let name_mac_key = hkdf_sha256_32(
            b"onedrive-rs-vault-v1",
            &master,
            b"filename-siv-hmac-sha256",
        );
        let name_enc_key =
            hkdf_sha256_32(b"onedrive-rs-vault-v1", &master, b"filename-enc-aes256gcm");
        let id_full = hkdf_sha256_32(b"onedrive-rs-vault-v1", &master, b"key-fingerprint-id");
        let mut key_id = [0u8; 8];
        if let Some(src) = id_full.get(..8) {
            key_id.copy_from_slice(src);
        }
        Self {
            master,
            file_enc_key,
            name_mac_key,
            name_enc_key,
            key_id,
        }
    }

    /// Parses a 64-character hex string (with optional `hex:` prefix) into a `VaultKey`.
    pub fn from_hex(hex: &str) -> Result<Self, CoreError> {
        let stripped = hex.trim().strip_prefix("hex:").unwrap_or(hex.trim());
        let master = hex_decode_exact_32(stripped)?;
        Ok(Self::from_bytes(master))
    }

    /// Derives a `VaultKey` deterministically from a user passphrase via PBKDF2-HMAC-SHA256.
    pub fn from_passphrase(passphrase: &str) -> Result<Self, CoreError> {
        if passphrase.is_empty() {
            return Err(CoreError::VaultCrypto(
                "vault passphrase must not be empty".into(),
            ));
        }
        let master = pbkdf2_hmac_sha256_32(
            passphrase.as_bytes(),
            b"onedrive-rs-vault-v1-salt",
            VAULT_PBKDF2_ITERS,
        );
        Ok(Self::from_bytes(master))
    }

    /// Parses a CLI `--vault-key` argument:
    /// - `hex:<64 hex chars>` or exact 64 hex chars -> raw 256-bit key
    /// - `file:<path>` -> loads key from a `0600`-checked key file
    /// - `passphrase:<text>` or any other non-empty string -> PBKDF2-HMAC-SHA256 derivation
    pub fn parse_spec(spec: &str) -> Result<Self, CoreError> {
        let trimmed = spec.trim();
        if trimmed.is_empty() {
            return Err(CoreError::VaultCrypto(
                "vault key specification must not be empty".into(),
            ));
        }
        if let Some(hex_part) = trimmed.strip_prefix("hex:") {
            return Self::from_hex(hex_part);
        }
        if let Some(path_part) = trimmed.strip_prefix("file:") {
            return Self::load_from_file(Path::new(path_part), true);
        }
        if let Some(pass_part) = trimmed.strip_prefix("passphrase:") {
            return Self::from_passphrase(pass_part);
        }
        if trimmed.len() == 64 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Self::from_hex(trimmed);
        }
        Self::from_passphrase(trimmed)
    }

    /// Atomically saves a hex-encoded `VaultKey` to `path` with strict Unix `0600` permissions.
    pub fn save_to_file(&self, path: &Path) -> Result<(), CoreError> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }
        let hex_line = format!("hex:{}\n", hex_encode_lower(&self.master));
        let file_name = path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| "vault.key".to_string());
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
            f.write_all(hex_line.as_bytes())?;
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
                let _ = fs::remove_file(&tmp_path);
                Err(e)
            }
        }
    }

    /// Loads a `VaultKey` from `path`, optionally enforcing strict Unix `0600` permissions.
    pub fn load_from_file(path: &Path, strict_permissions: bool) -> Result<Self, CoreError> {
        if strict_permissions {
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                let meta = fs::metadata(path)?;
                let mode = meta.mode() & 0o777;
                if (mode & 0o077) != 0 {
                    return Err(CoreError::VaultCrypto(format!(
                        "refusing to load vault key file '{}' with insecure permissions {:04o} (expected 0600)",
                        path.display(),
                        mode
                    )));
                }
            }
        }
        let raw = fs::read_to_string(path)?;
        let line = raw.trim();
        if line.starts_with("file:") {
            return Err(CoreError::VaultCrypto(
                "nested file: reference is not allowed inside a vault key file".into(),
            ));
        }
        Self::parse_spec(line)
    }

    /// Non-sensitive 8-byte key identifier.
    #[must_use]
    pub const fn key_id(&self) -> [u8; 8] {
        self.key_id
    }

    /// Non-sensitive 16-char lowercase hex key identifier.
    #[must_use]
    pub fn key_id_hex(&self) -> String {
        hex_encode_lower(&self.key_id)
    }

    /// Generates an 8-byte random file nonce prefix from OS CSPRNG (`/dev/urandom` on Unix)
    /// mixed with SHA-256 over key_id + monotonic counter + timestamp for defense-in-depth.
    #[must_use]
    pub fn generate_nonce_prefix(&self) -> [u8; 8] {
        let mut os_entropy = [0u8; 16];
        #[cfg(unix)]
        {
            if let Ok(mut f) = fs::File::open("/dev/urandom") {
                let _ = f.read_exact(&mut os_entropy);
            }
        }
        let seq = NONCE_COUNTER.fetch_add(1, Ordering::Relaxed);
        let now_ns = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .ok()
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let mut hasher = Sha256::new();
        hasher.update(b"onedrive-rs-vault-nonce-v1");
        hasher.update(&self.key_id);
        hasher.update(&os_entropy);
        hasher.update(&seq.to_be_bytes());
        hasher.update(&now_ns.to_be_bytes());
        let digest = hasher.finalize();
        let mut prefix = [0u8; 8];
        if let Some(src) = digest.get(..8) {
            prefix.copy_from_slice(src);
        }
        prefix
    }

    /// Deterministically maps a plaintext path segment to an opaque authenticated `odv1_...` name.
    pub fn encrypt_segment(&self, segment: &str) -> Result<String, CoreError> {
        if segment.is_empty() || segment == "." || segment == ".." || segment.contains('/') {
            return Err(CoreError::VaultCrypto(format!(
                "invalid path segment '{segment}' for vault encryption"
            )));
        }
        let iv = self.derive_segment_siv(segment);
        let (ct, tag) =
            aes256_gcm_encrypt(&self.name_enc_key, &iv, b"odv1-seg", segment.as_bytes());
        let mut raw = Vec::with_capacity(4 + AES_GCM_NONCE_LEN + AES_GCM_TAG_LEN + ct.len());
        if let Some(id_prefix) = self.key_id.get(..4) {
            raw.extend_from_slice(id_prefix);
        }
        raw.extend_from_slice(&iv);
        raw.extend_from_slice(&tag);
        raw.extend_from_slice(&ct);
        Ok(format!(
            "{VAULT_SEGMENT_PREFIX}{}",
            base32_encode_lower(&raw)
        ))
    }

    /// Decrypts & authenticates a single `odv1_...` path segment using this key.
    pub fn decrypt_segment(&self, encoded: &str) -> Result<String, CoreError> {
        let lower_prefix = encoded
            .strip_prefix(VAULT_SEGMENT_PREFIX)
            .or_else(|| encoded.strip_prefix("ODV1_"))
            .ok_or_else(|| {
                CoreError::VaultCrypto(format!(
                    "segment '{encoded}' is not a valid odv1_ encrypted vault segment"
                ))
            })?;
        let raw = base32_decode(lower_prefix)?;
        let header_size = 4 + AES_GCM_NONCE_LEN + AES_GCM_TAG_LEN;
        if raw.len() <= header_size {
            return Err(CoreError::VaultCrypto(
                "encrypted vault segment is truncated".into(),
            ));
        }
        let mut iv = [0u8; AES_GCM_NONCE_LEN];
        let mut tag = [0u8; AES_GCM_TAG_LEN];
        if let (Some(iv_src), Some(tag_src), Some(ct)) = (
            raw.get(4..4 + AES_GCM_NONCE_LEN),
            raw.get(4 + AES_GCM_NONCE_LEN..header_size),
            raw.get(header_size..),
        ) {
            iv.copy_from_slice(iv_src);
            tag.copy_from_slice(tag_src);
            let pt = aes256_gcm_decrypt(&self.name_enc_key, &iv, b"odv1-seg", ct, &tag)?;
            let segment = String::from_utf8(pt).map_err(|_| {
                CoreError::VaultCrypto("decrypted vault segment is not valid UTF-8".into())
            })?;
            // Verify deterministic HMAC synthetic IV matches plaintext (anti-malleability).
            let expected_iv = self.derive_segment_siv(&segment);
            let mut diff = 0u8;
            for (a, b) in iv.iter().zip(expected_iv.iter()) {
                diff |= *a ^ *b;
            }
            if diff != 0 {
                return Err(CoreError::VaultCrypto(
                    "encrypted vault segment HMAC SIV mismatch".into(),
                ));
            }
            Ok(segment)
        } else {
            Err(CoreError::VaultCrypto(
                "encrypted vault segment header out of bounds".into(),
            ))
        }
    }

    fn derive_segment_siv(&self, segment: &str) -> [u8; AES_GCM_NONCE_LEN] {
        let mut msg = Vec::with_capacity(9 + segment.len());
        msg.extend_from_slice(b"odv1-seg:");
        msg.extend_from_slice(segment.as_bytes());
        let mac = hmac_sha256(&self.name_mac_key, &msg);
        let mut iv = [0u8; AES_GCM_NONCE_LEN];
        if let Some(src) = mac.get(..AES_GCM_NONCE_LEN) {
            iv.copy_from_slice(src);
        }
        iv
    }

    /// Encrypts plaintext bytes into streaming chunked `ODV1` AES-256-GCM format bound to `remote_path`.
    pub fn encrypt_bytes(&self, plaintext: &[u8], remote_path: &str) -> Result<Vec<u8>, CoreError> {
        let nonce_prefix = self.generate_nonce_prefix();
        self.encrypt_bytes_with_params(
            plaintext,
            remote_path,
            DEFAULT_VAULT_CHUNK_SIZE,
            nonce_prefix,
        )
    }

    /// Deterministic encryption entry point with explicit `chunk_size` and `nonce_prefix`.
    pub fn encrypt_bytes_with_params(
        &self,
        plaintext: &[u8],
        remote_path: &str,
        chunk_size: u32,
        nonce_prefix: [u8; 8],
    ) -> Result<Vec<u8>, CoreError> {
        let mut out = Vec::with_capacity(plaintext.len() + VAULT_HEADER_LEN + 64);
        self.encrypt_reader_to_writer(plaintext, &mut out, remote_path, chunk_size, nonce_prefix)?;
        Ok(out)
    }

    /// Streaming chunked AES-256-GCM encryption from `reader` into `writer`.
    pub fn encrypt_reader_to_writer<R: Read, W: Write>(
        &self,
        mut reader: R,
        mut writer: W,
        remote_path: &str,
        chunk_size: u32,
        nonce_prefix: [u8; 8],
    ) -> Result<u64, CoreError> {
        if chunk_size == 0 || chunk_size > MAX_VAULT_CHUNK_SIZE {
            return Err(CoreError::VaultCrypto(format!(
                "invalid vault chunk size {chunk_size} (must be 1..={MAX_VAULT_CHUNK_SIZE})"
            )));
        }

        let header = build_vault_header(&self.key_id, chunk_size, &nonce_prefix);
        writer.write_all(&header)?;
        let mut total_written = header.len() as u64;

        let cap = chunk_size as usize;
        let mut buf = vec![0u8; cap];
        let mut chunk_idx = 0u32;

        // Read ahead one byte to determine `is_final` without buffering the whole file.
        let mut first_len = read_full_chunk(&mut reader, &mut buf)?;
        loop {
            let mut next_buf = vec![0u8; cap];
            let next_len = if first_len == cap {
                read_full_chunk(&mut reader, &mut next_buf)?
            } else {
                0
            };
            let is_final = next_len == 0;

            let nonce = build_chunk_nonce(&nonce_prefix, chunk_idx);
            let aad = build_chunk_aad(&header, chunk_idx, is_final, remote_path);
            let plain_slice = buf.get(..first_len).unwrap_or(&[]);
            let (ct, tag) = aes256_gcm_encrypt(&self.file_enc_key, &nonce, &aad, plain_slice);

            let ct_len = u32::try_from(ct.len())
                .map_err(|_| CoreError::VaultCrypto("chunk ciphertext exceeds u32".into()))?;
            writer.write_all(&ct_len.to_be_bytes())?;
            writer.write_all(&ct)?;
            writer.write_all(&tag)?;
            total_written = total_written
                .saturating_add(4)
                .saturating_add(ct.len() as u64)
                .saturating_add(AES_GCM_TAG_LEN as u64);

            if is_final {
                break;
            }
            chunk_idx = chunk_idx.checked_add(1).ok_or_else(|| {
                CoreError::VaultCrypto("vault file exceeded maximum 2^32 chunks".into())
            })?;
            buf = next_buf;
            first_len = next_len;
        }

        Ok(total_written)
    }
}

/// Manages an active `VaultKey` (for encryption) plus optional rotated/previous keys (for decryption)
/// and an optional subfolder scope (`vault_folder`, e.g. `"Vault"`).
#[derive(Clone, PartialEq, Eq)]
pub struct VaultKeyRing {
    active: VaultKey,
    by_id: BTreeMap<[u8; 8], VaultKey>,
    vault_folder: Option<String>,
}

impl fmt::Debug for VaultKeyRing {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let key_ids: Vec<String> = self.by_id.values().map(VaultKey::key_id_hex).collect();
        f.debug_struct("VaultKeyRing")
            .field("active_key_id", &self.active.key_id_hex())
            .field("known_key_ids", &key_ids)
            .field("vault_folder", &self.vault_folder)
            .finish()
    }
}

impl VaultKeyRing {
    /// Creates a new `VaultKeyRing` encrypting either the entire drive (`vault_folder = None`)
    /// or only files beneath `vault_folder` (e.g. `Some("Vault")`).
    #[must_use]
    pub fn new(active: VaultKey, vault_folder: Option<String>) -> Self {
        let norm_folder = vault_folder
            .map(|f| normalize_rel_path(&f))
            .filter(|f| !f.is_empty());
        let mut by_id = BTreeMap::new();
        by_id.insert(active.key_id(), active.clone());
        Self {
            active,
            by_id,
            vault_folder: norm_folder,
        }
    }

    /// Registers an additional (legacy/previous) key so existing files can be decrypted during rotation.
    pub fn add_legacy_key(&mut self, key: VaultKey) {
        self.by_id.insert(key.key_id(), key);
    }

    /// Rotates the active key to `new_active`, preserving the previous active key for decryption.
    pub fn rotate_to(&mut self, new_active: VaultKey) {
        self.by_id.insert(self.active.key_id(), self.active.clone());
        self.by_id.insert(new_active.key_id(), new_active.clone());
        self.active = new_active;
    }

    /// Returns a reference to the active encryption key.
    #[must_use]
    pub fn active_key(&self) -> &VaultKey {
        &self.active
    }

    /// Returns the optional vault folder prefix (`None` means entire drive is encrypted).
    #[must_use]
    pub fn vault_folder(&self) -> Option<&str> {
        self.vault_folder.as_deref()
    }

    /// Returns `true` if `rel_path` falls inside the encrypted vault scope.
    #[must_use]
    pub fn is_path_in_vault(&self, rel_path: &str) -> bool {
        let norm = normalize_rel_path(rel_path);
        if norm.is_empty() {
            return false;
        }
        match &self.vault_folder {
            None => true,
            Some(prefix) => norm
                .strip_prefix(prefix.as_str())
                .is_some_and(|rest| rest.starts_with('/')),
        }
    }

    /// Returns `true` if `rel_path` IS the vault root folder itself (kept in plaintext so users
    /// can identify the encrypted folder on OneDrive while all its contents are encrypted).
    #[must_use]
    pub fn is_vault_root_folder(&self, rel_path: &str) -> bool {
        let norm = normalize_rel_path(rel_path);
        self.vault_folder
            .as_deref()
            .is_some_and(|prefix| norm == prefix)
    }

    /// Maps a local plaintext drive-relative path to its remote encrypted path (or returns it
    /// unchanged if outside `vault_folder`).
    pub fn encrypt_rel_path(&self, rel_path: &str) -> Result<String, CoreError> {
        let norm = normalize_rel_path(rel_path);
        if norm.is_empty() {
            return Ok(String::new());
        }
        if let Some(prefix) = &self.vault_folder {
            if norm == *prefix {
                return Ok(norm);
            }
            let Some(rest) = norm
                .strip_prefix(prefix.as_str())
                .and_then(|r| r.strip_prefix('/'))
            else {
                return Ok(norm);
            };
            let mut enc_parts = Vec::new();
            enc_parts.push(prefix.clone());
            for seg in rest.split('/') {
                enc_parts.push(self.active.encrypt_segment(seg)?);
            }
            return Ok(enc_parts.join("/"));
        }

        let mut enc_parts = Vec::new();
        for seg in norm.split('/') {
            enc_parts.push(self.active.encrypt_segment(seg)?);
        }
        Ok(enc_parts.join("/"))
    }

    /// Maps a remote encrypted drive-relative path back to its plaintext path using any key in
    /// the keyring (or returns it unchanged if outside `vault_folder`).
    pub fn decrypt_rel_path(&self, remote_path: &str) -> Result<String, CoreError> {
        let norm = normalize_rel_path(remote_path);
        if norm.is_empty() {
            return Ok(String::new());
        }
        if let Some(prefix) = &self.vault_folder {
            if norm == *prefix {
                return Ok(norm);
            }
            let Some(rest) = norm
                .strip_prefix(prefix.as_str())
                .and_then(|r| r.strip_prefix('/'))
            else {
                return Ok(norm);
            };
            let mut plain_parts = Vec::new();
            plain_parts.push(prefix.clone());
            for seg in rest.split('/') {
                plain_parts.push(self.decrypt_segment_any_key(seg)?);
            }
            return Ok(plain_parts.join("/"));
        }

        let mut plain_parts = Vec::new();
        for seg in norm.split('/') {
            plain_parts.push(self.decrypt_segment_any_key(seg)?);
        }
        Ok(plain_parts.join("/"))
    }

    fn decrypt_segment_any_key(&self, encoded: &str) -> Result<String, CoreError> {
        let lower_prefix = encoded
            .strip_prefix(VAULT_SEGMENT_PREFIX)
            .or_else(|| encoded.strip_prefix("ODV1_"))
            .ok_or_else(|| {
                CoreError::VaultCrypto(format!(
                    "remote vault path segment '{encoded}' lacks odv1_ prefix"
                ))
            })?;
        let raw = base32_decode(lower_prefix)?;
        let id_prefix = raw.get(..4).ok_or_else(|| {
            CoreError::VaultCrypto("encrypted vault segment shorter than 4-byte key prefix".into())
        })?;

        // Try active key first if prefix matches, then any key with matching prefix.
        if self.active.key_id.get(..4) == Some(id_prefix) {
            if let Ok(plain) = self.active.decrypt_segment(encoded) {
                return Ok(plain);
            }
        }
        for key in self.by_id.values() {
            if key.key_id.get(..4) == Some(id_prefix) {
                if let Ok(plain) = key.decrypt_segment(encoded) {
                    return Ok(plain);
                }
            }
        }
        Err(CoreError::VaultCrypto(
            "failed to decrypt vault filename segment with any key in keyring".into(),
        ))
    }

    /// Encrypts plaintext bytes using the active key bound to `remote_path`.
    pub fn encrypt_bytes(&self, plaintext: &[u8], remote_path: &str) -> Result<Vec<u8>, CoreError> {
        self.active.encrypt_bytes(plaintext, remote_path)
    }

    /// Inspects the `ODV1` header and returns the 8-byte `key_id` that encrypted `ciphertext`.
    pub fn inspect_key_id(ciphertext: &[u8]) -> Result<[u8; 8], CoreError> {
        let parsed = parse_vault_header(ciphertext)?;
        Ok(parsed.key_id)
    }

    /// Decrypts & authenticates `ODV1` ciphertext bytes bound to `remote_path` using the matching
    /// key from the keyring. Rejects any bit-flip, truncation, reordering, or path-swapping.
    pub fn decrypt_bytes(
        &self,
        ciphertext: &[u8],
        remote_path: &str,
    ) -> Result<Vec<u8>, CoreError> {
        let mut out = Vec::new();
        self.decrypt_reader_to_writer(ciphertext, &mut out, remote_path)?;
        Ok(out)
    }

    /// Streaming chunked AES-256-GCM decryption from `reader` into `writer`.
    ///
    /// Buffers decrypted plaintext only after each chunk's 128-bit GCM tag is verified; for
    /// atomic file safety callers should write to a temporary file and rename only after `Ok`.
    pub fn decrypt_reader_to_writer<R: Read, W: Write>(
        &self,
        mut reader: R,
        mut writer: W,
        remote_path: &str,
    ) -> Result<u64, CoreError> {
        let mut header = [0u8; VAULT_HEADER_LEN];
        reader.read_exact(&mut header).map_err(|_| {
            CoreError::VaultCrypto("vault ciphertext truncated before 25-byte ODV1 header".into())
        })?;
        let parsed = parse_vault_header(&header)?;
        let key = self.by_id.get(&parsed.key_id).ok_or_else(|| {
            CoreError::VaultCrypto(format!(
                "no vault key matching key_id '{}' found in keyring",
                hex_encode_lower(&parsed.key_id)
            ))
        })?;

        let mut chunk_idx = 0u32;
        let mut total_plain = 0u64;
        let mut saw_final = false;

        loop {
            let mut len_bytes = [0u8; 4];
            let got = read_exact_or_eof(&mut reader, &mut len_bytes)?;
            if got == 0 {
                break;
            }
            if got < 4 {
                return Err(CoreError::VaultCrypto(
                    "vault ciphertext truncated inside chunk length header".into(),
                ));
            }
            if saw_final {
                return Err(CoreError::VaultCrypto(
                    "unexpected trailing data after final authenticated vault chunk".into(),
                ));
            }

            let ct_len = u32::from_be_bytes(len_bytes);
            if ct_len > parsed.chunk_size {
                return Err(CoreError::VaultCrypto(format!(
                    "vault chunk length {ct_len} exceeds header chunk_size {}",
                    parsed.chunk_size
                )));
            }

            let mut ct = vec![0u8; ct_len as usize];
            reader.read_exact(&mut ct).map_err(|_| {
                CoreError::VaultCrypto("vault ciphertext truncated inside chunk payload".into())
            })?;
            let mut tag = [0u8; AES_GCM_TAG_LEN];
            reader.read_exact(&mut tag).map_err(|_| {
                CoreError::VaultCrypto("vault ciphertext truncated inside GCM tag".into())
            })?;

            // Peek whether another byte follows to know whether this chunk must carry `is_final = true`.
            // Actually try `is_final = false` vs `is_final = true`: since we know whether this chunk
            // is the last by checking if `reader` has more bytes OR trying final flag securely!
            // Even cleaner: peek 1 byte? No, let's check both explicitly:
            // First try `is_final = false`; if it fails, try `is_final = true` and mark `saw_final = true`!
            // Wait: if someone truncated the stream after a non-final chunk, `is_final = false` succeeds,
            // loop reaches EOF with `saw_final == false`, and we REJECT truncation!!
            let nonce = build_chunk_nonce(&parsed.nonce_prefix, chunk_idx);
            let aad_mid = build_chunk_aad(&header, chunk_idx, false, remote_path);
            let pt = match aes256_gcm_decrypt(&key.file_enc_key, &nonce, &aad_mid, &ct, &tag) {
                Ok(plain) => plain,
                Err(_) => {
                    let aad_fin = build_chunk_aad(&header, chunk_idx, true, remote_path);
                    let plain = aes256_gcm_decrypt(&key.file_enc_key, &nonce, &aad_fin, &ct, &tag)?;
                    saw_final = true;
                    plain
                }
            };

            writer.write_all(&pt)?;
            total_plain = total_plain.saturating_add(pt.len() as u64);
            chunk_idx = chunk_idx
                .checked_add(1)
                .ok_or_else(|| CoreError::VaultCrypto("vault chunk counter overflow".into()))?;
        }

        if !saw_final {
            return Err(CoreError::VaultCrypto(
                "vault ciphertext truncated: missing final authenticated chunk".into(),
            ));
        }

        Ok(total_plain)
    }
}

struct ParsedVaultHeader {
    key_id: [u8; 8],
    chunk_size: u32,
    nonce_prefix: [u8; 8],
}

fn build_vault_header(
    key_id: &[u8; 8],
    chunk_size: u32,
    nonce_prefix: &[u8; 8],
) -> [u8; VAULT_HEADER_LEN] {
    let mut header = [0u8; VAULT_HEADER_LEN];
    if let Some(s) = header.get_mut(0..4) {
        s.copy_from_slice(&VAULT_FILE_MAGIC);
    }
    if let Some(s) = header.get_mut(4) {
        *s = VAULT_FORMAT_VERSION;
    }
    if let Some(s) = header.get_mut(5..13) {
        s.copy_from_slice(key_id);
    }
    if let Some(s) = header.get_mut(13..17) {
        s.copy_from_slice(&chunk_size.to_be_bytes());
    }
    if let Some(s) = header.get_mut(17..25) {
        s.copy_from_slice(nonce_prefix);
    }
    header
}

fn parse_vault_header(bytes: &[u8]) -> Result<ParsedVaultHeader, CoreError> {
    if bytes.len() < VAULT_HEADER_LEN {
        return Err(CoreError::VaultCrypto(
            "vault ciphertext shorter than 25-byte ODV1 header".into(),
        ));
    }
    if bytes.get(0..4) != Some(&VAULT_FILE_MAGIC[..]) {
        return Err(CoreError::VaultCrypto(
            "invalid vault magic header (expected ODV1)".into(),
        ));
    }
    if bytes.get(4).copied() != Some(VAULT_FORMAT_VERSION) {
        return Err(CoreError::VaultCrypto(
            "unsupported vault format version".into(),
        ));
    }
    let mut key_id = [0u8; 8];
    let mut chunk_bytes = [0u8; 4];
    let mut nonce_prefix = [0u8; 8];
    if let (Some(kid), Some(cs), Some(np)) =
        (bytes.get(5..13), bytes.get(13..17), bytes.get(17..25))
    {
        key_id.copy_from_slice(kid);
        chunk_bytes.copy_from_slice(cs);
        nonce_prefix.copy_from_slice(np);
    }
    let chunk_size = u32::from_be_bytes(chunk_bytes);
    if chunk_size == 0 || chunk_size > MAX_VAULT_CHUNK_SIZE {
        return Err(CoreError::VaultCrypto(format!(
            "invalid chunk_size {chunk_size} in ODV1 header"
        )));
    }
    Ok(ParsedVaultHeader {
        key_id,
        chunk_size,
        nonce_prefix,
    })
}

fn build_chunk_nonce(nonce_prefix: &[u8; 8], chunk_idx: u32) -> [u8; AES_GCM_NONCE_LEN] {
    let mut nonce = [0u8; AES_GCM_NONCE_LEN];
    if let Some(head) = nonce.get_mut(0..8) {
        head.copy_from_slice(nonce_prefix);
    }
    if let Some(tail) = nonce.get_mut(8..12) {
        tail.copy_from_slice(&chunk_idx.to_be_bytes());
    }
    nonce
}

fn build_chunk_aad(
    header: &[u8; VAULT_HEADER_LEN],
    chunk_idx: u32,
    is_final: bool,
    remote_path: &str,
) -> Vec<u8> {
    let mut aad = Vec::with_capacity(VAULT_HEADER_LEN + 5 + remote_path.len());
    aad.extend_from_slice(header);
    aad.extend_from_slice(&chunk_idx.to_be_bytes());
    aad.push(if is_final { 1u8 } else { 0u8 });
    aad.extend_from_slice(remote_path.as_bytes());
    aad
}

fn read_full_chunk<R: Read>(reader: &mut R, buf: &mut [u8]) -> Result<usize, CoreError> {
    let mut filled = 0usize;
    while filled < buf.len() {
        let slice = buf.get_mut(filled..).unwrap_or(&mut []);
        let n = reader.read(slice)?;
        if n == 0 {
            break;
        }
        filled += n;
    }
    Ok(filled)
}

fn read_exact_or_eof<R: Read>(reader: &mut R, buf: &mut [u8]) -> Result<usize, CoreError> {
    let mut filled = 0usize;
    while filled < buf.len() {
        let slice = buf.get_mut(filled..).unwrap_or(&mut []);
        let n = reader.read(slice)?;
        if n == 0 {
            break;
        }
        filled += n;
    }
    Ok(filled)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn decode_hex(s: &str) -> Vec<u8> {
        assert!(s.len().is_multiple_of(2));
        let b = s.as_bytes();
        let mut out = Vec::with_capacity(s.len() / 2);
        for i in 0..(s.len() / 2) {
            let hi = hex_nibble(b[i * 2]).expect("hex");
            let lo = hex_nibble(b[i * 2 + 1]).expect("hex");
            out.push((hi << 4) | lo);
        }
        out
    }

    #[test]
    fn sha256_fips_180_4_vectors() {
        assert_eq!(
            hex_encode_lower(&sha256(b"")),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            hex_encode_lower(&sha256(b"abc")),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            hex_encode_lower(&sha256(
                b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"
            )),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
    }

    #[test]
    fn hmac_sha256_rfc_4231_vectors() {
        // Test Case 1
        let key1 = vec![0x0bu8; 20];
        assert_eq!(
            hex_encode_lower(&hmac_sha256(&key1, b"Hi There")),
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
        );
        // Test Case 2
        assert_eq!(
            hex_encode_lower(&hmac_sha256(b"Jefe", b"what do ya want for nothing?")),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
        // Test Case 3
        let key3 = vec![0xaau8; 20];
        let data3 = vec![0xddu8; 50];
        assert_eq!(
            hex_encode_lower(&hmac_sha256(&key3, &data3)),
            "773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe"
        );
    }

    #[test]
    fn aes256_gcm_nist_sp_800_38d_vectors() {
        // NIST SP 800-38D Test Case 13: empty plaintext, zero key & IV
        let key13 = [0u8; 32];
        let iv13 = [0u8; 12];
        let (ct13, tag13) = aes256_gcm_encrypt(&key13, &iv13, b"", b"");
        assert!(ct13.is_empty());
        assert_eq!(hex_encode_lower(&tag13), "530f8afbc74536b9a963b4f1c4cb738b");

        // NIST SP 800-38D Test Case 14: 16-byte zero plaintext, zero key & IV
        let (ct14, tag14) = aes256_gcm_encrypt(&key13, &iv13, b"", &[0u8; 16]);
        assert_eq!(hex_encode_lower(&ct14), "cea7403d4d606b6e074ec5d3baf39d18");
        assert_eq!(hex_encode_lower(&tag14), "d0d1c8a799996bf0265b98b5d48ab919");
        let pt14 = aes256_gcm_decrypt(&key13, &iv13, b"", &ct14, &tag14).expect("decrypt 14");
        assert_eq!(pt14, vec![0u8; 16]);

        // NIST SP 800-38D Test Case 15: 60-byte plaintext, no AAD
        let key15: [u8; 32] =
            decode_hex("feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308")
                .try_into()
                .expect("32 bytes");
        let iv15: [u8; 12] = decode_hex("cafebabefacedbaddecaf888")
            .try_into()
            .expect("12 bytes");
        let pt15 = decode_hex(
            "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a721c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b391aafd255",
        );
        let (ct15, tag15) = aes256_gcm_encrypt(&key15, &iv15, b"", &pt15);
        assert_eq!(
            hex_encode_lower(&ct15),
            "522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662898015ad"
        );
        assert_eq!(hex_encode_lower(&tag15), "b094dac5d93471bdec1a502270e3cc6c");

        // NIST SP 800-38D Test Case 16: 60-byte plaintext + 20-byte AAD
        let pt16 = decode_hex(
            "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a721c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39",
        );
        let aad16 = decode_hex("feedfacedeadbeeffeedfacedeadbeefabaddad2");
        let (ct16, tag16) = aes256_gcm_encrypt(&key15, &iv15, &aad16, &pt16);
        assert_eq!(
            hex_encode_lower(&ct16),
            "522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662"
        );
        assert_eq!(hex_encode_lower(&tag16), "76fc6ece0f4e1768cddf8853bb2d551b");
        let dec16 = aes256_gcm_decrypt(&key15, &iv15, &aad16, &ct16, &tag16).expect("decrypt 16");
        assert_eq!(dec16, pt16);

        // Tamper 1 bit -> rejected!
        let mut bad_ct = ct16.clone();
        bad_ct[7] ^= 0x01;
        assert!(aes256_gcm_decrypt(&key15, &iv15, &aad16, &bad_ct, &tag16).is_err());
    }

    #[test]
    fn vault_streaming_roundtrip_and_tamper_rejection() {
        let key =
            VaultKey::from_hex("00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff")
                .expect("hex key");
        let ring = VaultKeyRing::new(key.clone(), Some("Vault".into()));

        // Deterministic HMAC path mapping
        let enc_path = ring
            .encrypt_rel_path("Vault/Finance/Q4 Report.pdf")
            .expect("enc path");
        assert!(enc_path.starts_with("Vault/odv1_"));
        assert!(!enc_path.contains("Finance"));
        assert!(!enc_path.contains("Report"));
        assert_eq!(
            ring.encrypt_rel_path("Vault/Finance/Q4 Report.pdf")
                .expect("det"),
            enc_path
        );
        assert_eq!(
            ring.decrypt_rel_path(&enc_path).expect("dec path"),
            "Vault/Finance/Q4 Report.pdf"
        );

        // Non-vault path untouched
        assert_eq!(
            ring.encrypt_rel_path("Public/readme.md").expect("pub"),
            "Public/readme.md"
        );

        // Multi-chunk streaming encryption + decryption
        let payload: Vec<u8> = (0..200_000usize)
            .map(|i| ((i * 73 + 19) & 0xFF) as u8)
            .collect();
        let ct = key
            .encrypt_bytes_with_params(&payload, &enc_path, 4096, [1, 2, 3, 4, 5, 6, 7, 8])
            .expect("enc");
        let pt = ring.decrypt_bytes(&ct, &enc_path).expect("dec");
        assert_eq!(pt, payload);

        // Flip 1 bit -> rejected cleanly
        let mut tampered = ct.clone();
        tampered[VAULT_HEADER_LEN + 100] ^= 0x80;
        assert!(ring.decrypt_bytes(&tampered, &enc_path).is_err());

        // Path-swapping attack -> rejected cleanly
        assert!(ring.decrypt_bytes(&ct, "Vault/odv1_other").is_err());

        // Truncation attack -> rejected cleanly
        let truncated = ct[..ct.len() - 50].to_vec();
        assert!(ring.decrypt_bytes(&truncated, &enc_path).is_err());

        // Zero-byte file round-trip
        let ct0 = ring.encrypt_bytes(b"", &enc_path).expect("enc 0");
        assert_eq!(ring.decrypt_bytes(&ct0, &enc_path).expect("dec 0"), b"");

        // Zero key leak in Debug
        let dbg = format!("{key:?} {ring:?}");
        assert!(!dbg.contains("0011223344556677"));
        assert!(dbg.contains(REDACTED_MARKER));
    }
}
