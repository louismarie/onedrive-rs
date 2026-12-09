use crate::CoreError;
use std::fs::File;
use std::io::Read;
use std::path::Path;

/// Bit width of Microsoft OneDrive's QuickXorHash (160 bits = 20 bytes).
pub const QUICKXOR_WIDTH_BITS: usize = 160;
/// Digest size in bytes (20 bytes).
pub const QUICKXOR_DIGEST_BYTES: usize = 20;
/// Bit shift per input byte in QuickXorHash.
pub const QUICKXOR_SHIFT: usize = 11;

const BASE64_ALPHABET: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Streaming implementation of Microsoft OneDrive's 160-bit QuickXorHash algorithm.
///
/// Reference specification:
/// Each byte at index `j` is XORed into a circular 160-bit little-endian bit-vector
/// starting at bit `(j * 11) % 160`. On finalization, the 64-bit little-endian total
/// stream length is XORed into bytes `12..20` (the least-significant 64 bits from the
/// end of the 20-byte buffer, matching Microsoft's `QuickXorHash.cs` `HashFinal`).
///
/// Because `gcd(160, 11) = 1`, byte positions repeat every 160 bytes, so we accumulate
/// XORs into a 160-byte ring buffer in O(1) per byte and fold into the 20-byte digest
/// on finalization.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuickXorHash {
    cells: [u8; QUICKXOR_WIDTH_BITS],
    offset: usize,
    length: u64,
}

impl Default for QuickXorHash {
    fn default() -> Self {
        Self::new()
    }
}

impl QuickXorHash {
    /// Creates a new, empty `QuickXorHash` state.
    #[must_use]
    pub fn new() -> Self {
        Self {
            cells: [0u8; QUICKXOR_WIDTH_BITS],
            offset: 0,
            length: 0,
        }
    }

    /// Feeds additional bytes into the hash state.
    pub fn update(&mut self, data: &[u8]) {
        if data.is_empty() {
            return;
        }
        let mut idx = self.offset;
        for &b in data {
            if let Some(cell) = self.cells.get_mut(idx) {
                *cell ^= b;
            }
            idx += 1;
            if idx == QUICKXOR_WIDTH_BITS {
                idx = 0;
            }
        }
        self.offset = idx;
        self.length = self.length.wrapping_add(data.len() as u64);
    }

    /// Returns the total number of bytes hashed so far.
    #[must_use]
    pub fn bytes_hashed(&self) -> u64 {
        self.length
    }

    /// Computes the raw 20-byte (160-bit) QuickXorHash digest without mutating state.
    #[must_use]
    pub fn finalize(&self) -> [u8; QUICKXOR_DIGEST_BYTES] {
        let mut digest = [0u8; QUICKXOR_DIGEST_BYTES];
        let mut bit_pos: usize = 0;

        for &byte_val in &self.cells {
            if byte_val != 0 {
                let byte_idx = bit_pos / 8;
                let bit_off = bit_pos % 8;
                if let Some(slot) = digest.get_mut(byte_idx) {
                    *slot ^= byte_val << bit_off;
                }
                if bit_off > 0 {
                    let next_idx = if byte_idx + 1 == QUICKXOR_DIGEST_BYTES {
                        0
                    } else {
                        byte_idx + 1
                    };
                    if let Some(slot) = digest.get_mut(next_idx) {
                        *slot ^= byte_val >> (8 - bit_off);
                    }
                }
            }
            bit_pos += QUICKXOR_SHIFT;
            if bit_pos >= QUICKXOR_WIDTH_BITS {
                bit_pos -= QUICKXOR_WIDTH_BITS;
            }
        }

        // XOR the 64-bit little-endian stream length into bytes 12..20.
        let len_bytes = self.length.to_le_bytes();
        for (i, &lb) in len_bytes.iter().enumerate() {
            if let Some(slot) = digest.get_mut(QUICKXOR_DIGEST_BYTES - len_bytes.len() + i) {
                *slot ^= lb;
            }
        }

        digest
    }

    /// Computes the canonical Base64-encoded QuickXorHash string returned by Microsoft Graph.
    #[must_use]
    pub fn finalize_base64(&self) -> String {
        base64_encode(&self.finalize())
    }

    /// Computes the lowercase hexadecimal representation of the 20-byte digest.
    #[must_use]
    pub fn finalize_hex(&self) -> String {
        hex_encode(&self.finalize())
    }
}

/// Computes the raw 20-byte QuickXorHash digest of a byte slice.
#[must_use]
pub fn quickxorhash_bytes(data: &[u8]) -> [u8; QUICKXOR_DIGEST_BYTES] {
    let mut h = QuickXorHash::new();
    h.update(data);
    h.finalize()
}

/// Computes the official Base64-encoded QuickXorHash of a byte slice.
#[must_use]
pub fn quickxorhash_base64(data: &[u8]) -> String {
    let mut h = QuickXorHash::new();
    h.update(data);
    h.finalize_base64()
}

/// Computes the lowercase hex QuickXorHash of a byte slice.
#[must_use]
pub fn quickxorhash_hex(data: &[u8]) -> String {
    let mut h = QuickXorHash::new();
    h.update(data);
    h.finalize_hex()
}

/// Streams a reader through QuickXorHash using a caller-provided reusable buffer.
pub fn quickxorhash_reader_with_buf<R: Read>(
    reader: &mut R,
    buf: &mut [u8],
) -> Result<[u8; QUICKXOR_DIGEST_BYTES], CoreError> {
    let mut hasher = QuickXorHash::new();
    loop {
        let n = reader.read(buf)?;
        if n == 0 {
            break;
        }
        if let Some(slice) = buf.get(..n) {
            hasher.update(slice);
        }
    }
    Ok(hasher.finalize())
}

/// Streams a reader through QuickXorHash using a fixed 64 KiB buffer.
pub fn quickxorhash_reader<R: Read>(
    reader: &mut R,
) -> Result<[u8; QUICKXOR_DIGEST_BYTES], CoreError> {
    let mut buf = [0u8; 64 * 1024];
    quickxorhash_reader_with_buf(reader, &mut buf)
}

/// Computes the official Base64-encoded QuickXorHash of a file on disk reusing `buf`.
pub fn quickxorhash_file_with_buf(path: &Path, buf: &mut [u8]) -> Result<String, CoreError> {
    let mut file = File::open(path)?;
    let digest = quickxorhash_reader_with_buf(&mut file, buf)?;
    Ok(base64_encode(&digest))
}

/// Computes the official Base64-encoded QuickXorHash of a file on disk.
pub fn quickxorhash_file(path: &Path) -> Result<String, CoreError> {
    let mut file = File::open(path)?;
    let digest = quickxorhash_reader(&mut file)?;
    Ok(base64_encode(&digest))
}

/// Encodes bytes using standard RFC 4648 Base64 with `=` padding.
#[must_use]
pub fn base64_encode(input: &[u8]) -> String {
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    let (chunks, remainder) = input.as_chunks::<3>();

    for &[b0, b1, b2] in chunks {
        let n = (u32::from(b0) << 16) | (u32::from(b1) << 8) | u32::from(b2);
        push_b64(&mut out, ((n >> 18) & 0x3F) as usize);
        push_b64(&mut out, ((n >> 12) & 0x3F) as usize);
        push_b64(&mut out, ((n >> 6) & 0x3F) as usize);
        push_b64(&mut out, (n & 0x3F) as usize);
    }

    match remainder {
        [b0] => {
            let n = u32::from(*b0) << 16;
            push_b64(&mut out, ((n >> 18) & 0x3F) as usize);
            push_b64(&mut out, ((n >> 12) & 0x3F) as usize);
            out.push('=');
            out.push('=');
        }
        [b0, b1] => {
            let n = (u32::from(*b0) << 16) | (u32::from(*b1) << 8);
            push_b64(&mut out, ((n >> 18) & 0x3F) as usize);
            push_b64(&mut out, ((n >> 12) & 0x3F) as usize);
            push_b64(&mut out, ((n >> 6) & 0x3F) as usize);
            out.push('=');
        }
        _ => {}
    }

    out
}

fn push_b64(out: &mut String, idx: usize) {
    if let Some(&ch) = BASE64_ALPHABET.get(idx) {
        out.push(char::from(ch));
    }
}

/// Encodes bytes as lowercase hexadecimal.
#[must_use]
pub fn hex_encode(input: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(input.len() * 2);
    for &b in input {
        if let Some(&hi) = HEX.get(usize::from(b >> 4)) {
            out.push(char::from(hi));
        }
        if let Some(&lo) = HEX.get(usize::from(b & 0x0F)) {
            out.push(char::from(lo));
        }
    }
    out
}
