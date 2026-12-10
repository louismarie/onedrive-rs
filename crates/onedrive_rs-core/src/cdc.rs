use crate::cas::{CasKey, ContentAddressedStore};
use crate::quickxorhash::{hex_encode, QuickXorHash};
use crate::vault::Sha256;
use crate::CoreError;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::Path;

/// Manifest format version for FastCDC chunked CAS objects.
pub const CDC_MANIFEST_VERSION: u32 = 1;

/// Default minimum FastCDC chunk size (16 KiB).
pub const DEFAULT_CDC_MIN_SIZE: usize = 16 * 1024;
/// Default average/target FastCDC chunk size (64 KiB).
pub const DEFAULT_CDC_AVG_SIZE: usize = 64 * 1024;
/// Default maximum FastCDC chunk size (256 KiB).
pub const DEFAULT_CDC_MAX_SIZE: usize = 256 * 1024;
/// Default FastCDC normalization level (`nc = 2`, Xia et al. USENIX ATC '16).
pub const DEFAULT_CDC_NORMALIZATION_LEVEL: u32 = 2;

/// Minimum allowed chunk size for any custom `FastCdcConfig`.
pub const MIN_ALLOWED_CDC_CHUNK_SIZE: usize = 64;

/// Prefix used for per-file chunk CAS reference keys (`cdc-chunk:<logical_path>:<sha256>`).
pub const CDC_CHUNK_REF_PREFIX: &str = "cdc-chunk:";
/// Prefix used for per-file manifest CAS reference keys (`cdc-manifest:<logical_path>`).
pub const CDC_MANIFEST_REF_PREFIX: &str = "cdc-manifest:";

/// Deterministic 256-entry 64-bit Gear-hash lookup table (SplitMix64 seeded with fixed public
/// constant `0x9E37_79B9_7F4A_7C15`). Pure compile-time `const`, zero `unsafe`, zero indexing.
const GEAR_TABLE: [u64; 256] = [
    0x6E789E6AA1B965F4,
    0x06C45D188009454F,
    0xF88BB8A8724C81EC,
    0x1B39896A51A8749B,
    0x53CB9F0C747EA2EA,
    0x2C829ABE1F4532E1,
    0xC584133AC916AB3C,
    0x3EE5789041C98AC3,
    0xF3B8488C368CB0A6,
    0x657EECDD3CB13D09,
    0xC2D326E0055BDEF6,
    0x8621A03FE0BBDB7B,
    0x8E1F7555983AA92F,
    0xB54E0F1600CC4D19,
    0x84BB3F97971D80AB,
    0x7D29825C75521255,
    0xC3CF17102B7F7F86,
    0x3466E9A083914F64,
    0xD81A8D2B5A4485AC,
    0xDB01602B100B9ED7,
    0xA9038A921825F10D,
    0xEDF5F1D90DCA2F6A,
    0x54496AD67BD2634C,
    0xDD7C01D4F5407269,
    0x935E82F1DB4C4F7B,
    0x69B82EBC92233300,
    0x40D29EB57DE1D510,
    0xA2F09DABB45C6316,
    0xEE521D7A0F4D3872,
    0xF16952EE72F3454F,
    0x377D35DEA8E40225,
    0x0C7DE8064963BAB0,
    0x05582D37111AC529,
    0xD254741F599DC6F7,
    0x69630F7593D108C3,
    0x417EF96181DAA383,
    0x3C3C41A3B43343A1,
    0x6E19905DCBE531DF,
    0x4FA9FA7324851729,
    0x84EB4454A792922A,
    0x134F7096918175CE,
    0x07DC930B302278A8,
    0x12C015A97019E937,
    0xCC06C31652EBF438,
    0xECEE65630A691E37,
    0x3E84ECB1763E79AD,
    0x690ED476743AAE49,
    0x774615D7B1A1F2E1,
    0x22B353F04F4F52DA,
    0xE3DDD86BA71A5EB1,
    0xDF268ADEB6513356,
    0x2098EB73D4367D77,
    0x03D6845323CE3C71,
    0xC952C5620043C714,
    0x9B196BCA844F1705,
    0x30260345DD9E0EC1,
    0xCF448A5882BB9698,
    0xF4A578DCCBC87656,
    0xBFDEAED9A17B3C8F,
    0xED79402D1D5C5D7B,
    0x55F070AB1CBBF170,
    0x3E00A34929A88F1D,
    0xE255B237B8BB18FB,
    0x2A7B67AF6C6AD50E,
    0x466D5E7F3E46F143,
    0x42375CB399A4FC72,
    0x8C8A1F148A8BB259,
    0x32FCAB5DAED5BDFC,
    0x9E60398C8D8553C0,
    0xEE89CCEB8C4064C0,
    0xDB0215941D86A66F,
    0x5CCDE78203C367A8,
    0xF1BCBC6A1EC11786,
    0xEF054FCEEE954551,
    0xDF82012D0555C6DF,
    0x292566FF72403C08,
    0xC4DD302A1BFA1137,
    0xD85F219DB5C554E1,
    0x6A27FF807441BCD2,
    0x96A573E9B48216E8,
    0x46A9FDAC40BF0048,
    0x3DD12464A0EE15B4,
    0x451E521296A7EEA1,
    0x56E4398A98F8A0FD,
    0x7B7DC2160E3335A7,
    0xC679EE0BEBCB1CCA,
    0x928D6F2D7453424E,
    0x1B38994205234C6D,
    0x8086D193A6F2B568,
    0x21C6E26639AC2C65,
    0xD9DCCAC414D23C6F,
    0x91CD642057E00235,
    0x77FC607DC6589373,
    0x05B8ABE26DD3AEE7,
    0x12F6436AC376CC66,
    0x64952424897B2307,
    0xEE8C2BAF6343E5C3,
    0xDC4C613D9EBA2304,
    0x3505B7796BD1A506,
    0x8176DAF800A05F50,
    0x8BD8FF7A0385CDBC,
    0x1A764A3CD78101DA,
    0xBE4D15BF6CA266AC,
    0xA85E1F38BB2DC749,
    0x56759A968493CD8C,
    0xF3A9BCE7336BD182,
    0x365B15013741519B,
    0x1F7A44A6B109AC94,
    0x3521D628813CB177,
    0x6A77AFAB0F7C9370,
    0x179642D8CDE95015,
    0x5EF102A8FB354461,
    0xF51C504764ED82F2,
    0xC58427F041CE6808,
    0xFAD8FC45C9643C37,
    0xCF8682F9A70FA9C0,
    0x7E1B3B75A4005729,
    0x992DD867927B52D8,
    0x7FBD5DB142F6791F,
    0x370595AACAB4ADAE,
    0xB1392DBDC5AB61D6,
    0x9FEA7DFC79D452D9,
    0x40B12B120085641C,
    0xA192AFE3157C85D0,
    0xC847729F4E08F3A3,
    0x6F1384A306C41FC2,
    0x12D05C4045A39C19,
    0x9899202FD20F0841,
    0xE9C7191857E774B8,
    0x4EEAD809AF5B0CC3,
    0xE809ACAFA23864A4,
    0x4DA1EDABA1D0F7BD,
    0x846EB9673349F8E4,
    0x87BAE55B86039FE8,
    0x7F367B8BD953EFF2,
    0x3884700F650D04E1,
    0xBFE4B2AB46980CAD,
    0xC5FC89075299106C,
    0x37B2FA361ADEA7CD,
    0x7D75D813F04895B4,
    0x702F5B393F62C0E0,
    0x0A3FC775F4ECF37F,
    0xE4B23787A352437F,
    0xF83FA245C34D6363,
    0xB99BCF040786CF50,
    0x38B6EA0A0E6C9D8A,
    0x093FDC76776E37E1,
    0x1A75E6F76BA7EEE8,
    0x442CDCFEE9660C62,
    0x22D58D35116B5E0B,
    0x87D4A5180F6A3645,
    0x589FB216BD82131B,
    0x91D031CAD319AEC0,
    0xABECF76A553D320B,
    0xB8686CB347612DCF,
    0xFCAB66337C0A77F5,
    0xAC318214381EC437,
    0x6EB7F0FCA24494AE,
    0xCF42861DCDC895A9,
    0x4ABAD7A1586D7A91,
    0xC21B318DC2F49745,
    0xD49474DC2ACBD1F0,
    0xB1D4873747C1C8E1,
    0x5434DC8C7D015BF6,
    0xE1C486287511B6A9,
    0xA8616DF62E89A193,
    0x31CE6319498D8347,
    0xAFD0B486123D6FAA,
    0xE6495F5D102301EB,
    0x0DC51CED17A43C52,
    0x8BCBCDE81355EF2D,
    0x2412AF73FDEE7CFC,
    0xC8D589E486E29EED,
    0x23390E8664517F89,
    0x251ADE58E8A6849D,
    0xF8555DBD2E8F9CB0,
    0xCB417C3EEF54F7C3,
    0x8028F8E1AAC3A919,
    0x10E31052ACF748A0,
    0x2D886C073B1E1B78,
    0x972974D90DF9FAEE,
    0xBC1B7B38796893BA,
    0x1958ED432070E652,
    0xCA5F297197A12DCC,
    0xE025A27375704F28,
    0x418010A570A924FB,
    0x9828E2941BFC419C,
    0x4FBACD2F52B85C1F,
    0x33DD5B756211CC67,
    0x23C8DFDD1DB57FF0,
    0x32F81801A1A8E901,
    0x26884EAC5ADA36DA,
    0xCAA82F9BB42E37D4,
    0x19FB1A7491D6A7D1,
    0x5AA0243AA357F38E,
    0xB31D917809E447F0,
    0x3F9C197225215BE0,
    0xDC3C315A1E33C095,
    0x3DD399AD533E80AC,
    0x566F32CCE8301D95,
    0xC880188083D9BA21,
    0xB9CC357F3B0E7D2E,
    0x0237D2123A8A8D6C,
    0xBF636E9AA7CBF6BD,
    0xD7BD4284C4E2A6A7,
    0xDA2EBB47D50577A9,
    0x90BA1C11B539087D,
    0x44993D31552B4F57,
    0x32C2D6F80A8A8898,
    0x450583ED7FB54B19,
    0xEC2B0B09E50EF3EF,
    0xD918A0B6E2EFD65C,
    0xE37A868D9785F572,
    0x7D1A6118F2B0F37A,
    0x9E2E3CC13B343439,
    0xEFD82C11212E37E8,
    0xAF89C05CD4FC75ED,
    0x55BC16BB9697108E,
    0x6C4701FA5DB69BEE,
    0x9237338441DAF445,
    0x248CF0831E81A5FC,
    0xACC13557E77DE273,
    0x520970C25E06513A,
    0x657329CB02987CAB,
    0xA9B0B3366A4E55A8,
    0xC4D06CA2F39ACDD4,
    0x5DCE37D68170CDE1,
    0x5F1E44E77E1854C9,
    0x6883D452D55DF899,
    0x05C5BD62F1067032,
    0xE680B683CE60FAB0,
    0x5DC9DA3F286D18B1,
    0x94B4BF3AB85ED6D8,
    0xCE65F449E3ACC5A3,
    0x34B0209642CEA639,
    0xC14C3C771D904827,
    0x6ADDCEE2BD9CDEE5,
    0xE24EED137FFBB613,
    0x75DD58EF79963D1B,
    0xFDB83ECF6CC24920,
    0x7A1D0057C57169FB,
    0x339200F4FEB62D07,
    0xD33F4D4AC88469F4,
    0x8226F234E68DFEE4,
    0x320DEF4F2A105536,
    0x7786F3B13AEFC159,
    0xB28225AC9DF63EE2,
    0x781B9D0376CC6044,
    0x05BD0115226C6AB6,
    0xD302230207BDFDAB,
    0xDB898ABD8E0D2933,
    0x9E79A397BA00B9CC,
    0x89DF84A5F0003EE8,
    0x011F04F2A75FB9BE,
    0x5A5832BB47BCF19E,
    0xCBDC6D34B7C7534D,
];

/// Pure-Rust FastCDC (Gear-hash) content-defined chunking parameters.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub struct FastCdcConfig {
    pub min_size: usize,
    pub avg_size: usize,
    pub max_size: usize,
    #[serde(default = "default_norm_level")]
    pub normalization_level: u32,
}

const fn default_norm_level() -> u32 {
    DEFAULT_CDC_NORMALIZATION_LEVEL
}

impl Default for FastCdcConfig {
    fn default() -> Self {
        Self {
            min_size: DEFAULT_CDC_MIN_SIZE,
            avg_size: DEFAULT_CDC_AVG_SIZE,
            max_size: DEFAULT_CDC_MAX_SIZE,
            normalization_level: DEFAULT_CDC_NORMALIZATION_LEVEL,
        }
    }
}

impl FastCdcConfig {
    /// Creates and validates a custom `FastCdcConfig`.
    pub fn new(
        min_size: usize,
        avg_size: usize,
        max_size: usize,
        normalization_level: u32,
    ) -> Result<Self, CoreError> {
        let cfg = Self {
            min_size,
            avg_size,
            max_size,
            normalization_level,
        };
        cfg.validate()?;
        Ok(cfg)
    }

    /// Validates FastCDC chunk size bounds and normalization level.
    pub fn validate(&self) -> Result<(), CoreError> {
        if self.min_size < MIN_ALLOWED_CDC_CHUNK_SIZE {
            return Err(CoreError::Cdc(format!(
                "min_size ({}) must be at least {}",
                self.min_size, MIN_ALLOWED_CDC_CHUNK_SIZE
            )));
        }
        if self.min_size >= self.avg_size {
            return Err(CoreError::Cdc(format!(
                "min_size ({}) must be strictly less than avg_size ({})",
                self.min_size, self.avg_size
            )));
        }
        if self.avg_size >= self.max_size {
            return Err(CoreError::Cdc(format!(
                "avg_size ({}) must be strictly less than max_size ({})",
                self.avg_size, self.max_size
            )));
        }
        if self.normalization_level > 4 {
            return Err(CoreError::Cdc(format!(
                "normalization_level ({}) must be between 0 and 4",
                self.normalization_level
            )));
        }
        Ok(())
    }

    /// Computes `(normal_size, mask_s, mask_l)` for normalized FastCDC chunking.
    ///
    /// Because Gear hash shifts left by 1 bit per byte (`fp = (fp << 1).wrapping_add(GEAR[b])`),
    /// the highest bits mix the full 64-byte rolling window. Using high-bit masks gives true
    /// shift-invariant cut points without requiring any lookbehind buffer.
    #[must_use]
    pub fn masks(&self) -> (usize, u64, u64) {
        let bits = log2_floor(self.avg_size).clamp(6, 28);
        let nc = self.normalization_level.min(bits.saturating_sub(2));
        let mask_s_bits = (bits + nc).min(32);
        let mask_l_bits = bits.saturating_sub(nc).max(4);
        let mask_s = top_bit_mask(mask_s_bits);
        let mask_l = top_bit_mask(mask_l_bits);
        let normal_size = self.avg_size.clamp(self.min_size, self.max_size);
        (normal_size, mask_s, mask_l)
    }
}

const fn log2_floor(n: usize) -> u32 {
    if n == 0 {
        0
    } else {
        (usize::BITS - 1) - n.leading_zeros()
    }
}

const fn top_bit_mask(bits: u32) -> u64 {
    if bits == 0 {
        0
    } else if bits >= 64 {
        u64::MAX
    } else {
        ((1u64 << bits) - 1) << (64 - bits)
    }
}

/// Byte span of a single FastCDC chunk within a source stream.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub struct CdcChunkRange {
    pub offset: u64,
    pub length: usize,
}

/// Computes the next FastCDC cut length within `slice` (which starts at offset 0 of the chunk).
///
/// Always returns `0` iff `slice.is_empty()`. For non-empty slices, returns a length in
/// `1..=slice.len()` bounded above by `config.max_size`, and at least `config.min_size` whenever
/// `slice.len() >= config.min_size`.
#[must_use]
pub fn find_next_cut_point(slice: &[u8], config: &FastCdcConfig) -> usize {
    let n = slice.len();
    if n == 0 {
        return 0;
    }
    if n <= config.min_size {
        return n;
    }

    let (normal_size_raw, mask_s, mask_l) = config.masks();
    let max_limit = n.min(config.max_size);
    let normal_limit = normal_size_raw.min(max_limit);

    // Warm up the 64-byte Gear rolling window immediately preceding `min_size` so that the
    // fingerprint at `min_size` depends ONLY on the trailing 64 bytes — guaranteeing shift
    // invariance even right at the `min_size` boundary!
    let warmup_start = config.min_size.saturating_sub(64);
    let mut fp: u64 = 0;
    if let Some(warmup) = slice.get(warmup_start..config.min_size) {
        for &b in warmup {
            let g = GEAR_TABLE.get(usize::from(b)).copied().unwrap_or(0);
            fp = (fp << 1).wrapping_add(g);
        }
    }

    // Phase 1: `min_size .. normal_limit` with stricter mask `mask_s` (suppresses tiny chunks).
    if let Some(phase1) = slice.get(config.min_size..normal_limit) {
        for (rel_idx, &b) in phase1.iter().enumerate() {
            let g = GEAR_TABLE.get(usize::from(b)).copied().unwrap_or(0);
            fp = (fp << 1).wrapping_add(g);
            if (fp & mask_s) == 0 {
                return config.min_size + rel_idx + 1;
            }
        }
    }

    // Phase 2: `normal_limit .. max_limit` with looser mask `mask_l` (prevents max_size spikes).
    if let Some(phase2) = slice.get(normal_limit..max_limit) {
        for (rel_idx, &b) in phase2.iter().enumerate() {
            let g = GEAR_TABLE.get(usize::from(b)).copied().unwrap_or(0);
            fp = (fp << 1).wrapping_add(g);
            if (fp & mask_l) == 0 {
                return normal_limit + rel_idx + 1;
            }
        }
    }

    max_limit
}

/// Deterministically partitions `data` into contiguous, non-overlapping FastCDC chunk ranges.
pub fn chunk_boundaries(
    data: &[u8],
    config: &FastCdcConfig,
) -> Result<Vec<CdcChunkRange>, CoreError> {
    config.validate()?;
    let mut ranges = Vec::new();
    let mut offset = 0usize;
    while offset < data.len() {
        let Some(tail) = data.get(offset..) else {
            break;
        };
        let len = find_next_cut_point(tail, config);
        if len == 0 {
            break;
        }
        ranges.push(CdcChunkRange {
            offset: offset as u64,
            length: len,
        });
        offset = offset.saturating_add(len);
    }
    Ok(ranges)
}

/// Streaming FastCDC chunker over any `std::io::Read` source, producing exact byte-identical
/// chunks to `chunk_boundaries` while keeping RAM bounded to `2 * max_size`.
pub struct FastCdcStream<R: Read> {
    reader: R,
    config: FastCdcConfig,
    buf: Vec<u8>,
    eof: bool,
    stream_offset: u64,
}

impl<R: Read> FastCdcStream<R> {
    /// Creates a new validated streaming FastCDC chunker.
    pub fn new(reader: R, config: FastCdcConfig) -> Result<Self, CoreError> {
        config.validate()?;
        Ok(Self {
            reader,
            config,
            buf: Vec::with_capacity(config.max_size.saturating_mul(2)),
            eof: false,
            stream_offset: 0,
        })
    }

    /// Reads the next chunk `(offset, bytes)`, returning `Ok(None)` at EOF.
    pub fn next_chunk(&mut self) -> Result<Option<(u64, Vec<u8>)>, CoreError> {
        while !self.eof && self.buf.len() < self.config.max_size {
            let mut tmp = [0u8; 64 * 1024];
            let n = self.reader.read(&mut tmp)?;
            if n == 0 {
                self.eof = true;
                break;
            }
            if let Some(slice) = tmp.get(..n) {
                self.buf.extend_from_slice(slice);
            }
        }

        if self.buf.is_empty() {
            return Ok(None);
        }

        let cut = find_next_cut_point(&self.buf, &self.config);
        if cut == 0 {
            return Ok(None);
        }
        let offset = self.stream_offset;
        let chunk: Vec<u8> = self.buf.drain(..cut).collect();
        self.stream_offset = self.stream_offset.saturating_add(chunk.len() as u64);
        Ok(Some((offset, chunk)))
    }
}

/// Single chunk entry recorded in a `CdcFileManifest`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CdcManifestChunk {
    pub offset: u64,
    pub length: u64,
    pub key: CasKey,
}

/// Content-addressed FastCDC file manifest storing ordered chunk keys plus full-file
/// `(QuickXorHash, SHA-256)` end-to-end verification digests.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CdcFileManifest {
    pub format_version: u32,
    pub config: FastCdcConfig,
    pub total_size: u64,
    pub file_quickxorhash: String,
    pub file_sha256_hex: String,
    pub chunks: Vec<CdcManifestChunk>,
}

impl CdcFileManifest {
    /// Returns the deterministic set of unique chunk SHA-256 digests referenced by this manifest.
    #[must_use]
    pub fn unique_chunk_keys(&self) -> BTreeMap<String, CasKey> {
        let mut map = BTreeMap::new();
        for c in &self.chunks {
            map.entry(c.key.sha256_hex.clone())
                .or_insert_with(|| c.key.clone());
        }
        map
    }
}

/// Detailed deduplication report returned when storing a file/buffer into CAS via FastCDC.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CdcStoreReport {
    pub manifest: CdcFileManifest,
    pub manifest_key: CasKey,
    pub total_chunks: usize,
    pub unique_chunks: usize,
    pub deduplicated_chunks: usize,
    pub new_chunks: usize,
    pub deduplicated_bytes: u64,
    pub new_bytes: u64,
    pub chunk_reuse_pct: f64,
    pub byte_reuse_pct: f64,
}

/// Block-level delta summary comparing an older `CdcFileManifest` with a newer `CdcFileManifest`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CdcDeltaPlan {
    pub old_total_size: u64,
    pub new_total_size: u64,
    pub old_chunk_count: usize,
    pub new_chunk_count: usize,
    pub reused_chunks: usize,
    pub new_chunks: usize,
    pub reused_bytes: u64,
    pub transfer_bytes: u64,
    pub chunk_reuse_pct: f64,
    pub byte_savings_pct: f64,
    pub reused_chunk_keys: Vec<CasKey>,
    pub new_chunk_keys: Vec<CasKey>,
}

/// Computes a deterministic block-level delta plan between `old_manifest` and `new_manifest`.
#[must_use]
pub fn diff_manifests(
    old_manifest: &CdcFileManifest,
    new_manifest: &CdcFileManifest,
) -> CdcDeltaPlan {
    let old_keys: BTreeSet<(&str, &str)> = old_manifest
        .chunks
        .iter()
        .map(|c| (c.key.sha256_hex.as_str(), c.key.quickxorhash.as_str()))
        .collect();

    let mut reused_chunks = 0usize;
    let mut new_chunks = 0usize;
    let mut reused_bytes = 0u64;
    let mut transfer_bytes = 0u64;
    let mut reused_set: BTreeSet<CasKey> = BTreeSet::new();
    let mut new_set: BTreeSet<CasKey> = BTreeSet::new();

    for c in &new_manifest.chunks {
        if old_keys.contains(&(c.key.sha256_hex.as_str(), c.key.quickxorhash.as_str())) {
            reused_chunks += 1;
            reused_bytes = reused_bytes.saturating_add(c.length);
            reused_set.insert(c.key.clone());
        } else {
            new_chunks += 1;
            transfer_bytes = transfer_bytes.saturating_add(c.length);
            new_set.insert(c.key.clone());
        }
    }

    let chunk_reuse_pct = if new_manifest.chunks.is_empty() {
        100.0
    } else {
        (reused_chunks as f64) * 100.0 / (new_manifest.chunks.len() as f64)
    };
    let byte_savings_pct = if new_manifest.total_size == 0 {
        100.0
    } else {
        (reused_bytes as f64) * 100.0 / (new_manifest.total_size as f64)
    };

    CdcDeltaPlan {
        old_total_size: old_manifest.total_size,
        new_total_size: new_manifest.total_size,
        old_chunk_count: old_manifest.chunks.len(),
        new_chunk_count: new_manifest.chunks.len(),
        reused_chunks,
        new_chunks,
        reused_bytes,
        transfer_bytes,
        chunk_reuse_pct,
        byte_savings_pct,
        reused_chunk_keys: reused_set.into_iter().collect(),
        new_chunk_keys: new_set.into_iter().collect(),
    }
}

fn manifest_ref_path(logical_path: &str) -> String {
    format!("{CDC_MANIFEST_REF_PREFIX}{logical_path}")
}

fn chunk_ref_path(logical_path: &str, sha256_hex: &str) -> String {
    format!("{CDC_CHUNK_REF_PREFIX}{logical_path}:{sha256_hex}")
}

/// Loads the persisted `CdcFileManifest` for `(drive_id, logical_path)` from `cas`, if present.
pub fn load_chunked_manifest(
    cas: &ContentAddressedStore,
    drive_id: &str,
    logical_path: &str,
) -> Result<Option<CdcFileManifest>, CoreError> {
    let mref = manifest_ref_path(logical_path);
    let Some(key) = cas.lookup_ref(drive_id, &mref)? else {
        return Ok(None);
    };
    let raw = cas.get_bytes(&key)?;
    let manifest: CdcFileManifest = serde_json::from_slice(&raw)?;
    Ok(Some(manifest))
}

/// Chunks `bytes` using FastCDC, stores every chunk in `cas`, updates ACID reference counts
/// safely (attaching new chunk refs before detaching obsolete ones), and persists the manifest.
pub fn store_chunked_bytes(
    cas: &ContentAddressedStore,
    drive_id: &str,
    logical_path: &str,
    bytes: &[u8],
    config: &FastCdcConfig,
) -> Result<CdcStoreReport, CoreError> {
    config.validate()?;
    let prev_manifest = load_chunked_manifest(cas, drive_id, logical_path)?;
    let ranges = chunk_boundaries(bytes, config)?;

    let mut qxh = QuickXorHash::new();
    let mut sha = Sha256::new();
    let mut chunks = Vec::with_capacity(ranges.len());
    let mut deduplicated_chunks = 0usize;
    let mut new_chunks = 0usize;
    let mut deduplicated_bytes = 0u64;
    let mut new_bytes = 0u64;
    let mut attached_shas: BTreeSet<String> = BTreeSet::new();

    for r in ranges {
        let start = usize::try_from(r.offset)
            .map_err(|_| CoreError::Cdc("chunk offset exceeded usize".into()))?;
        let end = start.saturating_add(r.length);
        let slice = bytes
            .get(start..end)
            .ok_or_else(|| CoreError::Cdc("chunk slice out of bounds".into()))?;

        qxh.update(slice);
        sha.update(slice);

        let info = cas.put_bytes(slice)?;
        if info.deduplicated {
            deduplicated_chunks += 1;
            deduplicated_bytes = deduplicated_bytes.saturating_add(info.size);
        } else {
            new_chunks += 1;
            new_bytes = new_bytes.saturating_add(info.size);
        }

        if attached_shas.insert(info.key.sha256_hex.clone()) {
            let cref = chunk_ref_path(logical_path, &info.key.sha256_hex);
            cas.attach_ref(drive_id, &cref, &info.key)?;
        }

        chunks.push(CdcManifestChunk {
            offset: r.offset,
            length: info.size,
            key: info.key,
        });
    }

    let manifest = CdcFileManifest {
        format_version: CDC_MANIFEST_VERSION,
        config: *config,
        total_size: bytes.len() as u64,
        file_quickxorhash: qxh.finalize_base64(),
        file_sha256_hex: hex_encode(&sha.finalize()),
        chunks,
    };

    let manifest_bytes = serde_json::to_vec(&manifest)?;
    let mref = manifest_ref_path(logical_path);
    let manifest_info = cas.put_and_attach(drive_id, &mref, &manifest_bytes)?;

    // Detach any obsolete chunks from the previous version of this logical file AFTER new refs
    // and manifest are safely persisted (crash-safe: zero dangling references).
    if let Some(prev) = prev_manifest {
        for old_sha in prev.unique_chunk_keys().keys() {
            if !attached_shas.contains(old_sha) {
                let cref = chunk_ref_path(logical_path, old_sha);
                let _ = cas.detach_ref(drive_id, &cref)?;
            }
        }
    }

    let total_chunks = manifest.chunks.len();
    let chunk_reuse_pct = if total_chunks == 0 {
        100.0
    } else {
        (deduplicated_chunks as f64) * 100.0 / (total_chunks as f64)
    };
    let byte_reuse_pct = if manifest.total_size == 0 {
        100.0
    } else {
        (deduplicated_bytes as f64) * 100.0 / (manifest.total_size as f64)
    };

    Ok(CdcStoreReport {
        manifest,
        manifest_key: manifest_info.key,
        total_chunks,
        unique_chunks: attached_shas.len(),
        deduplicated_chunks,
        new_chunks,
        deduplicated_bytes,
        new_bytes,
        chunk_reuse_pct,
        byte_reuse_pct,
    })
}

/// Streams `src_path` from disk through `FastCdcStream`, deduplicating every chunk into `cas`
/// and persisting the resulting `CdcFileManifest`.
pub fn store_chunked_file(
    cas: &ContentAddressedStore,
    drive_id: &str,
    logical_path: &str,
    src_path: &Path,
    config: &FastCdcConfig,
) -> Result<CdcStoreReport, CoreError> {
    config.validate()?;
    let prev_manifest = load_chunked_manifest(cas, drive_id, logical_path)?;
    let file = File::open(src_path)?;
    let mut stream = FastCdcStream::new(file, *config)?;

    let mut qxh = QuickXorHash::new();
    let mut sha = Sha256::new();
    let mut chunks = Vec::new();
    let mut total_size = 0u64;
    let mut deduplicated_chunks = 0usize;
    let mut new_chunks = 0usize;
    let mut deduplicated_bytes = 0u64;
    let mut new_bytes = 0u64;
    let mut attached_shas: BTreeSet<String> = BTreeSet::new();

    while let Some((offset, chunk_bytes)) = stream.next_chunk()? {
        qxh.update(&chunk_bytes);
        sha.update(&chunk_bytes);
        total_size = total_size.saturating_add(chunk_bytes.len() as u64);

        let info = cas.put_bytes(&chunk_bytes)?;
        if info.deduplicated {
            deduplicated_chunks += 1;
            deduplicated_bytes = deduplicated_bytes.saturating_add(info.size);
        } else {
            new_chunks += 1;
            new_bytes = new_bytes.saturating_add(info.size);
        }

        if attached_shas.insert(info.key.sha256_hex.clone()) {
            let cref = chunk_ref_path(logical_path, &info.key.sha256_hex);
            cas.attach_ref(drive_id, &cref, &info.key)?;
        }

        chunks.push(CdcManifestChunk {
            offset,
            length: info.size,
            key: info.key,
        });
    }

    let manifest = CdcFileManifest {
        format_version: CDC_MANIFEST_VERSION,
        config: *config,
        total_size,
        file_quickxorhash: qxh.finalize_base64(),
        file_sha256_hex: hex_encode(&sha.finalize()),
        chunks,
    };

    let manifest_bytes = serde_json::to_vec(&manifest)?;
    let mref = manifest_ref_path(logical_path);
    let manifest_info = cas.put_and_attach(drive_id, &mref, &manifest_bytes)?;

    if let Some(prev) = prev_manifest {
        for old_sha in prev.unique_chunk_keys().keys() {
            if !attached_shas.contains(old_sha) {
                let cref = chunk_ref_path(logical_path, old_sha);
                let _ = cas.detach_ref(drive_id, &cref)?;
            }
        }
    }

    let total_chunks = manifest.chunks.len();
    let chunk_reuse_pct = if total_chunks == 0 {
        100.0
    } else {
        (deduplicated_chunks as f64) * 100.0 / (total_chunks as f64)
    };
    let byte_reuse_pct = if manifest.total_size == 0 {
        100.0
    } else {
        (deduplicated_bytes as f64) * 100.0 / (manifest.total_size as f64)
    };

    Ok(CdcStoreReport {
        manifest,
        manifest_key: manifest_info.key,
        total_chunks,
        unique_chunks: attached_shas.len(),
        deduplicated_chunks,
        new_chunks,
        deduplicated_bytes,
        new_bytes,
        chunk_reuse_pct,
        byte_reuse_pct,
    })
}

/// Detaches the manifest and every chunk reference owned by `(drive_id, logical_path)`, allowing
/// `cas.gc()` to reclaim chunks no longer shared by any other file or drive.
pub fn detach_chunked_file(
    cas: &ContentAddressedStore,
    drive_id: &str,
    logical_path: &str,
) -> Result<usize, CoreError> {
    let mut detached = 0usize;
    if let Some(manifest) = load_chunked_manifest(cas, drive_id, logical_path)? {
        for sha_hex in manifest.unique_chunk_keys().keys() {
            let cref = chunk_ref_path(logical_path, sha_hex);
            if cas.detach_ref(drive_id, &cref)?.is_some() {
                detached += 1;
            }
        }
    }
    let mref = manifest_ref_path(logical_path);
    let _ = cas.detach_ref(drive_id, &mref)?;
    Ok(detached)
}

/// Losslessly reconstructs the full byte buffer from `manifest` via `cas`, verifying both
/// per-chunk dual hashes `(QuickXorHash, SHA-256)` and full-file `(QuickXorHash, SHA-256)`.
pub fn reconstruct_bytes(
    cas: &ContentAddressedStore,
    manifest: &CdcFileManifest,
) -> Result<Vec<u8>, CoreError> {
    let cap = usize::try_from(manifest.total_size).unwrap_or(0);
    let mut out = Vec::with_capacity(cap);
    let mut qxh = QuickXorHash::new();
    let mut sha = Sha256::new();
    let mut expected_offset = 0u64;

    for chunk in &manifest.chunks {
        if chunk.offset != expected_offset {
            return Err(CoreError::Cdc(format!(
                "non-contiguous manifest chunk offset: expected {expected_offset}, got {}",
                chunk.offset
            )));
        }
        let bytes = cas.get_bytes(&chunk.key)?;
        if bytes.len() as u64 != chunk.length {
            return Err(CoreError::Cdc(format!(
                "chunk length mismatch at offset {}: expected {}, got {}",
                chunk.offset,
                chunk.length,
                bytes.len()
            )));
        }
        qxh.update(&bytes);
        sha.update(&bytes);
        out.extend_from_slice(&bytes);
        expected_offset = expected_offset.saturating_add(chunk.length);
    }

    if out.len() as u64 != manifest.total_size {
        return Err(CoreError::Cdc(format!(
            "reconstructed size mismatch: expected {}, got {}",
            manifest.total_size,
            out.len()
        )));
    }

    let actual_qxh = qxh.finalize_base64();
    let actual_sha = hex_encode(&sha.finalize());
    if actual_qxh != manifest.file_quickxorhash || actual_sha != manifest.file_sha256_hex {
        return Err(CoreError::HashMismatch {
            path: "cdc-reconstruct".into(),
            expected: format!(
                "qxh={},sha256={}",
                manifest.file_quickxorhash, manifest.file_sha256_hex
            ),
            actual: format!("qxh={actual_qxh},sha256={actual_sha}"),
        });
    }

    Ok(out)
}

/// Atomically reconstructs `manifest` from `cas` to `dest_path`, verifying per-chunk and
/// full-file `(QuickXorHash, SHA-256)` integrity before committing the rename.
pub fn reconstruct_to_file(
    cas: &ContentAddressedStore,
    manifest: &CdcFileManifest,
    dest_path: &Path,
) -> Result<u64, CoreError> {
    if let Some(parent) = dest_path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    let file_name = dest_path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "reconstructed".into());
    let tmp_path = dest_path.with_file_name(format!(
        ".onedrive-rs-cdc-rec-{}-{file_name}.tmp",
        std::process::id()
    ));

    let write_res: Result<u64, CoreError> = (|| {
        let mut f = File::create(&tmp_path)?;
        let mut qxh = QuickXorHash::new();
        let mut sha = Sha256::new();
        let mut expected_offset = 0u64;

        for chunk in &manifest.chunks {
            if chunk.offset != expected_offset {
                return Err(CoreError::Cdc(format!(
                    "non-contiguous manifest chunk offset: expected {expected_offset}, got {}",
                    chunk.offset
                )));
            }
            let bytes = cas.get_bytes(&chunk.key)?;
            if bytes.len() as u64 != chunk.length {
                return Err(CoreError::Cdc(format!(
                    "chunk length mismatch at offset {}: expected {}, got {}",
                    chunk.offset,
                    chunk.length,
                    bytes.len()
                )));
            }
            qxh.update(&bytes);
            sha.update(&bytes);
            f.write_all(&bytes)?;
            expected_offset = expected_offset.saturating_add(chunk.length);
        }

        if expected_offset != manifest.total_size {
            return Err(CoreError::Cdc(format!(
                "reconstructed size mismatch: expected {}, got {expected_offset}",
                manifest.total_size
            )));
        }

        let actual_qxh = qxh.finalize_base64();
        let actual_sha = hex_encode(&sha.finalize());
        if actual_qxh != manifest.file_quickxorhash || actual_sha != manifest.file_sha256_hex {
            return Err(CoreError::HashMismatch {
                path: dest_path.display().to_string(),
                expected: format!(
                    "qxh={},sha256={}",
                    manifest.file_quickxorhash, manifest.file_sha256_hex
                ),
                actual: format!("qxh={actual_qxh},sha256={actual_sha}"),
            });
        }

        f.sync_all()?;
        Ok(expected_offset)
    })();

    match write_res {
        Ok(written) => {
            fs::rename(&tmp_path, dest_path)?;
            Ok(written)
        }
        Err(err) => {
            let _ = fs::remove_file(&tmp_path);
            Err(err)
        }
    }
}
