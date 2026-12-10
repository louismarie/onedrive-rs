//! Pure-Rust Unicode UAX #15 Canonical Normalization (NFC & NFD) for cross-platform
//! macOS (NFD) ↔ Windows/Linux/OneDrive (NFC) filename collision defense.
//!
//! Covers:
//! - Zero-allocation ASCII fast path (`Cow::Borrowed`)
//! - Exact UAX #15 algorithmic Hangul syllable decomposition & composition (all 11,172 syllables)
//! - Canonical Combining Class (CCC) stable reordering
//! - Multi-level canonical decomposition & composition across Latin-1 Supplement, Latin Extended-A/B,
//!   Latin Extended Additional (including full Vietnamese), Greek, Cyrillic, Japanese Hiragana/Katakana
//!   dakuten/handakuten (`U+3099` / `U+309A`), and singleton equivalences (e.g. `U+212B` → `U+00C5`).

use std::borrow::Cow;

// UAX #15 Hangul constants
const HANGUL_S_BASE: u32 = 0xAC00;
const HANGUL_L_BASE: u32 = 0x1100;
const HANGUL_V_BASE: u32 = 0x1161;
const HANGUL_T_BASE: u32 = 0x11A7;
const HANGUL_L_COUNT: u32 = 19;
const HANGUL_V_COUNT: u32 = 21;
const HANGUL_T_COUNT: u32 = 28;
const HANGUL_N_COUNT: u32 = HANGUL_V_COUNT * HANGUL_T_COUNT; // 588
const HANGUL_S_COUNT: u32 = HANGUL_L_COUNT * HANGUL_N_COUNT; // 11172

/// Canonical decomposition / composition pairs `(precomposed, base, combining)`.
/// Multi-level characters (e.g., Vietnamese `ệ` = `ê` + `\u{0323}`) decompose recursively.
const CANONICAL_PAIRS: &[(char, char, char)] = &[
    // Latin-1 Supplement
    ('\u{00C0}', 'A', '\u{0300}'),
    ('\u{00C1}', 'A', '\u{0301}'),
    ('\u{00C2}', 'A', '\u{0302}'),
    ('\u{00C3}', 'A', '\u{0303}'),
    ('\u{00C4}', 'A', '\u{0308}'),
    ('\u{00C5}', 'A', '\u{030A}'),
    ('\u{00C7}', 'C', '\u{0327}'),
    ('\u{00C8}', 'E', '\u{0300}'),
    ('\u{00C9}', 'E', '\u{0301}'),
    ('\u{00CA}', 'E', '\u{0302}'),
    ('\u{00CB}', 'E', '\u{0308}'),
    ('\u{00CC}', 'I', '\u{0300}'),
    ('\u{00CD}', 'I', '\u{0301}'),
    ('\u{00CE}', 'I', '\u{0302}'),
    ('\u{00CF}', 'I', '\u{0308}'),
    ('\u{00D1}', 'N', '\u{0303}'),
    ('\u{00D2}', 'O', '\u{0300}'),
    ('\u{00D3}', 'O', '\u{0301}'),
    ('\u{00D4}', 'O', '\u{0302}'),
    ('\u{00D5}', 'O', '\u{0303}'),
    ('\u{00D6}', 'O', '\u{0308}'),
    ('\u{00D9}', 'U', '\u{0300}'),
    ('\u{00DA}', 'U', '\u{0301}'),
    ('\u{00DB}', 'U', '\u{0302}'),
    ('\u{00DC}', 'U', '\u{0308}'),
    ('\u{00DD}', 'Y', '\u{0301}'),
    ('\u{00E0}', 'a', '\u{0300}'),
    ('\u{00E1}', 'a', '\u{0301}'),
    ('\u{00E2}', 'a', '\u{0302}'),
    ('\u{00E3}', 'a', '\u{0303}'),
    ('\u{00E4}', 'a', '\u{0308}'),
    ('\u{00E5}', 'a', '\u{030A}'),
    ('\u{00E7}', 'c', '\u{0327}'),
    ('\u{00E8}', 'e', '\u{0300}'),
    ('\u{00E9}', 'e', '\u{0301}'),
    ('\u{00EA}', 'e', '\u{0302}'),
    ('\u{00EB}', 'e', '\u{0308}'),
    ('\u{00EC}', 'i', '\u{0300}'),
    ('\u{00ED}', 'i', '\u{0301}'),
    ('\u{00EE}', 'i', '\u{0302}'),
    ('\u{00EF}', 'i', '\u{0308}'),
    ('\u{00F1}', 'n', '\u{0303}'),
    ('\u{00F2}', 'o', '\u{0300}'),
    ('\u{00F3}', 'o', '\u{0301}'),
    ('\u{00F4}', 'o', '\u{0302}'),
    ('\u{00F5}', 'o', '\u{0303}'),
    ('\u{00F6}', 'o', '\u{0308}'),
    ('\u{00F9}', 'u', '\u{0300}'),
    ('\u{00FA}', 'u', '\u{0301}'),
    ('\u{00FB}', 'u', '\u{0302}'),
    ('\u{00FC}', 'u', '\u{0308}'),
    ('\u{00FD}', 'y', '\u{0301}'),
    ('\u{00FF}', 'y', '\u{0308}'),
    // Latin Extended-A
    ('\u{0100}', 'A', '\u{0304}'),
    ('\u{0101}', 'a', '\u{0304}'),
    ('\u{0102}', 'A', '\u{0306}'),
    ('\u{0103}', 'a', '\u{0306}'),
    ('\u{0104}', 'A', '\u{0328}'),
    ('\u{0105}', 'a', '\u{0328}'),
    ('\u{0106}', 'C', '\u{0301}'),
    ('\u{0107}', 'c', '\u{0301}'),
    ('\u{0108}', 'C', '\u{0302}'),
    ('\u{0109}', 'c', '\u{0302}'),
    ('\u{010A}', 'C', '\u{0307}'),
    ('\u{010B}', 'c', '\u{0307}'),
    ('\u{010C}', 'C', '\u{030C}'),
    ('\u{010D}', 'c', '\u{030C}'),
    ('\u{010E}', 'D', '\u{030C}'),
    ('\u{010F}', 'd', '\u{030C}'),
    ('\u{0112}', 'E', '\u{0304}'),
    ('\u{0113}', 'e', '\u{0304}'),
    ('\u{0114}', 'E', '\u{0306}'),
    ('\u{0115}', 'e', '\u{0306}'),
    ('\u{0116}', 'E', '\u{0307}'),
    ('\u{0117}', 'e', '\u{0307}'),
    ('\u{0118}', 'E', '\u{0328}'),
    ('\u{0119}', 'e', '\u{0328}'),
    ('\u{011A}', 'E', '\u{030C}'),
    ('\u{011B}', 'e', '\u{030C}'),
    ('\u{011C}', 'G', '\u{0302}'),
    ('\u{011D}', 'g', '\u{0302}'),
    ('\u{011E}', 'G', '\u{0306}'),
    ('\u{011F}', 'g', '\u{0306}'),
    ('\u{0120}', 'G', '\u{0307}'),
    ('\u{0121}', 'g', '\u{0307}'),
    ('\u{0122}', 'G', '\u{0327}'),
    ('\u{0123}', 'g', '\u{0327}'),
    ('\u{0124}', 'H', '\u{0302}'),
    ('\u{0125}', 'h', '\u{0302}'),
    ('\u{0128}', 'I', '\u{0303}'),
    ('\u{0129}', 'i', '\u{0303}'),
    ('\u{012A}', 'I', '\u{0304}'),
    ('\u{012B}', 'i', '\u{0304}'),
    ('\u{012C}', 'I', '\u{0306}'),
    ('\u{012D}', 'i', '\u{0306}'),
    ('\u{012E}', 'I', '\u{0328}'),
    ('\u{012F}', 'i', '\u{0328}'),
    ('\u{0130}', 'I', '\u{0307}'),
    ('\u{0134}', 'J', '\u{0302}'),
    ('\u{0135}', 'j', '\u{0302}'),
    ('\u{0136}', 'K', '\u{0327}'),
    ('\u{0137}', 'k', '\u{0327}'),
    ('\u{0139}', 'L', '\u{0301}'),
    ('\u{013A}', 'l', '\u{0301}'),
    ('\u{013B}', 'L', '\u{0327}'),
    ('\u{013C}', 'l', '\u{0327}'),
    ('\u{013D}', 'L', '\u{030C}'),
    ('\u{013E}', 'l', '\u{030C}'),
    ('\u{0143}', 'N', '\u{0301}'),
    ('\u{0144}', 'n', '\u{0301}'),
    ('\u{0145}', 'N', '\u{0327}'),
    ('\u{0146}', 'n', '\u{0327}'),
    ('\u{0147}', 'N', '\u{030C}'),
    ('\u{0148}', 'n', '\u{030C}'),
    ('\u{014C}', 'O', '\u{0304}'),
    ('\u{014D}', 'o', '\u{0304}'),
    ('\u{014E}', 'O', '\u{0306}'),
    ('\u{014F}', 'o', '\u{0306}'),
    ('\u{0150}', 'O', '\u{030B}'),
    ('\u{0151}', 'o', '\u{030B}'),
    ('\u{0154}', 'R', '\u{0301}'),
    ('\u{0155}', 'r', '\u{0301}'),
    ('\u{0156}', 'R', '\u{0327}'),
    ('\u{0157}', 'r', '\u{0327}'),
    ('\u{0158}', 'R', '\u{030C}'),
    ('\u{0159}', 'r', '\u{030C}'),
    ('\u{015A}', 'S', '\u{0301}'),
    ('\u{015B}', 's', '\u{0301}'),
    ('\u{015C}', 'S', '\u{0302}'),
    ('\u{015D}', 's', '\u{0302}'),
    ('\u{015E}', 'S', '\u{0327}'),
    ('\u{015F}', 's', '\u{0327}'),
    ('\u{0160}', 'S', '\u{030C}'),
    ('\u{0161}', 's', '\u{030C}'),
    ('\u{0162}', 'T', '\u{0327}'),
    ('\u{0163}', 't', '\u{0327}'),
    ('\u{0164}', 'T', '\u{030C}'),
    ('\u{0165}', 't', '\u{030C}'),
    ('\u{0168}', 'U', '\u{0303}'),
    ('\u{0169}', 'u', '\u{0303}'),
    ('\u{016A}', 'U', '\u{0304}'),
    ('\u{016B}', 'u', '\u{0304}'),
    ('\u{016C}', 'U', '\u{0306}'),
    ('\u{016D}', 'u', '\u{0306}'),
    ('\u{016E}', 'U', '\u{030A}'),
    ('\u{016F}', 'u', '\u{030A}'),
    ('\u{0170}', 'U', '\u{030B}'),
    ('\u{0171}', 'u', '\u{030B}'),
    ('\u{0172}', 'U', '\u{0328}'),
    ('\u{0173}', 'u', '\u{0328}'),
    ('\u{0174}', 'W', '\u{0302}'),
    ('\u{0175}', 'w', '\u{0302}'),
    ('\u{0176}', 'Y', '\u{0302}'),
    ('\u{0177}', 'y', '\u{0302}'),
    ('\u{0178}', 'Y', '\u{0308}'),
    ('\u{0179}', 'Z', '\u{0301}'),
    ('\u{017A}', 'z', '\u{0301}'),
    ('\u{017B}', 'Z', '\u{0307}'),
    ('\u{017C}', 'z', '\u{0307}'),
    ('\u{017D}', 'Z', '\u{030C}'),
    ('\u{017E}', 'z', '\u{030C}'),
    // Latin Extended-B (Vietnamese horn, Romanian comma-below, Pinyin, etc.)
    ('\u{01A0}', 'O', '\u{031B}'),
    ('\u{01A1}', 'o', '\u{031B}'),
    ('\u{01AF}', 'U', '\u{031B}'),
    ('\u{01B0}', 'u', '\u{031B}'),
    ('\u{01CD}', 'A', '\u{030C}'),
    ('\u{01CE}', 'a', '\u{030C}'),
    ('\u{01CF}', 'I', '\u{030C}'),
    ('\u{01D0}', 'i', '\u{030C}'),
    ('\u{01D1}', 'O', '\u{030C}'),
    ('\u{01D2}', 'o', '\u{030C}'),
    ('\u{01D3}', 'U', '\u{030C}'),
    ('\u{01D4}', 'u', '\u{030C}'),
    ('\u{01D5}', '\u{00DC}', '\u{0304}'),
    ('\u{01D6}', '\u{00FC}', '\u{0304}'),
    ('\u{01D7}', '\u{00DC}', '\u{0301}'),
    ('\u{01D8}', '\u{00FC}', '\u{0301}'),
    ('\u{01D9}', '\u{00DC}', '\u{030C}'),
    ('\u{01DA}', '\u{00FC}', '\u{030C}'),
    ('\u{01DB}', '\u{00DC}', '\u{0300}'),
    ('\u{01DC}', '\u{00FC}', '\u{0300}'),
    ('\u{01FA}', '\u{00C5}', '\u{0301}'),
    ('\u{01FB}', '\u{00E5}', '\u{0301}'),
    ('\u{0218}', 'S', '\u{0326}'),
    ('\u{0219}', 's', '\u{0326}'),
    ('\u{021A}', 'T', '\u{0326}'),
    ('\u{021B}', 't', '\u{0326}'),
    // Latin Extended Additional (Vietnamese + dotted/accented Latin)
    ('\u{1EA0}', 'A', '\u{0323}'),
    ('\u{1EA1}', 'a', '\u{0323}'),
    ('\u{1EA2}', 'A', '\u{0309}'),
    ('\u{1EA3}', 'a', '\u{0309}'),
    ('\u{1EA4}', '\u{00C2}', '\u{0301}'),
    ('\u{1EA5}', '\u{00E2}', '\u{0301}'),
    ('\u{1EA6}', '\u{00C2}', '\u{0300}'),
    ('\u{1EA7}', '\u{00E2}', '\u{0300}'),
    ('\u{1EA8}', '\u{00C2}', '\u{0309}'),
    ('\u{1EA9}', '\u{00E2}', '\u{0309}'),
    ('\u{1EAA}', '\u{00C2}', '\u{0303}'),
    ('\u{1EAB}', '\u{00E2}', '\u{0303}'),
    ('\u{1EAC}', '\u{1EA0}', '\u{0302}'),
    ('\u{1EAD}', '\u{1EA1}', '\u{0302}'),
    ('\u{1EAE}', '\u{0102}', '\u{0301}'),
    ('\u{1EAF}', '\u{0103}', '\u{0301}'),
    ('\u{1EB0}', '\u{0102}', '\u{0300}'),
    ('\u{1EB1}', '\u{0103}', '\u{0300}'),
    ('\u{1EB2}', '\u{0102}', '\u{0309}'),
    ('\u{1EB3}', '\u{0103}', '\u{0309}'),
    ('\u{1EB4}', '\u{0102}', '\u{0303}'),
    ('\u{1EB5}', '\u{0103}', '\u{0303}'),
    ('\u{1EB6}', '\u{1EA0}', '\u{0306}'),
    ('\u{1EB7}', '\u{1EA1}', '\u{0306}'),
    ('\u{1EB8}', 'E', '\u{0323}'),
    ('\u{1EB9}', 'e', '\u{0323}'),
    ('\u{1EBA}', 'E', '\u{0309}'),
    ('\u{1EBB}', 'e', '\u{0309}'),
    ('\u{1EBC}', 'E', '\u{0303}'),
    ('\u{1EBD}', 'e', '\u{0303}'),
    ('\u{1EBE}', '\u{00CA}', '\u{0301}'),
    ('\u{1EBF}', '\u{00EA}', '\u{0301}'),
    ('\u{1EC0}', '\u{00CA}', '\u{0300}'),
    ('\u{1EC1}', '\u{00EA}', '\u{0300}'),
    ('\u{1EC2}', '\u{00CA}', '\u{0309}'),
    ('\u{1EC3}', '\u{00EA}', '\u{0309}'),
    ('\u{1EC4}', '\u{00CA}', '\u{0303}'),
    ('\u{1EC5}', '\u{00EA}', '\u{0303}'),
    ('\u{1EC6}', '\u{1EB8}', '\u{0302}'),
    ('\u{1EC7}', '\u{1EB9}', '\u{0302}'),
    ('\u{1EC8}', 'I', '\u{0309}'),
    ('\u{1EC9}', 'i', '\u{0309}'),
    ('\u{1ECA}', 'I', '\u{0323}'),
    ('\u{1ECB}', 'i', '\u{0323}'),
    ('\u{1ECC}', 'O', '\u{0323}'),
    ('\u{1ECD}', 'o', '\u{0323}'),
    ('\u{1ECE}', 'O', '\u{0309}'),
    ('\u{1ECF}', 'o', '\u{0309}'),
    ('\u{1ED0}', '\u{00D4}', '\u{0301}'),
    ('\u{1ED1}', '\u{00F4}', '\u{0301}'),
    ('\u{1ED2}', '\u{00D4}', '\u{0300}'),
    ('\u{1ED3}', '\u{00F4}', '\u{0300}'),
    ('\u{1ED4}', '\u{00D4}', '\u{0309}'),
    ('\u{1ED5}', '\u{00F4}', '\u{0309}'),
    ('\u{1ED6}', '\u{00D4}', '\u{0303}'),
    ('\u{1ED7}', '\u{00F4}', '\u{0303}'),
    ('\u{1ED8}', '\u{1ECC}', '\u{0302}'),
    ('\u{1ED9}', '\u{1ECD}', '\u{0302}'),
    ('\u{1EDA}', '\u{01A0}', '\u{0301}'),
    ('\u{1EDB}', '\u{01A1}', '\u{0301}'),
    ('\u{1EDC}', '\u{01A0}', '\u{0300}'),
    ('\u{1EDD}', '\u{01A1}', '\u{0300}'),
    ('\u{1EDE}', '\u{01A0}', '\u{0309}'),
    ('\u{1EDF}', '\u{01A1}', '\u{0309}'),
    ('\u{1EE0}', '\u{01A0}', '\u{0303}'),
    ('\u{1EE1}', '\u{01A1}', '\u{0303}'),
    ('\u{1EE2}', '\u{01A0}', '\u{0323}'),
    ('\u{1EE3}', '\u{01A1}', '\u{0323}'),
    ('\u{1EE4}', 'U', '\u{0323}'),
    ('\u{1EE5}', 'u', '\u{0323}'),
    ('\u{1EE6}', 'U', '\u{0309}'),
    ('\u{1EE7}', 'u', '\u{0309}'),
    ('\u{1EE8}', '\u{01AF}', '\u{0301}'),
    ('\u{1EE9}', '\u{01B0}', '\u{0301}'),
    ('\u{1EEA}', '\u{01AF}', '\u{0300}'),
    ('\u{1EEB}', '\u{01B0}', '\u{0300}'),
    ('\u{1EEC}', '\u{01AF}', '\u{0309}'),
    ('\u{1EED}', '\u{01B0}', '\u{0309}'),
    ('\u{1EEE}', '\u{01AF}', '\u{0303}'),
    ('\u{1EEF}', '\u{01B0}', '\u{0303}'),
    ('\u{1EF0}', '\u{01AF}', '\u{0323}'),
    ('\u{1EF1}', '\u{01B0}', '\u{0323}'),
    ('\u{1EF2}', 'Y', '\u{0300}'),
    ('\u{1EF3}', 'y', '\u{0300}'),
    ('\u{1EF4}', 'Y', '\u{0323}'),
    ('\u{1EF5}', 'y', '\u{0323}'),
    ('\u{1EF6}', 'Y', '\u{0309}'),
    ('\u{1EF7}', 'y', '\u{0309}'),
    ('\u{1EF8}', 'Y', '\u{0303}'),
    ('\u{1EF9}', 'y', '\u{0303}'),
    // Greek & Coptic
    ('\u{0386}', '\u{0391}', '\u{0301}'),
    ('\u{0388}', '\u{0395}', '\u{0301}'),
    ('\u{0389}', '\u{0397}', '\u{0301}'),
    ('\u{038A}', '\u{0399}', '\u{0301}'),
    ('\u{038C}', '\u{039F}', '\u{0301}'),
    ('\u{038E}', '\u{03A5}', '\u{0301}'),
    ('\u{038F}', '\u{03A9}', '\u{0301}'),
    ('\u{03AA}', '\u{0399}', '\u{0308}'),
    ('\u{03AB}', '\u{03A5}', '\u{0308}'),
    ('\u{03AC}', '\u{03B1}', '\u{0301}'),
    ('\u{03AD}', '\u{03B5}', '\u{0301}'),
    ('\u{03AE}', '\u{03B7}', '\u{0301}'),
    ('\u{03AF}', '\u{03B9}', '\u{0301}'),
    ('\u{03CA}', '\u{03B9}', '\u{0308}'),
    ('\u{03CB}', '\u{03C5}', '\u{0308}'),
    ('\u{03CC}', '\u{03BF}', '\u{0301}'),
    ('\u{03CD}', '\u{03C5}', '\u{0301}'),
    ('\u{03CE}', '\u{03C9}', '\u{0301}'),
    ('\u{0390}', '\u{03CA}', '\u{0301}'),
    ('\u{03B0}', '\u{03CB}', '\u{0301}'),
    // Cyrillic
    ('\u{0400}', '\u{0415}', '\u{0300}'),
    ('\u{0401}', '\u{0415}', '\u{0308}'),
    ('\u{0403}', '\u{0413}', '\u{0301}'),
    ('\u{0407}', '\u{0406}', '\u{0308}'),
    ('\u{040C}', '\u{041A}', '\u{0301}'),
    ('\u{040D}', '\u{0418}', '\u{0300}'),
    ('\u{040E}', '\u{0423}', '\u{0306}'),
    ('\u{0419}', '\u{0418}', '\u{0306}'),
    ('\u{0439}', '\u{0438}', '\u{0306}'),
    ('\u{0450}', '\u{0435}', '\u{0300}'),
    ('\u{0451}', '\u{0435}', '\u{0308}'),
    ('\u{0453}', '\u{0433}', '\u{0301}'),
    ('\u{0457}', '\u{0456}', '\u{0308}'),
    ('\u{045C}', '\u{043A}', '\u{0301}'),
    ('\u{045D}', '\u{0438}', '\u{0300}'),
    ('\u{045E}', '\u{0443}', '\u{0306}'),
    // Japanese Hiragana dakuten (U+3099) & handakuten (U+309A)
    ('\u{304C}', '\u{304B}', '\u{3099}'),
    ('\u{304E}', '\u{304D}', '\u{3099}'),
    ('\u{3050}', '\u{304F}', '\u{3099}'),
    ('\u{3052}', '\u{3051}', '\u{3099}'),
    ('\u{3054}', '\u{3053}', '\u{3099}'),
    ('\u{3056}', '\u{3055}', '\u{3099}'),
    ('\u{3058}', '\u{3057}', '\u{3099}'),
    ('\u{305A}', '\u{3059}', '\u{3099}'),
    ('\u{305C}', '\u{305B}', '\u{3099}'),
    ('\u{305E}', '\u{305D}', '\u{3099}'),
    ('\u{3060}', '\u{305F}', '\u{3099}'),
    ('\u{3062}', '\u{3061}', '\u{3099}'),
    ('\u{3065}', '\u{3064}', '\u{3099}'),
    ('\u{3067}', '\u{3066}', '\u{3099}'),
    ('\u{3069}', '\u{3068}', '\u{3099}'),
    ('\u{3070}', '\u{306F}', '\u{3099}'),
    ('\u{3071}', '\u{306F}', '\u{309A}'),
    ('\u{3073}', '\u{3072}', '\u{3099}'),
    ('\u{3074}', '\u{3072}', '\u{309A}'),
    ('\u{3076}', '\u{3075}', '\u{3099}'),
    ('\u{3077}', '\u{3075}', '\u{309A}'),
    ('\u{3079}', '\u{3078}', '\u{3099}'),
    ('\u{307A}', '\u{3078}', '\u{309A}'),
    ('\u{307C}', '\u{307B}', '\u{3099}'),
    ('\u{307D}', '\u{307B}', '\u{309A}'),
    ('\u{3094}', '\u{3046}', '\u{3099}'),
    ('\u{309E}', '\u{309D}', '\u{3099}'),
    // Japanese Katakana dakuten (U+3099) & handakuten (U+309A)
    ('\u{30AC}', '\u{30AB}', '\u{3099}'),
    ('\u{30AE}', '\u{30AD}', '\u{3099}'),
    ('\u{30B0}', '\u{30AF}', '\u{3099}'),
    ('\u{30B2}', '\u{30B1}', '\u{3099}'),
    ('\u{30B4}', '\u{30B3}', '\u{3099}'),
    ('\u{30B6}', '\u{30B5}', '\u{3099}'),
    ('\u{30B8}', '\u{30B7}', '\u{3099}'),
    ('\u{30BA}', '\u{30B9}', '\u{3099}'),
    ('\u{30BC}', '\u{30BB}', '\u{3099}'),
    ('\u{30BE}', '\u{30BD}', '\u{3099}'),
    ('\u{30C0}', '\u{30BF}', '\u{3099}'),
    ('\u{30C2}', '\u{30C1}', '\u{3099}'),
    ('\u{30C5}', '\u{30C4}', '\u{3099}'),
    ('\u{30C7}', '\u{30C6}', '\u{3099}'),
    ('\u{30C9}', '\u{30C8}', '\u{3099}'),
    ('\u{30D0}', '\u{30CF}', '\u{3099}'),
    ('\u{30D1}', '\u{30CF}', '\u{309A}'),
    ('\u{30D3}', '\u{30D2}', '\u{3099}'),
    ('\u{30D4}', '\u{30D2}', '\u{309A}'),
    ('\u{30D6}', '\u{30D5}', '\u{3099}'),
    ('\u{30D7}', '\u{30D5}', '\u{309A}'),
    ('\u{30D9}', '\u{30D8}', '\u{3099}'),
    ('\u{30DA}', '\u{30D8}', '\u{309A}'),
    ('\u{30DC}', '\u{30DB}', '\u{3099}'),
    ('\u{30DD}', '\u{30DB}', '\u{309A}'),
    ('\u{30F4}', '\u{30A6}', '\u{3099}'),
    ('\u{30F7}', '\u{30EF}', '\u{3099}'),
    ('\u{30F8}', '\u{30F0}', '\u{3099}'),
    ('\u{30F9}', '\u{30F1}', '\u{3099}'),
    ('\u{30FA}', '\u{30F2}', '\u{3099}'),
    ('\u{30FE}', '\u{30FD}', '\u{3099}'),
];

/// Returns the Unicode Canonical Combining Class (`ccc`) for `ch` (`0` for starters).
#[must_use]
pub fn canonical_combining_class(ch: char) -> u8 {
    match ch as u32 {
        0x0300..=0x0314 => 230,
        0x0315 => 232,
        0x0316..=0x0319 => 220,
        0x031A => 232,
        0x031B => 216,
        0x031C..=0x0320 => 220,
        0x0321..=0x0322 => 202,
        0x0323..=0x0326 => 220,
        0x0327..=0x0328 => 202,
        0x0329..=0x0333 => 220,
        0x0334..=0x0338 => 1,
        0x0339..=0x033C => 220,
        0x033D..=0x0344 => 230,
        0x0345 => 240,
        0x0346 => 230,
        0x0347..=0x0349 => 220,
        0x034A..=0x034C => 230,
        0x034D..=0x034E => 220,
        0x0350..=0x0352 => 230,
        0x0353..=0x0356 => 220,
        0x0357 => 230,
        0x0358 => 232,
        0x0359..=0x035A => 220,
        0x035B => 230,
        0x035C => 233,
        0x035D..=0x035E => 234,
        0x035F => 233,
        0x0360..=0x0361 => 234,
        0x0362 => 233,
        0x0363..=0x036F => 230,
        0x3099 | 0x309A => 8,
        _ => 0,
    }
}

fn decompose_singleton(ch: char) -> char {
    match ch {
        '\u{212B}' => '\u{00C5}', // ANGSTROM SIGN -> LATIN CAPITAL LETTER A WITH RING ABOVE
        '\u{2126}' => '\u{03A9}', // OHM SIGN -> GREEK CAPITAL LETTER OMEGA
        '\u{212A}' => 'K',        // KELVIN SIGN -> LATIN CAPITAL LETTER K
        other => other,
    }
}

fn decompose_char_recursive(ch: char, out: &mut Vec<char>, depth: u8) {
    if depth >= 8 {
        out.push(ch);
        return;
    }
    let ch = decompose_singleton(ch);
    let cp = ch as u32;

    // Algorithmic Hangul syllable decomposition (UAX #15)
    if (HANGUL_S_BASE..HANGUL_S_BASE + HANGUL_S_COUNT).contains(&cp) {
        let s_index = cp - HANGUL_S_BASE;
        let l = HANGUL_L_BASE + s_index / HANGUL_N_COUNT;
        let v = HANGUL_V_BASE + (s_index % HANGUL_N_COUNT) / HANGUL_T_COUNT;
        let t = HANGUL_T_BASE + s_index % HANGUL_T_COUNT;
        if let Some(lc) = char::from_u32(l) {
            out.push(lc);
        }
        if let Some(vc) = char::from_u32(v) {
            out.push(vc);
        }
        if t != HANGUL_T_BASE {
            if let Some(tc) = char::from_u32(t) {
                out.push(tc);
            }
        }
        return;
    }

    if !ch.is_ascii() {
        for &(precomposed, base, combining) in CANONICAL_PAIRS {
            if precomposed == ch {
                decompose_char_recursive(base, out, depth + 1);
                decompose_char_recursive(combining, out, depth + 1);
                return;
            }
        }
    }

    out.push(ch);
}

fn compose_pair(starter: char, ch: char) -> Option<char> {
    let s_cp = starter as u32;
    let c_cp = ch as u32;

    // 1. Algorithmic Hangul L + V -> LV
    if (HANGUL_L_BASE..HANGUL_L_BASE + HANGUL_L_COUNT).contains(&s_cp)
        && (HANGUL_V_BASE..HANGUL_V_BASE + HANGUL_V_COUNT).contains(&c_cp)
    {
        let l_idx = s_cp - HANGUL_L_BASE;
        let v_idx = c_cp - HANGUL_V_BASE;
        let s = HANGUL_S_BASE + (l_idx * HANGUL_V_COUNT + v_idx) * HANGUL_T_COUNT;
        return char::from_u32(s);
    }

    // 2. Algorithmic Hangul LV + T -> LVT
    if (HANGUL_S_BASE..HANGUL_S_BASE + HANGUL_S_COUNT).contains(&s_cp)
        && (s_cp - HANGUL_S_BASE).is_multiple_of(HANGUL_T_COUNT)
        && (HANGUL_T_BASE + 1..HANGUL_T_BASE + HANGUL_T_COUNT).contains(&c_cp)
    {
        let t_idx = c_cp - HANGUL_T_BASE;
        return char::from_u32(s_cp + t_idx);
    }

    // 3. Table canonical composition
    for &(precomposed, base, combining) in CANONICAL_PAIRS {
        if base == starter && combining == ch {
            return Some(precomposed);
        }
    }
    None
}

/// Applies the UAX #15 Canonical Ordering Algorithm in-place: sorts every contiguous run of
/// non-starter combining marks (`ccc > 0`) stably by ascending `ccc`.
fn canonical_order(chars: &mut [char]) {
    let len = chars.len();
    let mut i = 0usize;
    while i < len {
        let ccc_i = chars.get(i).copied().map_or(0, canonical_combining_class);
        if ccc_i == 0 {
            i += 1;
            continue;
        }
        let run_start = i;
        while i < len && chars.get(i).copied().map_or(0, canonical_combining_class) > 0 {
            i += 1;
        }
        if let Some(run) = chars.get_mut(run_start..i) {
            run.sort_by_key(|&c| canonical_combining_class(c));
        }
    }
}

/// Converts `s` to Unicode Normalization Form D (NFD) with a zero-allocation ASCII fast path.
#[must_use]
pub fn to_nfd_cow(s: &str) -> Cow<'_, str> {
    if s.is_ascii() {
        return Cow::Borrowed(s);
    }
    let mut chars = Vec::with_capacity(s.len());
    for ch in s.chars() {
        decompose_char_recursive(ch, &mut chars, 0);
    }
    canonical_order(&mut chars);
    let out: String = chars.into_iter().collect();
    if out == s {
        Cow::Borrowed(s)
    } else {
        Cow::Owned(out)
    }
}

/// Converts `s` to Unicode Normalization Form D (NFD).
#[must_use]
pub fn to_nfd(s: &str) -> String {
    to_nfd_cow(s).into_owned()
}

/// Converts `s` to Unicode Normalization Form C (NFC) with a zero-allocation ASCII fast path.
#[must_use]
pub fn to_nfc_cow(s: &str) -> Cow<'_, str> {
    if s.is_ascii() {
        return Cow::Borrowed(s);
    }
    let mut chars = Vec::with_capacity(s.len());
    for ch in s.chars() {
        decompose_char_recursive(ch, &mut chars, 0);
    }
    canonical_order(&mut chars);

    // UAX #15 Canonical Composition
    let mut composed: Vec<char> = Vec::with_capacity(chars.len());
    let mut starter_idx: Option<usize> = None;
    let mut last_ccc: u8 = 0;

    for ch in chars {
        let ccc = canonical_combining_class(ch);
        if let Some(s_idx) = starter_idx {
            let not_blocked = last_ccc == 0 || last_ccc < ccc;
            if not_blocked {
                if let Some(starter) = composed.get(s_idx).copied() {
                    if let Some(merged) = compose_pair(starter, ch) {
                        if let Some(slot) = composed.get_mut(s_idx) {
                            *slot = merged;
                        }
                        continue;
                    }
                }
            }
        }
        if ccc == 0 {
            starter_idx = Some(composed.len());
            last_ccc = 0;
        } else {
            last_ccc = ccc;
        }
        composed.push(ch);
    }

    let out: String = composed.into_iter().collect();
    if out == s {
        Cow::Borrowed(s)
    } else {
        Cow::Owned(out)
    }
}

/// Converts `s` to Unicode Normalization Form C (NFC).
#[must_use]
pub fn to_nfc(s: &str) -> String {
    to_nfc_cow(s).into_owned()
}

/// Returns `true` when `s` is already in canonical Unicode NFC form.
#[must_use]
pub fn is_nfc(s: &str) -> bool {
    if s.is_ascii() {
        return true;
    }
    matches!(to_nfc_cow(s), Cow::Borrowed(_))
}

/// Computes the canonical OneDrive namespace key: NFC-normalized and case-folded,
/// borrowing directly with zero heap allocations for already-lowercase ASCII paths.
#[must_use]
pub fn canonical_unicode_key_cow(path: &str) -> Cow<'_, str> {
    if path.is_ascii() {
        if !path.bytes().any(|b| b.is_ascii_uppercase()) {
            return Cow::Borrowed(path);
        }
        return Cow::Owned(path.to_ascii_lowercase());
    }
    Cow::Owned(to_nfc_cow(path).to_lowercase())
}

/// Computes the canonical OneDrive namespace key: NFC-normalized and case-folded.
///
/// Uses a zero-extra-pass fast path for ASCII paths (99.9% of workloads).
#[must_use]
pub fn canonical_unicode_key(path: &str) -> String {
    canonical_unicode_key_cow(path).into_owned()
}

/// Returns `true` iff `a` and `b` are canonically Unicode-equivalent (identical NFC form,
/// preserving case — e.g. macOS NFD `cafe\u{0301}.txt` vs Windows NFC `caf\u{00e9}.txt`).
#[must_use]
pub fn unicode_canonical_eq(a: &str, b: &str) -> bool {
    if a == b {
        return true;
    }
    if a.is_ascii() && b.is_ascii() {
        return false;
    }
    to_nfc_cow(a) == to_nfc_cow(b)
}

/// Returns `true` iff `a` and `b` collide in OneDrive's case-insensitive, NFC-normalized namespace.
#[must_use]
pub fn unicode_case_insensitive_eq(a: &str, b: &str) -> bool {
    if a.is_ascii() && b.is_ascii() {
        return a.eq_ignore_ascii_case(b);
    }
    canonical_unicode_key(a) == canonical_unicode_key(b)
}
