//! Pure-Rust NIST/RFC-tested TLS 1.2 and TLS 1.3 AEAD record decryption (`AES-128-GCM`,
//! `AES-256-GCM`, `ChaCha20-Poly1305`) for verified Go `crypto/tls` memory forensics.
//!
//! Only plaintexts whose 128-bit authentication tag verifies against the extracted symmetric key,
//! nonce/IV, sequence number, and TLS AAD are returned.

use serde::{Deserialize, Serialize};

const MAX_TLS_CIPHERTEXT_RECORD_LEN: usize = 18_432; // Go crypto/tls maxCiphertext = 16384 + 2048
const MAX_STREAM_SCAN_BYTES: usize = 256 * 1024;
const MAX_AEAD_TRIALS_PER_STREAM: usize = 128;
const MAX_ANY_SEQ_TRIALS_PER_STREAM: usize = 2048;

#[rustfmt::skip]
const INV_SBOX: [u8; 256] = [
    0x52, 0x09, 0x6a, 0xd5, 0x30, 0x36, 0xa5, 0x38, 0xbf, 0x40, 0xa3, 0x9e, 0x81, 0xf3, 0xd7, 0xfb,
    0x7c, 0xe3, 0x39, 0x82, 0x9b, 0x2f, 0xff, 0x87, 0x34, 0x8e, 0x43, 0x44, 0xc4, 0xde, 0xe9, 0xcb,
    0x54, 0x7b, 0x94, 0x32, 0xa6, 0xc2, 0x23, 0x3d, 0xee, 0x4c, 0x95, 0x0b, 0x42, 0xfa, 0xc3, 0x4e,
    0x08, 0x2e, 0xa1, 0x66, 0x28, 0xd9, 0x24, 0xb2, 0x76, 0x5b, 0xa2, 0x49, 0x6d, 0x8b, 0xd1, 0x25,
    0x72, 0xf8, 0xf6, 0x64, 0x86, 0x68, 0x98, 0x16, 0xd4, 0xa4, 0x5c, 0xcc, 0x5d, 0x65, 0xb6, 0x92,
    0x6c, 0x70, 0x48, 0x50, 0xfd, 0xed, 0xb9, 0xda, 0x5e, 0x15, 0x46, 0x57, 0xa7, 0x8d, 0x9d, 0x84,
    0x90, 0xd8, 0xab, 0x00, 0x8c, 0xbc, 0xd3, 0x0a, 0xf7, 0xe4, 0x58, 0x05, 0xb8, 0xb3, 0x45, 0x06,
    0xd0, 0x2c, 0x1e, 0x8f, 0xca, 0x3f, 0x0f, 0x02, 0xc1, 0xaf, 0xbd, 0x03, 0x01, 0x13, 0x8a, 0x6b,
    0x3a, 0x91, 0x11, 0x41, 0x4f, 0x67, 0xdc, 0xea, 0x97, 0xf2, 0xcf, 0xce, 0xf0, 0xb4, 0xe6, 0x73,
    0x96, 0xac, 0x74, 0x22, 0xe7, 0xad, 0x35, 0x85, 0xe2, 0xf9, 0x37, 0xe8, 0x1c, 0x75, 0xdf, 0x6e,
    0x47, 0xf1, 0x1a, 0x71, 0x1d, 0x29, 0xc5, 0x89, 0x6f, 0xb7, 0x62, 0x0e, 0xaa, 0x18, 0xbe, 0x1b,
    0xfc, 0x56, 0x3e, 0x4b, 0xc6, 0xd2, 0x79, 0x20, 0x9a, 0xdb, 0xc0, 0xfe, 0x78, 0xcd, 0x5a, 0xf4,
    0x1f, 0xdd, 0xa8, 0x33, 0x88, 0x07, 0xc7, 0x31, 0xb1, 0x12, 0x10, 0x59, 0x27, 0x80, 0xec, 0x5f,
    0x60, 0x51, 0x7f, 0xa9, 0x19, 0xb5, 0x4a, 0x0d, 0x2d, 0xe5, 0x7a, 0x9f, 0x93, 0xc9, 0x9c, 0xef,
    0xa0, 0xe0, 0x3b, 0x4d, 0xae, 0x2a, 0xf5, 0xb0, 0xc8, 0xeb, 0xbb, 0x3c, 0x83, 0x53, 0x99, 0x61,
    0x17, 0x2b, 0x04, 0x7e, 0xba, 0x77, 0xd6, 0x26, 0xe1, 0x69, 0x14, 0x63, 0x55, 0x21, 0x0c, 0x7d,
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TlsAeadMode {
    /// TLS 1.2 AES-GCM (`crypto/tls.prefixNonceAEAD`): 4B implicit prefix + 8B explicit nonce.
    PrefixNonceAesGcm,
    /// TLS 1.3 AES-GCM (`crypto/tls.xorNonceAEAD`): 12B `nonceMask` XOR big-endian `seq`.
    XorNonceAesGcm,
    /// TLS 1.2/1.3 ChaCha20-Poly1305 (`crypto/tls.xorNonceAEAD`): 12B `nonceMask` XOR `seq`.
    XorNonceChaCha20Poly1305,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TlsHalfConnState {
    pub tls_version: u16,
    pub cipher_suite: Option<u16>,
    pub mode: TlsAeadMode,
    /// Ordered candidate raw symmetric keys (e.g. direct `enc` bytes and word-swapped `enc` bytes).
    pub key_candidates: Vec<Vec<u8>>,
    /// 4-byte prefix for `PrefixNonceAesGcm`, or 12-byte mask for `xorNonceAEAD`.
    pub nonce_material: Vec<u8>,
    pub seq: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DecryptedTlsRecord {
    pub record_offset: usize,
    pub record_wire_len: usize,
    pub outer_type: u8,
    pub inner_type: u8,
    pub matched_seq: u64,
    pub key_candidate_index: usize,
    pub tls_version: u16,
    pub aead_algorithm: String,
    pub plaintext: Vec<u8>,
}

pub fn cipher_suite_name(id: u16) -> Option<&'static str> {
    match id {
        0x1301 => Some("TLS_AES_128_GCM_SHA256"),
        0x1302 => Some("TLS_AES_256_GCM_SHA384"),
        0x1303 => Some("TLS_CHACHA20_POLY1305_SHA256"),
        0xc02b => Some("TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256"),
        0xc02c => Some("TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384"),
        0xc02f => Some("TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"),
        0xc030 => Some("TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384"),
        0xcca8 => Some("TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256"),
        0xcca9 => Some("TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256"),
        0x009c => Some("TLS_RSA_WITH_AES_128_GCM_SHA256"),
        0x009d => Some("TLS_RSA_WITH_AES_256_GCM_SHA384"),
        _ => None,
    }
}

pub fn tls_version_label(vers: u16) -> &'static str {
    match vers {
        0x0301 => "TLS 1.0",
        0x0302 => "TLS 1.1",
        0x0303 => "TLS 1.2",
        0x0304 => "TLS 1.3",
        _ => "TLS (unknown version)",
    }
}

pub fn algorithm_name(mode: TlsAeadMode, key_len: usize) -> &'static str {
    match mode {
        TlsAeadMode::PrefixNonceAesGcm | TlsAeadMode::XorNonceAesGcm => match key_len {
            16 => "AES-128-GCM",
            24 => "AES-192-GCM",
            32 => "AES-256-GCM",
            _ => "AES-GCM",
        },
        TlsAeadMode::XorNonceChaCha20Poly1305 => "ChaCha20-Poly1305",
    }
}

fn ct_eq_16(a: &[u8; 16], b: &[u8]) -> bool {
    if b.len() != 16 {
        return false;
    }
    let mut diff = 0u8;
    for i in 0..16 {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

// ---------------------------------------------------------------------------
// FIPS 197 AES Forward Cipher (128 / 192 / 256-bit keys)
// ---------------------------------------------------------------------------

#[rustfmt::skip]
const SBOX: [u8; 256] = [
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

const RCON: [u8; 11] = [
    0x00, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36,
];

#[inline]
fn xtime(x: u8) -> u8 {
    (x << 1) ^ if (x & 0x80) != 0 { 0x1b } else { 0 }
}

struct AesKey {
    nr: usize,
    rk: [u32; 60], // big-endian 32-bit words
}

impl AesKey {
    fn new(key: &[u8]) -> Option<Self> {
        let (nk, nr) = match key.len() {
            16 => (4usize, 10usize),
            24 => (6usize, 12usize),
            32 => (8usize, 14usize),
            _ => return None,
        };
        let mut rk = [0u32; 60];
        for (i, chunk) in key.chunks_exact(4).enumerate() {
            rk[i] = u32::from_be_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
        }
        let sub_word = |w: u32| -> u32 {
            u32::from_be_bytes([
                SBOX[((w >> 24) & 0xff) as usize],
                SBOX[((w >> 16) & 0xff) as usize],
                SBOX[((w >> 8) & 0xff) as usize],
                SBOX[(w & 0xff) as usize],
            ])
        };
        let total_words = 4 * (nr + 1);
        for i in nk..total_words {
            let mut temp = rk[i - 1];
            if i % nk == 0 {
                temp = sub_word(temp.rotate_left(8)) ^ ((RCON[i / nk] as u32) << 24);
            } else if nk > 6 && i % nk == 4 {
                temp = sub_word(temp);
            }
            rk[i] = rk[i - nk] ^ temp;
        }
        Some(Self { nr, rk })
    }

    fn encrypt_block(&self, block: &[u8; 16]) -> [u8; 16] {
        let mut s = *block;
        let add_round_key = |st: &mut [u8; 16], w: &[u32]| {
            for (c, &word) in w.iter().take(4).enumerate() {
                let wb = word.to_be_bytes();
                st[c * 4] ^= wb[0];
                st[c * 4 + 1] ^= wb[1];
                st[c * 4 + 2] ^= wb[2];
                st[c * 4 + 3] ^= wb[3];
            }
        };

        add_round_key(&mut s, &self.rk[0..4]);

        for round in 1..=self.nr {
            for b in &mut s {
                *b = SBOX[*b as usize];
            }
            // ShiftRows on column-major 4x4 state
            let t1 = s[1];
            s[1] = s[5];
            s[5] = s[9];
            s[9] = s[13];
            s[13] = t1;

            s.swap(2, 10);
            s.swap(6, 14);

            let t3 = s[15];
            s[15] = s[11];
            s[11] = s[7];
            s[7] = s[3];
            s[3] = t3;

            if round < self.nr {
                for c in 0..4 {
                    let i = c * 4;
                    let (a0, a1, a2, a3) = (s[i], s[i + 1], s[i + 2], s[i + 3]);
                    let t = a0 ^ a1 ^ a2 ^ a3;
                    s[i] ^= t ^ xtime(a0 ^ a1);
                    s[i + 1] ^= t ^ xtime(a1 ^ a2);
                    s[i + 2] ^= t ^ xtime(a2 ^ a3);
                    s[i + 3] ^= t ^ xtime(a3 ^ a0);
                }
            }
            let base = round * 4;
            add_round_key(&mut s, &self.rk[base..base + 4]);
        }
        s
    }

    pub fn decrypt_block(&self, block: &[u8; 16]) -> [u8; 16] {
        let mut s = *block;
        let add_round_key = |st: &mut [u8; 16], w: &[u32]| {
            for (c, &word) in w.iter().take(4).enumerate() {
                let wb = word.to_be_bytes();
                st[c * 4] ^= wb[0];
                st[c * 4 + 1] ^= wb[1];
                st[c * 4 + 2] ^= wb[2];
                st[c * 4 + 3] ^= wb[3];
            }
        };

        let last = self.nr * 4;
        add_round_key(&mut s, &self.rk[last..last + 4]);

        for round in (1..=self.nr).rev() {
            // InvShiftRows on column-major 4x4 state
            let t1 = s[13];
            s[13] = s[9];
            s[9] = s[5];
            s[5] = s[1];
            s[1] = t1;

            s.swap(2, 10);
            s.swap(6, 14);

            let t3 = s[3];
            s[3] = s[7];
            s[7] = s[11];
            s[11] = s[15];
            s[15] = t3;

            for b in &mut s {
                *b = INV_SBOX[*b as usize];
            }

            let base = (round - 1) * 4;
            add_round_key(&mut s, &self.rk[base..base + 4]);

            if round > 1 {
                for c in 0..4 {
                    let i = c * 4;
                    let (a0, a1, a2, a3) = (s[i], s[i + 1], s[i + 2], s[i + 3]);
                    let x02 = xtime(a0);
                    let x04 = xtime(x02);
                    let x08 = xtime(x04);
                    let x12 = xtime(a1);
                    let x14 = xtime(x12);
                    let x18 = xtime(x14);
                    let x22 = xtime(a2);
                    let x24 = xtime(x22);
                    let x28 = xtime(x24);
                    let x32 = xtime(a3);
                    let x34 = xtime(x32);
                    let x38 = xtime(x34);

                    let m9 = |a: u8, x8: u8| x8 ^ a;
                    let m11 = |a: u8, x2: u8, x8: u8| x8 ^ x2 ^ a;
                    let m13 = |a: u8, x4: u8, x8: u8| x8 ^ x4 ^ a;
                    let m14 = |x2: u8, x4: u8, x8: u8| x8 ^ x4 ^ x2;

                    s[i] = m14(x02, x04, x08) ^ m11(a1, x12, x18) ^ m13(a2, x24, x28) ^ m9(a3, x38);
                    s[i + 1] =
                        m9(a0, x08) ^ m14(x12, x14, x18) ^ m11(a2, x22, x28) ^ m13(a3, x34, x38);
                    s[i + 2] =
                        m13(a0, x04, x08) ^ m9(a1, x18) ^ m14(x22, x24, x28) ^ m11(a3, x32, x38);
                    s[i + 3] =
                        m11(a0, x02, x08) ^ m13(a1, x14, x18) ^ m9(a2, x28) ^ m14(x32, x34, x38);
                }
            }
        }
        s
    }

    pub fn encrypt_zero_block(&self) -> u128 {
        u128::from_be_bytes(self.encrypt_block(&[0u8; 16]))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CarvedAesSchedule {
    pub offset: usize,
    pub key: Vec<u8>,
    pub word_swapped: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CarvedChaChaCandidate {
    pub key: [u8; 32],
    pub nonce_sample: [u8; 12],
    pub basis: String,
}

#[inline]
fn aes_sub_word(w: u32) -> u32 {
    u32::from_be_bytes([
        SBOX[((w >> 24) & 0xff) as usize],
        SBOX[((w >> 16) & 0xff) as usize],
        SBOX[((w >> 8) & 0xff) as usize],
        SBOX[(w & 0xff) as usize],
    ])
}

#[inline]
fn read_u32_be_at(buf: &[u8], off: usize) -> u32 {
    u32::from_be_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]])
}

#[inline]
fn read_u32_le_at(buf: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]])
}

fn verify_aes_schedule_words<F: Fn(usize) -> u32>(nk: usize, nr: usize, word_at: F) -> bool {
    let mut non_zero = 0usize;
    for i in 0..nk {
        if word_at(i) != 0 {
            non_zero += 1;
        }
    }
    if non_zero < 2 {
        return false;
    }
    let total_words = 4 * (nr + 1);
    let mut rk = [0u32; 60];
    for (i, slot) in rk.iter_mut().enumerate().take(nk) {
        *slot = word_at(i);
    }
    for i in nk..total_words {
        let mut temp = rk[i - 1];
        if i % nk == 0 {
            temp = aes_sub_word(temp.rotate_left(8)) ^ ((RCON[i / nk] as u32) << 24);
        } else if nk > 6 && i % nk == 4 {
            temp = aes_sub_word(temp);
        }
        let expected = rk[i - nk] ^ temp;
        let actual = word_at(i);
        if expected != actual {
            return false;
        }
        rk[i] = actual;
    }
    true
}

/// Scans an arbitrary byte slice (4-byte aligned) for valid AES-128 (176 B) and
/// AES-256 (240 B) forward key schedules in both big-endian word order (OpenSSL/AES-NI/rustls)
/// and little-endian host `u32` order (`expandKeyGeneric` / Java `AESCrypt`).
pub fn scan_aes_key_schedules(buf: &[u8]) -> Vec<CarvedAesSchedule> {
    let mut out = Vec::new();
    if buf.len() < 176 {
        return out;
    }

    let mut off = 0usize;
    while off + 176 <= buf.len() {
        if off + 240 <= buf.len() {
            // Standard BE AES-256 prefilter: w9 == w1 ^ w8 && w10 == w2 ^ w9
            let w1 = read_u32_be_at(buf, off + 4);
            let w8 = read_u32_be_at(buf, off + 32);
            let w9 = read_u32_be_at(buf, off + 36);
            if (w1 ^ w8) == w9 && w9 != 0 {
                let w2 = read_u32_be_at(buf, off + 8);
                let w10 = read_u32_be_at(buf, off + 40);
                if (w2 ^ w9) == w10
                    && verify_aes_schedule_words(8, 14, |i| read_u32_be_at(buf, off + i * 4))
                {
                    out.push(CarvedAesSchedule {
                        offset: off,
                        key: buf[off..off + 32].to_vec(),
                        word_swapped: false,
                    });
                }
            }

            // Host-LE word-swapped AES-256 prefilter
            let lw1 = read_u32_le_at(buf, off + 4);
            let lw8 = read_u32_le_at(buf, off + 32);
            let lw9 = read_u32_le_at(buf, off + 36);
            if (lw1 ^ lw8) == lw9 && lw9 != 0 {
                let lw2 = read_u32_le_at(buf, off + 8);
                let lw10 = read_u32_le_at(buf, off + 40);
                if (lw2 ^ lw9) == lw10
                    && verify_aes_schedule_words(8, 14, |i| read_u32_le_at(buf, off + i * 4))
                {
                    let mut k = Vec::with_capacity(32);
                    for i in 0..8 {
                        k.extend_from_slice(&read_u32_le_at(buf, off + i * 4).to_be_bytes());
                    }
                    out.push(CarvedAesSchedule {
                        offset: off,
                        key: k,
                        word_swapped: true,
                    });
                }
            }
        }

        // Standard BE AES-128 prefilter: w5 == w1 ^ w4 && w6 == w2 ^ w5
        let w1 = read_u32_be_at(buf, off + 4);
        let w4 = read_u32_be_at(buf, off + 16);
        let w5 = read_u32_be_at(buf, off + 20);
        if (w1 ^ w4) == w5 && w5 != 0 {
            let w2 = read_u32_be_at(buf, off + 8);
            let w6 = read_u32_be_at(buf, off + 24);
            if (w2 ^ w5) == w6
                && verify_aes_schedule_words(4, 10, |i| read_u32_be_at(buf, off + i * 4))
            {
                out.push(CarvedAesSchedule {
                    offset: off,
                    key: buf[off..off + 16].to_vec(),
                    word_swapped: false,
                });
            }
        }

        // Host-LE word-swapped AES-128 prefilter
        let lw1 = read_u32_le_at(buf, off + 4);
        let lw4 = read_u32_le_at(buf, off + 16);
        let lw5 = read_u32_le_at(buf, off + 20);
        if (lw1 ^ lw4) == lw5 && lw5 != 0 {
            let lw2 = read_u32_le_at(buf, off + 8);
            let lw6 = read_u32_le_at(buf, off + 24);
            if (lw2 ^ lw5) == lw6
                && verify_aes_schedule_words(4, 10, |i| read_u32_le_at(buf, off + i * 4))
            {
                let mut k = Vec::with_capacity(16);
                for i in 0..4 {
                    k.extend_from_slice(&read_u32_le_at(buf, off + i * 4).to_be_bytes());
                }
                out.push(CarvedAesSchedule {
                    offset: off,
                    key: k,
                    word_swapped: true,
                });
            }
        }

        off += 4;
    }

    out
}

// ---------------------------------------------------------------------------
// NIST SP 800-38D AES-GCM Authenticated Decryption
// ---------------------------------------------------------------------------

#[inline]
fn gf128_mul(x: u128, y: u128) -> u128 {
    const R: u128 = 0xe100_0000_0000_0000_0000_0000_0000_0000;
    let mut z = 0u128;
    let mut v = x;
    for i in 0..128 {
        if (y >> (127 - i)) & 1 != 0 {
            z ^= v;
        }
        if (v & 1) == 0 {
            v >>= 1;
        } else {
            v = (v >> 1) ^ R;
        }
    }
    z
}

fn ghash(h: u128, aad: &[u8], ciphertext: &[u8]) -> [u8; 16] {
    let mut y = 0u128;
    for chunk in aad.chunks(16) {
        let mut blk = [0u8; 16];
        blk[..chunk.len()].copy_from_slice(chunk);
        y = gf128_mul(y ^ u128::from_be_bytes(blk), h);
    }
    for chunk in ciphertext.chunks(16) {
        let mut blk = [0u8; 16];
        blk[..chunk.len()].copy_from_slice(chunk);
        y = gf128_mul(y ^ u128::from_be_bytes(blk), h);
    }
    let mut len_blk = [0u8; 16];
    len_blk[0..8].copy_from_slice(&((aad.len() as u64) * 8).to_be_bytes());
    len_blk[8..16].copy_from_slice(&((ciphertext.len() as u64) * 8).to_be_bytes());
    y = gf128_mul(y ^ u128::from_be_bytes(len_blk), h);
    y.to_be_bytes()
}

pub fn aes_gcm_open(
    key: &[u8],
    nonce: &[u8; 12],
    aad: &[u8],
    ciphertext_and_tag: &[u8],
) -> Option<Vec<u8>> {
    if ciphertext_and_tag.len() < 16 {
        return None;
    }
    let aes = AesKey::new(key)?;
    let ct_len = ciphertext_and_tag.len() - 16;
    let ct = &ciphertext_and_tag[..ct_len];
    let tag = &ciphertext_and_tag[ct_len..];

    let h = u128::from_be_bytes(aes.encrypt_block(&[0u8; 16]));
    let mut j0 = [0u8; 16];
    j0[..12].copy_from_slice(nonce);
    j0[15] = 1;

    let tag_mask = aes.encrypt_block(&j0);
    let mut expected_tag = ghash(h, aad, ct);
    for i in 0..16 {
        expected_tag[i] ^= tag_mask[i];
    }
    if !ct_eq_16(&expected_tag, tag) {
        return None;
    }

    let mut out = Vec::with_capacity(ct_len);
    let mut ctr = 2u32;
    for chunk in ct.chunks(16) {
        let mut icb = j0;
        icb[12..16].copy_from_slice(&ctr.to_be_bytes());
        ctr = ctr.wrapping_add(1);
        let ks = aes.encrypt_block(&icb);
        for (i, &b) in chunk.iter().enumerate() {
            out.push(b ^ ks[i]);
        }
    }
    Some(out)
}

// ---------------------------------------------------------------------------
// RFC 8439 ChaCha20-Poly1305 Authenticated Decryption
// ---------------------------------------------------------------------------

#[inline]
fn quarter_round(st: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
    st[a] = st[a].wrapping_add(st[b]);
    st[d] ^= st[a];
    st[d] = st[d].rotate_left(16);

    st[c] = st[c].wrapping_add(st[d]);
    st[b] ^= st[c];
    st[b] = st[b].rotate_left(12);

    st[a] = st[a].wrapping_add(st[b]);
    st[d] ^= st[a];
    st[d] = st[d].rotate_left(8);

    st[c] = st[c].wrapping_add(st[d]);
    st[b] ^= st[c];
    st[b] = st[b].rotate_left(7);
}

fn chacha20_block(key: &[u8; 32], counter: u32, nonce: &[u8; 12]) -> [u8; 64] {
    let mut init = [0u32; 16];
    init[0] = 0x6170_7865;
    init[1] = 0x3320_646e;
    init[2] = 0x7962_2d32;
    init[3] = 0x6b20_6574;
    for i in 0..8 {
        let b = i * 4;
        init[4 + i] = u32::from_le_bytes([key[b], key[b + 1], key[b + 2], key[b + 3]]);
    }
    init[12] = counter;
    for i in 0..3 {
        let b = i * 4;
        init[13 + i] = u32::from_le_bytes([nonce[b], nonce[b + 1], nonce[b + 2], nonce[b + 3]]);
    }

    let mut x = init;
    for _ in 0..10 {
        quarter_round(&mut x, 0, 4, 8, 12);
        quarter_round(&mut x, 1, 5, 9, 13);
        quarter_round(&mut x, 2, 6, 10, 14);
        quarter_round(&mut x, 3, 7, 11, 15);
        quarter_round(&mut x, 0, 5, 10, 15);
        quarter_round(&mut x, 1, 6, 11, 12);
        quarter_round(&mut x, 2, 7, 8, 13);
        quarter_round(&mut x, 3, 4, 9, 14);
    }

    let mut out = [0u8; 64];
    for i in 0..16 {
        let w = x[i].wrapping_add(init[i]).to_le_bytes();
        out[i * 4..i * 4 + 4].copy_from_slice(&w);
    }
    out
}

fn poly1305_mac(otk: &[u8; 32], aad: &[u8], ct: &[u8]) -> [u8; 16] {
    const M44: u128 = (1u128 << 44) - 1;
    const M42: u128 = (1u128 << 42) - 1;

    let mut r_bytes = [0u8; 16];
    r_bytes.copy_from_slice(&otk[0..16]);
    r_bytes[3] &= 15;
    r_bytes[7] &= 15;
    r_bytes[11] &= 15;
    r_bytes[15] &= 15;
    r_bytes[4] &= 252;
    r_bytes[8] &= 252;
    r_bytes[12] &= 252;

    let r_raw = u128::from_le_bytes(r_bytes);
    let r0 = r_raw & M44;
    let r1 = (r_raw >> 44) & M44;
    let r2 = r_raw >> 88;
    let s1 = r1 * 20;
    let s2 = r2 * 20;

    let mut h0 = 0u128;
    let mut h1 = 0u128;
    let mut h2 = 0u128;

    let mut feed_block = |blk: &[u8; 16]| {
        let n_raw = u128::from_le_bytes(*blk);
        let hibit = 1u128 << 40; // bit 128 >> 88

        let t0 = h0 + (n_raw & M44);
        let t1 = h1 + ((n_raw >> 44) & M44);
        let t2 = h2 + (n_raw >> 88) + hibit;

        let d0 = t0 * r0 + t1 * s2 + t2 * s1;
        let mut d1 = t0 * r1 + t1 * r0 + t2 * s2;
        let mut d2 = t0 * r2 + t1 * r1 + t2 * r0;

        let mut c = d0 >> 44;
        h0 = d0 & M44;
        d1 += c;
        c = d1 >> 44;
        h1 = d1 & M44;
        d2 += c;
        c = d2 >> 42;
        h2 = d2 & M42;
        h0 += c * 5;
        c = h0 >> 44;
        h0 &= M44;
        h1 += c;
    };

    let feed_padded = |data: &[u8], cb: &mut dyn FnMut(&[u8; 16])| {
        for chunk in data.chunks(16) {
            let mut padded = [0u8; 16];
            padded[..chunk.len()].copy_from_slice(chunk);
            cb(&padded);
        }
    };

    feed_padded(aad, &mut feed_block);
    feed_padded(ct, &mut feed_block);

    let mut lens = [0u8; 16];
    lens[0..8].copy_from_slice(&(aad.len() as u64).to_le_bytes());
    lens[8..16].copy_from_slice(&(ct.len() as u64).to_le_bytes());
    feed_block(&lens);

    let mut c = h1 >> 44;
    h1 &= M44;
    h2 += c;
    c = h2 >> 42;
    h2 &= M42;
    h0 += c * 5;
    c = h0 >> 44;
    h0 &= M44;
    h1 += c;
    c = h1 >> 44;
    h1 &= M44;
    h2 += c;
    c = h2 >> 42;
    h2 &= M42;
    h0 += c * 5;
    c = h0 >> 44;
    h0 &= M44;
    h1 += c;

    let mut g0 = h0 + 5;
    c = g0 >> 44;
    g0 &= M44;
    let mut g1 = h1 + c;
    c = g1 >> 44;
    g1 &= M44;
    let g2 = h2 + c;
    if (g2 >> 42) != 0 {
        h0 = g0;
        h1 = g1;
        h2 = g2 & M42;
    }

    let h_u128 = h0 | (h1 << 44) | (h2 << 88);
    let s_u128 = u128::from_le_bytes(otk[16..32].try_into().unwrap());
    h_u128.wrapping_add(s_u128).to_le_bytes()
}

pub fn chacha20_poly1305_open(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    ciphertext_and_tag: &[u8],
) -> Option<Vec<u8>> {
    if ciphertext_and_tag.len() < 16 {
        return None;
    }
    let ct_len = ciphertext_and_tag.len() - 16;
    let ct = &ciphertext_and_tag[..ct_len];
    let tag = &ciphertext_and_tag[ct_len..];

    let blk0 = chacha20_block(key, 0, nonce);
    let mut otk = [0u8; 32];
    otk.copy_from_slice(&blk0[..32]);
    let computed = poly1305_mac(&otk, aad, ct);
    if !ct_eq_16(&computed, tag) {
        return None;
    }

    let mut out = Vec::with_capacity(ct_len);
    let mut counter = 1u32;
    for chunk in ct.chunks(64) {
        let ks = chacha20_block(key, counter, nonce);
        counter = counter.wrapping_add(1);
        for (i, &b) in chunk.iter().enumerate() {
            out.push(b ^ ks[i]);
        }
    }
    Some(out)
}

// ---------------------------------------------------------------------------
// TLS 1.2 & TLS 1.3 Record Layer Decryption (Matches Go `halfConn.decrypt`)
// ---------------------------------------------------------------------------

fn valid_tls_record_header(hdr: &[u8]) -> Option<(u8, u16, usize)> {
    if hdr.len() < 5 {
        return None;
    }
    let rtype = hdr[0];
    if !(0x14..=0x17).contains(&rtype) {
        return None;
    }
    let ver = u16::from_be_bytes([hdr[1], hdr[2]]);
    if !matches!(ver, 0x0301..=0x0304) {
        return None;
    }
    let rlen = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
    if rlen == 0 || rlen > MAX_TLS_CIPHERTEXT_RECORD_LEN {
        return None;
    }
    Some((rtype, ver, rlen))
}

fn decrypt_single_record_at_seq(
    state: &TlsHalfConnState,
    record: &[u8],
    offset: usize,
    seq: u64,
) -> Option<DecryptedTlsRecord> {
    let (outer_type, _wire_ver, rec_len) = valid_tls_record_header(record)?;
    let wire_len = 5 + rec_len;
    if record.len() < wire_len || outer_type == 0x14 {
        return None;
    }
    let payload = &record[5..wire_len];
    let is_tls13 = state.tls_version == 0x0304;
    if is_tls13 && outer_type != 0x17 {
        return None;
    }

    let (nonce, ct_and_tag): ([u8; 12], &[u8]) = match state.mode {
        TlsAeadMode::PrefixNonceAesGcm => {
            if state.nonce_material.len() < 4 || payload.len() < 8 + 16 {
                return None;
            }
            let mut n = [0u8; 12];
            n[..4].copy_from_slice(&state.nonce_material[..4]);
            n[4..12].copy_from_slice(&payload[..8]);
            (n, &payload[8..])
        }
        TlsAeadMode::XorNonceAesGcm | TlsAeadMode::XorNonceChaCha20Poly1305 => {
            if state.nonce_material.len() != 12 || payload.len() < 16 {
                return None;
            }
            let mut n = [0u8; 12];
            n.copy_from_slice(&state.nonce_material);
            let sb = seq.to_be_bytes();
            for i in 0..8 {
                n[4 + i] ^= sb[i];
            }
            (n, payload)
        }
    };

    let aad: Vec<u8> = if is_tls13 {
        record[..5].to_vec()
    } else {
        let pt_len = ct_and_tag.len().checked_sub(16)? as u16;
        let mut v = Vec::with_capacity(13);
        v.extend_from_slice(&seq.to_be_bytes());
        v.extend_from_slice(&record[..3]);
        v.extend_from_slice(&pt_len.to_be_bytes());
        v
    };

    for (k_idx, key) in state.key_candidates.iter().enumerate() {
        let opened = match state.mode {
            TlsAeadMode::PrefixNonceAesGcm | TlsAeadMode::XorNonceAesGcm => {
                aes_gcm_open(key, &nonce, &aad, ct_and_tag)
            }
            TlsAeadMode::XorNonceChaCha20Poly1305 => {
                let Ok(k32) = <[u8; 32]>::try_from(key.as_slice()) else {
                    continue;
                };
                chacha20_poly1305_open(&k32, &nonce, &aad, ct_and_tag)
            }
        };
        let Some(mut pt) = opened else {
            continue;
        };

        let inner_type = if is_tls13 {
            let Some(pos) = pt.iter().rposition(|&b| b != 0) else {
                continue;
            };
            let it = pt[pos];
            pt.truncate(pos);
            it
        } else {
            outer_type
        };

        return Some(DecryptedTlsRecord {
            record_offset: offset,
            record_wire_len: wire_len,
            outer_type,
            inner_type,
            matched_seq: seq,
            key_candidate_index: k_idx,
            tls_version: state.tls_version,
            aead_algorithm: algorithm_name(state.mode, key.len()).to_string(),
            plaintext: pt,
        });
    }
    None
}

/// Scans a captured TLS byte stream (e.g., kernel `sk_buff` queue or `tls.Conn.rawInput`),
/// trying `seq` candidates inside `[seq_lo, seq_hi]`. Tracks sequence number advances across
/// consecutive records (including TLS 1.3 post-handshake `NewSessionTicket` inner_type=22).
pub fn decrypt_tls_stream(
    state: &TlsHalfConnState,
    stream: &[u8],
    seq_lo: u64,
    seq_hi: u64,
) -> Vec<DecryptedTlsRecord> {
    if state.key_candidates.is_empty() || stream.len() < 21 || seq_lo > seq_hi {
        return Vec::new();
    }
    let slice = &stream[..stream.len().min(MAX_STREAM_SCAN_BYTES)];
    let mut results = Vec::new();
    let mut trials = 0usize;

    let mut seq_order: Vec<u64> = Vec::with_capacity((seq_hi - seq_lo + 1) as usize);
    if state.seq >= seq_lo && state.seq <= seq_hi {
        seq_order.push(state.seq);
    }
    for s in seq_lo..=seq_hi {
        if s != state.seq {
            seq_order.push(s);
        }
    }

    let mut pos = 0usize;
    let mut next_expected_seq: Option<u64> = None;

    while pos + 5 <= slice.len() && trials < MAX_AEAD_TRIALS_PER_STREAM {
        let Some((rtype, _ver, rlen)) = valid_tls_record_header(&slice[pos..]) else {
            if next_expected_seq.is_some() {
                // Once synchronized, if trailing partial fragment occurs, stop advancing mid-junk unless another header exists.
                next_expected_seq = None;
            }
            pos += 1;
            continue;
        };
        let wire_len = 5 + rlen;
        if pos + wire_len > slice.len() {
            pos += 1;
            continue;
        }
        if state.tls_version == 0x0304 && rtype == 0x14 {
            // RFC 8446 Appendix D.4: ignore unencrypted ChangeCipherSpec in TLS 1.3.
            pos += wire_len;
            continue;
        }
        if state.tls_version == 0x0304 && rtype != 0x17 {
            pos += wire_len;
            continue;
        }

        let record = &slice[pos..pos + wire_len];
        let mut matched: Option<DecryptedTlsRecord> = None;
        if let Some(exp) = next_expected_seq {
            trials += 1;
            matched = decrypt_single_record_at_seq(state, record, pos, exp);
            if matched.is_none() {
                for &s in &seq_order {
                    if s == exp {
                        continue;
                    }
                    if trials >= MAX_AEAD_TRIALS_PER_STREAM {
                        break;
                    }
                    trials += 1;
                    if let Some(dec) = decrypt_single_record_at_seq(state, record, pos, s) {
                        matched = Some(dec);
                        break;
                    }
                }
            }
        } else {
            for &s in &seq_order {
                if trials >= MAX_AEAD_TRIALS_PER_STREAM {
                    break;
                }
                trials += 1;
                if let Some(dec) = decrypt_single_record_at_seq(state, record, pos, s) {
                    matched = Some(dec);
                    break;
                }
            }
        }

        if let Some(dec) = matched {
            next_expected_seq = Some(dec.matched_seq.saturating_add(1));
            pos += dec.record_wire_len;
            results.push(dec);
        } else {
            pos += 1;
        }
    }

    results
}

fn gf128_pow(mut base: u128, mut exp: usize) -> u128 {
    let mut res = 1u128 << 127; // NIST bit-reflected multiplicative identity
    while exp > 0 {
        if exp & 1 != 0 {
            res = gf128_mul(res, base);
        }
        exp >>= 1;
        if exp > 0 {
            base = gf128_mul(base, base);
        }
    }
    res
}

fn aes_gcm_ctr_decrypt(aes: &AesKey, j0: &[u8; 16], ct: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(ct.len());
    let mut ctr = 2u32;
    for chunk in ct.chunks(16) {
        let mut icb = *j0;
        icb[12..16].copy_from_slice(&ctr.to_be_bytes());
        ctr = ctr.wrapping_add(1);
        let ks = aes.encrypt_block(&icb);
        for (i, &b) in chunk.iter().enumerate() {
            out.push(b ^ ks[i]);
        }
    }
    out
}

/// Scans `buf` for framed TLS Application Data records (`0x17 0x03 0x01..0x03`).
pub fn carve_tls_ciphertext_records(buf: &[u8], max_records: usize) -> Vec<(usize, usize)> {
    let mut out = Vec::new();
    if buf.len() < 22 || max_records == 0 {
        return out;
    }
    let mut i = 0usize;
    while i + 22 <= buf.len() {
        if buf[i] == 0x17 && buf[i + 1] == 0x03 && (0x01..=0x03).contains(&buf[i + 2]) {
            let rec_len = u16::from_be_bytes([buf[i + 3], buf[i + 4]]) as usize;
            if (17..=16_640).contains(&rec_len) && i + 5 + rec_len <= buf.len() {
                out.push((i, 5 + rec_len));
                if out.len() >= max_records {
                    break;
                }
            }
        }
        i += 1;
    }
    out
}

/// Tests each framed TLS record in `stream` against every `seq` inside `[seq_lo, seq_hi]`
/// independently, recovering out-of-order or already-consumed historical records.
pub fn decrypt_tls_records_any_seq(
    state: &TlsHalfConnState,
    stream: &[u8],
    seq_lo: u64,
    seq_hi: u64,
) -> Vec<DecryptedTlsRecord> {
    if state.key_candidates.is_empty() || stream.len() < 22 || seq_lo > seq_hi {
        return Vec::new();
    }
    let slice = &stream[..stream.len().min(MAX_STREAM_SCAN_BYTES)];
    let candidates = carve_tls_ciphertext_records(slice, 128);
    let mut results = Vec::new();
    let mut trials = 0usize;
    let mut covered_until = 0usize;
    let mut next_hint: Option<u64> = None;

    for (off, wire_len) in candidates {
        if off < covered_until {
            continue;
        }
        if trials >= MAX_ANY_SEQ_TRIALS_PER_STREAM {
            break;
        }
        let rec = &slice[off..off + wire_len];
        let mut matched = None;
        if let Some(hint) = next_hint {
            if hint >= seq_lo && hint <= seq_hi {
                trials += 1;
                matched = decrypt_single_record_at_seq(state, rec, off, hint);
            }
        }
        if matched.is_none() {
            if state.seq >= seq_lo && state.seq <= seq_hi && next_hint != Some(state.seq) {
                trials += 1;
                matched = decrypt_single_record_at_seq(state, rec, off, state.seq);
            }
            if matched.is_none() {
                for s in seq_lo..=seq_hi {
                    if Some(s) == next_hint || s == state.seq {
                        continue;
                    }
                    if trials >= MAX_ANY_SEQ_TRIALS_PER_STREAM {
                        break;
                    }
                    trials += 1;
                    if let Some(dec) = decrypt_single_record_at_seq(state, rec, off, s) {
                        matched = Some(dec);
                        break;
                    }
                }
            }
        }
        if let Some(dec) = matched {
            covered_until = off + wire_len;
            next_hint = Some(dec.matched_seq.saturating_add(1));
            results.push(dec);
        }
    }
    results
}

/// Algebraically recovers `J_0 = AES_K^{-1}(GHASH(H, AAD, CT) XOR tag)` for an AES-128/256
/// key schedule without knowing exact TLS struct field offsets, requiring all 128 bits of
/// authentication (`[0,0,0,1]` counter suffix + nonce/salt neighborhood confirmation).
pub fn try_decrypt_aes_gcm_with_carved_key(
    key: &[u8],
    neighborhoods: &[Vec<u8>],
    record: &[u8],
    max_seq: u64,
) -> Option<DecryptedTlsRecord> {
    let (outer_type, wire_ver, rec_len) = valid_tls_record_header(record)?;
    if outer_type != 0x17
        || !(0x0301..=0x0303).contains(&wire_ver)
        || !(17..=16_640).contains(&rec_len)
        || record.len() < 5 + rec_len
    {
        return None;
    }
    let rec = &record[..5 + rec_len];
    let aes = AesKey::new(key)?;
    let h = aes.encrypt_zero_block();
    let alg = match key.len() {
        16 => "AES-128-GCM",
        24 => "AES-192-GCM",
        32 => "AES-256-GCM",
        _ => "AES-GCM",
    };

    // 1. Try TLS 1.3 (`XorNonceAesGcm`) via direct algebraic J_0 recovery.
    let ct13 = &rec[5..5 + rec_len - 16];
    let tag13 = &rec[5 + rec_len - 16..5 + rec_len];
    let mut s_blk = ghash(h, &rec[..5], ct13);
    for i in 0..16 {
        s_blk[i] ^= tag13[i];
    }
    let j0_13 = aes.decrypt_block(&s_blk);
    if j0_13[12..16] == [0, 0, 0, 1] {
        let max_delta = max_seq.min(u32::MAX as u64) as u32;
        let mut matched_delta: Option<u32> = None;
        'nb_tls13: for nb in neighborhoods {
            if nb.len() < 12 {
                continue;
            }
            for w in nb.windows(12) {
                if w[0..8] == j0_13[0..8] {
                    let delta = u32::from_be_bytes([
                        w[8] ^ j0_13[8],
                        w[9] ^ j0_13[9],
                        w[10] ^ j0_13[10],
                        w[11] ^ j0_13[11],
                    ]);
                    if delta <= max_delta {
                        matched_delta = Some(delta);
                        break 'nb_tls13;
                    }
                }
            }
        }
        if let Some(delta) = matched_delta {
            let mut pt = aes_gcm_ctr_decrypt(&aes, &j0_13, ct13);
            if let Some(pos) = pt.iter().rposition(|&b| b != 0) {
                let inner_type = pt[pos];
                if matches!(inner_type, 21..=23) {
                    pt.truncate(pos);
                    return Some(DecryptedTlsRecord {
                        record_offset: 0,
                        record_wire_len: 5 + rec_len,
                        outer_type,
                        inner_type,
                        matched_seq: delta as u64,
                        key_candidate_index: 0,
                        tls_version: 0x0304,
                        aead_algorithm: alg.to_string(),
                        plaintext: pt,
                    });
                }
            }
        }
    }

    // 2. Try TLS 1.2 (`PrefixNonceAesGcm`: 8-byte explicit nonce + 16-byte tag) via linear GHASH delta.
    if rec_len >= 24 {
        let explicit_nonce = &rec[5..13];
        let ct12 = &rec[13..5 + rec_len - 16];
        let tag12: [u8; 16] = rec[5 + rec_len - 16..5 + rec_len].try_into().ok()?;
        let pt_len_u16 = ct12.len() as u16;
        let mut aad0 = [0u8; 13];
        aad0[8..11].copy_from_slice(&rec[..3]);
        aad0[11..13].copy_from_slice(&pt_len_u16.to_be_bytes());

        let base_y = u128::from_be_bytes(ghash(h, &aad0, ct12)) ^ u128::from_be_bytes(tag12);
        let h_pow = gf128_pow(h, ct12.len().div_ceil(16) + 2);

        for seq in 0..=max_seq {
            let s_u128 = if seq == 0 {
                base_y
            } else {
                base_y ^ gf128_mul((seq as u128) << 64, h_pow)
            };
            let j0 = aes.decrypt_block(&s_u128.to_be_bytes());
            if j0[12..16] == [0, 0, 0, 1] && &j0[4..12] == explicit_nonce {
                let salt = &j0[..4];
                if neighborhoods
                    .iter()
                    .any(|nb| nb.windows(4).any(|w| w == salt))
                {
                    let pt = aes_gcm_ctr_decrypt(&aes, &j0, ct12);
                    return Some(DecryptedTlsRecord {
                        record_offset: 0,
                        record_wire_len: 5 + rec_len,
                        outer_type,
                        inner_type: outer_type,
                        matched_seq: seq,
                        key_candidate_index: 0,
                        tls_version: 0x0303,
                        aead_algorithm: alg.to_string(),
                        plaintext: pt,
                    });
                }
            }
        }
    }

    None
}

/// Attempts ChaCha20-Poly1305 decryption of a single TLS record using a carved `(key, nonce_sample)`
/// pair (`nonce_sample = base_iv XOR be96(s_mem)`). Verifies the 128-bit Poly1305 tag before
/// decrypting any payload bytes.
pub fn try_decrypt_chacha_with_candidate(
    cand: &CarvedChaChaCandidate,
    record: &[u8],
    max_seq: u64,
) -> Option<DecryptedTlsRecord> {
    let (outer_type, wire_ver, rec_len) = valid_tls_record_header(record)?;
    if outer_type != 0x17
        || !(0x0301..=0x0303).contains(&wire_ver)
        || !(16..=16_640).contains(&rec_len)
        || record.len() < 5 + rec_len
    {
        return None;
    }
    let rec = &record[..5 + rec_len];
    let payload = &rec[5..5 + rec_len];

    // 1. TLS 1.3 (`rec_len >= 17`): AAD is the 5-byte header, nonce = nonce_sample XOR be96(delta).
    if rec_len >= 17 {
        for delta in 0..=max_seq {
            let mut nonce = cand.nonce_sample;
            let db = delta.to_be_bytes();
            for i in 0..8 {
                nonce[4 + i] ^= db[i];
            }
            if let Some(mut pt) = chacha20_poly1305_open(&cand.key, &nonce, &rec[..5], payload) {
                if let Some(pos) = pt.iter().rposition(|&b| b != 0) {
                    let inner_type = pt[pos];
                    if matches!(inner_type, 21..=23) {
                        pt.truncate(pos);
                        return Some(DecryptedTlsRecord {
                            record_offset: 0,
                            record_wire_len: 5 + rec_len,
                            outer_type,
                            inner_type,
                            matched_seq: delta,
                            key_candidate_index: 0,
                            tls_version: 0x0304,
                            aead_algorithm: "ChaCha20-Poly1305".to_string(),
                            plaintext: pt,
                        });
                    }
                }
            }
        }
    }

    // 2. TLS 1.2 RFC 7905 fallback (`rec_len >= 16`, no explicit nonce on wire).
    let pt_len = (rec_len - 16) as u16;
    let s_mem_limit = if cand.basis.contains("fixed_base_iv") {
        0u64
    } else {
        8u64
    };
    let seq_limit = max_seq.min(32);
    for seq in 0..=seq_limit {
        let mut aad = Vec::with_capacity(13);
        aad.extend_from_slice(&seq.to_be_bytes());
        aad.extend_from_slice(&rec[..3]);
        aad.extend_from_slice(&pt_len.to_be_bytes());
        let mut tested_xor = [false; 64];
        for s_mem in 0..=s_mem_limit {
            let eff = s_mem ^ seq;
            if (eff as usize) < tested_xor.len() && tested_xor[eff as usize] {
                continue;
            }
            if (eff as usize) < tested_xor.len() {
                tested_xor[eff as usize] = true;
            }
            let mut nonce = cand.nonce_sample;
            let eb = eff.to_be_bytes();
            for i in 0..8 {
                nonce[4 + i] ^= eb[i];
            }
            if let Some(pt) = chacha20_poly1305_open(&cand.key, &nonce, &aad, payload) {
                return Some(DecryptedTlsRecord {
                    record_offset: 0,
                    record_wire_len: 5 + rec_len,
                    outer_type,
                    inner_type: outer_type,
                    matched_seq: seq,
                    key_candidate_index: 0,
                    tls_version: 0x0303,
                    aead_algorithm: "ChaCha20-Poly1305".to_string(),
                    plaintext: pt,
                });
            }
        }
    }

    None
}

/// Seals a TLS 1.3 AES-GCM application-data record (used by workspace integration tests).
pub fn seal_tls13_aes_gcm_record(
    key: &[u8],
    nonce_mask: &[u8; 12],
    seq: u64,
    plaintext: &[u8],
) -> Option<Vec<u8>> {
    let aes = AesKey::new(key)?;
    let h = aes.encrypt_zero_block();
    let mut inner = Vec::with_capacity(plaintext.len() + 1);
    inner.extend_from_slice(plaintext);
    inner.push(23);
    let wire_len = inner.len() + 16;
    let hdr = [
        0x17u8,
        0x03,
        0x03,
        (wire_len >> 8) as u8,
        (wire_len & 0xff) as u8,
    ];
    let mut j0 = [0u8; 16];
    j0[..12].copy_from_slice(nonce_mask);
    let sb = seq.to_be_bytes();
    for i in 0..8 {
        j0[4 + i] ^= sb[i];
    }
    j0[15] = 1;
    let mut ct = Vec::with_capacity(inner.len() + 16);
    let mut ctr = 2u32;
    for chunk in inner.chunks(16) {
        let mut icb = j0;
        icb[12..16].copy_from_slice(&ctr.to_be_bytes());
        ctr = ctr.wrapping_add(1);
        let ks = aes.encrypt_block(&icb);
        for (i, &b) in chunk.iter().enumerate() {
            ct.push(b ^ ks[i]);
        }
    }
    let tag_mask = aes.encrypt_block(&j0);
    let mut tag = ghash(h, &hdr, &ct);
    for i in 0..16 {
        tag[i] ^= tag_mask[i];
    }
    let mut out = Vec::with_capacity(5 + wire_len);
    out.extend_from_slice(&hdr);
    out.extend_from_slice(&ct);
    out.extend_from_slice(&tag);
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nist_aes_128_gcm_vector_and_tamper_reject() {
        // NIST SP 800-38D Test Case 3 (128-bit key, 96-bit IV, 256-bit PT)
        let key = hex::decode("feffe9928665731c6d6a8f9467308308").unwrap();
        let iv: [u8; 12] = hex::decode("cafebabefacedbaddecaf888")
            .unwrap()
            .try_into()
            .unwrap();
        let pt_expected = hex::decode(
            "d9313225f88406e5a55909c5aff5269a\
             86a7a9531534f7da2e4c303d8a318a72\
             1c3c0c95956809532fcf0e2449a6b525\
             b16aedf5aa0de657ba637b391aafd255",
        )
        .unwrap();
        let mut ct_tag = hex::decode(
            "42831ec2217774244b7221b784d0d49c\
             e3aa212f2c02a4e035c17e2329aca12e\
             21d514b25466931c7d8f6a5aac84aa05\
             1ba30b396a0aac973d58e091473f5985",
        )
        .unwrap();
        let tag = hex::decode("4d5c2af327cd64a62cf35abd2ba6fab4").unwrap();
        ct_tag.extend_from_slice(&tag);

        let pt = aes_gcm_open(&key, &iv, &[], &ct_tag).expect("NIST vector must decrypt");
        assert_eq!(pt, pt_expected);

        let mut tampered = ct_tag.clone();
        tampered[5] ^= 0x01;
        assert!(aes_gcm_open(&key, &iv, &[], &tampered).is_none());
    }

    #[test]
    fn nist_aes_256_gcm_with_aad_vector() {
        // NIST SP 800-38D Test Case 16 (256-bit key, 96-bit IV, 160-bit AAD)
        let key = hex::decode("feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308")
            .unwrap();
        let iv: [u8; 12] = hex::decode("cafebabefacedbaddecaf888")
            .unwrap()
            .try_into()
            .unwrap();
        let aad = hex::decode("feedfacedeadbeeffeedfacedeadbeefabaddad2").unwrap();
        let pt_expected = hex::decode(
            "d9313225f88406e5a55909c5aff5269a\
             86a7a9531534f7da2e4c303d8a318a72\
             1c3c0c95956809532fcf0e2449a6b525\
             b16aedf5aa0de657ba637b39",
        )
        .unwrap();
        let mut ct_tag = hex::decode(
            "522dc1f099567d07f47f37a32a84427d\
             643a8cdcbfe5c0c97598a2bd2555d1aa\
             8cb08e48590dbb3da7b08b1056828838\
             c5f61e6393ba7a0abcc9f662",
        )
        .unwrap();
        let tag = hex::decode("76fc6ece0f4e1768cddf8853bb2d551b").unwrap();
        ct_tag.extend_from_slice(&tag);

        let pt = aes_gcm_open(&key, &iv, &aad, &ct_tag).expect("NIST AES-256 vector must decrypt");
        assert_eq!(pt, pt_expected);
    }

    #[test]
    fn rfc8439_chacha20_poly1305_vector_and_tamper_reject() {
        // RFC 8439 Section 2.8.2 Test Vector
        let key: [u8; 32] =
            hex::decode("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f")
                .unwrap()
                .try_into()
                .unwrap();
        let iv: [u8; 12] = hex::decode("070000004041424344454647")
            .unwrap()
            .try_into()
            .unwrap();
        let aad = hex::decode("50515253c0c1c2c3c4c5c6c7").unwrap();
        let pt_expected =
            b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
        let mut ct_tag = hex::decode(
            "d31a8d34648e60db7b86afbc53ef7ec2\
             a4aded51296e08fea9e2b5a736ee62d6\
             3dbea45e8ca9671282fafb69da92728b\
             1a71de0a9e060b2905d6a5b67ecd3b36\
             92ddbd7f2d778b8c9803aee328091b58\
             fab324e4fad675945585808b4831d7bc\
             3ff4def08e4b7a9de576d26586cec64b\
             6116",
        )
        .unwrap();
        let tag = hex::decode("1ae10b594f09e26a7e902ecbd0600691").unwrap();
        ct_tag.extend_from_slice(&tag);

        let pt =
            chacha20_poly1305_open(&key, &iv, &aad, &ct_tag).expect("RFC 8439 vector must decrypt");
        assert_eq!(pt, pt_expected);

        let mut tampered = ct_tag.clone();
        tampered[ct_tag.len() - 1] ^= 0x80;
        assert!(chacha20_poly1305_open(&key, &iv, &aad, &tampered).is_none());
    }

    fn seal_aes_gcm_for_test(
        key: &[u8],
        nonce: &[u8; 12],
        aad: &[u8],
        plaintext: &[u8],
    ) -> Vec<u8> {
        let aes = AesKey::new(key).unwrap();
        let h = u128::from_be_bytes(aes.encrypt_block(&[0u8; 16]));
        let mut j0 = [0u8; 16];
        j0[..12].copy_from_slice(nonce);
        j0[15] = 1;

        let mut ct = Vec::with_capacity(plaintext.len() + 16);
        let mut ctr = 2u32;
        for chunk in plaintext.chunks(16) {
            let mut icb = j0;
            icb[12..16].copy_from_slice(&ctr.to_be_bytes());
            ctr = ctr.wrapping_add(1);
            let ks = aes.encrypt_block(&icb);
            for (i, &b) in chunk.iter().enumerate() {
                ct.push(b ^ ks[i]);
            }
        }
        let tag_mask = aes.encrypt_block(&j0);
        let mut tag = ghash(h, aad, &ct);
        for i in 0..16 {
            tag[i] ^= tag_mask[i];
        }
        ct.extend_from_slice(&tag);
        ct
    }

    fn seal_tls13_record(
        key: &[u8],
        nonce_mask: &[u8; 12],
        seq: u64,
        inner_type: u8,
        plaintext: &[u8],
        zero_pad: usize,
    ) -> Vec<u8> {
        let mut inner = Vec::with_capacity(plaintext.len() + 1 + zero_pad);
        inner.extend_from_slice(plaintext);
        inner.push(inner_type);
        inner.resize(inner.len() + zero_pad, 0);

        let wire_len = inner.len() + 16;
        let hdr = [
            0x17u8,
            0x03,
            0x03,
            (wire_len >> 8) as u8,
            (wire_len & 0xff) as u8,
        ];
        let mut nonce = *nonce_mask;
        let sb = seq.to_be_bytes();
        for i in 0..8 {
            nonce[4 + i] ^= sb[i];
        }
        let ct_tag = seal_aes_gcm_for_test(key, &nonce, &hdr, &inner);
        let mut rec = Vec::with_capacity(5 + wire_len);
        rec.extend_from_slice(&hdr);
        rec.extend_from_slice(&ct_tag);
        rec
    }

    #[test]
    fn tls13_stream_handles_ticket_ccs_prefix_and_app_data() {
        let key = hex::decode("00112233445566778899aabbccddeeff").unwrap();
        let nonce_mask: [u8; 12] = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12];
        // Simulate word-swapped candidate first and real key second
        let mut swapped = Vec::with_capacity(16);
        for c in key.chunks_exact(4) {
            swapped.extend_from_slice(&[c[3], c[2], c[1], c[0]]);
        }

        let state = TlsHalfConnState {
            tls_version: 0x0304,
            cipher_suite: Some(0x1301),
            mode: TlsAeadMode::XorNonceAesGcm,
            key_candidates: vec![swapped, key.clone()],
            nonce_material: nonce_mask.to_vec(),
            seq: 0,
        };

        let mut stream = vec![0xaa, 0xbb, 0xcc]; // leftover prior fragment bytes
        stream.extend_from_slice(&[0x14, 0x03, 0x03, 0x00, 0x01, 0x01]); // TLS 1.3 ChangeCipherSpec
        stream.extend_from_slice(&seal_tls13_record(
            &key,
            &nonce_mask,
            0,
            22,
            b"SESSION_TICKET_BLOB",
            3,
        ));
        stream.extend_from_slice(&seal_tls13_record(
            &key,
            &nonce_mask,
            1,
            23,
            b"GET /secret HTTP/1.1\r\nHost: internal\r\n\r\n",
            0,
        ));

        let recs = decrypt_tls_stream(&state, &stream, 0, 8);
        assert_eq!(recs.len(), 2);
        assert_eq!(recs[0].inner_type, 22);
        assert_eq!(recs[0].matched_seq, 0);
        assert_eq!(recs[1].inner_type, 23);
        assert_eq!(recs[1].matched_seq, 1);
        assert_eq!(recs[1].key_candidate_index, 1);
        assert_eq!(recs[1].aead_algorithm, "AES-128-GCM");
        assert_eq!(
            recs[1].plaintext,
            b"GET /secret HTTP/1.1\r\nHost: internal\r\n\r\n"
        );
    }

    #[test]
    fn tls12_prefix_nonce_aes_gcm_record() {
        let key = hex::decode("0f1e2d3c4b5a69788796a5b4c3d2e1f0").unwrap();
        let prefix = [0x11u8, 0x22, 0x33, 0x44];
        let explicit = [0x01u8, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08];
        let mut full_nonce = [0u8; 12];
        full_nonce[..4].copy_from_slice(&prefix);
        full_nonce[4..12].copy_from_slice(&explicit);
        let seq = 3u64;
        let plaintext = b"{\"cmd\":\"ping\"}";
        let mut aad = Vec::with_capacity(13);
        aad.extend_from_slice(&seq.to_be_bytes());
        aad.extend_from_slice(&[0x17, 0x03, 0x03]);
        aad.extend_from_slice(&(plaintext.len() as u16).to_be_bytes());

        let ct_tag = seal_aes_gcm_for_test(&key, &full_nonce, &aad, plaintext);
        let wire_len = 8 + ct_tag.len();
        let mut rec = Vec::with_capacity(5 + wire_len);
        rec.extend_from_slice(&[
            0x17,
            0x03,
            0x03,
            (wire_len >> 8) as u8,
            (wire_len & 0xff) as u8,
        ]);
        rec.extend_from_slice(&explicit);
        rec.extend_from_slice(&ct_tag);

        let state = TlsHalfConnState {
            tls_version: 0x0303,
            cipher_suite: Some(0xc02f),
            mode: TlsAeadMode::PrefixNonceAesGcm,
            key_candidates: vec![key],
            nonce_material: prefix.to_vec(),
            seq: 2,
        };
        let recs = decrypt_tls_stream(&state, &rec, 0, 5);
        assert_eq!(recs.len(), 1);
        assert_eq!(recs[0].matched_seq, 3);
        assert_eq!(recs[0].inner_type, 23);
        assert_eq!(recs[0].plaintext, plaintext);
    }

    fn seal_chacha_poly1305_for_test(
        key: &[u8; 32],
        nonce: &[u8; 12],
        aad: &[u8],
        plaintext: &[u8],
    ) -> Vec<u8> {
        let blk0 = chacha20_block(key, 0, nonce);
        let mut otk = [0u8; 32];
        otk.copy_from_slice(&blk0[..32]);
        let mut ct = Vec::with_capacity(plaintext.len() + 16);
        let mut counter = 1u32;
        for chunk in plaintext.chunks(64) {
            let ks = chacha20_block(key, counter, nonce);
            counter = counter.wrapping_add(1);
            for (i, &b) in chunk.iter().enumerate() {
                ct.push(b ^ ks[i]);
            }
        }
        let tag = poly1305_mac(&otk, aad, &ct);
        ct.extend_from_slice(&tag);
        ct
    }

    #[test]
    fn aes_decrypt_block_and_schedule_scanner_be_and_le_roundtrip() {
        let k128 = hex::decode("00112233445566778899aabbccddeeff").unwrap();
        let k256 = hex::decode("feffe9928665731c6d6a8f946730830811223344556677889900aabbccddeeff")
            .unwrap();
        let blk = *b"0123456789abcdef";

        let a128 = AesKey::new(&k128).unwrap();
        assert_eq!(a128.decrypt_block(&a128.encrypt_block(&blk)), blk);
        let a256 = AesKey::new(&k256).unwrap();
        assert_eq!(a256.decrypt_block(&a256.encrypt_block(&blk)), blk);

        // Serialize AES-128 BE, AES-256 BE, and AES-256 LE word-swapped into a noisy buffer.
        let mut buf = vec![0x5au8; 512];
        for (i, &w) in a128.rk[..44].iter().enumerate() {
            let off = 20 + i * 4;
            buf[off..off + 4].copy_from_slice(&w.to_be_bytes());
        }
        for (i, &w) in a256.rk[..60].iter().enumerate() {
            let off = 240 + i * 4;
            buf[off..off + 4].copy_from_slice(&w.to_le_bytes());
        }

        let hits = scan_aes_key_schedules(&buf);
        assert!(hits
            .iter()
            .any(|h| h.offset == 20 && h.key == k128 && !h.word_swapped));
        assert!(hits
            .iter()
            .any(|h| h.offset == 240 && h.key == k256 && h.word_swapped));
    }

    #[test]
    fn carved_j0_aes_gcm_decrypts_tls13_and_tls12_with_tamper_reject() {
        let key = hex::decode("102030405060708090a0b0c0d0e0f000112233445566778899aabbccddeeff00")
            .unwrap();
        let base_iv = [0xa1u8, 0xb2, 0xc3, 0xd4, 0x05, 0x06, 0x07, 0x08, 0, 0, 0, 9];
        // Simulate OpenSSL 3 storing `last_nonce = base_iv XOR 5` in PROV_GCM_CTX
        let mut stored_iv = base_iv;
        stored_iv[11] ^= 5;
        let mut nb = vec![0x77u8; 128];
        nb[40..52].copy_from_slice(&stored_iv);
        let neighborhoods = vec![nb];

        // TLS 1.3 historical record at seq=1 while in-memory nonce reflects seq=5
        let rec13 = seal_tls13_record(&key, &base_iv, 1, 23, b"py-openssl-aes256-secret-1101", 2);
        let dec13 = try_decrypt_aes_gcm_with_carved_key(&key, &neighborhoods, &rec13, 64)
            .expect("TLS 1.3 J0 recovery must decrypt");
        assert_eq!(dec13.tls_version, 0x0304);
        assert_eq!(dec13.aead_algorithm, "AES-256-GCM");
        assert_eq!(dec13.plaintext, b"py-openssl-aes256-secret-1101");

        let mut bad13 = rec13.clone();
        bad13[12] ^= 1;
        assert!(try_decrypt_aes_gcm_with_carved_key(&key, &neighborhoods, &bad13, 64).is_none());

        // TLS 1.2 record at seq=7 with 4-byte salt inside neighborhood
        let explicit = [0x11u8, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];
        let mut full_nonce = [0u8; 12];
        full_nonce[..4].copy_from_slice(&base_iv[..4]);
        full_nonce[4..12].copy_from_slice(&explicit);
        let pt12 = b"GET /tls12-carved HTTP/1.1\r\n\r\n";
        let mut aad12 = Vec::with_capacity(13);
        aad12.extend_from_slice(&7u64.to_be_bytes());
        aad12.extend_from_slice(&[0x17, 0x03, 0x03]);
        aad12.extend_from_slice(&(pt12.len() as u16).to_be_bytes());
        let ct12 = seal_aes_gcm_for_test(&key, &full_nonce, &aad12, pt12);
        let wire_len12 = 8 + ct12.len();
        let mut rec12 = vec![
            0x17,
            0x03,
            0x03,
            (wire_len12 >> 8) as u8,
            (wire_len12 & 0xff) as u8,
        ];
        rec12.extend_from_slice(&explicit);
        rec12.extend_from_slice(&ct12);

        let dec12 = try_decrypt_aes_gcm_with_carved_key(&key, &neighborhoods, &rec12, 32)
            .expect("TLS 1.2 linear GHASH J0 recovery must decrypt");
        assert_eq!(dec12.tls_version, 0x0303);
        assert_eq!(dec12.matched_seq, 7);
        assert_eq!(dec12.plaintext, pt12);
    }

    #[test]
    fn carved_chacha_and_any_seq_handle_out_of_order_records() {
        let key: [u8; 32] =
            hex::decode("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
                .unwrap()
                .try_into()
                .unwrap();
        let base_iv = [0x10u8, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80, 0, 0, 0, 0];
        let mut sample = base_iv;
        sample[11] ^= 4; // OpenSSL XORed last seq = 4

        let inner = b"py-openssl-chacha-secret-1102\x17";
        let mut nonce2 = base_iv;
        nonce2[11] ^= 2;
        let wire_len = inner.len() + 16;
        let hdr = [
            0x17u8,
            0x03,
            0x03,
            (wire_len >> 8) as u8,
            (wire_len & 0xff) as u8,
        ];
        let ct = seal_chacha_poly1305_for_test(&key, &nonce2, &hdr, inner);
        let mut rec = hdr.to_vec();
        rec.extend_from_slice(&ct);

        let cand = CarvedChaChaCandidate {
            key,
            nonce_sample: sample,
            basis: "openssl_chacha_candidate".to_string(),
        };
        let dec = try_decrypt_chacha_with_candidate(&cand, &rec, 16)
            .expect("Carved ChaCha candidate must decrypt TLS 1.3 record");
        assert_eq!(dec.plaintext, b"py-openssl-chacha-secret-1102");

        // Also test decrypt_tls_records_any_seq on non-monotonic historical records (seq 5 followed by seq 1)
        let mut aes_stream = seal_tls13_record(&key, &base_iv, 5, 23, b"rec-five", 0);
        aes_stream.extend_from_slice(&seal_tls13_record(&key, &base_iv, 1, 23, b"rec-one", 0));
        let st = TlsHalfConnState {
            tls_version: 0x0304,
            cipher_suite: Some(0x1302),
            mode: TlsAeadMode::XorNonceAesGcm,
            key_candidates: vec![key.to_vec()],
            nonce_material: base_iv.to_vec(),
            seq: 6,
        };
        let any_recs = decrypt_tls_records_any_seq(&st, &aes_stream, 0, 10);
        assert_eq!(any_recs.len(), 2);
        assert_eq!(any_recs[0].matched_seq, 5);
        assert_eq!(any_recs[1].matched_seq, 1);
    }
}
