// Auto-update (agent side): check GitHub releases, download the zip +
// SHA256SUMS.txt, verify the hash, stage under <data>/updates/<version>
// and hand off to an update.cmd helper that waits for this process to
// exit, extracts, runs the packaged install.ps1 and restarts the agent.
//
// Safety rules:
// - Only https://github.com/Nima389/muse-desk release assets, redirects
//   only to GitHub's asset hosts (net::http_get_bytes allowlist).
// - The zip is never executed unless its SHA-256 matches SHA256SUMS.txt
//   from the same release AND the user confirmed update.apply in the
//   panel (Confirm class, high risk).
// - If a detached signature asset exists (SHA256SUMS.txt.sig and/or
//   <zip>.sig, minisign/signify format), it is verified with Ed25519
//   against the maintainer public key pinned below
//   (PINNED_MINISIGN_PUBKEY_B64) and apply REFUSES on any failure.
//   If no signature asset exists, the SHA-256-only flow runs and the
//   result carries an explicit signature_warning.
// - The release tag/version must match a strict whitelist
//   (validate_release_tag) before it is used in a staging path or in
//   the generated update.cmd script; anything else is refused.
// - On Linux (no WinHTTP) check/apply return a graceful error.
//
// The Ed25519/SHA-512/BLAKE2b-512 code below is std-only, implemented
// from RFC 8032 / FIPS 180-4 / RFC 7693 (crypto.rs has SHA-256, X25519
// and ChaCha20-Poly1305, but no SHA-512 or Edwards-curve arithmetic to
// reuse, and its field helpers are private). It is verify-only: no
// signing key material exists in production code. Correctness is
// pinned by RFC 8032 test vectors in the tests at the bottom.
use crate::crypto::*;
use crate::json::{self, Value};
use crate::net;
use crate::state::Shared;
use std::io::Write;
use std::path::PathBuf;
use std::sync::Arc;

pub type CmdResult = Result<Value, (String, String)>;

fn err(code: &str, msg: impl Into<String>) -> (String, String) {
    (code.to_string(), msg.into())
}

const RELEASES_API: &str = "https://api.github.com/repos/Nima389/muse-desk/releases/latest";
const DOWNLOAD_HOSTS: &[&str] = &[
    "github.com",
    "objects.githubusercontent.com",
    "release-assets.githubusercontent.com",
];
const MAX_ZIP_BYTES: usize = 256 * 1024 * 1024;
const MAX_SUMS_BYTES: usize = 1024 * 1024;
const MAX_SIG_BYTES: usize = 64 * 1024;

/// Maintainer release-signing public key, pinned in the binary.
///
/// This is the second line of the minisign public key file:
/// base64("Ed" || key_id[8] || ed25519_public_key[32]).
///
/// PLACEHOLDER: the value below decodes to key_id 0 and an all-zero
/// public key, so no real signature can ever verify against it; a
/// signed release will be REFUSED (fail closed) until the maintainer
/// pins the real key. To pin it:
///
///   1. Generate a keypair ONCE, offline, and keep the secret key out
///      of the repo / release assets forever:
///          minisign -G -p musedesk.pub -s musedesk.key
///      (or: signify -G -p musedesk.pub -s musedesk.sec — same
///      "Ed" || key_id || public_key base64 line in musedesk.pub)
///   2. Replace the string below with line 2 of musedesk.pub.
///   3. Sign releases with scripts/sign-release.sh (MINISIGN_KEY /
///      SIGNIFY_KEY pointing at the secret key) and publish
///      SHA256SUMS.txt.sig (and optionally <zip>.sig) as release
///      assets next to SHA256SUMS.txt and the zip.
///   4. Ship one release built with the pinned key BEFORE relying on
///      signed auto-updates: older builds cannot verify signatures,
///      and a build whose pinned key does not match the signing key
///      refuses signed updates instead of installing them.
///
/// Never commit or upload the secret key; only this public line and
/// the .sig files are public.
pub const PINNED_MINISIGN_PUBKEY_B64: &str =
    "RWQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

/// A parsed pinned public key (minisign/signify public key payload).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PinnedKey {
    pub key_id: [u8; 8],
    pub public_key: [u8; 32],
}

impl PinnedKey {
    /// True while PINNED_MINISIGN_PUBKEY_B64 is still the all-zero
    /// placeholder, i.e. no maintainer key has been pinned yet.
    pub fn is_placeholder(&self) -> bool {
        self.public_key == [0u8; 32]
    }
}

/// Parse base64("Ed" || key_id[8] || public_key[32]) — line 2 of a
/// minisign/signify .pub file.
pub fn parse_pinned_public_key(b64: &str) -> Result<PinnedKey, String> {
    let raw = b64_decode(b64.trim())
        .ok_or_else(|| "کلید عمومی پین‌شده base64 معتبر نیست".to_string())?;
    if raw.len() != 42 || &raw[0..2] != b"Ed" {
        return Err(
            "کلید عمومی پین‌شده باید base64(\"Ed\" || key_id || public_key) باشد".to_string(),
        );
    }
    let mut key_id = [0u8; 8];
    key_id.copy_from_slice(&raw[2..10]);
    let mut public_key = [0u8; 32];
    public_key.copy_from_slice(&raw[10..42]);
    Ok(PinnedKey { key_id, public_key })
}

fn pinned_key() -> Result<PinnedKey, String> {
    parse_pinned_public_key(PINNED_MINISIGN_PUBKEY_B64)
}

// ---------- SHA-512 (FIPS 180-4), needed by Ed25519 ----------
const SHA512_K: [u64; 80] = [
    0x428a2f98d728ae22, 0x7137449123ef65cd, 0xb5c0fbcfec4d3b2f, 0xe9b5dba58189dbbc,
    0x3956c25bf348b538, 0x59f111f1b605d019, 0x923f82a4af194f9b, 0xab1c5ed5da6d8118,
    0xd807aa98a3030242, 0x12835b0145706fbe, 0x243185be4ee4b28c, 0x550c7dc3d5ffb4e2,
    0x72be5d74f27b896f, 0x80deb1fe3b1696b1, 0x9bdc06a725c71235, 0xc19bf174cf692694,
    0xe49b69c19ef14ad2, 0xefbe4786384f25e3, 0x0fc19dc68b8cd5b5, 0x240ca1cc77ac9c65,
    0x2de92c6f592b0275, 0x4a7484aa6ea6e483, 0x5cb0a9dcbd41fbd4, 0x76f988da831153b5,
    0x983e5152ee66dfab, 0xa831c66d2db43210, 0xb00327c898fb213f, 0xbf597fc7beef0ee4,
    0xc6e00bf33da88fc2, 0xd5a79147930aa725, 0x06ca6351e003826f, 0x142929670a0e6e70,
    0x27b70a8546d22ffc, 0x2e1b21385c26c926, 0x4d2c6dfc5ac42aed, 0x53380d139d95b3df,
    0x650a73548baf63de, 0x766a0abb3c77b2a8, 0x81c2c92e47edaee6, 0x92722c851482353b,
    0xa2bfe8a14cf10364, 0xa81a664bbc423001, 0xc24b8b70d0f89791, 0xc76c51a30654be30,
    0xd192e819d6ef5218, 0xd69906245565a910, 0xf40e35855771202a, 0x106aa07032bbd1b8,
    0x19a4c116b8d2d0c8, 0x1e376c085141ab53, 0x2748774cdf8eeb99, 0x34b0bcb5e19b48a8,
    0x391c0cb3c5c95a63, 0x4ed8aa4ae3418acb, 0x5b9cca4f7763e373, 0x682e6ff3d6b2b8a3,
    0x748f82ee5defb2fc, 0x78a5636f43172f60, 0x84c87814a1f0ab72, 0x8cc702081a6439ec,
    0x90befffa23631e28, 0xa4506cebde82bde9, 0xbef9a3f7b2c67915, 0xc67178f2e372532b,
    0xca273eceea26619c, 0xd186b8c721c0c207, 0xeada7dd6cde0eb1e, 0xf57d4f7fee6ed178,
    0x06f067aa72176fba, 0x0a637dc5a2c898a6, 0x113f9804bef90dae, 0x1b710b35131c471b,
    0x28db77f523047d84, 0x32caab7b40c72493, 0x3c9ebe0a15c9bebc, 0x431d67c49c100d4c,
    0x4cc5d4becb3e42b6, 0x597f299cfc657e2a, 0x5fcb6fab3ad6faec, 0x6c44198c4a475817,
];

fn sha512_compress(state: &mut [u64; 8], block: &[u8]) {
    debug_assert_eq!(block.len(), 128);
    let mut w = [0u64; 80];
    for i in 0..16 {
        w[i] = u64::from_be_bytes(block[i * 8..i * 8 + 8].try_into().unwrap());
    }
    for i in 16..80 {
        let s0 = w[i - 15].rotate_right(1) ^ w[i - 15].rotate_right(8) ^ (w[i - 15] >> 7);
        let s1 = w[i - 2].rotate_right(19) ^ w[i - 2].rotate_right(61) ^ (w[i - 2] >> 6);
        w[i] = w[i - 16]
            .wrapping_add(s0)
            .wrapping_add(w[i - 7])
            .wrapping_add(s1);
    }
    let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;
    for i in 0..80 {
        let s1 = e.rotate_right(14) ^ e.rotate_right(18) ^ e.rotate_right(41);
        let ch = (e & f) ^ ((!e) & g);
        let t1 = h
            .wrapping_add(s1)
            .wrapping_add(ch)
            .wrapping_add(SHA512_K[i])
            .wrapping_add(w[i]);
        let s0 = a.rotate_right(28) ^ a.rotate_right(34) ^ a.rotate_right(39);
        let maj = (a & b) ^ (a & c) ^ (b & c);
        let t2 = s0.wrapping_add(maj);
        h = g;
        g = f;
        f = e;
        e = d.wrapping_add(t1);
        d = c;
        c = b;
        b = a;
        a = t1.wrapping_add(t2);
    }
    for (s, v) in state.iter_mut().zip([a, b, c, d, e, f, g, h]) {
        *s = s.wrapping_add(v);
    }
}

pub fn sha512(data: &[u8]) -> [u8; 64] {
    let mut state: [u64; 8] = [
        0x6a09e667f3bcc908, 0xbb67ae8584caa73b, 0x3c6ef372fe94f82b, 0xa54ff53a5f1d36f1,
        0x510e527fade682d1, 0x9b05688c2b3e6c1f, 0x1f83d9abfb41bd6b, 0x5be0cd19137e2179,
    ];
    let mut chunks = data.chunks_exact(128);
    for block in &mut chunks {
        sha512_compress(&mut state, block);
    }
    // Padding: 0x80, zeros, 128-bit big-endian bit length.
    let rem = chunks.remainder();
    let mut tail = [0u8; 256];
    tail[..rem.len()].copy_from_slice(rem);
    tail[rem.len()] = 0x80;
    let tail_len = if rem.len() < 112 { 128 } else { 256 };
    let bit_len = (data.len() as u128) * 8;
    tail[tail_len - 16..tail_len].copy_from_slice(&bit_len.to_be_bytes());
    sha512_compress(&mut state, &tail[..128]);
    if tail_len == 256 {
        sha512_compress(&mut state, &tail[128..]);
    }
    let mut out = [0u8; 64];
    for (i, s) in state.iter().enumerate() {
        out[i * 8..i * 8 + 8].copy_from_slice(&s.to_be_bytes());
    }
    out
}

// ---------- BLAKE2b-512 (RFC 7693), needed for minisign "ED" ----------
// Minisign's default (non-legacy) signature is Ed25519 over the
// BLAKE2b-512 digest of the file, not over the file bytes directly.
const BLAKE2B_IV: [u64; 8] = [
    0x6a09e667f3bcc908, 0xbb67ae8584caa73b, 0x3c6ef372fe94f82b, 0xa54ff53a5f1d36f1,
    0x510e527fade682d1, 0x9b05688c2b3e6c1f, 0x1f83d9abfb41bd6b, 0x5be0cd19137e2179,
];
const BLAKE2B_SIGMA: [[usize; 16]; 12] = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
    [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
    [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4],
    [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
    [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13],
    [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
    [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11],
    [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
    [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5],
    [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0],
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
    [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
];

fn blake2b_compress(h: &mut [u64; 8], block: &[u8], count: u128, last: bool) {
    debug_assert_eq!(block.len(), 128);
    let mut m = [0u64; 16];
    for i in 0..16 {
        m[i] = u64::from_le_bytes(block[i * 8..i * 8 + 8].try_into().unwrap());
    }
    let mut v = [0u64; 16];
    v[..8].copy_from_slice(h);
    v[8..].copy_from_slice(&BLAKE2B_IV);
    v[12] ^= count as u64;
    v[13] ^= (count >> 64) as u64;
    if last {
        v[14] = !v[14];
    }
    fn g(v: &mut [u64; 16], a: usize, b: usize, c: usize, d: usize, x: u64, y: u64) {
        v[a] = v[a].wrapping_add(v[b]).wrapping_add(x);
        v[d] = (v[d] ^ v[a]).rotate_right(32);
        v[c] = v[c].wrapping_add(v[d]);
        v[b] = (v[b] ^ v[c]).rotate_right(24);
        v[a] = v[a].wrapping_add(v[b]).wrapping_add(y);
        v[d] = (v[d] ^ v[a]).rotate_right(16);
        v[c] = v[c].wrapping_add(v[d]);
        v[b] = (v[b] ^ v[c]).rotate_right(63);
    }
    for round in &BLAKE2B_SIGMA {
        g(&mut v, 0, 4, 8, 12, m[round[0]], m[round[1]]);
        g(&mut v, 1, 5, 9, 13, m[round[2]], m[round[3]]);
        g(&mut v, 2, 6, 10, 14, m[round[4]], m[round[5]]);
        g(&mut v, 3, 7, 11, 15, m[round[6]], m[round[7]]);
        g(&mut v, 0, 5, 10, 15, m[round[8]], m[round[9]]);
        g(&mut v, 1, 6, 11, 12, m[round[10]], m[round[11]]);
        g(&mut v, 2, 7, 8, 13, m[round[12]], m[round[13]]);
        g(&mut v, 3, 4, 9, 14, m[round[14]], m[round[15]]);
    }
    for i in 0..8 {
        h[i] ^= v[i] ^ v[i + 8];
    }
}

pub fn blake2b512(data: &[u8]) -> [u8; 64] {
    let mut h = BLAKE2B_IV;
    // Parameter block: digest_length=64, key_length=0, fanout=1, depth=1.
    h[0] ^= 0x0101_0000 ^ 64;
    if data.is_empty() {
        blake2b_compress(&mut h, &[0u8; 128], 0, true);
    } else {
        let mut offset = 0usize;
        // All blocks except the final one are compressed with last=false;
        // the final block (1..=128 bytes) is zero-padded.
        while data.len() - offset > 128 {
            blake2b_compress(&mut h, &data[offset..offset + 128], (offset + 128) as u128, false);
            offset += 128;
        }
        let rem = &data[offset..];
        let mut block = [0u8; 128];
        block[..rem.len()].copy_from_slice(rem);
        blake2b_compress(&mut h, &block, data.len() as u128, true);
    }
    let mut out = [0u8; 64];
    for (i, s) in h.iter().enumerate() {
        out[i * 8..i * 8 + 8].copy_from_slice(&s.to_le_bytes());
    }
    out
}

// ---------- Ed25519 verification (RFC 8032), verify-only ----------
// Field elements mod p = 2^255 - 19 as 4 little-endian u64 limbs,
// always fully reduced (< p). All inputs here are public (public key,
// signature, message), so variable-time arithmetic is acceptable.
type Fe = [u64; 4];
const FE_P: Fe = [
    0xffff_ffff_ffff_ffed,
    0xffff_ffff_ffff_ffff,
    0xffff_ffff_ffff_ffff,
    0x7fff_ffff_ffff_ffff,
];
/// Curve constant d = -121665/121666 mod p.
const FE_D: Fe = [
    0x75eb_4dca_1359_78a3,
    0x0070_0a4d_4141_d8ab,
    0x8cc7_4079_7779_e898,
    0x5203_6cee_2b6f_fe73,
];
/// sqrt(-1) mod p = 2^((p-1)/4).
const FE_I: Fe = [
    0xc4ee_1b27_4a0e_a0b0,
    0x2f43_1806_ad2f_e478,
    0x2b4d_0099_3dfb_d7a7,
    0x2b83_2480_4fc1_df0b,
];
const FE_ZERO: Fe = [0, 0, 0, 0];
const FE_ONE: Fe = [1, 0, 0, 0];

/// a - p if a >= p, else a. Caller guarantees a < 2p (or a < 2^256 and
/// only needs one conditional subtraction per call).
fn fe_cond_sub_p(a: &Fe) -> Fe {
    let mut out = [0u64; 4];
    let mut borrow = 0i128;
    for i in 0..4 {
        let v = a[i] as i128 - FE_P[i] as i128 - borrow;
        if v < 0 {
            out[i] = (v + (1i128 << 64)) as u64;
            borrow = 1;
        } else {
            out[i] = v as u64;
            borrow = 0;
        }
    }
    if borrow == 1 {
        *a
    } else {
        out
    }
}

fn fe_add(a: &Fe, b: &Fe) -> Fe {
    let mut out = [0u64; 4];
    let mut carry = 0u128;
    for i in 0..4 {
        let v = a[i] as u128 + b[i] as u128 + carry;
        out[i] = v as u64;
        carry = v >> 64;
    }
    // a,b < p so out < 2p; one conditional subtraction reduces it.
    // (Carry out of the top limb would mean out >= 2^256 > 2p, which
    // cannot happen for reduced inputs.)
    fe_cond_sub_p(&out)
}

fn fe_sub(a: &Fe, b: &Fe) -> Fe {
    let mut out = [0u64; 4];
    let mut borrow = 0i128;
    for i in 0..4 {
        let v = a[i] as i128 - b[i] as i128 - borrow;
        if v < 0 {
            out[i] = (v + (1i128 << 64)) as u64;
            borrow = 1;
        } else {
            out[i] = v as u64;
            borrow = 0;
        }
    }
    if borrow == 1 {
        let mut carry = 0u128;
        for i in 0..4 {
            let v = out[i] as u128 + FE_P[i] as u128 + carry;
            out[i] = v as u64;
            carry = v >> 64;
        }
    }
    out
}

fn fe_neg(a: &Fe) -> Fe {
    if *a == FE_ZERO {
        FE_ZERO
    } else {
        fe_sub(&FE_P, a)
    }
}

fn fe_mul(a: &Fe, b: &Fe) -> Fe {
    let mut t = [0u128; 8];
    for i in 0..4 {
        let mut carry = 0u128;
        for j in 0..4 {
            let v = a[i] as u128 * b[j] as u128 + t[i + j] + carry;
            t[i + j] = v & 0xffff_ffff_ffff_ffff;
            carry = v >> 64;
        }
        t[i + 4] += carry;
    }
    // Fold high limbs using 2^256 ≡ 38 (mod p) until none remain.
    let mut limbs = [0u64; 8];
    for i in 0..8 {
        limbs[i] = t[i] as u64;
    }
    while limbs[4..].iter().any(|&x| x != 0) {
        let mut acc = [0u128; 5];
        for i in 0..4 {
            acc[i] += limbs[i] as u128 + limbs[i + 4] as u128 * 38;
        }
        let mut new = [0u64; 8];
        let mut carry = 0u128;
        for i in 0..5 {
            let v = acc[i] + carry;
            new[i] = v as u64;
            carry = v >> 64;
        }
        new[5] = carry as u64;
        limbs = new;
    }
    let mut r = [limbs[0], limbs[1], limbs[2], limbs[3]];
    for _ in 0..4 {
        let s = fe_cond_sub_p(&r);
        if s == r {
            break;
        }
        r = s;
    }
    r
}

fn fe_sq(a: &Fe) -> Fe {
    fe_mul(a, a)
}

fn fe_pow(a: &Fe, exp: &Fe) -> Fe {
    let mut result = FE_ONE;
    for i in (0..255).rev() {
        result = fe_sq(&result);
        if (exp[i / 64] >> (i % 64)) & 1 == 1 {
            result = fe_mul(&result, a);
        }
    }
    result
}

/// Only needed by the test-only point encoder.
#[cfg(test)]
fn fe_inv(a: &Fe) -> Fe {
    // a^(p-2)
    fe_pow(
        a,
        &[
            0xffff_ffff_ffff_ffeb,
            0xffff_ffff_ffff_ffff,
            0xffff_ffff_ffff_ffff,
            0x7fff_ffff_ffff_ffff,
        ],
    )
}

fn fe_from_bytes(b: &[u8; 32]) -> Fe {
    let mut out = [0u64; 4];
    for i in 0..4 {
        out[i] = u64::from_le_bytes(b[i * 8..i * 8 + 8].try_into().unwrap());
    }
    out
}

/// Only needed by the test-only signer (production code never encodes).
#[cfg(test)]
fn fe_to_bytes(a: &Fe) -> [u8; 32] {
    let mut out = [0u8; 32];
    for i in 0..4 {
        out[i * 8..i * 8 + 8].copy_from_slice(&a[i].to_le_bytes());
    }
    out
}

fn fe_is_odd(a: &Fe) -> bool {
    a[0] & 1 == 1
}

/// Extended twisted-Edwards coordinates (X, Y, Z, T) with x = X/Z,
/// y = Y/Z, T = XY/Z, for -x^2 + y^2 = 1 + d*x^2*y^2.
#[derive(Clone, Copy)]
struct Point {
    x: Fe,
    y: Fe,
    z: Fe,
    t: Fe,
}

impl Point {
    fn identity() -> Point {
        Point { x: FE_ZERO, y: FE_ONE, z: FE_ONE, t: FE_ZERO }
    }
    fn is_identity(&self) -> bool {
        // x == 0 and y == z (projective comparison with (0,1,1,0)).
        self.x == FE_ZERO && self.y == self.z
    }
    fn add(&self, q: &Point) -> Point {
        // Hisil et al. extended-coordinate addition for a = -1.
        let a = fe_mul(&fe_sub(&self.y, &self.x), &fe_sub(&q.y, &q.x));
        let b = fe_mul(&fe_add(&self.y, &self.x), &fe_add(&q.y, &q.x));
        let c = fe_mul(&fe_add(&FE_D, &FE_D), &fe_mul(&self.t, &q.t));
        let d = fe_mul(&fe_add(&self.z, &self.z), &q.z);
        let e = fe_sub(&b, &a);
        let f = fe_sub(&d, &c);
        let g = fe_add(&d, &c);
        let h = fe_add(&b, &a);
        Point {
            x: fe_mul(&e, &f),
            y: fe_mul(&g, &h),
            t: fe_mul(&e, &h),
            z: fe_mul(&f, &g),
        }
    }
    fn double(&self) -> Point {
        let a = fe_sq(&self.x);
        let b = fe_sq(&self.y);
        let c = fe_add(&fe_sq(&self.z), &fe_sq(&self.z));
        let d = fe_neg(&a);
        let e = fe_sub(
            &fe_sub(&fe_sq(&fe_add(&self.x, &self.y)), &a),
            &b,
        );
        let g = fe_add(&d, &b);
        let f = fe_sub(&g, &c);
        let h = fe_sub(&d, &b);
        Point {
            x: fe_mul(&e, &f),
            y: fe_mul(&g, &h),
            t: fe_mul(&e, &h),
            z: fe_mul(&f, &g),
        }
    }
    /// [scalar]self, scalar as 4 little-endian limbs (< 2^256).
    fn mul(&self, scalar: &[u64; 4]) -> Point {
        let mut result = Point::identity();
        for i in (0..256).rev() {
            result = result.double();
            if (scalar[i / 64] >> (i % 64)) & 1 == 1 {
                result = result.add(self);
            }
        }
        result
    }
    fn equals(&self, q: &Point) -> bool {
        fe_mul(&self.x, &q.z) == fe_mul(&q.x, &self.z)
            && fe_mul(&self.y, &q.z) == fe_mul(&q.y, &self.z)
    }
    /// Only needed by the test-only signer.
    #[cfg(test)]
    fn encode(&self) -> [u8; 32] {
        let z_inv = fe_inv(&self.z);
        let x = fe_mul(&self.x, &z_inv);
        let y = fe_mul(&self.y, &z_inv);
        let mut out = fe_to_bytes(&y);
        if fe_is_odd(&x) {
            out[31] |= 0x80;
        }
        out
    }
}

/// Decode a compressed Edwards point. Rejects non-canonical y (>= p),
/// points not on the curve, and x = 0 with the sign bit set (RFC 8032
/// section 5.1.3).
fn point_decode(bytes: &[u8; 32]) -> Option<Point> {
    let sign = bytes[31] >> 7;
    let mut y_bytes = *bytes;
    y_bytes[31] &= 0x7f;
    let y = fe_from_bytes(&y_bytes);
    if fe_cond_sub_p(&y) != y {
        return None; // y >= p: non-canonical
    }
    // x^2 = (y^2 - 1) / (d*y^2 + 1)
    let y2 = fe_sq(&y);
    let u = fe_sub(&y2, &FE_ONE);
    let v = fe_add(&fe_mul(&FE_D, &y2), &FE_ONE);
    // sqrt(u/v) = (u*v^3) * (u*v^7)^((p-5)/8)
    let v2 = fe_sq(&v);
    let v3 = fe_mul(&v2, &v);
    let v7 = fe_mul(&fe_sq(&v3), &v);
    let mut x = fe_mul(
        &fe_mul(&u, &v3),
        &fe_pow(
            &fe_mul(&u, &v7),
            &[
                0xffff_ffff_ffff_fffd,
                0xffff_ffff_ffff_ffff,
                0xffff_ffff_ffff_ffff,
                0x0fff_ffff_ffff_ffff,
            ],
        ),
    );
    let vx2 = fe_mul(&v, &fe_sq(&x));
    if vx2 == u {
        // x is the square root.
    } else if vx2 == fe_neg(&u) {
        x = fe_mul(&x, &FE_I);
    } else {
        return None;
    }
    if x == FE_ZERO && sign == 1 {
        return None;
    }
    if fe_is_odd(&x) != (sign == 1) {
        x = fe_neg(&x);
    }
    Some(Point { t: fe_mul(&x, &y), x, y, z: FE_ONE })
}

fn base_point() -> Point {
    // Compressed base point: y = 4/5, x even.
    let mut bytes = [0x66u8; 32];
    bytes[0] = 0x58;
    point_decode(&bytes).expect("base point constant must decode")
}

/// Group order L = 2^252 + 27742317777372353535851937790883648493.
const GROUP_L: [u64; 4] = [
    0x5812_631a_5cf5_d3ed,
    0x14de_f9de_a2f7_9cd6,
    0,
    0x1000_0000_0000_0000,
];

fn scalar_lt_l(s: &[u64; 4]) -> bool {
    for i in (0..4).rev() {
        if s[i] != GROUP_L[i] {
            return s[i] < GROUP_L[i];
        }
    }
    false // s == L is not < L
}

/// Reduce a 64-byte little-endian integer modulo L (for the Ed25519
/// challenge hash). Bit-by-bit; inputs are public.
fn scalar_reduce512(bytes: &[u8; 64]) -> [u64; 4] {
    let mut r = [0u64; 4];
    for i in (0..512).rev() {
        // r = (2r + bit) mod L, with r < L before the step, so
        // 2r + 1 < 2L + 1 and one conditional subtraction suffices.
        let bit = ((bytes[i / 8] >> (i % 8)) & 1) as u64;
        let mut carry = bit;
        for limb in r.iter_mut() {
            let next_carry = *limb >> 63;
            *limb = (*limb << 1) | carry;
            carry = next_carry;
        }
        if !scalar_lt_l(&r) {
            let mut borrow = 0i128;
            for j in 0..4 {
                let v = r[j] as i128 - GROUP_L[j] as i128 - borrow;
                if v < 0 {
                    r[j] = (v + (1i128 << 64)) as u64;
                    borrow = 1;
                } else {
                    r[j] = v as u64;
                    borrow = 0;
                }
            }
        }
    }
    r
}

/// Strict (cofactorless) Ed25519 verification:
/// [S]B == R + [SHA-512(R || A || M) mod L]A, with S < L, canonical
/// point encodings, and A / R in the prime-order subgroup (rejects
/// identity and small-order points).
pub fn ed25519_verify(public_key: &[u8; 32], message: &[u8], signature: &[u8; 64]) -> bool {
    let Some(a_point) = point_decode(public_key) else {
        return false;
    };
    let r_bytes: [u8; 32] = signature[..32].try_into().unwrap();
    let Some(r_point) = point_decode(&r_bytes) else {
        return false;
    };
    let s = fe_from_bytes(signature[32..].try_into().unwrap());
    if !scalar_lt_l(&s) {
        return false;
    }
    // Prime-order subgroup check: [L]P must be the identity, and P
    // itself must not be (the identity also satisfies [L]P == id).
    if a_point.is_identity() || r_point.is_identity() {
        return false;
    }
    if !a_point.mul(&GROUP_L).is_identity() || !r_point.mul(&GROUP_L).is_identity() {
        return false;
    }
    let mut hash_input = Vec::with_capacity(64 + message.len());
    hash_input.extend_from_slice(&r_bytes);
    hash_input.extend_from_slice(public_key);
    hash_input.extend_from_slice(message);
    let k = scalar_reduce512(&sha512(&hash_input));
    let lhs = base_point().mul(&s);
    let rhs = r_point.add(&a_point.mul(&k));
    lhs.equals(&rhs)
}

/// A parsed minisign/signify detached signature file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DetachedSignature {
    /// b"Ed" = Ed25519 over the file bytes (legacy minisign / signify);
    /// b"ED" = Ed25519 over BLAKE2b-512(file bytes) (minisign default).
    pub algorithm: [u8; 2],
    pub key_id: [u8; 8],
    pub signature: [u8; 64],
    /// Minisign only: trusted comment text (after "trusted comment: ").
    pub trusted_comment: Option<String>,
    /// Minisign only: Ed25519 over signature || trusted_comment.
    pub global_signature: Option<[u8; 64]>,
}

/// Parse a minisign (.minisig-style, 4 lines) or signify (2 lines)
/// detached signature file. The untrusted comment is required to be
/// present but its content is never trusted or interpreted.
pub fn parse_detached_signature(data: &[u8]) -> Result<DetachedSignature, String> {
    let text = std::str::from_utf8(data)
        .map_err(|_| "فایل امضا متن معتبر نیست".to_string())?;
    let mut lines = text.lines().filter(|l| !l.trim().is_empty());
    let untrusted = lines
        .next()
        .ok_or_else(|| "فایل امضا خالی است".to_string())?;
    if !untrusted.starts_with("untrusted comment:") {
        return Err("فایل امضا با untrusted comment شروع نمی‌شود".to_string());
    }
    let sig_line = lines
        .next()
        .ok_or_else(|| "خط امضا در فایل امضا نیست".to_string())?;
    let raw = b64_decode(sig_line.trim())
        .ok_or_else(|| "خط امضا base64 معتبر نیست".to_string())?;
    if raw.len() != 74 {
        return Err(format!(
            "طول امضای minisign/signify باید ۷۴ بایت باشد، {} بایت است",
            raw.len()
        ));
    }
    let algorithm: [u8; 2] = raw[0..2].try_into().unwrap();
    if &algorithm != b"Ed" && &algorithm != b"ED" {
        return Err(format!(
            "الگوریتم امضای ناشناخته: {:?}",
            String::from_utf8_lossy(&algorithm)
        ));
    }
    let mut key_id = [0u8; 8];
    key_id.copy_from_slice(&raw[2..10]);
    let mut signature = [0u8; 64];
    signature.copy_from_slice(&raw[10..74]);

    let (trusted_comment, global_signature) = match lines.next() {
        None => (None, None), // signify format: no trusted comment
        Some(line) => {
            let comment = line
                .strip_prefix("trusted comment: ")
                .ok_or_else(|| "خط سوم فایل امضا trusted comment نیست".to_string())?
                .to_string();
            let global_line = lines
                .next()
                .ok_or_else(|| "امضای سراسری (global) در فایل امضا نیست".to_string())?;
            let global_raw = b64_decode(global_line.trim())
                .ok_or_else(|| "امضای سراسری base64 معتبر نیست".to_string())?;
            if global_raw.len() != 64 {
                return Err("طول امضای سراسری باید ۶۴ بایت باشد".to_string());
            }
            let mut global = [0u8; 64];
            global.copy_from_slice(&global_raw);
            (Some(comment), Some(global))
        }
    };
    if lines.next().is_some() {
        return Err("فایل امضا خط اضافی دارد".to_string());
    }
    Ok(DetachedSignature {
        algorithm,
        key_id,
        signature,
        trusted_comment,
        global_signature,
    })
}

/// Verify a detached signature file (minisign "ED"/"Ed", signify
/// "Ed", or a raw 64-byte Ed25519 signature) over `message` against a
/// pinned public key. The signature's key_id must match the pinned
/// key_id (raw signatures carry no key_id and skip that check).
pub fn verify_detached_signature(
    pinned: &PinnedKey,
    message: &[u8],
    sig_file: &[u8],
) -> Result<(), String> {
    if pinned.is_placeholder() {
        return Err(
            "کلید عمومی نگهدارنده هنوز در برنامه پین نشده است (placeholder)؛ \
             امضا قابل تأیید نیست و به‌روزرسانی امضاشده رد می‌شود"
                .to_string(),
        );
    }
    // Raw detached signature fallback: exactly 64 bytes, not text.
    if sig_file.len() == 64 && !sig_file.starts_with(b"untrusted") {
        let sig: [u8; 64] = sig_file.try_into().unwrap();
        return if ed25519_verify(&pinned.public_key, message, &sig) {
            Ok(())
        } else {
            Err("تأیید امضای Ed25519 ناموفق بود".to_string())
        };
    }
    let parsed = parse_detached_signature(sig_file)?;
    if parsed.key_id != pinned.key_id {
        return Err(
            "key_id امضا با کلید عمومی پین‌شده یکی نیست؛ امضا از کلید دیگری است".to_string(),
        );
    }
    let signed: Vec<u8> = if &parsed.algorithm == b"ED" {
        // Minisign default: sign BLAKE2b-512(file), not the file itself.
        blake2b512(message).to_vec()
    } else {
        message.to_vec()
    };
    if !ed25519_verify(&pinned.public_key, &signed, &parsed.signature) {
        return Err("تأیید امضای Ed25519 ناموفق بود".to_string());
    }
    if let (Some(comment), Some(global)) = (&parsed.trusted_comment, &parsed.global_signature) {
        let mut global_input = Vec::with_capacity(64 + comment.len());
        global_input.extend_from_slice(&parsed.signature);
        global_input.extend_from_slice(comment.as_bytes());
        if !ed25519_verify(&pinned.public_key, &global_input, global) {
            return Err("تأیید امضای سراسری trusted comment ناموفق بود".to_string());
        }
    }
    Ok(())
}

/// Strict release tag validation, equivalent to the regex
/// `^v?[0-9]+(\.[0-9]+){0,3}[-a-z0-9.]*$` plus two path-safety
/// tightenings: no `..` substring and no trailing `.`/`-` (Windows
/// strips a trailing dot from a path component), and a length cap.
///
/// The tag/version ends up in a staging directory name and next to
/// the generated update.cmd, so anything that could break out of a
/// path or a cmd line — quotes, `%VAR%`, `&`, `;`, `$()`, backticks,
/// slashes, whitespace, newlines, `+build`, `_` — is refused here
/// rather than escaped later. Pure; unit-tested with injection tags.
pub fn validate_release_tag(tag: &str) -> bool {
    let v = tag.strip_prefix('v').unwrap_or(tag);
    validate_version(v)
}

/// Same whitelist without the optional leading `v` (for `latest`,
/// which is the tag with the `v` stripped, and for staging paths).
pub fn validate_version(v: &str) -> bool {
    if v.is_empty() || v.len() > 64 || v.contains("..") {
        return false;
    }
    if v.ends_with('.') || v.ends_with('-') {
        return false;
    }
    let bytes = v.as_bytes();
    let mut i = 0usize;
    // [0-9]+
    let start = i;
    while i < bytes.len() && bytes[i].is_ascii_digit() {
        i += 1;
    }
    if i == start {
        return false;
    }
    // (\.[0-9]+){0,3}
    let mut groups = 0;
    while groups < 3 && i < bytes.len() && bytes[i] == b'.' {
        // Only consume ".<digits>" as a numeric group; a '.' not
        // followed by a digit belongs to the suffix class below,
        // exactly as the regex would backtrack.
        let mut j = i + 1;
        while j < bytes.len() && bytes[j].is_ascii_digit() {
            j += 1;
        }
        if j == i + 1 {
            break;
        }
        i = j;
        groups += 1;
    }
    // [-a-z0-9.]*
    while i < bytes.len() {
        let b = bytes[i];
        if !(b == b'-' || b == b'.' || b.is_ascii_digit() || b.is_ascii_lowercase()) {
            return false;
        }
        i += 1;
    }
    true
}

/// Release asset (zip) file name whitelist for staging + update.cmd:
/// ASCII letters/digits and `.`, `-`, `_` only, ending in `.zip`.
/// This keeps quotes, `%`, `&`, spaces and path separators out of the
/// generated helper script.
pub fn validate_asset_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && !name.contains("..")
        && name.to_lowercase().ends_with(".zip")
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
}

#[derive(Debug, Clone)]
pub struct ReleaseInfo {
    pub tag: String,
    pub latest: String,
    pub asset_name: Option<String>,
    pub asset_url: Option<String>,
    pub sha256_url: Option<String>,
    /// SHA256SUMS.txt.sig download URL, if published.
    pub sig_url: Option<String>,
    /// <zip>.sig download URL, if published.
    pub zip_sig_url: Option<String>,
    pub html_url: Option<String>,
}

/// Compare dotted numeric versions ("v0.2.0" vs "0.1.0"); non-numeric
/// suffixes are ignored per component. Returns -1/0/1.
pub fn compare_versions(a: &str, b: &str) -> i32 {
    let parse = |v: &str| -> Vec<u64> {
        v.trim()
            .trim_start_matches('v')
            .split('.')
            .map(|part| {
                part.chars()
                    .take_while(|c| c.is_ascii_digit())
                    .collect::<String>()
                    .parse::<u64>()
                    .unwrap_or(0)
            })
            .collect()
    };
    let (va, vb) = (parse(a), parse(b));
    for i in 0..va.len().max(vb.len()) {
        let (x, y) = (va.get(i).copied().unwrap_or(0), vb.get(i).copied().unwrap_or(0));
        if x != y {
            return if x > y { 1 } else { -1 };
        }
    }
    0
}

pub fn update_available(current: &str, latest: &str) -> bool {
    compare_versions(latest, current) > 0
}

/// Pick the Windows zip + SHA256SUMS.txt (+ optional SHA256SUMS.txt.sig
/// and <zip>.sig) out of a GitHub "latest release" JSON payload.
/// Refuses tags outside the strict validate_release_tag whitelist.
/// Pure; unit-tested.
pub fn parse_release(payload: &Value) -> Result<ReleaseInfo, String> {
    let tag = payload
        .get("tag_name")
        .and_then(|v| v.as_str())
        .ok_or("پاسخ گیت‌هاب tag_name ندارد")?
        .to_string();
    if !validate_release_tag(&tag) {
        return Err(format!(
            "تگ ریلیز قالب مجاز ندارد و رد شد: {:?}",
            tag.chars().take(80).collect::<String>()
        ));
    }
    let latest = tag.strip_prefix('v').unwrap_or(&tag).to_string();
    let mut info = ReleaseInfo {
        tag,
        latest,
        asset_name: None,
        asset_url: None,
        sha256_url: None,
        sig_url: None,
        zip_sig_url: None,
        html_url: payload.get("html_url").and_then(|v| v.as_str()).map(|s| s.to_string()),
    };
    // <zip>.sig candidates, matched to the chosen zip after the loop
    // so a signature for some other zip is never verified against it.
    let mut zip_sig_candidates: Vec<(String, Option<String>)> = Vec::new();
    if let Some(assets) = payload.get("assets").and_then(|v| v.as_arr()) {
        for asset in assets {
            let name = asset.get("name").and_then(|v| v.as_str()).unwrap_or("");
            let url = asset
                .get("browser_download_url")
                .and_then(|v| v.as_str())
                .map(|s| s.to_string());
            let lower = name.to_lowercase();
            if lower == "sha256sums.txt" {
                info.sha256_url = url;
            } else if lower == "sha256sums.txt.sig" {
                info.sig_url = url;
            } else if lower.ends_with(".zip.sig") {
                zip_sig_candidates.push((lower, url));
            } else if lower.ends_with(".zip") {
                // Prefer the Live portable zip
                // (MuseDesk-<v>-live-windows-x64.zip); accept the old
                // MuseDesk-<v>-windows-x64.zip name too. Keep the
                // first other zip seen as a fallback.
                let rank = if lower.contains("musedesk") && lower.contains("-live-") {
                    3
                } else if lower.contains("musedesk") || lower.contains("2bdesk") {
                    2
                } else {
                    1
                };
                let current_rank = info
                    .asset_name
                    .as_deref()
                    .map(|n| {
                        let n = n.to_lowercase();
                        if n.contains("musedesk") && n.contains("-live-") {
                            3
                        } else if n.contains("musedesk") || n.contains("2bdesk") {
                            2
                        } else {
                            1
                        }
                    })
                    .unwrap_or(0);
                if rank > current_rank {
                    info.asset_name = Some(name.to_string());
                    info.asset_url = url;
                }
            }
        }
    }
    if let Some(asset_name) = &info.asset_name {
        let wanted = format!("{}.sig", asset_name.to_lowercase());
        info.zip_sig_url = zip_sig_candidates
            .into_iter()
            .find(|(name, _)| *name == wanted)
            .and_then(|(_, url)| url);
    }
    Ok(info)
}

/// Find the expected hash for `asset_name` in SHA256SUMS.txt content
/// ("<hex>  <name>" or "<hex> *<name>" lines). Pure; unit-tested.
pub fn expected_sha256(sums: &str, asset_name: &str) -> Option<String> {
    for line in sums.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let mut parts = line.splitn(2, char::is_whitespace);
        let hash = parts.next()?.trim().to_lowercase();
        let name = parts.next()?.trim().trim_start_matches('*').trim();
        // Sums files sometimes carry a path prefix; compare basenames.
        let base = name.rsplit(['/', '\\']).next().unwrap_or(name);
        if base == asset_name
            && hash.len() == 64
            && hash.chars().all(|c| c.is_ascii_hexdigit())
        {
            return Some(hash);
        }
    }
    None
}

fn fetch_release() -> Result<ReleaseInfo, (String, String)> {
    let (status, body) = net::http_request_accept(
        "GET",
        RELEASES_API,
        None,
        30,
        "application/vnd.github+json",
    )
    .map_err(|e| err("update_check_failed", e))?;
    if status >= 300 {
        return Err(err(
            "update_check_failed",
            format!("GitHub API {}: {}", status, body.chars().take(200).collect::<String>()),
        ));
    }
    let payload = json::parse(&body).map_err(|e| err("update_check_failed", e))?;
    parse_release(&payload).map_err(|e| err("update_check_failed", e))
}

fn check_json(info: &ReleaseInfo) -> Value {
    let current = env!("CARGO_PKG_VERSION");
    Value::obj(vec![
        ("current", Value::from(current)),
        ("latest", Value::from(info.latest.clone())),
        ("tag", Value::from(info.tag.clone())),
        (
            "update_available",
            Value::from(update_available(current, &info.latest)),
        ),
        (
            "asset_name",
            info.asset_name.clone().map(Value::from).unwrap_or(Value::Null),
        ),
        (
            "asset_url",
            info.asset_url.clone().map(Value::from).unwrap_or(Value::Null),
        ),
        (
            "sha256_url",
            info.sha256_url.clone().map(Value::from).unwrap_or(Value::Null),
        ),
        (
            "signature_present",
            Value::from(info.sig_url.is_some() || info.zip_sig_url.is_some()),
        ),
        (
            "sums_signature_present",
            Value::from(info.sig_url.is_some()),
        ),
        (
            "zip_signature_present",
            Value::from(info.zip_sig_url.is_some()),
        ),
        (
            "pinned_key_configured",
            Value::from(pinned_key().map(|k| !k.is_placeholder()).unwrap_or(false)),
        ),
        (
            "html_url",
            info.html_url.clone().map(Value::from).unwrap_or(Value::Null),
        ),
    ])
}

pub fn update_check() -> CmdResult {
    let info = fetch_release()?;
    Ok(check_json(&info))
}

fn validate_asset_url(url: &str) -> Result<(), (String, String)> {
    // browser_download_url for our repo only; the redirect allowlist in
    // http_get_bytes covers the CDN hop.
    if url.starts_with("https://github.com/Nima389/muse-desk/releases/download/") {
        Ok(())
    } else {
        Err(err(
            "update_refused",
            format!("آدرس دانلود خارج از مخزن رسمی است: {}", url),
        ))
    }
}

/// The helper script run after the agent exits. ASCII only (terminal
/// safety). It stops any running agent, extracts the verified zip,
/// runs the packaged install.ps1 if present, and relaunches MuseDesk.
pub fn update_cmd_script(staging: &str, zip_name: &str) -> String {
    format!(
        "@echo off\r\n\
         rem MuseDesk auto-update helper (generated; hash already verified)\r\n\
         set \"STAGE={staging}\"\r\n\
         set \"ZIP=%STAGE%\\{zip_name}\"\r\n\
         timeout /t 3 /nobreak >nul\r\n\
         taskkill /IM MuseDesk.exe /F >nul 2>&1\r\n\
         taskkill /IM 2BDesk.exe /F >nul 2>&1\r\n\
         timeout /t 2 /nobreak >nul\r\n\
         if exist \"%STAGE%\\extracted\" rmdir /S /Q \"%STAGE%\\extracted\"\r\n\
         powershell -NoProfile -ExecutionPolicy Bypass -Command \"Expand-Archive -LiteralPath '%ZIP%' -DestinationPath '%STAGE%\\extracted' -Force\"\r\n\
         if errorlevel 1 exit /b 1\r\n\
         for /r \"%STAGE%\\extracted\" %%F in (install.ps1) do (\r\n\
         \x20 powershell -NoProfile -ExecutionPolicy Bypass -File \"%%F\" -Update\r\n\
         \x20 goto :installed\r\n\
         )\r\n\
         :installed\r\n\
         if exist \"%LOCALAPPDATA%\\MuseDesk\\MuseDesk.exe\" (\r\n\
         \x20 start \"\" \"%LOCALAPPDATA%\\MuseDesk\\MuseDesk.exe\"\r\n\
         ) else if exist \"%STAGE%\\extracted\\MuseDesk.exe\" (\r\n\
         \x20 start \"\" \"%STAGE%\\extracted\\MuseDesk.exe\"\r\n\
         )\r\n",
        staging = staging,
        zip_name = zip_name
    )
}

fn fetch_signature(url: &str) -> Result<Vec<u8>, (String, String)> {
    validate_asset_url(url)?;
    let (status, bytes) = net::http_get_bytes(url, MAX_SIG_BYTES, DOWNLOAD_HOSTS, 60)
        .map_err(|e| err("update_download_failed", e))?;
    if status >= 300 {
        return Err(err(
            "update_download_failed",
            format!("signature HTTP {}", status),
        ));
    }
    Ok(bytes)
}

pub fn update_apply(shared: &Arc<Shared>, params: &Value) -> CmdResult {
    let force = params.get("force").and_then(|v| v.as_bool()).unwrap_or(false);
    let info = fetch_release()?;
    let current = env!("CARGO_PKG_VERSION");
    if !force && !update_available(current, &info.latest) {
        let mut out = check_json(&info);
        out.set("applied", Value::from(false));
        out.set("reason", Value::from("up_to_date"));
        return Ok(out);
    }
    // Defense in depth: parse_release already refused bad tags, but
    // re-validate before the version touches a staging path or the
    // generated update.cmd script.
    if !validate_release_tag(&info.tag) || !validate_version(&info.latest) {
        shared.audit(
            "update.apply",
            "invalid-tag",
            &format!("refused tag {:?}", info.tag.chars().take(80).collect::<String>()),
        );
        return Err(err(
            "update_refused",
            "تگ/نسخه‌ی ریلیز قالب مجاز ندارد؛ به‌روزرسانی رد شد",
        ));
    }
    let asset_name = info
        .asset_name
        .clone()
        .ok_or_else(|| err("update_refused", "در ریلیز فایل zip پیدا نشد"))?;
    let asset_url = info
        .asset_url
        .clone()
        .ok_or_else(|| err("update_refused", "آدرس دانلود zip نیست"))?;
    let sha256_url = info
        .sha256_url
        .clone()
        .ok_or_else(|| err("update_refused", "SHA256SUMS.txt در ریلیز نیست؛ بدون تأیید هش نصب نمی‌شود"))?;
    validate_asset_url(&asset_url)?;
    validate_asset_url(&sha256_url)?;
    if !validate_asset_name(&asset_name) {
        return Err(err("update_refused", "نام فایل ریلیز نامعتبر است"));
    }

    let (status, sums_bytes) =
        net::http_get_bytes(&sha256_url, MAX_SUMS_BYTES, DOWNLOAD_HOSTS, 60)
            .map_err(|e| err("update_download_failed", e))?;
    if status >= 300 {
        return Err(err("update_download_failed", format!("SHA256SUMS HTTP {}", status)));
    }

    // Signature verification: a published .sig is always verified
    // against the pinned maintainer key and any failure refuses the
    // update. SHA256SUMS.txt.sig is checked BEFORE the hash inside it
    // is trusted; <zip>.sig is checked after the zip download below.
    // With no .sig at all, fall through to the SHA-256-only flow and
    // surface a warning in the result.
    let signature_present = info.sig_url.is_some() || info.zip_sig_url.is_some();
    let mut signature_verified = false;
    let mut sums_sig_bytes: Option<Vec<u8>> = None;
    if let Some(sig_url) = &info.sig_url {
        let sig_bytes = fetch_signature(sig_url)?;
        let pinned = pinned_key().map_err(|e| err("signature_invalid", e))?;
        if let Err(e) = verify_detached_signature(&pinned, &sums_bytes, &sig_bytes) {
            shared.audit(
                "update.apply",
                "signature-invalid",
                &format!("SHA256SUMS.txt.sig: {}", e),
            );
            return Err(err(
                "signature_invalid",
                format!(
                    "امضای SHA256SUMS.txt تأیید نشد؛ به‌روزرسانی رد شد. {}",
                    e
                ),
            ));
        }
        signature_verified = true;
        sums_sig_bytes = Some(sig_bytes);
    }
    let signature_warning: Option<String> = if signature_present {
        None
    } else {
        Some(
            "این ریلیز امضای جداگانه (SHA256SUMS.txt.sig) ندارد؛ فقط هش SHA-256 بررسی شد"
                .to_string(),
        )
    };

    let sums = String::from_utf8_lossy(&sums_bytes).to_string();
    let expected = expected_sha256(&sums, &asset_name).ok_or_else(|| {
        err(
            "update_refused",
            format!("هش {} در SHA256SUMS.txt پیدا نشد", asset_name),
        )
    })?;

    let (status, zip_bytes) =
        net::http_get_bytes(&asset_url, MAX_ZIP_BYTES, DOWNLOAD_HOSTS, 300)
            .map_err(|e| err("update_download_failed", e))?;
    if status >= 300 {
        return Err(err("update_download_failed", format!("zip HTTP {}", status)));
    }
    let actual = sha256_hex(&zip_bytes);
    if actual != expected {
        shared.audit(
            "update.apply",
            "hash-mismatch",
            &format!("{} expected {} got {}", asset_name, expected, actual),
        );
        return Err(err(
            "hash_mismatch",
            "هش SHA-256 فایل دانلودشده با SHA256SUMS.txt یکی نیست؛ نصب رد شد",
        ));
    }

    let mut zip_sig_bytes: Option<Vec<u8>> = None;
    if let Some(zip_sig_url) = &info.zip_sig_url {
        let sig_bytes = fetch_signature(zip_sig_url)?;
        let pinned = pinned_key().map_err(|e| err("signature_invalid", e))?;
        if let Err(e) = verify_detached_signature(&pinned, &zip_bytes, &sig_bytes) {
            shared.audit(
                "update.apply",
                "signature-invalid",
                &format!("{}.sig: {}", asset_name, e),
            );
            return Err(err(
                "signature_invalid",
                format!("امضای فایل zip تأیید نشد؛ به‌روزرسانی رد شد. {}", e),
            ));
        }
        signature_verified = true;
        zip_sig_bytes = Some(sig_bytes);
    }
    if let Some(warning) = &signature_warning {
        shared.audit("update.apply", "signature-absent", warning);
    }

    // Stage under <data>/updates/<latest>/ and write the helper.
    let staging: PathBuf = shared.data_dir.join("updates").join(&info.latest);
    std::fs::create_dir_all(&staging).map_err(|e| err("update_stage_failed", e.to_string()))?;
    let zip_path = staging.join(&asset_name);
    std::fs::write(&zip_path, &zip_bytes)
        .map_err(|e| err("update_stage_failed", e.to_string()))?;
    std::fs::write(staging.join("SHA256SUMS.txt"), &sums_bytes)
        .map_err(|e| err("update_stage_failed", e.to_string()))?;
    if let Some(sig_bytes) = &sums_sig_bytes {
        std::fs::write(staging.join("SHA256SUMS.txt.sig"), sig_bytes)
            .map_err(|e| err("update_stage_failed", e.to_string()))?;
    }
    if let Some(sig_bytes) = &zip_sig_bytes {
        std::fs::write(staging.join(format!("{}.sig", asset_name)), sig_bytes)
            .map_err(|e| err("update_stage_failed", e.to_string()))?;
    }
    let cmd_path = staging.join("update.cmd");
    {
        let mut f = std::fs::File::create(&cmd_path)
            .map_err(|e| err("update_stage_failed", e.to_string()))?;
        f.write_all(update_cmd_script(&staging.to_string_lossy(), &asset_name).as_bytes())
            .map_err(|e| err("update_stage_failed", e.to_string()))?;
    }
    shared.audit(
        "update.apply",
        "staged",
        &format!(
            "{} -> {} sha256 {} signature_verified {}",
            current, info.latest, actual, signature_verified
        ),
    );

    #[cfg(windows)]
    {
        // Launch the helper detached, then exit so it can replace the
        // exe. The short delay lets this response reach the client.
        let launched = std::process::Command::new("cmd.exe")
            .args(["/C", "start", "", "/min", &cmd_path.to_string_lossy()])
            .spawn()
            .is_ok();
        if !launched {
            return Err(err(
                "update_stage_failed",
                format!(
                    "فایل تأیید و آماده شد ولی اجرای update.cmd ناموفق بود: {}",
                    cmd_path.display()
                ),
            ));
        }
        std::thread::spawn(|| {
            std::thread::sleep(std::time::Duration::from_secs(3));
            std::process::exit(0);
        });
        let mut out = check_json(&info);
        out.set("applied", Value::from(true));
        out.set("staged", Value::from(true));
        out.set("sha256", Value::from(actual));
        out.set("staging_dir", Value::from(staging.to_string_lossy().to_string()));
        out.set("installer_launched", Value::from(true));
        out.set("restarting", Value::from(true));
        out.set("signature_verified", Value::from(signature_verified));
        out.set(
            "signature_warning",
            signature_warning.map(Value::from).unwrap_or(Value::Null),
        );
        Ok(out)
    }
    #[cfg(not(windows))]
    {
        let _ = cmd_path;
        Err(err(
            "unsupported",
            "نصب به‌روزرسانی فقط روی ویندوز انجام می‌شود",
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn version_compare() {
        assert!(update_available("0.1.0", "0.2.0"));
        assert!(update_available("0.1.0", "v0.1.1"));
        assert!(!update_available("0.2.0", "0.2.0"));
        assert!(!update_available("0.2.0", "0.1.9"));
        assert!(update_available("0.9.9", "1.0.0"));
        assert_eq!(compare_versions("v1.2", "1.2.0"), 0);
    }

    #[test]
    fn parse_release_picks_assets() {
        let payload = json::parse(
            r#"{"tag_name":"v0.2.0","html_url":"https://github.com/Nima389/muse-desk/releases/tag/v0.2.0","assets":[
              {"name":"other.zip","browser_download_url":"https://github.com/Nima389/muse-desk/releases/download/v0.2.0/other.zip"},
              {"name":"MuseDesk-0.2.0-windows-x64.zip","browser_download_url":"https://github.com/Nima389/muse-desk/releases/download/v0.2.0/MuseDesk-0.2.0-windows-x64.zip"},
              {"name":"SHA256SUMS.txt","browser_download_url":"https://github.com/Nima389/muse-desk/releases/download/v0.2.0/SHA256SUMS.txt"}
            ]}"#,
        )
        .unwrap();
        let info = parse_release(&payload).unwrap();
        assert_eq!(info.latest, "0.2.0");
        assert_eq!(info.asset_name.as_deref(), Some("MuseDesk-0.2.0-windows-x64.zip"));
        assert!(info.sha256_url.is_some());
        assert!(info.sig_url.is_none());
    }

    #[test]
    fn parse_release_prefers_live_zip() {
        let payload = json::parse(
            r#"{"tag_name":"v0.2.0","assets":[
              {"name":"MuseDesk-0.2.0-windows-x64.zip","browser_download_url":"https://github.com/Nima389/muse-desk/releases/download/v0.2.0/MuseDesk-0.2.0-windows-x64.zip"},
              {"name":"MuseDesk-0.2.0-live-windows-x64.zip","browser_download_url":"https://github.com/Nima389/muse-desk/releases/download/v0.2.0/MuseDesk-0.2.0-live-windows-x64.zip"},
              {"name":"MuseDesk-0.2.0-setup.exe","browser_download_url":"https://github.com/Nima389/muse-desk/releases/download/v0.2.0/MuseDesk-0.2.0-setup.exe"}
            ]}"#,
        )
        .unwrap();
        let info = parse_release(&payload).unwrap();
        assert_eq!(
            info.asset_name.as_deref(),
            Some("MuseDesk-0.2.0-live-windows-x64.zip")
        );
    }

    #[test]
    fn parse_release_detects_signature() {
        let payload = json::parse(
            r#"{"tag_name":"v0.3.0","assets":[
              {"name":"MuseDesk-0.3.0-live-windows-x64.zip","browser_download_url":"https://github.com/Nima389/muse-desk/releases/download/v0.3.0/MuseDesk-0.3.0-live-windows-x64.zip"},
              {"name":"MuseDesk-0.3.0-live-windows-x64.zip.sig","browser_download_url":"https://github.com/Nima389/muse-desk/releases/download/v0.3.0/MuseDesk-0.3.0-live-windows-x64.zip.sig"},
              {"name":"SHA256SUMS.txt","browser_download_url":"https://github.com/Nima389/muse-desk/releases/download/v0.3.0/SHA256SUMS.txt"},
              {"name":"SHA256SUMS.txt.sig","browser_download_url":"https://github.com/Nima389/muse-desk/releases/download/v0.3.0/SHA256SUMS.txt.sig"},
              {"name":"other.zip.sig","browser_download_url":"https://github.com/Nima389/muse-desk/releases/download/v0.3.0/other.zip.sig"}
            ]}"#,
        )
        .unwrap();
        let info = parse_release(&payload).unwrap();
        // sig_url is the SHA256SUMS.txt signature; the zip signature is
        // matched to the chosen zip, not to some other zip's .sig.
        assert!(info.sig_url.as_deref().unwrap().ends_with("SHA256SUMS.txt.sig"));
        assert!(info
            .zip_sig_url
            .as_deref()
            .unwrap()
            .ends_with("MuseDesk-0.3.0-live-windows-x64.zip.sig"));
    }

    #[test]
    fn release_tag_validation() {
        for ok in [
            "v0.3.0",
            "0.3.0",
            "v1",
            "v1.2",
            "v1.2.3.4",
            "v0.3.0-beta.1",
            "v0.3.0-rc1",
            "10.20.30",
            "v0.3.x", // suffix class [-a-z0-9.]* per the specified regex; still path/cmd-safe
        ] {
            assert!(validate_release_tag(ok), "should accept {:?}", ok);
        }
        for bad in [
            "",
            "v",
            "vv0.3.0",
            "V0.3.0",
            "v0.3.0-RC1",       // uppercase suffix: outside the whitelist
            "v0.3.0+build",     // '+' is not in [-a-z0-9.]
            "v0.3.0_beta",
            "v0.3.0 ",
            " v0.3.0",
            "v0.3.0\" & calc & \"",
            "v0.3.0&calc",
            "v0.3.0;calc",
            "v0.3.0|calc",
            "v0.3.0%PATH%",
            "v0.3.0$(calc)",
            "v0.3.0`calc`",
            "v0.3.0\ncalc",
            "v0.3.0\rcalc",
            "../../etc/passwd",
            "v0.3.0/../../evil",
            "..",
            "v..",
            "v0..3",
            "v0.3.0.",
            "v0.3.0-",
            "-0.3.0",
            ".0.3.0",
            "v0.3.0\\evil",
            "v0.3.0/evil",
            "v0.3.0'quote",
            "v0.3.0(paren)",
        ] {
            assert!(!validate_release_tag(bad), "should refuse {:?}", bad);
        }
        assert!(!validate_version("v0.3.0"));
        assert!(validate_version("0.3.0"));
        // parse_release refuses an injection tag outright.
        let payload = json::parse(
            r#"{"tag_name":"v0.3.0\" & calc & \"","assets":[]}"#,
        )
        .unwrap();
        assert!(parse_release(&payload).is_err());
    }

    #[test]
    fn asset_name_validation() {
        assert!(validate_asset_name("MuseDesk-0.3.0-live-windows-x64.zip"));
        for bad in [
            "",
            "x.zip\" & calc",
            "x%PATH%.zip",
            "../x.zip",
            "a/b.zip",
            "a\\b.zip",
            "x.zip ",
            "x.exe",
            "x.zip.sig",
            "..zip",
        ] {
            assert!(!validate_asset_name(bad), "should refuse {:?}", bad);
        }
    }

    #[test]
    fn expected_sha256_parsing() {
        let hash = "a".repeat(64);
        let sums = format!("{}  MuseDesk-0.2.0-windows-x64.zip\n{} *other.zip\n", hash, "b".repeat(64));
        assert_eq!(
            expected_sha256(&sums, "MuseDesk-0.2.0-windows-x64.zip").as_deref(),
            Some(hash.as_str())
        );
        assert!(expected_sha256(&sums, "missing.zip").is_none());
        assert!(expected_sha256("not-a-hash  x.zip", "x.zip").is_none());
    }

    #[test]
    fn asset_url_validation() {
        assert!(validate_asset_url(
            "https://github.com/Nima389/muse-desk/releases/download/v0.2.0/MuseDesk.zip"
        )
        .is_ok());
        assert!(validate_asset_url("https://evil.example/MuseDesk.zip").is_err());
        assert!(validate_asset_url(
            "https://github.com/someone-else/muse-desk/releases/download/v0.2.0/x.zip"
        )
        .is_err());
    }

    // ----- Ed25519 / minisign test helpers (test code only) -----
    // A throwaway keypair is generated here, in test code, from the
    // public RFC 8032 test seed. No signing code or private key
    // exists in production code.
    fn unhex(s: &str) -> Vec<u8> {
        hex_decode(s).unwrap()
    }

    fn scalar_add_mod_l(a: &[u64; 4], b: &[u64; 4]) -> [u64; 4] {
        let mut out = [0u64; 4];
        let mut carry = 0u128;
        for i in 0..4 {
            let v = a[i] as u128 + b[i] as u128 + carry;
            out[i] = v as u64;
            carry = v >> 64;
        }
        if !scalar_lt_l(&out) {
            let mut borrow = 0i128;
            for i in 0..4 {
                let v = out[i] as i128 - GROUP_L[i] as i128 - borrow;
                if v < 0 {
                    out[i] = (v + (1i128 << 64)) as u64;
                    borrow = 1;
                } else {
                    out[i] = v as u64;
                    borrow = 0;
                }
            }
        }
        out
    }

    fn scalar_mul_mod_l(a: &[u64; 4], b: &[u64; 4]) -> [u64; 4] {
        let mut result = [0u64; 4];
        let mut addend = *a;
        for i in 0..256 {
            if (b[i / 64] >> (i % 64)) & 1 == 1 {
                result = scalar_add_mod_l(&result, &addend);
            }
            addend = scalar_add_mod_l(&addend, &addend);
        }
        result
    }

    /// RFC 8032 signing, for tests only. Returns (public_key, signature).
    fn test_sign(seed: &[u8; 32], message: &[u8]) -> ([u8; 32], [u8; 64]) {
        let h = sha512(seed);
        let mut a_bytes: [u8; 32] = h[..32].try_into().unwrap();
        a_bytes[0] &= 248;
        a_bytes[31] &= 63;
        a_bytes[31] |= 64;
        let a = fe_from_bytes(&a_bytes);
        let public_key = base_point().mul(&a).encode();
        let mut nonce_input = h[32..].to_vec();
        nonce_input.extend_from_slice(message);
        let r = scalar_reduce512(&sha512(&nonce_input));
        let r_enc = base_point().mul(&r).encode();
        let mut hash_input = Vec::new();
        hash_input.extend_from_slice(&r_enc);
        hash_input.extend_from_slice(&public_key);
        hash_input.extend_from_slice(message);
        let k = scalar_reduce512(&sha512(&hash_input));
        let s = scalar_add_mod_l(&r, &scalar_mul_mod_l(&k, &a));
        let mut signature = [0u8; 64];
        signature[..32].copy_from_slice(&r_enc);
        signature[32..].copy_from_slice(&fe_to_bytes(&s));
        (public_key, signature)
    }

    const TEST_SEED: [u8; 32] = [
        0x9d, 0x61, 0xb1, 0x9d, 0xef, 0xfd, 0x5a, 0x60, 0xba, 0x84, 0x4a, 0xf4, 0x92, 0xec,
        0x2c, 0xc4, 0x44, 0x49, 0xc5, 0x69, 0x7b, 0x32, 0x69, 0x19, 0x70, 0x3b, 0xac, 0x03,
        0x1c, 0xae, 0x7f, 0x60,
    ];
    const TEST_KEY_ID: [u8; 8] = [1, 2, 3, 4, 5, 6, 7, 8];

    fn test_pinned_key() -> PinnedKey {
        let (public_key, _) = test_sign(&TEST_SEED, b"");
        PinnedKey { key_id: TEST_KEY_ID, public_key }
    }

    /// Build a minisign/signify .sig file in test code, the way
    /// scripts/sign-release.sh + minisign/signify would produce it.
    fn test_sig_file(algorithm: &[u8; 2], message: &[u8], trusted: Option<&str>) -> String {
        let signed: Vec<u8> = if algorithm == b"ED" {
            blake2b512(message).to_vec()
        } else {
            message.to_vec()
        };
        let (_, signature) = test_sign(&TEST_SEED, &signed);
        let mut raw = Vec::new();
        raw.extend_from_slice(algorithm);
        raw.extend_from_slice(&TEST_KEY_ID);
        raw.extend_from_slice(&signature);
        let mut out = format!(
            "untrusted comment: signature from minisign secret key\n{}\n",
            b64_encode(&raw)
        );
        if let Some(comment) = trusted {
            let mut global_input = signature.to_vec();
            global_input.extend_from_slice(comment.as_bytes());
            let (_, global) = test_sign(&TEST_SEED, &global_input);
            out.push_str(&format!(
                "trusted comment: {}\n{}\n",
                comment,
                b64_encode(&global)
            ));
        }
        out
    }

    #[test]
    fn sha512_vectors() {
        assert_eq!(
            hex_encode(&sha512(b"")),
            "cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e"
        );
        assert_eq!(
            hex_encode(&sha512(b"abc")),
            "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"
        );
        // Padding boundaries (111/112) and multi-block inputs.
        for (n, expected) in [
            (111usize, "68cffa6d0d76f309c9ce0d35280939f8e25990c43b7b086ccdf709be35b07d4ddba599541ff2b1c19d34ea49aeafb9659adb7ac3c0b078bb30a22d57fc6687ef"),
            (112, "d0865c524d1dddf7c23b799c413f5adcd7caefd3f66a9b49750ec81066012c25a8bcf94ddea6dc525691673097ca40e0101e897fc97218cfdb0704084e2bef4b"),
            (200, "cca3c0276046ef9f2897bdfc3ec330f77f4959914b1462bd581b232ddb3e9aa98acf5f5a2b21c7f49d2e43721daa61a2b5cee6af6052dfeb766e66ddb0d1719c"),
        ] {
            let data: Vec<u8> = (0..n).map(|i| ((i * 7 + 3) % 256) as u8).collect();
            assert_eq!(hex_encode(&sha512(&data)), expected, "len {}", n);
        }
    }

    #[test]
    fn blake2b512_vectors() {
        // RFC 7693 Appendix A ("abc") plus empty and multi-block inputs.
        assert_eq!(
            hex_encode(&blake2b512(b"abc")),
            "ba80a53f981c4d0d6a2797b69f12f6e94c212f14685ac4b74b12bb6fdbffa2d17d87c5392aab792dc252d5de4533cc9518d38aa8dbf1925ab92386edd4009923"
        );
        assert_eq!(
            hex_encode(&blake2b512(b"")),
            "786a02f742015903c6c6fd852552d272912f4740e15847618a86e217f71f5419d25e1031afee585313896444934eb04b903a685b1448b755d56f701afe9be2ce"
        );
        for (n, expected) in [
            (128usize, "2d9e329f42afa3601d646692b81c13e87fcaff5bf15972e9813d7373cb6d181f9599f4d513d4af4fd6ebd37497aceb29aba5ee23ed764d8510b552bd088814fb"),
            (200, "dd82e80ef6e0facfb1ec5ba72c332ce8fad2a6dbbab6f91bd476934b3cd4f9be5032507da1db0ad87480720bb2d674712fc2fc1f0bfabc52dc1f5c4e91cae09e"),
        ] {
            let data: Vec<u8> = (0..n).map(|i| ((i * 7 + 3) % 256) as u8).collect();
            assert_eq!(hex_encode(&blake2b512(&data)), expected, "len {}", n);
        }
    }

    #[test]
    fn ed25519_rfc8032_vectors() {
        // RFC 8032 section 7.1, tests 1-3.
        let vectors: [(&str, &[u8], &str); 3] = [
            (
                "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
                b"",
                "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
            ),
            (
                "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
                &[0x72],
                "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
            ),
            (
                "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",
                &[0xaf, 0x82],
                "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a",
            ),
        ];
        for (pk_hex, msg, sig_hex) in vectors {
            let pk: [u8; 32] = unhex(pk_hex).try_into().unwrap();
            let sig: [u8; 64] = unhex(sig_hex).try_into().unwrap();
            assert!(ed25519_verify(&pk, msg, &sig));
            // Tampered message / signature must fail.
            assert!(!ed25519_verify(&pk, b"tampered", &sig));
            let mut bad = sig;
            bad[10] ^= 1;
            assert!(!ed25519_verify(&pk, msg, &bad));
            let mut bad_s = sig;
            bad_s[40] ^= 1;
            assert!(!ed25519_verify(&pk, msg, &bad_s));
        }
        // The test-only signer reproduces RFC 8032 test 1 exactly.
        let (pk, sig) = test_sign(&TEST_SEED, b"");
        assert_eq!(
            hex_encode(&pk),
            "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
        );
        assert_eq!(
            hex_encode(&sig),
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
        );
    }

    #[test]
    fn ed25519_rejects_malleable_and_small_order() {
        let (pk, sig) = test_sign(&TEST_SEED, b"release");
        assert!(ed25519_verify(&pk, b"release", &sig));
        // S >= L is rejected even if S is exactly L.
        let mut s_is_l = sig;
        s_is_l[32..].copy_from_slice(&fe_to_bytes(&GROUP_L));
        assert!(!ed25519_verify(&pk, b"release", &s_is_l));
        // Identity public key (y = 1, x = 0) is rejected.
        let mut identity = [0u8; 32];
        identity[0] = 1;
        assert!(!ed25519_verify(&identity, b"release", &sig));
        // Identity R is rejected.
        let mut r_identity = sig;
        r_identity[..32].copy_from_slice(&identity);
        assert!(!ed25519_verify(&pk, b"release", &r_identity));
        // Non-canonical y = p encoding is rejected.
        let mut non_canonical = [0xffu8; 32];
        non_canonical[0] = 0xed;
        non_canonical[31] = 0x7f;
        assert!(!ed25519_verify(&non_canonical, b"release", &sig));
        // All-zero public key (the pinned placeholder) never verifies.
        assert!(!ed25519_verify(&[0u8; 32], b"release", &sig));
    }

    #[test]
    fn minisign_and_signify_verification() {
        let pinned = test_pinned_key();
        let sums = b"abc123  MuseDesk-0.3.0-live-windows-x64.zip\n";
        // Minisign default "ED" (prehashed) with trusted comment.
        let ed_sig = test_sig_file(
            b"ED",
            sums,
            Some("timestamp:1700000000\tfile:SHA256SUMS.txt\thashed"),
        );
        assert!(verify_detached_signature(&pinned, sums, ed_sig.as_bytes()).is_ok());
        // Legacy minisign "Ed" (pure) with trusted comment.
        let legacy_sig = test_sig_file(b"Ed", sums, Some("timestamp:1700000000\tfile:SHA256SUMS.txt"));
        assert!(verify_detached_signature(&pinned, sums, legacy_sig.as_bytes()).is_ok());
        // Signify "Ed", two lines, no trusted comment.
        let signify_sig = test_sig_file(b"Ed", sums, None);
        assert!(verify_detached_signature(&pinned, sums, signify_sig.as_bytes()).is_ok());
        // CRLF line endings are accepted.
        let crlf = ed_sig.replace('\n', "\r\n");
        assert!(verify_detached_signature(&pinned, sums, crlf.as_bytes()).is_ok());

        // Tampered message fails for every format.
        for sig in [&ed_sig, &legacy_sig, &signify_sig] {
            assert!(verify_detached_signature(&pinned, b"tampered sums", sig.as_bytes()).is_err());
        }
        // Tampered trusted comment fails the global signature check.
        let tampered_comment = ed_sig.replace("timestamp:1700000000", "timestamp:1700000001");
        assert!(verify_detached_signature(&pinned, sums, tampered_comment.as_bytes()).is_err());
        // Wrong key_id is refused before verification.
        let mut wrong_id = pinned.clone();
        wrong_id.key_id = [9; 8];
        assert!(verify_detached_signature(&wrong_id, sums, ed_sig.as_bytes()).is_err());
        // A different (valid) public key fails verification.
        let mut other_seed = TEST_SEED;
        other_seed[0] ^= 1;
        let (other_pk, _) = test_sign(&other_seed, b"");
        let wrong_key = PinnedKey { key_id: TEST_KEY_ID, public_key: other_pk };
        assert!(verify_detached_signature(&wrong_key, sums, ed_sig.as_bytes()).is_err());
        // Malformed signature files are refused, not ignored.
        for bad in [
            "",
            "not a signature",
            "untrusted comment: x\nAAAA\n",
            "untrusted comment: x\n!!!!\n",
        ] {
            assert!(verify_detached_signature(&pinned, sums, bad.as_bytes()).is_err());
        }
        // Raw 64-byte detached signature fallback.
        let (_, raw_sig) = test_sign(&TEST_SEED, sums);
        assert!(verify_detached_signature(&pinned, sums, &raw_sig).is_ok());
        assert!(verify_detached_signature(&pinned, b"tampered", &raw_sig).is_err());
    }

    #[test]
    fn pinned_key_parsing_and_placeholder() {
        // The committed placeholder parses but is flagged, and no
        // signature verifies against it (fail closed).
        let placeholder = parse_pinned_public_key(PINNED_MINISIGN_PUBKEY_B64).unwrap();
        assert!(placeholder.is_placeholder());
        let sig = test_sig_file(b"ED", b"sums", Some("timestamp:1\tfile:SHA256SUMS.txt\thashed"));
        assert!(verify_detached_signature(&placeholder, b"sums", sig.as_bytes()).is_err());

        // Round-trip a real (test) key through the minisign .pub line.
        let pinned = test_pinned_key();
        let mut raw = Vec::new();
        raw.extend_from_slice(b"Ed");
        raw.extend_from_slice(&pinned.key_id);
        raw.extend_from_slice(&pinned.public_key);
        let parsed = parse_pinned_public_key(&b64_encode(&raw)).unwrap();
        assert_eq!(parsed, pinned);
        assert!(!parsed.is_placeholder());

        assert!(parse_pinned_public_key("not base64!!").is_err());
        assert!(parse_pinned_public_key(&b64_encode(b"Ed short")).is_err());
        let mut wrong_alg = raw.clone();
        wrong_alg[0] = b'X';
        assert!(parse_pinned_public_key(&b64_encode(&wrong_alg)).is_err());
    }
}
