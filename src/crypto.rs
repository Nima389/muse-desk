// Cryptographic primitives implemented from their public specifications
// (FIPS 180-4 SHA-256, RFC 2104 HMAC, RFC 5869 HKDF, RFC 8439
// ChaCha20-Poly1305, RFC 7748 X25519). No external crates.
// Correctness is pinned by standard test vectors in the tests below.

pub fn random_bytes(buf: &mut [u8]) {
    #[cfg(windows)]
    unsafe {
        #[link(name = "advapi32")]
        extern "system" {
            fn SystemFunction036(buf: *mut u8, len: u32) -> i32;
        }
        let ok = SystemFunction036(buf.as_mut_ptr(), buf.len() as u32);
        assert!(ok != 0, "RtlGenRandom failed");
    }
    #[cfg(not(windows))]
    {
        use std::io::Read;
        let mut f = std::fs::File::open("/dev/urandom").expect("urandom");
        f.read_exact(buf).expect("urandom read");
    }
}

pub fn random_vec(n: usize) -> Vec<u8> {
    let mut v = vec![0u8; n];
    random_bytes(&mut v);
    v
}

// ---------- SHA-256 ----------
const K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

pub struct Sha256 {
    state: [u32; 8],
    buf: [u8; 64],
    buf_len: usize,
    total: u64,
}

impl Sha256 {
    pub fn new() -> Self {
        Sha256 {
            state: [
                0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
                0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
            ],
            buf: [0u8; 64],
            buf_len: 0,
            total: 0,
        }
    }
    fn compress(&mut self, block: &[u8]) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([block[i * 4], block[i * 4 + 1], block[i * 4 + 2], block[i * 4 + 3]]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = self.state;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            h = g; g = f; f = e; e = d.wrapping_add(t1);
            d = c; c = b; b = a; a = t1.wrapping_add(t2);
        }
        for (s, v) in self.state.iter_mut().zip([a, b, c, d, e, f, g, h]) {
            *s = s.wrapping_add(v);
        }
    }
    pub fn update(&mut self, mut data: &[u8]) {
        self.total = self.total.wrapping_add(data.len() as u64);
        if self.buf_len > 0 {
            let take = (64 - self.buf_len).min(data.len());
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            data = &data[take..];
            if self.buf_len == 64 {
                let block = self.buf;
                self.compress(&block);
                self.buf_len = 0;
            }
        }
        while data.len() >= 64 {
            self.compress(&data[..64]);
            data = &data[64..];
        }
        if !data.is_empty() {
            self.buf[..data.len()].copy_from_slice(data);
            self.buf_len = data.len();
        }
    }
    pub fn finalize(mut self) -> [u8; 32] {
        let bit_len = self.total.wrapping_mul(8);
        self.update(&[0x80]);
        while self.buf_len != 56 {
            self.update(&[0]);
        }
        // append length without counting it in total (update() already ran;
        // feed raw bytes through the buffer manually)
        self.buf[56..64].copy_from_slice(&bit_len.to_be_bytes());
        let block = self.buf;
        self.compress(&block);
        let mut out = [0u8; 32];
        for (i, s) in self.state.iter().enumerate() {
            out[i * 4..i * 4 + 4].copy_from_slice(&s.to_be_bytes());
        }
        out
    }
}

pub fn sha256(data: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(data);
    h.finalize()
}

pub fn sha256_hex(data: &[u8]) -> String {
    hex_encode(&sha256(data))
}

pub fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut k = [0u8; 64];
    if key.len() > 64 {
        k[..32].copy_from_slice(&sha256(key));
    } else {
        k[..key.len()].copy_from_slice(key);
    }
    let mut inner = Sha256::new();
    let ipad: Vec<u8> = k.iter().map(|b| b ^ 0x36).collect();
    inner.update(&ipad);
    inner.update(data);
    let inner_hash = inner.finalize();
    let mut outer = Sha256::new();
    let opad: Vec<u8> = k.iter().map(|b| b ^ 0x5c).collect();
    outer.update(&opad);
    outer.update(&inner_hash);
    outer.finalize()
}

pub fn hkdf_sha256(ikm: &[u8], salt: &[u8], info: &[u8], out_len: usize) -> Vec<u8> {
    let zero_salt = [0u8; 32];
    let salt = if salt.is_empty() { &zero_salt[..] } else { salt };
    let prk = hmac_sha256(salt, ikm);
    let mut out = Vec::with_capacity(out_len);
    let mut t: Vec<u8> = Vec::new();
    let mut counter = 1u8;
    while out.len() < out_len {
        let mut data = t.clone();
        data.extend_from_slice(info);
        data.push(counter);
        t = hmac_sha256(&prk, &data).to_vec();
        out.extend_from_slice(&t);
        counter += 1;
    }
    out.truncate(out_len);
    out
}

// ---------- ChaCha20-Poly1305 (RFC 8439) ----------
fn quarter_round(s: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
    s[a] = s[a].wrapping_add(s[b]); s[d] ^= s[a]; s[d] = s[d].rotate_left(16);
    s[c] = s[c].wrapping_add(s[d]); s[b] ^= s[c]; s[b] = s[b].rotate_left(12);
    s[a] = s[a].wrapping_add(s[b]); s[d] ^= s[a]; s[d] = s[d].rotate_left(8);
    s[c] = s[c].wrapping_add(s[d]); s[b] ^= s[c]; s[b] = s[b].rotate_left(7);
}

fn chacha20_block(key: &[u8; 32], nonce: &[u8; 12], counter: u32) -> [u8; 64] {
    let mut state = [0u32; 16];
    state[0] = 0x61707865; state[1] = 0x3320646e;
    state[2] = 0x79622d32; state[3] = 0x6b206574;
    for i in 0..8 {
        state[4 + i] = u32::from_le_bytes([key[i * 4], key[i * 4 + 1], key[i * 4 + 2], key[i * 4 + 3]]);
    }
    state[12] = counter;
    for i in 0..3 {
        state[13 + i] = u32::from_le_bytes([nonce[i * 4], nonce[i * 4 + 1], nonce[i * 4 + 2], nonce[i * 4 + 3]]);
    }
    let mut work = state;
    for _ in 0..10 {
        quarter_round(&mut work, 0, 4, 8, 12);
        quarter_round(&mut work, 1, 5, 9, 13);
        quarter_round(&mut work, 2, 6, 10, 14);
        quarter_round(&mut work, 3, 7, 11, 15);
        quarter_round(&mut work, 0, 5, 10, 15);
        quarter_round(&mut work, 1, 6, 11, 12);
        quarter_round(&mut work, 2, 7, 8, 13);
        quarter_round(&mut work, 3, 4, 9, 14);
    }
    let mut out = [0u8; 64];
    for i in 0..16 {
        let v = work[i].wrapping_add(state[i]);
        out[i * 4..i * 4 + 4].copy_from_slice(&v.to_le_bytes());
    }
    out
}

fn chacha20_xor(key: &[u8; 32], nonce: &[u8; 12], counter: u32, data: &mut [u8]) {
    let mut ctr = counter;
    for chunk in data.chunks_mut(64) {
        let ks = chacha20_block(key, nonce, ctr);
        for (b, k) in chunk.iter_mut().zip(ks.iter()) {
            *b ^= k;
        }
        ctr = ctr.wrapping_add(1);
    }
}

struct Poly1305 {
    r: [u64; 5],
    h: [u64; 5],
    pad: [u8; 16],
}

impl Poly1305 {
    fn new(key: &[u8; 32]) -> Self {
        let t0 = u32::from_le_bytes([key[0], key[1], key[2], key[3]]) as u64;
        let t1 = u32::from_le_bytes([key[4], key[5], key[6], key[7]]) as u64;
        let t2 = u32::from_le_bytes([key[8], key[9], key[10], key[11]]) as u64;
        let t3 = u32::from_le_bytes([key[12], key[13], key[14], key[15]]) as u64;
        let r = [
            t0 & 0x3ffffff,
            ((t0 >> 26) | (t1 << 6)) & 0x3ffff03,
            ((t1 >> 20) | (t2 << 12)) & 0x3ffc0ff,
            ((t2 >> 14) | (t3 << 18)) & 0x3f03fff,
            (t3 >> 8) & 0x00fffff,
        ];
        let mut pad = [0u8; 16];
        pad.copy_from_slice(&key[16..32]);
        Poly1305 { r, h: [0; 5], pad }
    }
    fn block(&mut self, msg: &[u8], final_block: bool) {
        let mut buf = [0u8; 16];
        buf[..msg.len()].copy_from_slice(msg);
        let hibit: u64 = if final_block && msg.len() < 16 {
            buf[msg.len()] = 1;
            0
        } else {
            1 << 24
        };
        let t0 = u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]) as u64;
        let t1 = u32::from_le_bytes([buf[4], buf[5], buf[6], buf[7]]) as u64;
        let t2 = u32::from_le_bytes([buf[8], buf[9], buf[10], buf[11]]) as u64;
        let t3 = u32::from_le_bytes([buf[12], buf[13], buf[14], buf[15]]) as u64;
        self.h[0] += t0 & 0x3ffffff;
        self.h[1] += ((t0 >> 26) | (t1 << 6)) & 0x3ffffff;
        self.h[2] += ((t1 >> 20) | (t2 << 12)) & 0x3ffffff;
        self.h[3] += ((t2 >> 14) | (t3 << 18)) & 0x3ffffff;
        self.h[4] += (t3 >> 8) | hibit;
        // h *= r (mod 2^130 - 5), donna-32 style
        let r = self.r;
        let s = [0, r[1] * 5, r[2] * 5, r[3] * 5, r[4] * 5];
        let h = self.h;
        let mut d = [0u64; 5];
        d[0] = h[0] * r[0] + h[1] * s[4] + h[2] * s[3] + h[3] * s[2] + h[4] * s[1];
        d[1] = h[0] * r[1] + h[1] * r[0] + h[2] * s[4] + h[3] * s[3] + h[4] * s[2];
        d[2] = h[0] * r[2] + h[1] * r[1] + h[2] * r[0] + h[3] * s[4] + h[4] * s[3];
        d[3] = h[0] * r[3] + h[1] * r[2] + h[2] * r[1] + h[3] * r[0] + h[4] * s[4];
        d[4] = h[0] * r[4] + h[1] * r[3] + h[2] * r[2] + h[3] * r[1] + h[4] * r[0];
        // partial reduction
        let mut c: u64;
        c = d[1] >> 26; self.h[1] = d[1] & 0x3ffffff; d[2] += c;
        c = d[2] >> 26; self.h[2] = d[2] & 0x3ffffff; d[3] += c;
        c = d[3] >> 26; self.h[3] = d[3] & 0x3ffffff; d[4] += c;
        c = d[4] >> 26; self.h[4] = d[4] & 0x3ffffff; d[0] += c * 5;
        c = d[0] >> 26; self.h[0] = d[0] & 0x3ffffff; self.h[1] += c;
    }
    fn tag(mut self, data: &[u8]) -> [u8; 16] {
        let mut chunks = data.chunks_exact(16);
        for chunk in &mut chunks {
            self.block(chunk, false);
        }
        let rem = chunks.remainder();
        if !rem.is_empty() {
            self.block(rem, true);
        }
        // full carry
        let mut h = self.h;
        let mut c: u64;
        c = h[1] >> 26; h[1] &= 0x3ffffff; h[2] += c;
        c = h[2] >> 26; h[2] &= 0x3ffffff; h[3] += c;
        c = h[3] >> 26; h[3] &= 0x3ffffff; h[4] += c;
        c = h[4] >> 26; h[4] &= 0x3ffffff; h[0] += c * 5;
        c = h[0] >> 26; h[0] &= 0x3ffffff; h[1] += c;
        // compute h + -p and select
        let mut g = [0u64; 5];
        g[0] = h[0] + 5; c = g[0] >> 26; g[0] &= 0x3ffffff;
        g[1] = h[1] + c; c = g[1] >> 26; g[1] &= 0x3ffffff;
        g[2] = h[2] + c; c = g[2] >> 26; g[2] &= 0x3ffffff;
        g[3] = h[3] + c; c = g[3] >> 26; g[3] &= 0x3ffffff;
        g[4] = h[4].wrapping_add(c).wrapping_sub(1 << 26);
        // if h >= p then g[4] didn't borrow (top bit clear)
        let mask = (g[4] >> 63).wrapping_sub(1); // all ones if h>=p
        let nmask = !mask;
        for i in 0..5 {
            h[i] = (h[i] & nmask) | (g[i] & mask);
        }
        // serialize h mod 2^128
        let h0 = h[0] | (h[1] << 26);
        let h1 = (h[1] >> 6) | (h[2] << 20);
        let h2 = (h[2] >> 12) | (h[3] << 14);
        let h3 = (h[3] >> 18) | (h[4] << 8);
        let mut out = [0u8; 16];
        let words = [h0 as u32, h1 as u32, h2 as u32, h3 as u32];
        let mut carry = 0u64;
        for i in 0..4 {
            let p = u32::from_le_bytes([
                self.pad[i * 4], self.pad[i * 4 + 1], self.pad[i * 4 + 2], self.pad[i * 4 + 3],
            ]) as u64;
            let v = words[i] as u64 + p + carry;
            out[i * 4..i * 4 + 4].copy_from_slice(&(v as u32).to_le_bytes());
            carry = v >> 32;
        }
        out
    }
}

fn poly1305_mac(key: &[u8; 32], aad: &[u8], ciphertext: &[u8]) -> [u8; 16] {
    let mut data = Vec::with_capacity(aad.len() + ciphertext.len() + 32);
    data.extend_from_slice(aad);
    while data.len() % 16 != 0 {
        data.push(0);
    }
    data.extend_from_slice(ciphertext);
    while (data.len() - ((aad.len() + 15) / 16 * 16)) % 16 != 0 {
        data.push(0);
    }
    data.extend_from_slice(&(aad.len() as u64).to_le_bytes());
    data.extend_from_slice(&(ciphertext.len() as u64).to_le_bytes());
    Poly1305::new(key).tag(&data)
}

pub fn aead_encrypt(key: &[u8; 32], nonce: &[u8; 12], aad: &[u8], plaintext: &[u8]) -> Vec<u8> {
    let poly_key_full = chacha20_block(key, nonce, 0);
    let mut poly_key = [0u8; 32];
    poly_key.copy_from_slice(&poly_key_full[..32]);
    let mut ct = plaintext.to_vec();
    chacha20_xor(key, nonce, 1, &mut ct);
    let tag = poly1305_mac(&poly_key, aad, &ct);
    ct.extend_from_slice(&tag);
    ct
}

pub fn aead_decrypt(key: &[u8; 32], nonce: &[u8; 12], aad: &[u8], ct_and_tag: &[u8]) -> Option<Vec<u8>> {
    if ct_and_tag.len() < 16 {
        return None;
    }
    let (ct, tag) = ct_and_tag.split_at(ct_and_tag.len() - 16);
    let poly_key_full = chacha20_block(key, nonce, 0);
    let mut poly_key = [0u8; 32];
    poly_key.copy_from_slice(&poly_key_full[..32]);
    let expected = poly1305_mac(&poly_key, aad, ct);
    // constant-time compare
    let mut diff = 0u8;
    for i in 0..16 {
        diff |= expected[i] ^ tag[i];
    }
    if diff != 0 {
        return None;
    }
    let mut pt = ct.to_vec();
    chacha20_xor(key, nonce, 1, &mut pt);
    Some(pt)
}

// ---------- X25519 (RFC 7748) ----------
// Field elements as 4 little-endian u64 limbs, always reduced mod p = 2^255-19.
type Fe = [u64; 4];
const P: Fe = [0xffffffffffffffed, 0xffffffffffffffff, 0xffffffffffffffff, 0x7fffffffffffffff];

fn fe_add(a: &Fe, b: &Fe) -> Fe {
    let mut out = [0u64; 4];
    let mut carry = 0u128;
    for i in 0..4 {
        let v = a[i] as u128 + b[i] as u128 + carry;
        out[i] = v as u64;
        carry = v >> 64;
    }
    // out < 2p; subtract p if >= p
    fe_cond_sub_p(&out)
}

fn fe_cond_sub_p(a: &Fe) -> Fe {
    // compute a - p; if it borrows, a < p, keep a
    let mut out = [0u64; 4];
    let mut borrow = 0i128;
    for i in 0..4 {
        let v = a[i] as i128 - P[i] as i128 - borrow;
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

fn fe_sub(a: &Fe, b: &Fe) -> Fe {
    // a - b mod p, both reduced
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
        // add p
        let mut carry = 0u128;
        for i in 0..4 {
            let v = out[i] as u128 + P[i] as u128 + carry;
            out[i] = v as u64;
            carry = v >> 64;
        }
    }
    out
}

fn fe_mul(a: &Fe, b: &Fe) -> Fe {
    // schoolbook into 8 limbs
    let mut t = [0u128; 8];
    for i in 0..4 {
        let mut carry = 0u128;
        for j in 0..4 {
            let v = a[i] as u128 * b[j] as u128 + t[i + j] + carry;
            t[i + j] = v & 0xffffffffffffffff;
            carry = v >> 64;
        }
        t[i + 4] += carry;
    }
    // fold: 2^256 ≡ 38 (mod p)
    // result = lo + hi*38, repeat until fits
    let mut limbs = [0u64; 8];
    for i in 0..8 {
        limbs[i] = t[i] as u64;
    }
    loop {
        if limbs[4..].iter().all(|&x| x == 0) {
            break;
        }
        let mut acc = [0u128; 5];
        for i in 0..4 {
            acc[i] += limbs[i] as u128;
        }
        for i in 0..4 {
            acc[i] += limbs[i + 4] as u128 * 38;
        }
        // normalize carries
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
    let out = [limbs[0], limbs[1], limbs[2], limbs[3]];
    // out < 2^256; may be >= p (but < p + something small after folding?).
    // Since inputs < p, product < p^2, after folding value < 2^256 and
    // congruent; subtract p up to a few times to fully reduce.
    let mut r = out;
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

fn fe_inv(a: &Fe) -> Fe {
    // a^(p-2); p-2 = 2^255 - 21
    let exp: Fe = [0xffffffffffffffeb, 0xffffffffffffffff, 0xffffffffffffffff, 0x7fffffffffffffff];
    let mut result: Fe = [1, 0, 0, 0];
    for i in (0..255).rev() {
        result = fe_sq(&result);
        let bit = (exp[i / 64] >> (i % 64)) & 1;
        if bit == 1 {
            result = fe_mul(&result, a);
        }
    }
    result
}

fn fe_cswap(a: &mut Fe, b: &mut Fe, swap: u64) {
    let mask = 0u64.wrapping_sub(swap);
    for i in 0..4 {
        let t = mask & (a[i] ^ b[i]);
        a[i] ^= t;
        b[i] ^= t;
    }
}

fn fe_from_bytes(b: &[u8; 32]) -> Fe {
    let mut out = [0u64; 4];
    for i in 0..4 {
        out[i] = u64::from_le_bytes([
            b[i * 8], b[i * 8 + 1], b[i * 8 + 2], b[i * 8 + 3],
            b[i * 8 + 4], b[i * 8 + 5], b[i * 8 + 6], b[i * 8 + 7],
        ]);
    }
    out[3] &= 0x7fffffffffffffff;
    fe_cond_sub_p(&out)
}

fn fe_to_bytes(a: &Fe) -> [u8; 32] {
    let r = fe_cond_sub_p(a);
    let mut out = [0u8; 32];
    for i in 0..4 {
        out[i * 8..i * 8 + 8].copy_from_slice(&r[i].to_le_bytes());
    }
    out
}

pub fn x25519(scalar: &[u8; 32], u_bytes: &[u8; 32]) -> [u8; 32] {
    let mut k = *scalar;
    k[0] &= 248;
    k[31] &= 127;
    k[31] |= 64;
    let x1 = fe_from_bytes(u_bytes);
    let mut x2: Fe = [1, 0, 0, 0];
    let mut z2: Fe = [0, 0, 0, 0];
    let mut x3 = x1;
    let mut z3: Fe = [1, 0, 0, 0];
    let mut swap = 0u64;
    let a24: Fe = [121665, 0, 0, 0]; // (486662-2)/4
    for t in (0..255).rev() {
        let bit = ((k[t / 8] >> (t % 8)) & 1) as u64;
        swap ^= bit;
        fe_cswap(&mut x2, &mut x3, swap);
        fe_cswap(&mut z2, &mut z3, swap);
        swap = bit;
        let a = fe_add(&x2, &z2);
        let aa = fe_sq(&a);
        let b = fe_sub(&x2, &z2);
        let bb = fe_sq(&b);
        let e = fe_sub(&aa, &bb);
        let c = fe_add(&x3, &z3);
        let d = fe_sub(&x3, &z3);
        let da = fe_mul(&d, &a);
        let cb = fe_mul(&c, &b);
        let da_plus_cb = fe_add(&da, &cb);
        let da_minus_cb = fe_sub(&da, &cb);
        x3 = fe_sq(&da_plus_cb);
        z3 = fe_mul(&x1, &fe_sq(&da_minus_cb));
        x2 = fe_mul(&aa, &bb);
        let a24e = fe_mul(&a24, &e);
        let aa_plus = fe_add(&aa, &a24e);
        z2 = fe_mul(&e, &aa_plus);
    }
    fe_cswap(&mut x2, &mut x3, swap);
    fe_cswap(&mut z2, &mut z3, swap);
    let result = fe_mul(&x2, &fe_inv(&z2));
    fe_to_bytes(&result)
}

pub fn x25519_public(private: &[u8; 32]) -> [u8; 32] {
    let mut base = [0u8; 32];
    base[0] = 9;
    x25519(private, &base)
}

pub fn is_zero(b: &[u8]) -> bool {
    b.iter().fold(0u8, |acc, x| acc | x) == 0
}

// ---------- encodings ----------
pub fn hex_encode(data: &[u8]) -> String {
    let mut s = String::with_capacity(data.len() * 2);
    for b in data {
        s.push_str(&format!("{:02x}", b));
    }
    s
}

#[allow(dead_code)]
pub fn hex_decode(s: &str) -> Option<Vec<u8>> {
    if s.len() % 2 != 0 {
        return None;
    }
    let mut out = Vec::with_capacity(s.len() / 2);
    let bytes = s.as_bytes();
    for i in (0..bytes.len()).step_by(2) {
        let hi = (bytes[i] as char).to_digit(16)?;
        let lo = (bytes[i + 1] as char).to_digit(16)?;
        out.push((hi * 16 + lo) as u8);
    }
    Some(out)
}

const B64: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

pub fn b64_encode(data: &[u8]) -> String {
    let mut out = String::new();
    for chunk in data.chunks(3) {
        let b = [chunk[0], *chunk.get(1).unwrap_or(&0), *chunk.get(2).unwrap_or(&0)];
        let n = ((b[0] as u32) << 16) | ((b[1] as u32) << 8) | b[2] as u32;
        out.push(B64[(n >> 18) as usize & 63] as char);
        out.push(B64[(n >> 12) as usize & 63] as char);
        out.push(if chunk.len() > 1 { B64[(n >> 6) as usize & 63] as char } else { '=' });
        out.push(if chunk.len() > 2 { B64[n as usize & 63] as char } else { '=' });
    }
    out
}

pub fn b64_decode(s: &str) -> Option<Vec<u8>> {
    let mut vals = Vec::new();
    for c in s.bytes() {
        if c == b'=' || c == b'\n' || c == b'\r' || c == b' ' {
            continue;
        }
        let v = B64.iter().position(|&x| x == c)? as u32;
        vals.push(v);
    }
    let mut out = Vec::new();
    for chunk in vals.chunks(4) {
        if chunk.len() < 2 {
            return None;
        }
        let mut n: u32 = 0;
        for i in 0..4 {
            n = (n << 6) | chunk.get(i).copied().unwrap_or(0);
        }
        out.push((n >> 16) as u8);
        if chunk.len() > 2 {
            out.push((n >> 8) as u8);
        }
        if chunk.len() > 3 {
            out.push(n as u8);
        }
    }
    Some(out)
}

const B32: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

pub fn b32_encode_grouped(data: &[u8]) -> String {
    let mut out = String::new();
    let mut bits = 0u32;
    let mut nbits = 0;
    for &b in data {
        bits = (bits << 8) | b as u32;
        nbits += 8;
        while nbits >= 5 {
            nbits -= 5;
            out.push(B32[((bits >> nbits) & 31) as usize] as char);
        }
    }
    if nbits > 0 {
        out.push(B32[((bits << (5 - nbits)) & 31) as usize] as char);
    }
    // group by 4 with dashes
    let mut grouped = String::new();
    for (i, c) in out.chars().enumerate() {
        if i > 0 && i % 4 == 0 {
            grouped.push('-');
        }
        grouped.push(c);
    }
    grouped
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unhex(s: &str) -> Vec<u8> {
        hex_decode(s).unwrap()
    }

    #[test]
    fn sha256_vectors() {
        assert_eq!(
            hex_encode(&sha256(b"")),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            hex_encode(&sha256(b"abc")),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        // 1,000,000 x 'a' (streaming across blocks)
        let mut h = Sha256::new();
        for _ in 0..1000 {
            h.update(&[b'a'; 1000]);
        }
        assert_eq!(
            hex_encode(&h.finalize()),
            "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0"
        );
    }

    #[test]
    fn hmac_vector() {
        // RFC 4231 test case 1
        let key = vec![0x0bu8; 20];
        assert_eq!(
            hex_encode(&hmac_sha256(&key, b"Hi There")),
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
        );
    }

    #[test]
    fn hkdf_vector() {
        // RFC 5869 test case 1
        let ikm = vec![0x0bu8; 22];
        let salt = unhex("000102030405060708090a0b0c");
        let info = unhex("f0f1f2f3f4f5f6f7f8f9");
        let okm = hkdf_sha256(&ikm, &salt, &info, 42);
        assert_eq!(
            hex_encode(&okm),
            "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"
        );
    }

    #[test]
    fn chacha_poly_aead_vector() {
        // RFC 8439 section A.5
        let key_v = unhex("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f");
        let nonce_v = unhex("070000004041424344454647");
        let aad = unhex("50515253c0c1c2c3c4c5c6c7");
        let pt = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
        let mut key = [0u8; 32];
        key.copy_from_slice(&key_v);
        let mut nonce = [0u8; 12];
        nonce.copy_from_slice(&nonce_v);
        let ct = aead_encrypt(&key, &nonce, &aad, pt);
        assert_eq!(
            hex_encode(&ct),
            "d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d63dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b3692ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc3ff4def08e4b7a9de576d26586cec64b61161ae10b594f09e26a7e902ecbd0600691"
        );
        let back = aead_decrypt(&key, &nonce, &aad, &ct).unwrap();
        assert_eq!(back, pt);
        // tamper detection
        let mut bad = ct.clone();
        bad[0] ^= 1;
        assert!(aead_decrypt(&key, &nonce, &aad, &bad).is_none());
    }

    #[test]
    fn x25519_vectors() {
        // RFC 7748
        let alice_priv = unhex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
        let alice_pub = unhex("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a");
        let mut ap = [0u8; 32];
        ap.copy_from_slice(&alice_priv);
        assert_eq!(hex_encode(&x25519_public(&ap)), hex_encode(&alice_pub));
        // RFC 7748 iterated test (1 iteration)
        let mut k = [0u8; 32];
        k[0] = 9;
        let mut u = [0u8; 32];
        u[0] = 9;
        let out = x25519(&k, &u);
        assert_eq!(
            hex_encode(&out),
            "422c8e7a6227d7bca1350b3e2bb7279f7897b87bb6854b783c60e80311ae3079"
        );
    }

    #[test]
    fn encodings() {
        assert_eq!(b64_encode(b"hello world"), "aGVsbG8gd29ybGQ=");
        assert_eq!(b64_decode("aGVsbG8gd29ybGQ=").unwrap(), b"hello world");
        assert_eq!(b32_encode_grouped(&[0u8; 16]), "AAAA-AAAA-AAAA-AAAA-AAAA-AAAA-AA");
    }
}
