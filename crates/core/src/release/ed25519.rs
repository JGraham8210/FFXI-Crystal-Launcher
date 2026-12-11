//! RFC 8032 Ed25519 signature verification and RFC 6234 SHA-512.

const MASK51: u64 = (1u64 << 51) - 1;

/// Curve25519 group order `L = 2^252 + 27742317777372353535851937790883648493` (little-endian).
const ORDER_L: [u64; 4] = [
    0x5812_631a_5cf5_d3ed,
    0x14de_f9de_a2f7_9cd6,
    0x0000_0000_0000_0000,
    0x1000_0000_0000_0000,
];

/// Strictly verify an RFC 8032 Ed25519 signature (`[S]B == R + [k]A`).
pub(super) fn verify(public_key: &[u8; 32], message: &[u8], signature: &[u8; 64]) -> bool {
    let Some(a_point) = ExtPoint::decompress(public_key) else {
        return false;
    };
    let mut r_bytes = [0u8; 32];
    let mut s_bytes = [0u8; 32];
    r_bytes.copy_from_slice(&signature[..32]);
    s_bytes.copy_from_slice(&signature[32..]);
    if !scalar_is_canonical(&s_bytes) {
        return false;
    }
    let Some(r_point) = ExtPoint::decompress(&r_bytes) else {
        return false;
    };
    let Some(bp) = ExtPoint::basepoint() else {
        return false;
    };
    let digest = sha512_parts(&[&r_bytes, public_key, message]);
    let k = reduce_mod_l(&digest);
    let lhs = bp.scalar_mul(&s_bytes);
    let rhs = r_point.add(&a_point.scalar_mul(&k));
    lhs.eq_projective(&rhs)
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct Fe([u64; 5]);

impl Fe {
    const ZERO: Self = Self([0, 0, 0, 0, 0]);
    const ONE: Self = Self([1, 0, 0, 0, 0]);

    const fn from_u64(v: u64) -> Self {
        Self([v & MASK51, v >> 51, 0, 0, 0])
    }

    fn carry(mut h: [u64; 5]) -> Self {
        for _ in 0..2 {
            let c0 = h[0] >> 51;
            h[0] &= MASK51;
            h[1] += c0;
            let c1 = h[1] >> 51;
            h[1] &= MASK51;
            h[2] += c1;
            let c2 = h[2] >> 51;
            h[2] &= MASK51;
            h[3] += c2;
            let c3 = h[3] >> 51;
            h[3] &= MASK51;
            h[4] += c3;
            let c4 = h[4] >> 51;
            h[4] &= MASK51;
            h[0] += c4 * 19;
        }
        Self(h)
    }

    fn add(&self, rhs: &Self) -> Self {
        Self::carry([
            self.0[0] + rhs.0[0],
            self.0[1] + rhs.0[1],
            self.0[2] + rhs.0[2],
            self.0[3] + rhs.0[3],
            self.0[4] + rhs.0[4],
        ])
    }

    fn sub(&self, rhs: &Self) -> Self {
        // Add 2*p before subtracting to stay strictly non-negative.
        const TWO_P0: u64 = 2 * ((1u64 << 51) - 19);
        const TWO_P: u64 = 2 * ((1u64 << 51) - 1);
        Self::carry([
            (self.0[0] + TWO_P0) - rhs.0[0],
            (self.0[1] + TWO_P) - rhs.0[1],
            (self.0[2] + TWO_P) - rhs.0[2],
            (self.0[3] + TWO_P) - rhs.0[3],
            (self.0[4] + TWO_P) - rhs.0[4],
        ])
    }

    fn neg(&self) -> Self {
        Self::ZERO.sub(self)
    }

    fn mul(&self, rhs: &Self) -> Self {
        let a = self.0.map(u128::from);
        let b = rhs.0.map(u128::from);
        let b1_19 = b[1] * 19;
        let b2_19 = b[2] * 19;
        let b3_19 = b[3] * 19;
        let b4_19 = b[4] * 19;

        let mut h0 = a[0] * b[0] + a[1] * b4_19 + a[2] * b3_19 + a[3] * b2_19 + a[4] * b1_19;
        let mut h1 = a[0] * b[1] + a[1] * b[0] + a[2] * b4_19 + a[3] * b3_19 + a[4] * b2_19;
        let mut h2 = a[0] * b[2] + a[1] * b[1] + a[2] * b[0] + a[3] * b4_19 + a[4] * b3_19;
        let mut h3 = a[0] * b[3] + a[1] * b[2] + a[2] * b[1] + a[3] * b[0] + a[4] * b4_19;
        let mut h4 = a[0] * b[4] + a[1] * b[3] + a[2] * b[2] + a[3] * b[1] + a[4] * b[0];

        let m = u128::from(MASK51);
        for _ in 0..2 {
            let c0 = h0 >> 51;
            h0 &= m;
            h1 += c0;
            let c1 = h1 >> 51;
            h1 &= m;
            h2 += c1;
            let c2 = h2 >> 51;
            h2 &= m;
            h3 += c2;
            let c3 = h3 >> 51;
            h3 &= m;
            h4 += c3;
            let c4 = h4 >> 51;
            h4 &= m;
            h0 += c4 * 19;
        }
        Self([h0 as u64, h1 as u64, h2 as u64, h3 as u64, h4 as u64])
    }

    fn sq(&self) -> Self {
        self.mul(self)
    }

    fn sq_n(&self, n: usize) -> Self {
        let mut x = *self;
        for _ in 0..n {
            x = x.sq();
        }
        x
    }

    /// Raise `self` to `2^252 - 3 = (p - 5) / 8`.
    fn pow22523(&self) -> Self {
        let x2 = self.sq().mul(self); // 2^2 - 1
        let x4 = x2.sq_n(2).mul(&x2); // 2^4 - 1
        let x5 = x4.sq().mul(self); // 2^5 - 1
        let x10 = x5.sq_n(5).mul(&x5); // 2^10 - 1
        let x20 = x10.sq_n(10).mul(&x10); // 2^20 - 1
        let x40 = x20.sq_n(20).mul(&x20); // 2^40 - 1
        let x50 = x40.sq_n(10).mul(&x10); // 2^50 - 1
        let x100 = x50.sq_n(50).mul(&x50); // 2^100 - 1
        let x200 = x100.sq_n(100).mul(&x100); // 2^200 - 1
        let x250 = x200.sq_n(50).mul(&x50); // 2^250 - 1
        x250.sq_n(2).mul(self) // 2^252 - 3
    }

    /// Multiplicative inverse `self^(p - 2)` in `GF(2^255 - 19)`.
    fn invert(&self) -> Self {
        // p - 2 = 2^255 - 21 = 8 * (2^252 - 3) + 3
        let z3 = self.sq().mul(self);
        self.pow22523().sq_n(3).mul(&z3)
    }

    fn from_bytes_canonical(b: &[u8; 32]) -> Option<Self> {
        // Bit 255 must be cleared by caller; verify value < 2^255 - 19.
        if b[31] >= 0x80
            || (b[31] == 0x7f && b[1..31].iter().all(|&x| x == 0xff) && b[0] >= 0xed)
        {
            return None;
        }
        let load = |off: usize| -> u64 {
            let mut w = [0u8; 8];
            w.copy_from_slice(&b[off..off + 8]);
            u64::from_le_bytes(w)
        };
        Some(Self([
            load(0) & MASK51,
            (load(6) >> 3) & MASK51,
            (load(12) >> 6) & MASK51,
            (load(19) >> 1) & MASK51,
            (load(24) >> 12) & MASK51,
        ]))
    }

    fn to_bytes(self) -> [u8; 32] {
        let mut h = Self::carry(self.0).0;
        let mut q = (h[0] + 19) >> 51;
        q = (h[1] + q) >> 51;
        q = (h[2] + q) >> 51;
        q = (h[3] + q) >> 51;
        q = (h[4] + q) >> 51;
        h[0] += 19 * q;
        let c0 = h[0] >> 51;
        h[0] &= MASK51;
        h[1] += c0;
        let c1 = h[1] >> 51;
        h[1] &= MASK51;
        h[2] += c1;
        let c2 = h[2] >> 51;
        h[2] &= MASK51;
        h[3] += c2;
        let c3 = h[3] >> 51;
        h[3] &= MASK51;
        h[4] += c3;
        h[4] &= MASK51;

        let mut out = [0u8; 32];
        out[0..8].copy_from_slice(&(h[0] | (h[1] << 51)).to_le_bytes());
        out[8..16].copy_from_slice(&((h[1] >> 13) | (h[2] << 38)).to_le_bytes());
        out[16..24].copy_from_slice(&((h[2] >> 26) | (h[3] << 25)).to_le_bytes());
        out[24..32].copy_from_slice(&((h[3] >> 39) | (h[4] << 12)).to_le_bytes());
        out
    }

    fn eq_fe(&self, rhs: &Self) -> bool {
        self.to_bytes() == rhs.to_bytes()
    }

    fn is_zero(&self) -> bool {
        self.to_bytes() == [0u8; 32]
    }

    fn curve_d() -> Self {
        Self::from_u64(121_665)
            .neg()
            .mul(&Self::from_u64(121_666).invert())
    }

    fn sqrt_m1() -> Self {
        // 2^((p - 1) / 4) = 2^(2 * (2^252 - 3) + 1)
        let two = Self::from_u64(2);
        two.pow22523().sq().mul(&two)
    }
}

#[derive(Clone, Copy)]
struct ExtPoint {
    x: Fe,
    y: Fe,
    z: Fe,
    t: Fe,
}

impl ExtPoint {
    const IDENTITY: Self = Self {
        x: Fe::ZERO,
        y: Fe::ONE,
        z: Fe::ONE,
        t: Fe::ZERO,
    };

    fn basepoint() -> Option<Self> {
        let y = Fe::from_u64(4).mul(&Fe::from_u64(5).invert());
        let mut enc = y.to_bytes();
        enc[31] &= 0x7f; // Bx is even (RFC 8032 §5.1)
        Self::decompress(&enc)
    }

    fn decompress(bytes: &[u8; 32]) -> Option<Self> {
        let sign = bytes[31] >> 7;
        let mut y_bytes = *bytes;
        y_bytes[31] &= 0x7f;
        let y = Fe::from_bytes_canonical(&y_bytes)?;
        let y2 = y.sq();
        let u = y2.sub(&Fe::ONE);
        let v = Fe::curve_d().mul(&y2).add(&Fe::ONE);
        let v3 = v.sq().mul(&v);
        let v7 = v3.sq().mul(&v);
        let mut x = u.mul(&v3).mul(&u.mul(&v7).pow22523());
        let vx2 = v.mul(&x.sq());
        if vx2.eq_fe(&u) {
            // Exact square root
        } else if vx2.eq_fe(&u.neg()) {
            x = x.mul(&Fe::sqrt_m1());
        } else {
            return None;
        }
        if x.is_zero() && sign == 1 {
            return None;
        }
        if (x.to_bytes()[0] & 1) != sign {
            x = x.neg();
        }
        Some(Self {
            x,
            y,
            z: Fe::ONE,
            t: x.mul(&y),
        })
    }

    /// Complete unified addition on twisted Edwards curve `a = -1`.
    fn add(&self, q: &Self) -> Self {
        let a = self.y.sub(&self.x).mul(&q.y.sub(&q.x));
        let b = self.y.add(&self.x).mul(&q.y.add(&q.x));
        let c = Fe::curve_d().add(&Fe::curve_d()).mul(&self.t).mul(&q.t);
        let d = self.z.add(&self.z).mul(&q.z);
        let e = b.sub(&a);
        let f = d.sub(&c);
        let g = d.add(&c);
        let h = b.add(&a);
        Self {
            x: e.mul(&f),
            y: g.mul(&h),
            t: e.mul(&h),
            z: f.mul(&g),
        }
    }

    fn scalar_mul(&self, scalar_le: &[u8; 32]) -> Self {
        let mut acc = Self::IDENTITY;
        let mut base = *self;
        for &byte in scalar_le {
            for bit in 0..8 {
                if ((byte >> bit) & 1) == 1 {
                    acc = acc.add(&base);
                }
                base = base.add(&base);
            }
        }
        acc
    }

    fn eq_projective(&self, other: &Self) -> bool {
        self.x.mul(&other.z).eq_fe(&other.x.mul(&self.z))
            && self.y.mul(&other.z).eq_fe(&other.y.mul(&self.z))
    }
}

fn scalar_is_canonical(s: &[u8; 32]) -> bool {
    let chunks = s.as_chunks::<8>().0;
    let words = [
        u64::from_le_bytes(chunks[0]),
        u64::from_le_bytes(chunks[1]),
        u64::from_le_bytes(chunks[2]),
        u64::from_le_bytes(chunks[3]),
    ];
    for i in (0..4).rev() {
        if words[i] < ORDER_L[i] {
            return true;
        }
        if words[i] > ORDER_L[i] {
            return false;
        }
    }
    false // equal to L is non-canonical
}

fn reduce_mod_l(digest: &[u8; 64]) -> [u8; 32] {
    let mut rem = [0u64; 5];
    for bit in (0..512).rev() {
        let b = u64::from((digest[bit / 8] >> (bit % 8)) & 1);
        let mut carry = b;
        for w in &mut rem {
            let next = *w >> 63;
            *w = (*w << 1) | carry;
            carry = next;
        }
        let ge = rem[4] > 0 || {
            let mut res = true;
            for i in (0..4).rev() {
                if rem[i] != ORDER_L[i] {
                    res = rem[i] > ORDER_L[i];
                    break;
                }
            }
            res
        };
        if ge {
            let mut borrow = 0u64;
            for i in 0..4 {
                let (d1, b1) = rem[i].overflowing_sub(ORDER_L[i]);
                let (d2, b2) = d1.overflowing_sub(borrow);
                rem[i] = d2;
                borrow = u64::from(b1 || b2);
            }
            rem[4] = rem[4].wrapping_sub(borrow);
        }
    }
    let mut out = [0u8; 32];
    for i in 0..4 {
        out[i * 8..(i + 1) * 8].copy_from_slice(&rem[i].to_le_bytes());
    }
    out
}

const K512: [u64; 80] = [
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

fn sha512_parts(parts: &[&[u8]]) -> [u8; 64] {
    let mut h: [u64; 8] = [
        0x6a09e667f3bcc908,
        0xbb67ae8584caa73b,
        0x3c6ef372fe94f82b,
        0xa54ff53a5f1d36f1,
        0x510e527fade682d1,
        0x9b05688c2b3e6c1f,
        0x1f83d9abfb41bd6b,
        0x5be0cd19137e2179,
    ];
    let mut buf = [0u8; 128];
    let mut buf_len = 0usize;
    let mut total_bytes = 0u128;

    for &part in parts {
        total_bytes += part.len() as u128;
        let mut slice = part;
        if buf_len > 0 {
            let take = (128 - buf_len).min(slice.len());
            buf[buf_len..buf_len + take].copy_from_slice(&slice[..take]);
            buf_len += take;
            slice = &slice[take..];
            if buf_len == 128 {
                compress512(&mut h, &buf);
                buf_len = 0;
            }
        }
        let (blocks, rem) = slice.as_chunks::<128>();
        for block in blocks {
            compress512(&mut h, block);
        }
        if !rem.is_empty() {
            buf[..rem.len()].copy_from_slice(rem);
            buf_len = rem.len();
        }
    }

    buf[buf_len] = 0x80;
    buf_len += 1;
    if buf_len > 112 {
        buf[buf_len..].fill(0);
        compress512(&mut h, &buf);
        buf.fill(0);
    } else {
        buf[buf_len..112].fill(0);
    }
    buf[112..128].copy_from_slice(&(total_bytes * 8).to_be_bytes());
    compress512(&mut h, &buf);

    let mut out = [0u8; 64];
    for (i, word) in h.iter().enumerate() {
        out[i * 8..(i + 1) * 8].copy_from_slice(&word.to_be_bytes());
    }
    out
}

fn compress512(h: &mut [u64; 8], block: &[u8; 128]) {
    let mut w = [0u64; 80];
    for (dst, chunk) in w[..16].iter_mut().zip(block.as_chunks::<8>().0) {
        *dst = u64::from_be_bytes(*chunk);
    }
    for i in 16..80 {
        let s0 = w[i - 15].rotate_right(1) ^ w[i - 15].rotate_right(8) ^ (w[i - 15] >> 7);
        let s1 = w[i - 2].rotate_right(19) ^ w[i - 2].rotate_right(61) ^ (w[i - 2] >> 6);
        w[i] = w[i - 16]
            .wrapping_add(s0)
            .wrapping_add(w[i - 7])
            .wrapping_add(s1);
    }
    let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = *h;
    for i in 0..80 {
        let s1 = e.rotate_right(14) ^ e.rotate_right(18) ^ e.rotate_right(41);
        let ch = (e & f) ^ (!e & g);
        let t1 = hh
            .wrapping_add(s1)
            .wrapping_add(ch)
            .wrapping_add(K512[i])
            .wrapping_add(w[i]);
        let s0 = a.rotate_right(28) ^ a.rotate_right(34) ^ a.rotate_right(39);
        let maj = (a & b) ^ (a & c) ^ (b & c);
        let t2 = s0.wrapping_add(maj);

        hh = g;
        g = f;
        f = e;
        e = d.wrapping_add(t1);
        d = c;
        c = b;
        b = a;
        a = t1.wrapping_add(t2);
    }
    h[0] = h[0].wrapping_add(a);
    h[1] = h[1].wrapping_add(b);
    h[2] = h[2].wrapping_add(c);
    h[3] = h[3].wrapping_add(d);
    h[4] = h[4].wrapping_add(e);
    h[5] = h[5].wrapping_add(f);
    h[6] = h[6].wrapping_add(g);
    h[7] = h[7].wrapping_add(hh);
}
