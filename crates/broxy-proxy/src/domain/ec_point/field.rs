//! Exact prime-field arithmetic for NIST P-256, P-384 (CIOS Montgomery) and P-521 (Mersenne).

pub(super) trait PrimeField<const N: usize> {
    fn modulus(&self) -> &[u64; N];
    fn mul_mod(&self, a: &[u64; N], b: &[u64; N]) -> [u64; N];
    fn pow_mod(&self, base: &[u64; N], exp: &[u64; N]) -> [u64; N];
}

pub(super) struct MontParams<const N: usize> {
    p: [u64; N],
    m0_inv: u64,
    r2: [u64; N],
}

impl<const N: usize> MontParams<N> {
    pub(super) const fn new(p: [u64; N], m0_inv: u64, r2: [u64; N]) -> Self {
        Self { p, m0_inv, r2 }
    }
}

pub(super) struct P521Field;

const P521_P: [u64; 9] = [
    u64::MAX,
    u64::MAX,
    u64::MAX,
    u64::MAX,
    u64::MAX,
    u64::MAX,
    u64::MAX,
    u64::MAX,
    0x01ff,
];

#[inline]
const fn split_u128(value: u128) -> (u64, u64) {
    let [
        a0,
        a1,
        a2,
        a3,
        a4,
        a5,
        a6,
        a7,
        b0,
        b1,
        b2,
        b3,
        b4,
        b5,
        b6,
        b7,
    ] = value.to_le_bytes();
    (
        u64::from_le_bytes([a0, a1, a2, a3, a4, a5, a6, a7]),
        u64::from_le_bytes([b0, b1, b2, b3, b4, b5, b6, b7]),
    )
}

pub(super) fn small_limb<const N: usize>(value: u64) -> [u64; N] {
    let mut out = [0u64; N];
    if let Some(first) = out.first_mut() {
        *first = value;
    }
    out
}

pub(super) fn is_odd<const N: usize>(a: &[u64; N]) -> bool {
    a.first().is_some_and(|&limb| limb & 1 != 0)
}

pub(super) fn bit_at<const N: usize>(a: &[u64; N], bit: usize) -> bool {
    (a.get(bit / 64).copied().unwrap_or(0) >> (bit % 64)) & 1 != 0
}

fn highest_set_bit<const N: usize>(a: &[u64; N]) -> Option<usize> {
    for (idx, &limb) in a.iter().enumerate().rev() {
        if limb != 0 {
            return Some(idx * 64 + (63 - usize::try_from(limb.leading_zeros()).ok()?));
        }
    }
    None
}

fn ge<const N: usize>(a: &[u64; N], b: &[u64; N]) -> bool {
    for (&ai, &bi) in a.iter().rev().zip(b.iter().rev()) {
        if ai != bi {
            return ai > bi;
        }
    }
    true
}

fn raw_add<const N: usize>(a: &[u64; N], b: &[u64; N]) -> ([u64; N], u64) {
    let mut out = [0u64; N];
    let mut carry: u64 = 0;
    for (slot, (&ai, &bi)) in out.iter_mut().zip(a.iter().zip(b)) {
        let (s1, c1) = ai.overflowing_add(bi);
        let (s2, c2) = s1.overflowing_add(carry);
        *slot = s2;
        carry = u64::from(c1 || c2);
    }
    (out, carry)
}

fn raw_sub<const N: usize>(a: &[u64; N], b: &[u64; N]) -> ([u64; N], bool) {
    let mut out = [0u64; N];
    let mut borrow = false;
    for (slot, (&ai, &bi)) in out.iter_mut().zip(a.iter().zip(b)) {
        let (d1, b1) = ai.overflowing_sub(bi);
        let (d2, b2) = d1.overflowing_sub(u64::from(borrow));
        *slot = d2;
        borrow = b1 || b2;
    }
    (out, borrow)
}

pub(super) fn add_mod<const N: usize>(a: &[u64; N], b: &[u64; N], p: &[u64; N]) -> [u64; N] {
    let (sum, carry) = raw_add(a, b);
    if carry != 0 || ge(&sum, p) {
        raw_sub(&sum, p).0
    } else {
        sum
    }
}

pub(super) fn sub_mod<const N: usize>(a: &[u64; N], b: &[u64; N], p: &[u64; N]) -> [u64; N] {
    let (diff, borrow) = raw_sub(a, b);
    if borrow { raw_add(&diff, p).0 } else { diff }
}

pub(super) fn from_be_bytes_lt<const N: usize>(bytes: &[u8], p: &[u64; N]) -> Option<[u64; N]> {
    let mut out = [0u64; N];
    for (idx, &byte) in bytes.iter().rev().enumerate() {
        let limb_idx = idx / 8;
        let shift = (idx % 8) * 8;
        if let Some(slot) = out.get_mut(limb_idx) {
            *slot |= u64::from(byte) << shift;
        } else if byte != 0 {
            return None;
        }
    }
    (!ge(&out, p)).then_some(out)
}

pub(super) fn to_be_bytes<const N: usize>(a: &[u64; N], out: &mut [u8]) {
    for (idx, byte) in out.iter_mut().rev().enumerate() {
        let limb = a.get(idx / 8).copied().unwrap_or(0);
        *byte = limb.to_le_bytes().get(idx % 8).copied().unwrap_or(0);
    }
}

impl<const N: usize> MontParams<N> {
    /// Requires canonical operands `a, b < p`. Each multiply-add fits in `u128`.
    /// After each limb shift the accumulator, including `hi_limb`, is below
    /// `a + p < 2p`, so at most one final subtraction is needed.
    fn mont_mul(&self, a: &[u64; N], b: &[u64; N]) -> [u64; N] {
        let mut t = [0u64; N];
        let mut hi_limb: u64 = 0;
        let p0 = self.p.first().copied().unwrap_or(0);
        for &bi in b {
            let bi_wide = u128::from(bi);
            let mut mul_carry: u64 = 0;
            for (slot, &aj) in t.iter_mut().zip(a) {
                let acc = u128::from(*slot) + u128::from(aj) * bi_wide + u128::from(mul_carry);
                let (lo, hi) = split_u128(acc);
                *slot = lo;
                mul_carry = hi;
            }
            let (new_hi, hi_carry) = split_u128(u128::from(hi_limb) + u128::from(mul_carry));
            hi_limb = new_hi;

            let t0 = t.first().copied().unwrap_or(0);
            let factor = u128::from(t0.wrapping_mul(self.m0_inv));
            let (_, mut red_carry) = split_u128(u128::from(t0) + factor * u128::from(p0));
            for j in 1..N {
                let tj = t.get(j).copied().unwrap_or(0);
                let pj = self.p.get(j).copied().unwrap_or(0);
                let acc = u128::from(tj) + factor * u128::from(pj) + u128::from(red_carry);
                let (lo, hi) = split_u128(acc);
                if let Some(prev) = t.get_mut(j - 1) {
                    *prev = lo;
                }
                red_carry = hi;
            }
            let (last, next_carry) = split_u128(u128::from(hi_limb) + u128::from(red_carry));
            if let Some(slot) = t.last_mut() {
                *slot = last;
            }
            hi_limb = hi_carry + next_carry;
        }
        if hi_limb != 0 || ge(&t, &self.p) {
            raw_sub(&t, &self.p).0
        } else {
            t
        }
    }
}

impl<const N: usize> PrimeField<N> for MontParams<N> {
    fn modulus(&self) -> &[u64; N] {
        &self.p
    }

    fn mul_mod(&self, a: &[u64; N], b: &[u64; N]) -> [u64; N] {
        let ab_r_inv = self.mont_mul(a, b);
        self.mont_mul(&ab_r_inv, &self.r2)
    }

    fn pow_mod(&self, base: &[u64; N], exp: &[u64; N]) -> [u64; N] {
        let one = small_limb(1);
        let Some(top) = highest_set_bit(exp) else {
            return one;
        };
        let base_m = self.mont_mul(base, &self.r2);
        let mut acc = base_m;
        for bit in (0..top).rev() {
            acc = self.mont_mul(&acc, &acc);
            if bit_at(exp, bit) {
                acc = self.mont_mul(&acc, &base_m);
            }
        }
        self.mont_mul(&acc, &one)
    }
}

/// Requires canonical operands `a, b < p` for `p = 2^521 - 1`. The product
/// is below `p²`, so splitting at bit 521 gives `lo <= p` and `hi < p`.
/// Their sum is below `2p`, within the single-subtraction bound of `add_mod`.
fn mul_mod_p521(a: &[u64; 9], b: &[u64; 9]) -> [u64; 9] {
    let mut prod = [0u64; 18];
    for (i, &ai) in a.iter().enumerate() {
        let ai_wide = u128::from(ai);
        let mut carry: u64 = 0;
        if let Some(dst) = prod.get_mut(i..i + 9) {
            for (slot, &bj) in dst.iter_mut().zip(b) {
                let acc = u128::from(*slot) + ai_wide * u128::from(bj) + u128::from(carry);
                let (lo, hi) = split_u128(acc);
                *slot = lo;
                carry = hi;
            }
        }
        if let Some(top) = prod.get_mut(i + 9) {
            *top = carry;
        }
    }
    let mut lo = [0u64; 9];
    let mut hi = [0u64; 9];
    for k in 0..9 {
        let cur = prod.get(k + 8).copied().unwrap_or(0);
        let next = prod.get(k + 9).copied().unwrap_or(0);
        if let Some(slot) = hi.get_mut(k) {
            *slot = (cur >> 9) | (next << 55);
        }
        let raw_lo = prod.get(k).copied().unwrap_or(0);
        if let Some(slot) = lo.get_mut(k) {
            *slot = if k == 8 { raw_lo & 0x01ff } else { raw_lo };
        }
    }
    add_mod(&lo, &hi, &P521_P)
}

impl PrimeField<9> for P521Field {
    fn modulus(&self) -> &[u64; 9] {
        &P521_P
    }

    fn mul_mod(&self, a: &[u64; 9], b: &[u64; 9]) -> [u64; 9] {
        mul_mod_p521(a, b)
    }

    fn pow_mod(&self, base: &[u64; 9], exp: &[u64; 9]) -> [u64; 9] {
        let Some(top) = highest_set_bit(exp) else {
            return small_limb(1);
        };
        let mut acc = *base;
        for bit in (0..top).rev() {
            acc = mul_mod_p521(&acc, &acc);
            if bit_at(exp, bit) {
                acc = mul_mod_p521(&acc, base);
            }
        }
        acc
    }
}
