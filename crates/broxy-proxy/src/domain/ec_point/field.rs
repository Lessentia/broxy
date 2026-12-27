//! Exact prime-field and curve arithmetic for NIST P-256, P-384 (CIOS Montgomery) and P-521 (Mersenne).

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

pub(super) struct P521Field;

pub(super) struct Curve<const N: usize, F> {
    pub(super) coord_len: usize,
    pub(super) field: F,
    b: [u64; N],
    pub(super) sqrt_exp: [u64; N],
}

pub(super) const P256: Curve<4, MontParams<4>> = Curve {
    coord_len: 32,
    field: MontParams {
        p: [0xffff_ffff_ffff_ffff, 0x0000_0000_ffff_ffff, 0, 0xffff_ffff_0000_0001],
        m0_inv: 0x0000_0000_0000_0001,
        r2: [0x0000_0000_0000_0003, 0xffff_fffb_ffff_ffff, 0xffff_ffff_ffff_fffe, 0x0000_0004_ffff_fffd],
    },
    b: [0x3bce_3c3e_27d2_604b, 0x651d_06b0_cc53_b0f6, 0xb3eb_bd55_7698_86bc, 0x5ac6_35d8_aa3a_93e7],
    sqrt_exp: [0, 0x4000_0000, 0x4000_0000_0000_0000, 0x3fff_ffff_c000_0000],
};

pub(super) const P384: Curve<6, MontParams<6>> = Curve {
    coord_len: 48,
    field: MontParams {
        p: [0x0000_0000_ffff_ffff, 0xffff_ffff_0000_0000, 0xffff_ffff_ffff_fffe, u64::MAX, u64::MAX, u64::MAX],
        m0_inv: 0x0000_0001_0000_0001,
        r2: [0xffff_fffe_0000_0001, 0x0000_0002_0000_0000, 0xffff_fffe_0000_0000, 0x0000_0002_0000_0000, 1, 0],
    },
    b: [
        0x2a85_c8ed_d3ec_2aef, 0xc656_398d_8a2e_d19d, 0x0314_088f_5013_875a,
        0x181d_9c6e_fe81_4112, 0x988e_056b_e3f8_2d19, 0xb331_2fa7_e23e_e7e4,
    ],
    sqrt_exp: [0x4000_0000, 0xbfff_ffff_c000_0000, u64::MAX, u64::MAX, u64::MAX, 0x3fff_ffff_ffff_ffff],
};

pub(super) const P521: Curve<9, P521Field> = Curve {
    coord_len: 66,
    field: P521Field,
    b: [
        0xef45_1fd4_6b50_3f00, 0x3573_df88_3d2c_34f1, 0x1652_c0bd_3bb1_bf07,
        0x5619_3951_ec7e_937b, 0xb8b4_8991_8ef1_09e1, 0xa2da_725b_99b3_15f3,
        0x929a_21a0_b685_40ee, 0x953e_b961_8e1c_9a1f, 0x51,
    ],
    sqrt_exp: [0, 0, 0, 0, 0, 0, 0, 0, 0x80],
};

const P521_P: [u64; 9] = [
    u64::MAX, u64::MAX, u64::MAX, u64::MAX, u64::MAX, u64::MAX, u64::MAX, u64::MAX, 0x01ff,
];

#[inline]
const fn split_u128(value: u128) -> (u64, u64) {
    let [a0, a1, a2, a3, a4, a5, a6, a7, b0, b1, b2, b3, b4, b5, b6, b7] = value.to_le_bytes();
    (
        u64::from_le_bytes([a0, a1, a2, a3, a4, a5, a6, a7]),
        u64::from_le_bytes([b0, b1, b2, b3, b4, b5, b6, b7]),
    )
}

pub(super) fn small_limb<const N: usize>(value: u64) -> [u64; N] {
    let mut out = [0u64; N];
    if let Some(first) = out.first_mut() { *first = value; }
    out
}

fn is_odd<const N: usize>(a: &[u64; N]) -> bool {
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
        if ai != bi { return ai > bi; }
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
    if carry != 0 || ge(&sum, p) { raw_sub(&sum, p).0 } else { sum }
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

pub(super) fn curve_rhs<const N: usize, F: PrimeField<N>>(curve: &Curve<N, F>, x: &[u64; N]) -> [u64; N] {
    let p = curve.field.modulus();
    let x2 = curve.field.mul_mod(x, x);
    let sq_minus_3 = sub_mod(&x2, &small_limb(3), p);
    let cubic = curve.field.mul_mod(&sq_minus_3, x);
    add_mod(&cubic, &curve.b, p)
}

pub(super) fn resolve_compressed_y<const N: usize, F: PrimeField<N>>(
    curve: &Curve<N, F>,
    prefix: u8,
    coords: &[u8],
) -> Option<[u64; N]> {
    if coords.len() != curve.coord_len { return None; }
    let p = curve.field.modulus();
    let x = from_be_bytes_lt(coords, p)?;
    let rhs = curve_rhs(curve, &x);
    let mut y = curve.field.pow_mod(&rhs, &curve.sqrt_exp);
    if curve.field.mul_mod(&y, &y) != rhs || (y == [0u64; N] && prefix == 0x03) {
        return None;
    }
    if y != [0u64; N] && is_odd(&y) != (prefix == 0x03) { y = sub_mod(p, &y, p); }
    Some(y)
}

impl<const N: usize> MontParams<N> {
    fn mont_mul(&self, a: &[u64; N], b: &[u64; N]) -> [u64; N] {
        let mut t = [0u64; N];
        let mut hi_limb: u64 = 0;
        let p0 = self.p.first().copied().unwrap_or(0);
        for &bi in b {
            let bi_wide = u128::from(bi);
            let mut mul_carry: u64 = 0;
            for (slot, &aj) in t.iter_mut().zip(a) {
                let (lo, hi) = split_u128(u128::from(*slot) + u128::from(aj) * bi_wide + u128::from(mul_carry));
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
                let (lo, hi) = split_u128(u128::from(tj) + factor * u128::from(pj) + u128::from(red_carry));
                if let Some(prev) = t.get_mut(j - 1) { *prev = lo; }
                red_carry = hi;
            }
            let (last, next_carry) = split_u128(u128::from(hi_limb) + u128::from(red_carry));
            if let Some(slot) = t.last_mut() { *slot = last; }
            hi_limb = hi_carry + next_carry;
        }
        if hi_limb != 0 || ge(&t, &self.p) { raw_sub(&t, &self.p).0 } else { t }
    }
}

impl<const N: usize> PrimeField<N> for MontParams<N> {
    fn modulus(&self) -> &[u64; N] { &self.p }

    fn mul_mod(&self, a: &[u64; N], b: &[u64; N]) -> [u64; N] {
        let ab_r_inv = self.mont_mul(a, b);
        self.mont_mul(&ab_r_inv, &self.r2)
    }

    fn pow_mod(&self, base: &[u64; N], exp: &[u64; N]) -> [u64; N] {
        let one = small_limb(1);
        let Some(top) = highest_set_bit(exp) else { return one; };
        let base_m = self.mont_mul(base, &self.r2);
        let mut acc = base_m;
        for bit in (0..top).rev() {
            acc = self.mont_mul(&acc, &acc);
            if bit_at(exp, bit) { acc = self.mont_mul(&acc, &base_m); }
        }
        self.mont_mul(&acc, &one)
    }
}

fn mul_mod_p521(a: &[u64; 9], b: &[u64; 9]) -> [u64; 9] {
    let mut prod = [0u64; 18];
    for (i, &ai) in a.iter().enumerate() {
        let ai_wide = u128::from(ai);
        let mut carry: u64 = 0;
        if let Some(dst) = prod.get_mut(i..i + 9) {
            for (slot, &bj) in dst.iter_mut().zip(b) {
                let (lo, hi) = split_u128(u128::from(*slot) + ai_wide * u128::from(bj) + u128::from(carry));
                *slot = lo;
                carry = hi;
            }
        }
        if let Some(top) = prod.get_mut(i + 9) { *top = carry; }
    }
    let mut lo = [0u64; 9];
    let mut hi = [0u64; 9];
    for k in 0..9 {
        let cur = prod.get(k + 8).copied().unwrap_or(0);
        let next = prod.get(k + 9).copied().unwrap_or(0);
        if let Some(slot) = hi.get_mut(k) { *slot = (cur >> 9) | (next << 55); }
        let raw_lo = prod.get(k).copied().unwrap_or(0);
        if let Some(slot) = lo.get_mut(k) { *slot = if k == 8 { raw_lo & 0x01ff } else { raw_lo }; }
    }
    add_mod(&lo, &hi, &P521_P)
}

impl PrimeField<9> for P521Field {
    fn modulus(&self) -> &[u64; 9] { &P521_P }

    fn mul_mod(&self, a: &[u64; 9], b: &[u64; 9]) -> [u64; 9] { mul_mod_p521(a, b) }

    fn pow_mod(&self, base: &[u64; 9], exp: &[u64; 9]) -> [u64; 9] {
        let Some(top) = highest_set_bit(exp) else { return small_limb(1); };
        let mut acc = *base;
        for bit in (0..top).rev() {
            acc = mul_mod_p521(&acc, &acc);
            if bit_at(exp, bit) { acc = mul_mod_p521(&acc, base); }
        }
        acc
    }
}
