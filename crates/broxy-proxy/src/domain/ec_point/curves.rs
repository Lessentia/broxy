//! NIST P-256, P-384, and P-521 short-Weierstrass curve parameters and point decompression math.

use super::field::{
    MontParams, P521Field, PrimeField, add_mod, from_be_bytes_lt, is_odd, small_limb, sub_mod,
};

pub(super) struct Curve<const N: usize, F> {
    pub(super) coord_len: usize,
    pub(super) field: F,
    b: [u64; N],
    pub(super) sqrt_exp: [u64; N],
}

pub(super) const P256: Curve<4, MontParams<4>> = Curve {
    coord_len: 32,
    field: MontParams::new(
        [
            0xffff_ffff_ffff_ffff,
            0x0000_0000_ffff_ffff,
            0,
            0xffff_ffff_0000_0001,
        ],
        0x0000_0000_0000_0001,
        [
            0x0000_0000_0000_0003,
            0xffff_fffb_ffff_ffff,
            0xffff_ffff_ffff_fffe,
            0x0000_0004_ffff_fffd,
        ],
    ),
    b: [
        0x3bce_3c3e_27d2_604b,
        0x651d_06b0_cc53_b0f6,
        0xb3eb_bd55_7698_86bc,
        0x5ac6_35d8_aa3a_93e7,
    ],
    sqrt_exp: [
        0,
        0x4000_0000,
        0x4000_0000_0000_0000,
        0x3fff_ffff_c000_0000,
    ],
};

pub(super) const P384: Curve<6, MontParams<6>> = Curve {
    coord_len: 48,
    field: MontParams::new(
        [
            0x0000_0000_ffff_ffff,
            0xffff_ffff_0000_0000,
            0xffff_ffff_ffff_fffe,
            u64::MAX,
            u64::MAX,
            u64::MAX,
        ],
        0x0000_0001_0000_0001,
        [
            0xffff_fffe_0000_0001,
            0x0000_0002_0000_0000,
            0xffff_fffe_0000_0000,
            0x0000_0002_0000_0000,
            1,
            0,
        ],
    ),
    b: [
        0x2a85_c8ed_d3ec_2aef,
        0xc656_398d_8a2e_d19d,
        0x0314_088f_5013_875a,
        0x181d_9c6e_fe81_4112,
        0x988e_056b_e3f8_2d19,
        0xb331_2fa7_e23e_e7e4,
    ],
    sqrt_exp: [
        0x4000_0000,
        0xbfff_ffff_c000_0000,
        u64::MAX,
        u64::MAX,
        u64::MAX,
        0x3fff_ffff_ffff_ffff,
    ],
};

pub(super) const P521: Curve<9, P521Field> = Curve {
    coord_len: 66,
    field: P521Field,
    b: [
        0xef45_1fd4_6b50_3f00,
        0x3573_df88_3d2c_34f1,
        0x1652_c0bd_3bb1_bf07,
        0x5619_3951_ec7e_937b,
        0xb8b4_8991_8ef1_09e1,
        0xa2da_725b_99b3_15f3,
        0x929a_21a0_b685_40ee,
        0x953e_b961_8e1c_9a1f,
        0x51,
    ],
    sqrt_exp: [0, 0, 0, 0, 0, 0, 0, 0, 0x80],
};

pub(super) fn curve_rhs<const N: usize, F: PrimeField<N>>(
    curve: &Curve<N, F>,
    x: &[u64; N],
) -> [u64; N] {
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
    if coords.len() != curve.coord_len {
        return None;
    }
    let p = curve.field.modulus();
    let x = from_be_bytes_lt(coords, p)?;
    let rhs = curve_rhs(curve, &x);
    let mut y = curve.field.pow_mod(&rhs, &curve.sqrt_exp);
    if curve.field.mul_mod(&y, &y) != rhs || (y == [0u64; N] && prefix == 0x03) {
        return None;
    }
    if y != [0u64; N] && is_odd(&y) != (prefix == 0x03) {
        y = sub_mod(p, &y, p);
    }
    Some(y)
}
