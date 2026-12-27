use broxy_proxy::{
    canonicalize_roots_pem, encode_base64, parse_single_certificate_pem, verify_roots_pem,
};
use std::error::Error;

type TestResult<T = ()> = Result<T, Box<dyn Error>>;

const EC_PUBLIC_KEY_OID: &[u8] = &[42, 134, 72, 206, 61, 2, 1];
const ECDSA_SHA256_OID: &[u8] = &[42, 134, 72, 206, 61, 4, 3, 2];
const P256_OID: &[u8] = &[42, 134, 72, 206, 61, 3, 1, 7];
const P384_OID: &[u8] = &[43, 129, 4, 0, 34];
const P521_OID: &[u8] = &[43, 129, 4, 0, 35];

struct CurveFixture {
    name: &'static str,
    oid: &'static [u8],
    coord_len: usize,
    p_hex: &'static str,
    p_minus_1_hex: &'static str,
    p_plus_1_hex: &'static str,
    gx_hex: &'static str,
    gy_hex: &'static str,
    neg_gy_hex: &'static str,
    g2x_hex: &'static str,
    g2y_hex: &'static str,
    x0_y_hex: &'static str,
    pm1_y_hex: Option<&'static str>,
    non_qr_small_x: u8,
    batch_x_hex: &'static [&'static str],
}

const P256_FIXTURE: CurveFixture = CurveFixture {
    name: "P-256",
    oid: P256_OID,
    coord_len: 32,
    p_hex: "ffffffff00000001000000000000000000000000ffffffffffffffffffffffff",
    p_minus_1_hex: "ffffffff00000001000000000000000000000000fffffffffffffffffffffffe",
    p_plus_1_hex: "ffffffff00000001000000000000000000000001000000000000000000000000",
    gx_hex: "6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296",
    gy_hex: "4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5",
    neg_gy_hex: "b01cbd1c01e58065711814b583f061e9d431cca994cea1313449bf97c840ae0a",
    g2x_hex: "7cf27b188d034f7e8a52380304b51ac3c08969e277f21b35a60b48fc47669978",
    g2y_hex: "07775510db8ed040293d9ac69f7430dbba7dade63ce982299e04b79d227873d1",
    x0_y_hex: "66485c780e2f83d72433bd5d84a06bb6541c2af31dae871728bf856a174f93f4",
    pm1_y_hex: None,
    non_qr_small_x: 1,
    batch_x_hex: &[
        "6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296",
        "7cf27b188d034f7e8a52380304b51ac3c08969e277f21b35a60b48fc47669978",
        "5ecbe4d1a6330a44c8f7ef951d4bf165e6c6b721efada985fb41661bc6e7fd6c",
        "e2534a3532d08fbba02dde659ee62bd0031fe2db785596ef509302446b030852",
        "51590b7a515140d2d784c85608668fdfef8c82fd1f5be52421554a0dc3d033ed",
        "b01a172a76a4602c92d3242cb897dde3024c740debb215b4c6b0aae93c2291a9",
        "8e533b6fa0bf7b4625bb30667c01fb607ef9f8b8a80fef5b300628703187b2a3",
        "62d9779dbee9b0534042742d3ab54cadc1d238980fce97dbb4dd9dc1db6fb393",
    ],
};

const P384_FIXTURE: CurveFixture = CurveFixture {
    name: "P-384",
    oid: P384_OID,
    coord_len: 48,
    p_hex: "fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff0000000000000000ffffffff",
    p_minus_1_hex: "fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff0000000000000000fffffffe",
    p_plus_1_hex: "fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff000000000000000100000000",
    gx_hex: "aa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b9859f741e082542a385502f25dbf55296c3a545e3872760ab7",
    gy_hex: "3617de4a96262c6f5d9e98bf9292dc29f8f41dbd289a147ce9da3113b5f0b8c00a60b1ce1d7e819d7a431d7c90ea0e5f",
    neg_gy_hex: "c9e821b569d9d390a26167406d6d23d6070be242d765eb831625ceec4a0f473ef59f4e30e2817e6285bce2846f15f1a0",
    g2x_hex: "08d999057ba3d2d969260045c55b97f089025959a6f434d651d207d19fb96e9e4fe0e86ebe0e64f85b96a9c75295df61",
    g2y_hex: "8e80f1fa5b1b3cedb7bfe8dffd6dba74b275d875bc6cc43e904e505f256ab4255ffd43e94d39e22d61501e700a940e80",
    x0_y_hex: "c306610fb0ae5a159cf45c06069f22a6c5eb3641c602d42dea2c4b4f75550793406d80d2b91ad54f9048bd487af1ade1",
    pm1_y_hex: Some("8cdeadbbd04911a3c1931e26df3fa6439dca9c7eb286fbd46fc319f0e2bb780232baf57825fc0c1912ada2fefe84024c"),
    non_qr_small_x: 1,
    batch_x_hex: &[
        "aa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b9859f741e082542a385502f25dbf55296c3a545e3872760ab7",
        "08d999057ba3d2d969260045c55b97f089025959a6f434d651d207d19fb96e9e4fe0e86ebe0e64f85b96a9c75295df61",
        "077a41d4606ffa1464793c7e5fdc7d98cb9d3910202dcd06bea4f240d3566da6b408bbae5026580d02d7e5c70500c831",
        "138251cd52ac9298c1c8aad977321deb97e709bd0b4ca0aca55dc8ad51dcfc9d1589a1597e3a5120e1efd631c63e1835",
        "11de24a2c251c777573cac5ea025e467f208e51dbff98fc54f6661cbe56583b037882f4a1ca297e60abcdbc3836d84bc",
        "627be1acd064d2b2226fe0d26f2d15d3c33ebcbb7f0f5da51cbd41f26257383021317d7202ff30e50937f0854e35c5df",
        "283c1d7365ce4788f29f8ebf234edffead6fe997fbea5ffa2d58cc9dfa7b1c508b05526f55b9ebb2040f05b48fb6d0e1",
        "1692778ea596e0be75114297a6fa383445bf227fbe58190a900c3c73256f11fb5a3258d6f403d5ece6e9b269d822c87d",
    ],
};

const P521_FIXTURE: CurveFixture = CurveFixture {
    name: "P-521",
    oid: P521_OID,
    coord_len: 66,
    p_hex: "01ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
    p_minus_1_hex: "01fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffe",
    p_plus_1_hex: "020000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
    gx_hex: "00c6858e06b70404e9cd9e3ecb662395b4429c648139053fb521f828af606b4d3dbaa14b5e77efe75928fe1dc127a2ffa8de3348b3c1856a429bf97e7e31c2e5bd66",
    gy_hex: "011839296a789a3bc0045c8a5fb42c7d1bd998f54449579b446817afbd17273e662c97ee72995ef42640c550b9013fad0761353c7086a272c24088be94769fd16650",
    neg_gy_hex: "00e7c6d6958765c43ffba375a04bd382e426670abbb6a864bb97e85042e8d8c199d368118d66a10bd9bf3aaf46fec052f89ecac38f795d8d3dbf77416b89602e99af",
    g2x_hex: "00433c219024277e7e682fcb288148c282747403279b1ccc06352c6e5505d769be97b3b204da6ef55507aa104a3a35c5af41cf2fa364d60fd967f43e3933ba6d783d",
    g2y_hex: "00f4bb8cc7f86db26700a7f3eceeeed3f0b5c6b5107c4da97740ab21a29906c42dbbb3e377de9f251f6b93937fa99a3248f4eafcbe95edc0f4f71be356d661f41b02",
    x0_y_hex: "012df13601594a883ef2d935e44bb90bf4d6619b74e52af7552f97769011c0719eb439cfab2a88d40fe59a2bed1f43557169a2d0a2ccd280c607b92bbf51ffe0b078",
    pm1_y_hex: Some("00d9254fdf800496acb33790b103c5ee9fac12832fe546c632225b0f7fce3da4574b1a879b623d722fa8fc34d5fc2a8731aad691a9a8bb8b554c95a051d6aa505acf"),
    non_qr_small_x: 3,
    batch_x_hex: &[
        "00c6858e06b70404e9cd9e3ecb662395b4429c648139053fb521f828af606b4d3dbaa14b5e77efe75928fe1dc127a2ffa8de3348b3c1856a429bf97e7e31c2e5bd66",
        "00433c219024277e7e682fcb288148c282747403279b1ccc06352c6e5505d769be97b3b204da6ef55507aa104a3a35c5af41cf2fa364d60fd967f43e3933ba6d783d",
        "01a73d352443de29195dd91d6a64b5959479b52a6e5b123d9ab9e5ad7a112d7a8dd1ad3f164a3a4832051da6bd16b59fe21baeb490862c32ea05a5919d2ede37ad7d",
        "0035b5df64ae2ac204c354b483487c9070cdc61c891c5ff39afc06c5d55541d3ceac8659e24afe3d0750e8b88e9f078af066a1d5025b08e5a5e2fbc87412871902f3",
        "00652bf3c52927a432c73dbc3391c04eb0bf7a596efdb53f0d24cf03dab8f177ace4383c0c6d5e3014237112feaf137e79a329d7e1e6d8931738d5ab5096ec8f3078",
        "01ee4569d6cdb59219532eff34f94480d195623d30977fd71cf3981506ade4ab01525fbcca16153f7394e0727a239531be8c2f66e95657f380ae23731bedf79206b9",
        "0056d5d1d99d5b7f6346eeb65fda0b073a0c5f22e0e8f5483228f018d2c2f7114c5d8c308d0abfc698d8c9a6df30dce3bbc46f953f50fdc2619a01cead882816ecd4",
        "000822c40fb6301f7262a8348396b010e25bd4e29d8a9b003e0a8b8a3b05f826298f5bfea5b8579f49f08b598c1bc8d79e1ab56289b5a6f4040586f9ea54aa78ce68",
    ],
};

const ALL_CURVES: &[CurveFixture] = &[P256_FIXTURE, P384_FIXTURE, P521_FIXTURE];

fn hex_nibble(b: u8) -> TestResult<u8> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err("invalid hex digit".into()),
    }
}

fn decode_hex(hex: &str) -> TestResult<Vec<u8>> {
    let (pairs, rem) = hex.as_bytes().as_chunks::<2>();
    if !rem.is_empty() {
        return Err("odd hex length".into());
    }
    let mut out = Vec::with_capacity(pairs.len());
    for &[hi, lo] in pairs {
        out.push((hex_nibble(hi)? << 4) | hex_nibble(lo)?);
    }
    Ok(out)
}

fn tlv(tag: u8, body: &[u8]) -> TestResult<Vec<u8>> {
    let mut out = vec![tag];
    if let Ok(short) = u8::try_from(body.len()) && short < 128 {
        out.push(short);
    } else {
        let raw = body.len().to_be_bytes();
        let bytes: Vec<u8> = raw.into_iter().skip_while(|&b| b == 0).collect();
        out.push(0x80 | u8::try_from(bytes.len())?);
        out.extend_from_slice(&bytes);
    }
    out.extend_from_slice(body);
    Ok(out)
}

fn cert_pem_for_point(curve_oid: &[u8], point: &[u8]) -> TestResult<Vec<u8>> {
    let sig_alg = tlv(0x30, &tlv(6, ECDSA_SHA256_OID)?)?;
    let dn = tlv(
        0x30,
        &tlv(0x31, &tlv(0x30, &[tlv(6, &[85, 4, 3])?, tlv(12, b"EC Parity Test")?].concat())?)?,
    )?;
    let validity = tlv(0x30, &[tlv(23, b"250101000000Z")?, tlv(23, b"350101000000Z")?].concat())?;
    let spki_alg = tlv(0x30, &[tlv(6, EC_PUBLIC_KEY_OID)?, tlv(6, curve_oid)?].concat())?;
    let mut key_bits = Vec::with_capacity(point.len() + 1);
    key_bits.push(0x00);
    key_bits.extend_from_slice(point);
    let spki = tlv(0x30, &[spki_alg, tlv(3, &key_bits)?].concat())?;
    let tbs = tlv(
        0x30,
        &[
            tlv(0xa0, &tlv(2, &[2])?)?,
            tlv(2, &[1])?,
            sig_alg.clone(),
            dn.clone(),
            validity,
            dn,
            spki,
        ]
        .concat(),
    )?;
    let der = tlv(0x30, &[tbs, sig_alg, tlv(3, &[0x00, 0x01, 0x02])?].concat())?;
    let b64 = encode_base64(&der);
    let mut pem = b"-----BEGIN CERTIFICATE-----\n".to_vec();
    for line in b64.as_bytes().chunks(64) {
        pem.extend_from_slice(line);
        pem.push(b'\n');
    }
    pem.extend_from_slice(b"-----END CERTIFICATE-----\n");
    Ok(pem)
}

fn uncompressed(x: &[u8], y: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(1 + x.len() + y.len());
    out.push(0x04);
    out.extend_from_slice(x);
    out.extend_from_slice(y);
    out
}

fn compressed(prefix: u8, x: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(1 + x.len());
    out.push(prefix);
    out.extend_from_slice(x);
    out
}

fn assert_point_accepted(curve: &CurveFixture, label: &str, point: &[u8]) -> TestResult {
    let pem = cert_pem_for_point(curve.oid, point)?;
    let parsed = parse_single_certificate_pem(&pem);
    assert!(parsed.is_ok(), "{} {label} should be accepted: {:?}", curve.name, parsed.err());
    Ok(())
}

fn assert_point_rejected(curve: &CurveFixture, label: &str, point: &[u8]) -> TestResult {
    let pem = cert_pem_for_point(curve.oid, point)?;
    assert!(
        parse_single_certificate_pem(&pem).is_err(),
        "{} {label} must be rejected",
        curve.name,
    );
    Ok(())
}

fn check_valid_points(curve: &CurveFixture) -> TestResult {
    let gx = decode_hex(curve.gx_hex)?;
    let gy = decode_hex(curve.gy_hex)?;
    let neg_gy = decode_hex(curve.neg_gy_hex)?;
    let g2x = decode_hex(curve.g2x_hex)?;
    let g2y = decode_hex(curve.g2y_hex)?;
    let zero = vec![0u8; curve.coord_len];
    let x0_y = decode_hex(curve.x0_y_hex)?;
    let pm1 = decode_hex(curve.p_minus_1_hex)?;

    assert_point_accepted(curve, "G uncompressed", &uncompressed(&gx, &gy))?;
    assert_point_accepted(curve, "-G uncompressed", &uncompressed(&gx, &neg_gy))?;
    assert_point_accepted(curve, "2G uncompressed", &uncompressed(&g2x, &g2y))?;
    assert_point_accepted(curve, "x=0 uncompressed", &uncompressed(&zero, &x0_y))?;
    for prefix in [0x02u8, 0x03] {
        assert_point_accepted(curve, "G compressed", &compressed(prefix, &gx))?;
        assert_point_accepted(curve, "2G compressed", &compressed(prefix, &g2x))?;
        assert_point_accepted(curve, "x=0 compressed", &compressed(prefix, &zero))?;
    }
    if let Some(pm1_y_hex) = curve.pm1_y_hex {
        let pm1_y = decode_hex(pm1_y_hex)?;
        assert_point_accepted(curve, "x=p-1 uncompressed", &uncompressed(&pm1, &pm1_y))?;
        assert_point_accepted(curve, "x=p-1 compressed 0x02", &compressed(0x02, &pm1))?;
        assert_point_accepted(curve, "x=p-1 compressed 0x03", &compressed(0x03, &pm1))?;
    } else {
        assert_point_rejected(curve, "x=p-1 non-QR 0x02", &compressed(0x02, &pm1))?;
        assert_point_rejected(curve, "x=p-1 non-QR 0x03", &compressed(0x03, &pm1))?;
    }
    Ok(())
}

fn check_out_of_range_and_off_curve(curve: &CurveFixture) -> TestResult {
    let p = decode_hex(curve.p_hex)?;
    let p_plus_1 = decode_hex(curve.p_plus_1_hex)?;
    let all_ff = vec![0xffu8; curve.coord_len];
    let zero = vec![0u8; curve.coord_len];
    let gx = decode_hex(curve.gx_hex)?;
    let gy = decode_hex(curve.gy_hex)?;

    for (label, bad) in [("p", &p), ("p+1", &p_plus_1), ("all-0xff", &all_ff)] {
        assert_point_rejected(curve, &format!("x={label} 0x02"), &compressed(0x02, bad))?;
        assert_point_rejected(curve, &format!("x={label} 0x03"), &compressed(0x03, bad))?;
        assert_point_rejected(curve, &format!("x={label} 0x04"), &uncompressed(bad, &gy))?;
        assert_point_rejected(curve, &format!("y={label} 0x04"), &uncompressed(&gx, bad))?;
    }

    let mut non_qr = vec![0u8; curve.coord_len];
    if let Some(last) = non_qr.last_mut() { *last = curve.non_qr_small_x; }
    assert_point_rejected(curve, "non-QR 0x02", &compressed(0x02, &non_qr))?;
    assert_point_rejected(curve, "non-QR 0x03", &compressed(0x03, &non_qr))?;

    assert_point_rejected(curve, "(G.x, 0)", &uncompressed(&gx, &zero))?;
    assert_point_rejected(curve, "(0, 0)", &uncompressed(&zero, &zero))?;
    let mut gy_flip_lsb = gy.clone();
    if let Some(last) = gy_flip_lsb.last_mut() { *last ^= 0x01; }
    assert_point_rejected(curve, "G.y LSB flip", &uncompressed(&gx, &gy_flip_lsb))?;
    let mut gy_flip_msb = gy;
    if let Some(first) = gy_flip_msb.first_mut() { *first ^= 0x01; }
    assert_point_rejected(curve, "G.y MSB flip", &uncompressed(&gx, &gy_flip_msb))?;
    Ok(())
}

#[test]
fn p521_rejects_each_unused_high_bit_of_both_coordinates() -> TestResult {
    let curve = &P521_FIXTURE;
    let gx = decode_hex(curve.gx_hex)?;
    let gy = decode_hex(curve.gy_hex)?;
    for (coordinate, offset) in [("x", 1), ("y", 1 + curve.coord_len)] {
        for mask in [0x02u8, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80] {
            let mut point = uncompressed(&gx, &gy);
            *point.get_mut(offset).ok_or("missing P-521 coordinate")? |= mask;
            let label = format!("G.{coordinate} with forbidden bit {mask:#04x}");
            assert_point_rejected(curve, &label, &point)?;
        }
    }
    Ok(())
}

fn check_malformed_encodings(curve: &CurveFixture) -> TestResult {
    let gx = decode_hex(curve.gx_hex)?;
    let gy = decode_hex(curve.gy_hex)?;
    assert_point_rejected(curve, "empty", &[])?;
    assert_point_rejected(curve, "infinity 0x00", &[0x00])?;
    let mut point = uncompressed(&gx, &gy);
    for bad_prefix in [0x00u8, 0x01, 0x05, 0x06, 0x07, 0xff] {
        assert_point_rejected(curve, "bad prefix comp len", &compressed(bad_prefix, &gx))?;
        *point.first_mut().ok_or("missing SEC 1 prefix")? = bad_prefix;
        assert_point_rejected(curve, "bad prefix uncomp len", &point)?;
    }
    let mut short_comp = compressed(0x02, &gx);
    short_comp.pop();
    assert_point_rejected(curve, "truncated compressed", &short_comp)?;
    let mut long_comp = compressed(0x03, &gx);
    long_comp.push(0x00);
    assert_point_rejected(curve, "extended compressed", &long_comp)?;
    let mut short_uncomp = uncompressed(&gx, &gy);
    short_uncomp.pop();
    assert_point_rejected(curve, "truncated uncompressed", &short_uncomp)?;
    let mut long_uncomp = uncompressed(&gx, &gy);
    long_uncomp.push(0x00);
    assert_point_rejected(curve, "extended uncompressed", &long_uncomp)?;
    Ok(())
}

#[test]
fn sec1_valid_and_invalid_points_across_p256_p384_and_p521() -> TestResult {
    for curve in ALL_CURVES {
        check_valid_points(curve)?;
        check_out_of_range_and_off_curve(curve)?;
        check_malformed_encodings(curve)?;
    }
    Ok(())
}

#[test]
fn mixed_curve_bundle_accepts_valid_points_and_rejects_any_off_curve_member() -> TestResult {
    let mut valid_bundle = Vec::new();
    for curve in ALL_CURVES {
        let gx = decode_hex(curve.gx_hex)?;
        let gy = decode_hex(curve.gy_hex)?;
        valid_bundle.extend_from_slice(&cert_pem_for_point(curve.oid, &uncompressed(&gx, &gy))?);
        valid_bundle.extend_from_slice(&cert_pem_for_point(curve.oid, &compressed(0x02, &gx))?);
        valid_bundle.extend_from_slice(&cert_pem_for_point(curve.oid, &compressed(0x03, &gx))?);
    }
    verify_roots_pem(&valid_bundle)?;
    let canonical = canonicalize_roots_pem(&valid_bundle)?;
    assert_eq!(canonical, valid_bundle);

    for curve in ALL_CURVES {
        let mut bad_x = vec![0u8; curve.coord_len];
        if let Some(last) = bad_x.last_mut() {
            *last = curve.non_qr_small_x;
        }
        let mut poisoned = valid_bundle.clone();
        poisoned.extend_from_slice(&cert_pem_for_point(curve.oid, &compressed(0x02, &bad_x))?);
        assert!(verify_roots_pem(&poisoned).is_err(), "{} non-QR member must fail bundle", curve.name);
    }
    Ok(())
}

#[test]
fn compressed_batch_across_all_three_curves_exercises_fast_modular_sqrt() -> TestResult {
    let mut bundle = Vec::new();
    for curve in ALL_CURVES {
        for &x_hex in curve.batch_x_hex {
            let x = decode_hex(x_hex)?;
            for prefix in [0x02u8, 0x03] {
                bundle.extend_from_slice(&cert_pem_for_point(curve.oid, &compressed(prefix, &x))?);
            }
        }
    }
    verify_roots_pem(&bundle)?;
    Ok(())
}
