use super::*;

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
    if let Some(last) = non_qr.last_mut() {
        *last = curve.non_qr_small_x;
    }
    assert_point_rejected(curve, "non-QR 0x02", &compressed(0x02, &non_qr))?;
    assert_point_rejected(curve, "non-QR 0x03", &compressed(0x03, &non_qr))?;

    assert_point_rejected(curve, "(G.x, 0)", &uncompressed(&gx, &zero))?;
    assert_point_rejected(curve, "(0, 0)", &uncompressed(&zero, &zero))?;
    let mut gy_flip_lsb = gy.clone();
    if let Some(last) = gy_flip_lsb.last_mut() {
        *last ^= 0x01;
    }
    assert_point_rejected(curve, "G.y LSB flip", &uncompressed(&gx, &gy_flip_lsb))?;
    let mut gy_flip_msb = gy;
    if let Some(first) = gy_flip_msb.first_mut() {
        *first ^= 0x01;
    }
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
        assert!(
            verify_roots_pem(&poisoned).is_err(),
            "{} non-QR member must fail bundle",
            curve.name
        );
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
