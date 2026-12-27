use super::*;

pub(super) fn check_names(fields: &CertificateFields) -> Result<(), Box<dyn std::error::Error>> {
    let CertificateFields { dn, ok_val, bc_ok } = fields;
    // 4. X.400 type 22/23, type-4 surname 40/41 é, type-2 common-name 64/65 é, T.61 tables/CSI, SMTP Snum.
    let x400_ext = |id: u8, val: Vec<u8>| {
        nc_with(&tlv(
            0xa1,
            &tlv(
                0x30,
                &tlv(
                    0xa3,
                    &[
                        tlv(0x30, &[]),
                        tlv(
                            0x31,
                            &tlv(0x30, &[tlv(0x80, &[id]), tlv(0xa1, &val)].concat()),
                        ),
                    ]
                    .concat(),
                ),
            ),
        ))
    };
    let psap_ok = x400_ext(
        22,
        vec![0xa0, 0x07, 0xa3, 0x05, 0x31, 0x03, 0x04, 0x01, 0x01],
    );
    let psap_bad = x400_ext(22, vec![0xa0, 0x05, 0xa3, 0x03, 0x04, 0x01, 0x01]);
    let term_zero = x400_ext(23, tlv(0x02, &[0]));
    let term_256 = x400_ext(23, tlv(0x02, &[1, 0]));
    let term_257 = x400_ext(23, tlv(0x02, &[1, 1]));
    let t61_40_ok = x400_ext(4, tlv(0x31, &tlv(0x80, &[0xc2u8, b'e'].repeat(40))));
    let t61_41_bad = x400_ext(4, tlv(0x31, &tlv(0x80, &[0xc2u8, b'e'].repeat(41))));
    let t61_64_ok = x400_ext(2, tlv(0x14, &[0xc2u8, b'e'].repeat(64)));
    let t61_65_bad = x400_ext(2, tlv(0x14, &[0xc2u8, b'e'].repeat(65)));
    let smtp_ok = nc_with(&tlv(0xa1, &tlv(0x30, &tlv(0x81, b"ops@[192.000.002.001]"))));
    let smtp_bad = nc_with(&tlv(0xa1, &tlv(0x30, &tlv(0x81, b"ops@[256.0.0.1]"))));
    let smtp_4dig = nc_with(&tlv(0xa1, &tlv(0x30, &tlv(0x81, b"ops@[0001.0.0.1]"))));
    for good in [psap_ok, term_zero, term_256, t61_40_ok, t61_64_ok, smtp_ok] {
        validate_ca_root_der(
            &synth_cert(
                dn.clone(),
                ok_val.clone(),
                valid_p256_spki(),
                vec![bc_ok.clone(), good],
            ),
            1_750_000_000,
        )?;
    }
    for bad in [
        psap_bad, term_257, t61_41_bad, t61_65_bad, smtp_bad, smtp_4dig,
    ] {
        assert!(
            validate_x509_der(&synth_cert(
                dn.clone(),
                ok_val.clone(),
                valid_p256_spki(),
                vec![bc_ok.clone(), bad]
            ))
            .is_err()
        );
    }
    assert_eq!(
        decode_t61_string(&[0xf5, 0xa4, 0xa6, 0xa8, 0xcb, b'g']).as_deref(),
        Some("\u{0131}$#\u{00a4}\u{0123}")
    );
    assert_eq!(
        decode_t61_string(&[0x9b, 0x31, 0x20, 0x41, b'x']).as_deref(),
        Some("x")
    );
    for bad_t61 in [
        &[0x23u8][..],
        &[0x24],
        &[0x5c],
        &[0x5e],
        &[0x60],
        &[0x7b],
        &[0x7d],
        &[0x7e],
        &[0x1b, 0x5b],
        &[0x9b, 0x20, 0x31, 0x41],
    ] {
        assert!(decode_t61_string(bad_t61).is_none());
    }
    Ok(())
}
