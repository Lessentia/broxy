use super::*;

pub(super) fn reject_malformed(fields: &CertificateFields) {
    let CertificateFields { dn, ok_val, bc_ok } = fields;
    // 5. Rejects: Feb 31 validity, missing curve OID, negative/trailing pathLen, explicit FALSE defaults,
    //    all-zero/non-minimal KeyUsage, bad GeneralName/distances, constructed universal primitives, bad leap second,
    //    duplicate OID, bad PrintableString, unsorted RDN.
    let bad_val = tlv(
        0x30,
        &[tlv(23, b"260231000000Z"), tlv(23, b"350101000000Z")].concat(),
    );
    assert!(
        validate_x509_der(&synth_cert(dn.clone(), bad_val, valid_p256_spki(), vec![])).is_err()
    );
    let missing_curve = tlv(
        0x30,
        &[
            tlv(0x30, &tlv(6, &[42, 134, 72, 206, 61, 2, 1])),
            tlv(3, &[0, 4, 1, 2]),
        ]
        .concat(),
    );
    assert!(
        validate_x509_der(&synth_cert(
            dn.clone(),
            ok_val.clone(),
            missing_curve,
            vec![bc_ok.clone()]
        ))
        .is_err()
    );
    let bc_neg = tlv(
        0x30,
        &[
            tlv(6, &[85, 29, 19]),
            tlv(1, &[255]),
            tlv(4, &tlv(0x30, &[tlv(1, &[255]), tlv(2, &[0xff])].concat())),
        ]
        .concat(),
    );
    let bc_false = tlv(
        0x30,
        &[tlv(6, &[85, 29, 19]), tlv(4, &tlv(0x30, &tlv(1, &[0])))].concat(),
    );
    let crit_false = tlv(
        0x30,
        &[
            tlv(6, &[85, 29, 19]),
            tlv(1, &[0]),
            tlv(4, &tlv(0x30, &tlv(1, &[255]))),
        ]
        .concat(),
    );
    let ku_zero = tlv(
        0x30,
        &[tlv(6, &[85, 29, 15]), tlv(4, &tlv(3, &[0, 0]))].concat(),
    );
    let ku_nonmin = tlv(
        0x30,
        &[tlv(6, &[85, 29, 15]), tlv(4, &tlv(3, &[1, 4]))].concat(),
    );
    let nc_ext = |gn: Vec<u8>| {
        tlv(
            0x30,
            &[
                tlv(6, &[85, 29, 30]),
                tlv(4, &tlv(0x30, &tlv(0xa0, &tlv(0x30, &gn)))),
            ]
            .concat(),
        )
    };
    let nc_bad_tag = nc_ext(tlv(0x99, b"x"));
    let nc_with_min = nc_ext([tlv(0x82, b"a.test"), tlv(0x80, &[1])].concat());
    let nc_bad_mail = nc_ext(tlv(0x81, b"bad space@example.com"));
    let nc_bad_uri = nc_ext(tlv(0x86, b"https://example.com"));
    let nc_bad_uri_ip = nc_ext(tlv(0x86, b"192.0.2.1"));
    let nc_bad_x400 = nc_ext(tlv(0xa3, &tlv(0x05, &[])));
    let nc_bad_x400_ext_ovf = nc_ext(tlv(
        0xa3,
        &[
            tlv(0x30, &[]),
            tlv(
                0x31,
                &tlv(
                    0x30,
                    &[tlv(0x80, &[1, 0, 0, 0, 0]), tlv(0xa1, &tlv(0x13, b"x"))].concat(),
                ),
            ),
        ]
        .concat(),
    ));
    let nc_bad_x400_ext_type = nc_ext(tlv(
        0xa3,
        &[
            tlv(0x30, &[]),
            tlv(
                0x31,
                &tlv(
                    0x30,
                    &[tlv(0x80, &[1]), tlv(0xa1, &tlv(0x02, &[1]))].concat(),
                ),
            ),
        ]
        .concat(),
    ));
    let nc_bad_x400_t4 = nc_ext(tlv(
        0xa3,
        &[
            tlv(0x30, &[]),
            tlv(
                0x31,
                &tlv(
                    0x30,
                    &[tlv(0x80, &[4]), tlv(0xa1, &tlv(0x13, b"x"))].concat(),
                ),
            ),
        ]
        .concat(),
    ));
    let nc_bad_edi = nc_ext(tlv(0xa5, &tlv(0xa1, &tlv(0x02, &[1]))));
    let nc_bad_t61_esc = nc_ext(tlv(0xa5, &tlv(0xa1, &tlv(0x14, &[0x1b]))));
    let nc_bad_ip_mask = nc_ext(tlv(0x87, &[192, 0, 2, 0, 255, 0, 255, 0]));
    let ext_constructed_time = tlv(
        0x30,
        &[
            tlv(6, &[42, 3, 4, 8]),
            tlv(4, &tlv(0x38, &tlv(0x04, b"20260101000000Z"))),
        ]
        .concat(),
    );
    let ext_bad_leap = tlv(
        0x30,
        &[tlv(6, &[42, 3, 4, 9]), tlv(4, &tlv(24, b"20161231120060Z"))].concat(),
    );
    let ext_bad_leap_day = tlv(
        0x30,
        &[
            tlv(6, &[42, 3, 4, 10]),
            tlv(4, &tlv(24, b"20161230235960Z")),
        ]
        .concat(),
    );
    let ext_bad_leap_yr = tlv(
        0x30,
        &[
            tlv(6, &[42, 3, 4, 11]),
            tlv(4, &tlv(24, b"20251231235960Z")),
        ]
        .concat(),
    );
    for bad_ext in [
        bc_neg,
        bc_false,
        crit_false,
        ku_zero,
        ku_nonmin,
        nc_bad_tag,
        nc_with_min,
        nc_bad_mail,
        nc_bad_uri,
        nc_bad_uri_ip,
        nc_bad_x400,
        nc_bad_x400_ext_ovf,
        nc_bad_x400_ext_type,
        nc_bad_x400_t4,
        nc_bad_edi,
        nc_bad_t61_esc,
        nc_bad_ip_mask,
        ext_constructed_time,
        ext_bad_leap,
        ext_bad_leap_day,
        ext_bad_leap_yr,
    ] {
        assert!(
            validate_x509_der(&synth_cert(
                dn.clone(),
                ok_val.clone(),
                valid_p256_spki(),
                vec![bad_ext]
            ))
            .is_err()
        );
    }
    assert!(
        validate_x509_der(&synth_cert(
            dn.clone(),
            ok_val.clone(),
            valid_p256_spki(),
            vec![bc_ok.clone(), bc_ok.clone()]
        ))
        .is_err()
    );
    let bad_printable = tlv(
        0x30,
        &tlv(
            0x31,
            &tlv(
                0x30,
                &[tlv(6, &[85, 4, 3]), tlv(0x13, b"bad@char")].concat(),
            ),
        ),
    );
    assert!(
        validate_x509_der(&synth_cert(
            bad_printable,
            ok_val.clone(),
            valid_p256_spki(),
            vec![]
        ))
        .is_err()
    );
    let unsorted_rdn = tlv(
        0x30,
        &tlv(
            0x31,
            &[
                tlv(0x30, &[tlv(6, &[85, 4, 6]), tlv(0x13, b"US")].concat()),
                tlv(0x30, &[tlv(6, &[85, 4, 3]), tlv(12, b"A")].concat()),
            ]
            .concat(),
        ),
    );
    assert!(
        validate_x509_der(&synth_cert(
            unsorted_rdn,
            ok_val.clone(),
            valid_p256_spki(),
            vec![]
        ))
        .is_err()
    );
}
