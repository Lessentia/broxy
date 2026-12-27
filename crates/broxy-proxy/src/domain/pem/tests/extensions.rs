use super::*;

pub(super) fn validate_supported(
    fields: &CertificateFields,
) -> Result<(), Box<dyn std::error::Error>> {
    let CertificateFields { dn, ok_val, bc_ok } = fields;
    // 6. Accepts: 2.16304.1, 2.25.9223372036854775808, high tag 31, discriminating tag-ordered SET (0xa0 before 0x81),
    //    fractional & UTC leap-second GeneralizedTime, and valid GeneralName choices (mail/URI/X.400/EDI).
    let ext_hi_oid = tlv(
        0x30,
        &[
            tlv(6, &[0x81, 0x80, 0x00, 0x01]),
            tlv(4, &[0x9f, 0x1f, 0x01, 0x41]),
        ]
        .concat(),
    );
    let ext_uuid_oid = tlv(
        0x30,
        &[
            tlv(
                6,
                &[
                    0x69, 0x81, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x00,
                ],
            ),
            tlv(
                4,
                &tlv(
                    0x31,
                    &[tlv(0xa0, &tlv(0x02, &[1])), tlv(0x81, b"a")].concat(),
                ),
            ),
        ]
        .concat(),
    );
    let ext_frac_time = tlv(
        0x30,
        &[
            tlv(6, &[42, 3, 4, 5]),
            tlv(4, &tlv(24, b"20260101120000.5Z")),
        ]
        .concat(),
    );
    let ext_leap_time = tlv(
        0x30,
        &[tlv(6, &[42, 3, 4, 6]), tlv(4, &tlv(24, b"20161231235960Z"))].concat(),
    );
    let x400_ok = tlv(
        0xa3,
        &[
            tlv(
                0x30,
                &[
                    tlv(0x61, &tlv(0x13, b"US")),
                    tlv(0x62, &tlv(0x13, b"admd")),
                    tlv(0xa5, &tlv(0x80, b"Doe")),
                ]
                .concat(),
            ),
            tlv(
                0x31,
                &[
                    tlv(
                        0x30,
                        &[tlv(0x80, &[1]), tlv(0xa1, &tlv(0x13, b"Common"))].concat(),
                    ),
                    tlv(
                        0x30,
                        &[
                            tlv(0x80, &[4]),
                            tlv(0xa1, &tlv(0x31, &tlv(0x80, b"caf\xc2e"))),
                        ]
                        .concat(),
                    ),
                ]
                .concat(),
            ),
        ]
        .concat(),
    );
    let edi_ok = tlv(
        0xa5,
        &[
            tlv(0xa0, &tlv(0x0c, b"Assigner")),
            tlv(0xa1, &tlv(0x14, b"caf\xc2e")),
        ]
        .concat(),
    );
    assert_eq!(
        crate::domain::t61::decode_t61_string(b"caf\xc2e").as_deref(),
        Some("caf\u{00e9}")
    );
    let nc_all_ok = tlv(
        0x30,
        &[
            tlv(6, &[85, 29, 30]),
            tlv(
                4,
                &tlv(
                    0x30,
                    &tlv(
                        0xa1,
                        &[
                            tlv(0x30, &tlv(0x81, b"root@example.com")),
                            tlv(0x30, &tlv(0x81, b"\"\"@example.test")),
                            tlv(0x30, &tlv(0x81, b"ops@[192.0.2.1]")),
                            tlv(0x30, &tlv(0x86, b".example.com")),
                            tlv(0x30, &x400_ok),
                            tlv(0x30, &edi_ok),
                        ]
                        .concat(),
                    ),
                ),
            ),
        ]
        .concat(),
    );
    validate_ca_root_der(
        &synth_cert(
            dn.clone(),
            ok_val.clone(),
            valid_p256_spki(),
            vec![
                bc_ok.clone(),
                ext_hi_oid,
                ext_uuid_oid,
                ext_frac_time,
                ext_leap_time,
                nc_all_ok,
            ],
        ),
        1_750_000_000,
    )?;
    Ok(())
}
