use super::*;

pub(super) fn check_attributes() -> Result<(), Box<dyn std::error::Error>> {
    // 3. RFC 5958 §2 PKCS#8 outer version/publicKey invariant, Attributes SET ordering & strict DER values.
    let alg = tlv(
        0x30,
        &[
            tlv(6, &[42, 134, 72, 206, 61, 2, 1]),
            tlv(6, &[42, 134, 72, 206, 61, 3, 1, 7]),
        ]
        .concat(),
    );
    let inner_ec = tlv(0x30, &[tlv(2, &[1]), tlv(4, &[1u8; 32])].concat());
    let pub_g = valid_p256_spki().get(26..91).ok_or("spki")?.to_vec();
    let mut pub_bits = vec![0x00];
    pub_bits.extend_from_slice(&pub_g);
    let attr_a = tlv(
        0x30,
        &[
            tlv(6, &[42, 134, 72, 134, 247, 13, 1, 9, 20]),
            tlv(0x31, &tlv(12, b"a")),
        ]
        .concat(),
    );
    let attr_b = tlv(
        0x30,
        &[
            tlv(6, &[42, 134, 72, 134, 247, 13, 1, 9, 21]),
            tlv(0x31, &tlv(12, b"b")),
        ]
        .concat(),
    );
    let attr_rev_vals = tlv(
        0x30,
        &[
            tlv(6, &[42, 134, 72, 134, 247, 13, 1, 9, 20]),
            tlv(0x31, &[tlv(12, b"b"), tlv(12, b"a")].concat()),
        ]
        .concat(),
    );
    let attr_with = |raw: &[u8]| {
        tlv(
            0x30,
            &[
                tlv(6, &[42, 134, 72, 134, 247, 13, 1, 9, 20]),
                tlv(0x31, raw),
            ]
            .concat(),
        )
    };
    for bad_pkcs8 in [
        tlv(
            0x30,
            &[tlv(2, &[1]), alg.clone(), tlv(4, &inner_ec)].concat(),
        ),
        tlv(
            0x30,
            &[
                tlv(2, &[0]),
                alg.clone(),
                tlv(4, &inner_ec),
                tlv(0x81, &pub_bits),
            ]
            .concat(),
        ),
        tlv(
            0x30,
            &[
                tlv(2, &[0]),
                alg.clone(),
                tlv(4, &inner_ec),
                tlv(0xa0, &tlv(2, &[1])),
            ]
            .concat(),
        ),
        tlv(
            0x30,
            &[
                tlv(2, &[0]),
                alg.clone(),
                tlv(4, &inner_ec),
                tlv(0xa0, &[attr_b, attr_a.clone()].concat()),
            ]
            .concat(),
        ),
        tlv(
            0x30,
            &[
                tlv(2, &[0]),
                alg.clone(),
                tlv(4, &inner_ec),
                tlv(0xa0, &attr_rev_vals),
            ]
            .concat(),
        ),
        tlv(
            0x30,
            &[
                tlv(2, &[0]),
                alg.clone(),
                tlv(4, &inner_ec),
                tlv(0xa0, &attr_with(&[0x00, 0x00])),
            ]
            .concat(),
        ),
        tlv(
            0x30,
            &[
                tlv(2, &[0]),
                alg.clone(),
                tlv(4, &inner_ec),
                tlv(0xa0, &attr_with(&[0x0a, 0x00])),
            ]
            .concat(),
        ),
    ] {
        assert!(parse_p256_pkcs8(&bad_pkcs8).is_err());
    }
    for bad_real in [
        &[0x09u8, 0x01, 0x44][..],
        &[0x09, 0x03, 0x80, 0x00, 0x02],
        &[0x09, 0x03, 0x80, 0x00, 0x00],
        &[0x09, 0x04, 0x80, 0x00, 0x00, 0x01],
        &[0x09, 0x03, 0x84, 0x00, 0x01],
        &[0x09, 0x03, 0x90, 0x00, 0x01],
        &[0x09, 0x04, 0x81, 0x00, 0x01, 0x01],
        &[0x09, 0x04, 0x83, 0x01, 0x01, 0x01],
        &[0x09, 0x02, 0x01, b'1'],
        b"\x09\x04\x03abc",
        b"\x09\x05\x031.E0",
        b"\x09\x07\x0310.E+0",
        b"\x09\x07\x031.2E+0",
        b"\x09\x06\x030.E+0",
    ] {
        let p = tlv(
            0x30,
            &[
                tlv(2, &[0]),
                alg.clone(),
                tlv(4, &inner_ec),
                tlv(0xa0, &attr_with(bad_real)),
            ]
            .concat(),
        );
        assert!(parse_p256_pkcs8(&p).is_err());
    }
    for ok_real in [
        &[0x09u8, 0x00][..],
        &[0x09, 0x01, 0x40],
        &[0x09, 0x03, 0x80, 0x01, 0x01],
        &[0x09, 0x03, 0xc0, 0x01, 0x01],
        b"\x09\x06\x031.E+0",
        b"\x09\x09\x03-123.E-2",
    ] {
        let p = tlv(
            0x30,
            &[
                tlv(2, &[0]),
                alg.clone(),
                tlv(4, &inner_ec),
                tlv(0xa0, &attr_with(ok_real)),
            ]
            .concat(),
        );
        parse_p256_pkcs8(&p)?;
    }
    parse_p256_pkcs8(&tlv(
        0x30,
        &[tlv(2, &[0]), alg, tlv(4, &inner_ec), tlv(0xa0, &attr_a)].concat(),
    ))?;
    Ok(())
}
