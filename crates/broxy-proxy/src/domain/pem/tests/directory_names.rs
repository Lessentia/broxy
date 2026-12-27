use super::*;

pub(super) fn verify_names(fields: &CertificateFields) -> Result<(), Box<dyn std::error::Error>> {
    let CertificateFields { dn, ok_val, bc_ok } = fields;
    let cn_dn = |s: &str| {
        tlv(
            0x30,
            &tlv(
                0x31,
                &tlv(0x30, &[tlv(6, &[85, 4, 3]), tlv(12, s.as_bytes())].concat()),
            ),
        )
    };

    // 1. Two-sided DN contract: non-ASCII & CSI TeletexString permitted CNs are rejected (preventing
    //    OpenSSL error 47), while equivalent non-ASCII/NFKC/control excluded CNs exclude under RFC 4518.
    assert_eq!(prepare_rfc4518("o\u{fb03}ce").as_deref(), Some("office"));
    assert_eq!(
        prepare_rfc4518("bro\u{180e}xy.invalid").as_deref(),
        Some("broxy.invalid")
    );
    assert_eq!(
        prepare_rfc4518("broxy.\u{0130}nvalid").as_deref(),
        Some("broxy.i\u{0307}nvalid")
    );
    assert!(
        [
            "bro\u{fffd}xy.invalid",
            "bro\u{2065}xy.invalid",
            "bro\u{0378}xy.invalid",
            "bro\u{0379}xy.invalid"
        ]
        .into_iter()
        .all(|s| prepare_rfc4518(s).is_none())
    );
    for non_ascii in [
        "bro\u{00ad}xy.invalid",
        "\u{00a0}Broxy.Invalid\u{00a0}",
        "\u{0085}Broxy.Invalid",
        "\u{2003}Broxy.Invalid",
        "bro\u{200e}xy.invalid",
        "\u{ff22}roxy.Invalid",
        "\u{24d1}roxy.invalid",
        "bro\u{0080}xy.invalid",
        "bro\u{180e}xy.invalid",
        "bro\u{2064}xy.invalid",
        "bro\u{2066}xy.invalid",
    ] {
        let perm = nc_with(&tlv(0xa0, &tlv(0x30, &tlv(0xa4, &cn_dn(non_ascii)))));
        assert!(
            probe_dns_name_for_ca(&synth_cert(
                dn.clone(),
                ok_val.clone(),
                valid_p256_spki(),
                vec![bc_ok.clone(), perm]
            ))
            .is_none()
        );
        let excl = nc_with(&tlv(0xa1, &tlv(0x30, &tlv(0xa4, &cn_dn(non_ascii)))));
        assert_eq!(
            probe_dns_name_for_ca(&synth_cert(
                dn.clone(),
                ok_val.clone(),
                valid_p256_spki(),
                vec![bc_ok.clone(), excl]
            ))
            .as_deref(),
            Some("a.invalid")
        );
    }
    let combo_dotted_i = nc_with(
        &[
            tlv(0xa0, &tlv(0x30, &tlv(0xa4, &cn_dn("broxy.invalid")))),
            tlv(0xa1, &tlv(0x30, &tlv(0xa4, &cn_dn("broxy.\u{0130}nvalid")))),
        ]
        .concat(),
    );
    assert_eq!(
        probe_dns_name_for_ca(&synth_cert(
            dn.clone(),
            ok_val.clone(),
            valid_p256_spki(),
            vec![bc_ok.clone(), combo_dotted_i]
        ))
        .as_deref(),
        Some("broxy.invalid")
    );
    for undef in [
        "bro\u{2065}xy.invalid",
        "bro\u{fffd}xy.invalid",
        "bro\u{0378}xy.invalid",
        "bro\u{0379}xy.invalid",
    ] {
        let excl_only = nc_with(&tlv(0xa1, &tlv(0x30, &tlv(0xa4, &cn_dn(undef)))));
        let combo = nc_with(
            &[
                tlv(0xa0, &tlv(0x30, &tlv(0xa4, &cn_dn("broxy.invalid")))),
                tlv(0xa1, &tlv(0x30, &tlv(0xa4, &cn_dn(undef)))),
            ]
            .concat(),
        );
        assert!(
            probe_dns_name_for_ca(&synth_cert(
                dn.clone(),
                ok_val.clone(),
                valid_p256_spki(),
                vec![bc_ok.clone(), excl_only]
            ))
            .is_none()
        );
        assert!(
            probe_dns_name_for_ca(&synth_cert(
                dn.clone(),
                ok_val.clone(),
                valid_p256_spki(),
                vec![bc_ok.clone(), combo]
            ))
            .is_none()
        );
    }
    let t61_cn = |bytes: &[u8]| {
        tlv(
            0x30,
            &tlv(
                0x31,
                &tlv(0x30, &[tlv(6, &[85, 4, 3]), tlv(0x14, bytes)].concat()),
            ),
        )
    };
    let t61_csi = [0x9bu8, 0x31, 0x20, 0x41]
        .into_iter()
        .chain(*b"Broxy.Invalid")
        .collect::<Vec<_>>();
    assert!(
        probe_dns_name_for_ca(&synth_cert(
            dn.clone(),
            ok_val.clone(),
            valid_p256_spki(),
            vec![
                bc_ok.clone(),
                nc_with(&tlv(0xa0, &tlv(0x30, &tlv(0xa4, &t61_cn(&t61_csi)))))
            ]
        ))
        .is_none()
    );
    assert_eq!(
        probe_dns_name_for_ca(&synth_cert(
            dn.clone(),
            ok_val.clone(),
            valid_p256_spki(),
            vec![
                bc_ok.clone(),
                nc_with(&tlv(
                    0xa0,
                    &tlv(0x30, &tlv(0xa4, &t61_cn(b"Broxy.Invalid")))
                ))
            ]
        ))
        .as_deref(),
        Some("broxy.invalid")
    );
    assert_eq!(
        probe_dns_name_for_ca(&synth_cert(
            dn.clone(),
            ok_val.clone(),
            valid_p256_spki(),
            vec![
                bc_ok.clone(),
                nc_with(&tlv(0xa1, &tlv(0x30, &tlv(0xa4, &t61_cn(&t61_csi)))))
            ]
        ))
        .as_deref(),
        Some("a.invalid")
    );
    let perm_eszett = nc_with(&tlv(
        0xa0,
        &tlv(0x30, &tlv(0xa4, &cn_dn("stra\u{00df}e.invalid"))),
    ));
    assert!(
        probe_dns_name_for_ca(&synth_cert(
            dn.clone(),
            ok_val.clone(),
            valid_p256_spki(),
            vec![bc_ok.clone(), perm_eszett]
        ))
        .is_none()
    );
    for (dom, excl_cn) in [
        (b"strasse.invalid".as_slice(), "stra\u{00df}e.invalid"),
        (b"office.invalid", "o\u{fb03}ce.invalid"),
    ] {
        let nc = nc_with(
            &[
                tlv(0xa0, &tlv(0x30, &tlv(0x82, dom))),
                tlv(0xa1, &tlv(0x30, &tlv(0xa4, &cn_dn(excl_cn)))),
            ]
            .concat(),
        );
        let p = probe_dns_name_for_ca(&synth_cert(
            dn.clone(),
            ok_val.clone(),
            valid_p256_spki(),
            vec![bc_ok.clone(), nc],
        ))
        .ok_or("excl fallback")?;
        assert_ne!(p.as_bytes(), dom);
    }

    // 2. Unusable CN=123 candidate skipped in either order so CN=Broxy TLS endpoint succeeds.
    for pair in [["123", "Broxy TLS endpoint"], ["Broxy TLS endpoint", "123"]] {
        let subs: Vec<u8> = pair
            .into_iter()
            .flat_map(|s| tlv(0x30, &tlv(0xa4, &cn_dn(s))))
            .collect();
        let host = probe_dns_name_for_ca(&synth_cert(
            dn.clone(),
            ok_val.clone(),
            valid_p256_spki(),
            vec![bc_ok.clone(), nc_with(&tlv(0xa0, &subs))],
        ))
        .ok_or("CN=123 fallback failed")?;
        assert!(host.len() > 64 && host.len() <= 253);
    }
    Ok(())
}
