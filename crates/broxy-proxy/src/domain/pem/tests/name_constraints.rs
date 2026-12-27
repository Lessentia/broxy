use super::*;

pub(super) fn probe_hosts(fields: CertificateFields) -> Result<(), Box<dyn std::error::Error>> {
    let CertificateFields { dn, ok_val, bc_ok } = fields;
    // 7. NameConstraints probe: 251-char permitted suffix with all 36 1-char labels + p0..p9 excluded -> fits 2-char "aa".
    let long_suffix = format!(
        ".{}.{}.{}.{}",
        "a".repeat(62),
        "b".repeat(62),
        "c".repeat(62),
        "d".repeat(61)
    );
    assert_eq!(long_suffix.len(), 251);
    let mut long_excl: Vec<Vec<u8>> = ('a'..='z')
        .chain('0'..='9')
        .map(|c| tlv(0x30, &tlv(0x82, format!("{c}{long_suffix}").as_bytes())))
        .collect();
    long_excl
        .extend((0..10).map(|n| tlv(0x30, &tlv(0x82, format!("p{n}{long_suffix}").as_bytes()))));
    let nc_long = tlv(
        0x30,
        &[
            tlv(6, &[85, 29, 30]),
            tlv(
                4,
                &tlv(
                    0x30,
                    &[
                        tlv(0xa0, &tlv(0x30, &tlv(0x82, long_suffix.as_bytes()))),
                        tlv(0xa1, &long_excl.concat()),
                    ]
                    .concat(),
                ),
            ),
        ]
        .concat(),
    );
    let host_long = probe_dns_name_for_ca(&synth_cert(
        dn.clone(),
        ok_val.clone(),
        valid_p256_spki(),
        vec![bc_ok.clone(), nc_long],
    ))
    .ok_or("long probe failed")?;
    assert_eq!(host_long, format!("aa{long_suffix}"));

    // 8. DirectoryName constraints: unrelated O= exclusion passes & strips cleanly; O= permitted rejects; CN=broxy.invalid skips to a.invalid.
    let org_dn = tlv(
        0x30,
        &tlv(
            0x31,
            &tlv(
                0x30,
                &[tlv(6, &[85, 4, 10]), tlv(12, b"Unrelated")].concat(),
            ),
        ),
    );
    let cn_dn = tlv(
        0x30,
        &tlv(
            0x31,
            &tlv(
                0x30,
                &[tlv(6, &[85, 4, 3]), tlv(12, b"broxy.invalid")].concat(),
            ),
        ),
    );
    let nc_excl_org = tlv(
        0x30,
        &[
            tlv(6, &[85, 29, 30]),
            tlv(4, &tlv(0x30, &tlv(0xa1, &tlv(0x30, &tlv(0xa4, &org_dn))))),
        ]
        .concat(),
    );
    assert_eq!(
        probe_dns_name_for_ca(&synth_cert(
            dn.clone(),
            ok_val.clone(),
            valid_p256_spki(),
            vec![bc_ok.clone(), nc_excl_org]
        ))
        .as_deref(),
        Some("broxy.invalid")
    );
    assert!(
        strip_directory_name_constraints_inner(&tlv(0xa1, &tlv(0x30, &tlv(0xa4, &org_dn))))
            .is_none()
    );
    let nc_perm_org = tlv(
        0x30,
        &[
            tlv(6, &[85, 29, 30]),
            tlv(4, &tlv(0x30, &tlv(0xa0, &tlv(0x30, &tlv(0xa4, &org_dn))))),
        ]
        .concat(),
    );
    assert!(
        probe_dns_name_for_ca(&synth_cert(
            dn.clone(),
            ok_val.clone(),
            valid_p256_spki(),
            vec![bc_ok.clone(), nc_perm_org]
        ))
        .is_none()
    );
    let nc_excl_cn = tlv(
        0x30,
        &[
            tlv(6, &[85, 29, 30]),
            tlv(4, &tlv(0x30, &tlv(0xa1, &tlv(0x30, &tlv(0xa4, &cn_dn))))),
        ]
        .concat(),
    );
    assert_eq!(
        probe_dns_name_for_ca(&synth_cert(
            dn.clone(),
            ok_val.clone(),
            valid_p256_spki(),
            vec![bc_ok.clone(), nc_excl_cn]
        ))
        .as_deref(),
        Some("a.invalid")
    );
    let tab_cn = tlv(
        0x30,
        &tlv(
            0x31,
            &tlv(
                0x30,
                &[tlv(6, &[85, 4, 3]), tlv(12, b"\tBroxy.Invalid\t")].concat(),
            ),
        ),
    );
    let nc_perm_tab = tlv(
        0x30,
        &[
            tlv(6, &[85, 29, 30]),
            tlv(4, &tlv(0x30, &tlv(0xa0, &tlv(0x30, &tlv(0xa4, &tab_cn))))),
        ]
        .concat(),
    );
    assert_eq!(
        probe_dns_name_for_ca(&synth_cert(
            dn.clone(),
            ok_val.clone(),
            valid_p256_spki(),
            vec![bc_ok.clone(), nc_perm_tab]
        ))
        .as_deref(),
        Some("broxy.invalid")
    );
    let long_cn = tlv(
        0x30,
        &tlv(
            0x31,
            &tlv(
                0x30,
                &[tlv(6, &[85, 4, 3]), tlv(12, b"Broxy TLS endpoint")].concat(),
            ),
        ),
    );
    let nc_perm_long = tlv(
        0x30,
        &[
            tlv(6, &[85, 29, 30]),
            tlv(4, &tlv(0x30, &tlv(0xa0, &tlv(0x30, &tlv(0xa4, &long_cn))))),
        ]
        .concat(),
    );
    let long_probe = probe_dns_name_for_ca(&synth_cert(
        dn.clone(),
        ok_val.clone(),
        valid_p256_spki(),
        vec![bc_ok.clone(), nc_perm_long],
    ))
    .ok_or("long CN probe failed")?;
    assert!(long_probe.len() > 64 && long_probe.len() <= 253);

    let all_excl: Vec<Vec<u8>> = ["invalid", "test", "org", "net", "com", "local", "example"]
        .into_iter()
        .map(|t| tlv(0x30, &tlv(0x82, t.as_bytes())))
        .collect();
    let nc_all_excl = tlv(
        0x30,
        &[
            tlv(6, &[85, 29, 30]),
            tlv(4, &tlv(0x30, &tlv(0xa1, &all_excl.concat()))),
        ]
        .concat(),
    );
    let host_synth = probe_dns_name_for_ca(&synth_cert(
        dn,
        ok_val,
        valid_p256_spki(),
        vec![bc_ok, nc_all_excl],
    ))
    .ok_or("pigeonhole probe failed")?;
    assert!(
        !["invalid", "test", "org", "net", "com", "local", "example"]
            .iter()
            .any(|t| host_synth.ends_with(t))
    );
    Ok(())
}
