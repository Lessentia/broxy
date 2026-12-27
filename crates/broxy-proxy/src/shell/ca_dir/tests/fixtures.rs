fn der_tlv(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    if let Ok(short) = u8::try_from(body.len())
        && short < 128
    {
        out.push(short);
    } else {
        let raw = body.len().to_be_bytes();
        let bytes: Vec<u8> = raw.into_iter().skip_while(|&b| b == 0).collect();
        out.push(0x80 | u8::try_from(bytes.len()).unwrap_or(0));
        out.extend(bytes);
    }
    out.extend_from_slice(body);
    out
}

pub(super) fn build_self_signed_ec_ca(
    alg: &'static ring::signature::EcdsaSigningAlgorithm,
    curve_oid: &[u8],
    sig_oid: &[u8],
    cn: &str,
    is_ca: bool,
    not_after_utc: &[u8],
) -> Result<(Vec<u8>, Vec<u8>), Box<dyn std::error::Error>> {
    use ring::{
        rand::SystemRandom,
        signature::{EcdsaKeyPair, KeyPair},
    };
    let rng = SystemRandom::new();
    let pkcs8 = EcdsaKeyPair::generate_pkcs8(alg, &rng).map_err(|_| "ec keygen failed")?;
    let pair =
        EcdsaKeyPair::from_pkcs8(alg, pkcs8.as_ref(), &rng).map_err(|_| "ec parse failed")?;
    let sig_alg = der_tlv(0x30, &der_tlv(6, sig_oid));
    let dn = der_tlv(
        0x30,
        &der_tlv(
            0x31,
            &der_tlv(
                0x30,
                &[der_tlv(6, &[85, 4, 3]), der_tlv(12, cn.as_bytes())].concat(),
            ),
        ),
    );
    let mut pub_bits = vec![0];
    pub_bits.extend_from_slice(pair.public_key().as_ref());
    let spki = der_tlv(
        0x30,
        &[
            der_tlv(
                0x30,
                &[
                    der_tlv(6, &[42, 134, 72, 206, 61, 2, 1]),
                    der_tlv(6, curve_oid),
                ]
                .concat(),
            ),
            der_tlv(3, &pub_bits),
        ]
        .concat(),
    );
    let validity = der_tlv(
        0x30,
        &[der_tlv(23, b"200101000000Z"), der_tlv(23, not_after_utc)].concat(),
    );
    let bc_inner = if is_ca {
        der_tlv(0x30, &der_tlv(1, &[255]))
    } else {
        der_tlv(0x30, &[])
    };
    let bc = der_tlv(
        0x30,
        &[
            der_tlv(6, &[85, 29, 19]),
            der_tlv(1, &[255]),
            der_tlv(4, &bc_inner),
        ]
        .concat(),
    );
    let ski = der_tlv(
        0x30,
        &[
            der_tlv(6, &[85, 29, 14]),
            der_tlv(4, &der_tlv(4, &[0x11; 20])),
        ]
        .concat(),
    );
    let tbs = der_tlv(
        0x30,
        &[
            der_tlv(0xa0, &der_tlv(2, &[2])),
            der_tlv(2, &[1]),
            sig_alg.clone(),
            dn.clone(),
            validity,
            dn,
            spki,
            der_tlv(0xa3, &der_tlv(0x30, &[bc, ski].concat())),
        ]
        .concat(),
    );
    let sig = pair.sign(&rng, &tbs).map_err(|_| "ec sign failed")?;
    let mut sig_bits = vec![0];
    sig_bits.extend_from_slice(sig.as_ref());
    let cert_der = der_tlv(0x30, &[tbs, sig_alg, der_tlv(3, &sig_bits)].concat());
    Ok((
        crate::domain::pem::encode_pem("PRIVATE KEY", pkcs8.as_ref())?,
        crate::domain::pem::encode_pem("CERTIFICATE", &cert_der)?,
    ))
}
