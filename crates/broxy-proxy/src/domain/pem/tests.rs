use super::*;
use crate::domain::cert_der::{
    probe_dns_name_for_ca, strip_directory_name_constraints_inner, validate_ca_root_der,
};
use crate::domain::der::parse_x509_time;
use crate::domain::ec_point::{decompress_p256_point, parse_p256_pkcs8, validate_ec_public_key};
use crate::domain::rfc4518::prepare_rfc4518;
use crate::domain::t61::decode_t61_string;

mod directory_names;
mod extensions;
mod invalid;
mod name_constraints;
mod pkcs8;
mod x400;

struct CertificateFields {
    dn: Vec<u8>,
    ok_val: Vec<u8>,
    bc_ok: Vec<u8>,
}

fn certificate_fields() -> CertificateFields {
    let dn = tlv(
        0x30,
        &tlv(
            0x31,
            &tlv(0x30, &[tlv(6, &[85, 4, 3]), tlv(12, b"Test Root")].concat()),
        ),
    );
    let ok_val = tlv(
        0x30,
        &[tlv(23, b"690101000000Z"), tlv(23, b"370101000000Z")].concat(),
    );
    let bc_ok = tlv(
        0x30,
        &[
            tlv(6, &[85, 29, 19]),
            tlv(1, &[255]),
            tlv(4, &tlv(0x30, &tlv(1, &[255]))),
        ]
        .concat(),
    );
    CertificateFields { dn, ok_val, bc_ok }
}

fn tlv(tag: u8, body: &[u8]) -> Vec<u8> {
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

/// Genuine NIST P-256 base point G (FIPS 186-4 / SEC 2) — satisfies y^2 == x^3 - 3x + b (mod p).
fn valid_p256_spki() -> Vec<u8> {
    const P256_G: [u8; 65] = [
        0x04, 0x6b, 0x17, 0xd1, 0xf2, 0xe1, 0x2c, 0x42, 0x47, 0xf8, 0xbc, 0xe6, 0xe5, 0x63, 0xa4,
        0x40, 0xf2, 0x77, 0x03, 0x7d, 0x81, 0x2d, 0xeb, 0x33, 0xa0, 0xf4, 0xa1, 0x39, 0x45, 0xd8,
        0x98, 0xc2, 0x96, 0x4f, 0xe3, 0x42, 0xe2, 0xfe, 0x1a, 0x7f, 0x9b, 0x8e, 0xe7, 0xeb, 0x4a,
        0x7c, 0x0f, 0x9e, 0x16, 0x2b, 0xce, 0x33, 0x57, 0x6b, 0x31, 0x5e, 0xce, 0xcb, 0xb6, 0x40,
        0x68, 0x37, 0xbf, 0x51, 0xf5,
    ];
    let alg = tlv(
        0x30,
        &[
            tlv(6, &[42, 134, 72, 206, 61, 2, 1]),
            tlv(6, &[42, 134, 72, 206, 61, 3, 1, 7]),
        ]
        .concat(),
    );
    let mut pt = vec![0x00];
    pt.extend_from_slice(&P256_G);
    tlv(0x30, &[alg, tlv(3, &pt)].concat())
}

fn synth_cert(issuer: Vec<u8>, validity: Vec<u8>, spki: Vec<u8>, exts: Vec<Vec<u8>>) -> Vec<u8> {
    let alg = tlv(0x30, &tlv(6, &[42, 134, 72, 206, 61, 4, 3, 2]));
    let mut tbs_parts = vec![
        tlv(0xa0, &tlv(2, &[2])),
        tlv(2, &[1]),
        alg.clone(),
        issuer.clone(),
        validity,
        issuer,
        spki,
    ];
    if !exts.is_empty() {
        tbs_parts.push(tlv(0xa3, &tlv(0x30, &exts.concat())));
    }
    let tbs = tlv(0x30, &tbs_parts.concat());
    tlv(0x30, &[tbs, alg, tlv(3, &[0, 1, 2])].concat())
}

fn nc_with(body: &[u8]) -> Vec<u8> {
    tlv(
        0x30,
        &[tlv(6, &[85, 29, 30]), tlv(4, &tlv(0x30, body))].concat(),
    )
}

#[test]
fn single_pass_pem_and_full_x509_der_checks() -> Result<(), Box<dyn std::error::Error>> {
    // 1. Pre-1970 calendar-valid dates work; impossible dates (Feb 31, non-leap Feb 29) fail.
    let (t1969, _) = parse_x509_time(&tlv(23, b"690101000000Z")).ok_or("1969 failed")?;
    assert!(t1969 < 0);
    assert!(parse_x509_time(&tlv(23, b"260231000000Z")).is_none());
    assert!(parse_x509_time(&tlv(23, b"240229000000Z")).is_some());
    assert!(parse_x509_time(&tlv(23, b"250229000000Z")).is_none());

    // 2. CR-only & trailing-HTAB PEM parse cleanly; canonicalize_roots_pem emits LF-only PEM.
    let ca = crate::CaAuthority::generate()?;
    let lf_pem = ca.certificate_pem()?;
    let cr_only: Vec<u8> = lf_pem
        .iter()
        .map(|&b| if b == b'\n' { b'\r' } else { b })
        .collect();
    assert_eq!(parse_single_certificate_pem(&cr_only)?, ca.certificate());
    let canonical = canonicalize_roots_pem(&cr_only)?;
    assert!(!canonical.contains(&b'\r') && canonical == lf_pem);
    let tabbed = String::from_utf8(lf_pem.clone())?
        .replace(
            "-----BEGIN CERTIFICATE-----\n",
            "-----BEGIN CERTIFICATE-----\t \n",
        )
        .replace(
            "-----END CERTIFICATE-----\n",
            "-----END CERTIFICATE-----\t\n",
        );
    assert_eq!(
        parse_single_certificate_pem(tabbed.as_bytes())?,
        ca.certificate()
    );
    assert!(verify_trust_bundle_pem(&cr_only, ca.certificate().as_ref(), false).is_err());

    // 3. CR-hidden rogue label and TRUSTED CERTIFICATE rejected.
    let mut cr_rogue = lf_pem.clone();
    cr_rogue.extend_from_slice(b"\r-----BEGIN UNKNOWN-----\rAAAA\r-----END UNKNOWN-----\r");
    assert!(verify_trust_bundle_pem(&cr_rogue, ca.certificate().as_ref(), false).is_err());
    let trusted = String::from_utf8(lf_pem)?.replace("CERTIFICATE", "TRUSTED CERTIFICATE");
    assert!(verify_roots_pem(trusted.as_bytes()).is_err());

    let fields = certificate_fields();

    // 4. Curve-aware EC public-key checks: reject off-curve [0x11; 64] & wrong width; accept & decompress compressed G.
    let p256_oid = &[42, 134, 72, 206, 61, 3, 1, 7];
    let mut off_curve = vec![0x04];
    off_curve.extend_from_slice(&[0x11; 64]);
    assert!(validate_ec_public_key(p256_oid, &off_curve).is_err());
    assert!(validate_ec_public_key(p256_oid, &[0x04, 1, 2, 3]).is_err());
    let compressed_g: [u8; 33] = [
        0x03, 0x6b, 0x17, 0xd1, 0xf2, 0xe1, 0x2c, 0x42, 0x47, 0xf8, 0xbc, 0xe6, 0xe5, 0x63, 0xa4,
        0x40, 0xf2, 0x77, 0x03, 0x7d, 0x81, 0x2d, 0xeb, 0x33, 0xa0, 0xf4, 0xa1, 0x39, 0x45, 0xd8,
        0x98, 0xc2, 0x96,
    ];
    validate_ec_public_key(p256_oid, &compressed_g)?;
    let decompressed = decompress_p256_point(&compressed_g)?;
    assert_eq!(
        &decompressed[..],
        valid_p256_spki().get(26..91).ok_or("spki slice")?
    );
    let mut even_g = compressed_g;
    even_g[0] = 0x02;
    assert_ne!(decompress_p256_point(&even_g)?, decompressed);

    invalid::reject_malformed(&fields);
    extensions::validate_supported(&fields)?;
    name_constraints::probe_hosts(fields)
}

#[test]
fn round22_rfc4518_two_sided_dn_pkcs8_x400_t61_and_smtp() -> Result<(), Box<dyn std::error::Error>>
{
    let fields = certificate_fields();
    directory_names::verify_names(&fields)?;
    pkcs8::check_attributes()?;
    x400::check_names(&fields)
}
