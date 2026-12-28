use broxy_vault::{HANDLE_PREFIX, HANDLE_SUFFIX};

use super::{SessionTokenAliaser, parse_bounded_alias_at};
use crate::domain::error::ProxyError;

#[test]
fn unit_linear_merge_and_bulk_decode_boundaries() -> Result<(), ProxyError> {
    let mut aliaser = SessionTokenAliaser::new();
    let src = format!(
        "Акт [ООО:{HANDLE_PREFIX}org_11111111{HANDLE_SUFFIX}] и {HANDLE_PREFIX}sha_22222222{HANDLE_SUFFIX} 🚀 user@O1.ru @@O1"
    );
    let wire = aliaser.encode(&src)?;
    assert_eq!(wire, "Акт @O1 и @H1 🚀 user@@O1.ru @@@@O1");
    assert_eq!(aliaser.len(), 2);
    assert_eq!(aliaser.decode(&wire), src);
    assert_eq!(aliaser.decode_strict_for_sink(&wire)?, src);
    assert_eq!(aliaser.encode("живой @O1 и @X9")?, "живой @O1 и @@X9");
    assert_eq!(parse_bounded_alias_at(" @O1 ", 1), Some((3, 'O', "@O1")));
    assert_eq!(parse_bounded_alias_at("a@O1", 1), None);
    assert_eq!(parse_bounded_alias_at("@@O1", 1), None);
    assert_eq!(parse_bounded_alias_at("@О1", 0), None);
    Ok(())
}
