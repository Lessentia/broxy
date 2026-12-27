use super::*;
use proptest::prelude::*;
proptest! {
    #[test]
    fn inspection_modules_only_tighten(a in any::<bool>(), b in any::<bool>(), c in any::<bool>(), d in any::<bool>(), limit in 1usize..100_000) {
        let parse=|m,g,n| BroxyConfig::parse_toml(&format!("[modules]\nmitm_proxy={m}\ntool_guard={g}\n[proxy.mitm]\nmax_tool_call_bytes={n}"));
        let base=parse(a,b,65536)?;
        let overlay=parse(c,d,limit)?;
        let merged=base.merge_overlay_tightening(&overlay);
        prop_assert_eq!(merged.modules.mitm_proxy.is_on(),a || c);
        prop_assert_eq!(merged.modules.tool_guard.is_on(),b || d);
        prop_assert_eq!(merged.proxy.mitm.max_tool_call_bytes,limit.min(65536));
        prop_assert!(base.verify_no_downgrade(&merged).is_ok());
    }
}
#[test]
fn policy_lock_covers_every_serialized_toggle() -> Result<(), Box<dyn std::error::Error>> {
    let owner = BroxyConfig::parse_toml("profile='strict'")?;
    let keys: std::collections::BTreeMap<String, bool> =
        toml::from_str(&toml::to_string(&owner.modules)?)?;
    assert_eq!(keys.len(), 10);
    for (name, enabled) in keys {
        assert!(enabled);
        let weaker =
            BroxyConfig::parse_toml(&format!("profile='strict'\n[modules]\n{name}=false"))?;
        let err = owner
            .verify_no_downgrade(&weaker)
            .expect_err("individual downgrade");
        assert!(err.to_string().contains(&name));
        assert_eq!(
            owner.merge_overlay_tightening(&weaker).modules,
            owner.modules
        );
    }
    Ok(())
}

#[test]
fn legacy_profile_and_ordered_routes() -> Result<(), Box<dyn std::error::Error>> {
    for name in ["dev", "strict"] {
        let cfg = BroxyConfig::parse_toml(&format!("profile = '{name}'"))?;
        assert!(cfg.modules.mitm_proxy.is_on() && cfg.modules.tool_guard.is_on());
    }
    let cfg = BroxyConfig::parse_toml(
        "[[proxy.routes]]\nprefix='/model'\nupstream='https://one.test'\n[[proxy.routes]]\nhost='model.test'\nupstream='https://two.test'",
    )?;
    assert_eq!(cfg.proxy.routes.len(), 2);
    for r in cfg.proxy.routes {
        assert!(r.compile().is_ok());
    }
    Ok(())
}
