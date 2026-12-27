use super::*;

#[test]
fn detect_mold_keeps_explicit_mold_and_avoids_auto_divergence() -> Result<()> {
    assert_eq!(detect_mold(LinkerMode::Default)?, None);
    assert_eq!(detect_mold(LinkerMode::Auto)?, None);
    if Path::new(MOLD_PATH).is_file() {
        assert_eq!(detect_mold(LinkerMode::Mold)?, Some(MOLD_FLAG));
    } else {
        assert!(detect_mold(LinkerMode::Mold).is_err());
    }
    Ok(())
}

#[test]
fn explicit_mold_overrides_existing_fuse_ld_and_reports_exact_linker() {
    let override_lld =
        resolve_rustflags_env(None, Some("-C link-arg=-fuse-ld=lld"), Some(MOLD_FLAG));
    assert_eq!(override_lld, RustflagsEnv::Plain(MOLD_FLAG.to_owned()));
    assert_eq!(linker_name_from_env(&override_lld), "mold");

    let compact = resolve_rustflags_env(
        None,
        Some("-C debuginfo=1 -Clink-arg=-fuse-ld=lld"),
        Some(MOLD_FLAG),
    );
    assert_eq!(
        compact,
        RustflagsEnv::Plain("-C debuginfo=1 -C link-arg=-fuse-ld=mold".to_owned())
    );
    assert_eq!(linker_name_from_env(&compact), "mold");

    let encoded = resolve_rustflags_env(
        Some("-Clink-arg=-fuse-ld=lld"),
        Some("-C link-arg=-fuse-ld=mold"),
        None,
    );
    assert_eq!(linker_name_from_env(&encoded), "lld");

    let encoded_override = resolve_rustflags_env(
        Some("-C\x1fdebuginfo=1\x1f-Clink-arg=-fuse-ld=lld"),
        None,
        Some(MOLD_FLAG),
    );
    assert_eq!(
        encoded_override,
        RustflagsEnv::Encoded("-C\x1fdebuginfo=1\x1f-C\x1flink-arg=-fuse-ld=mold".to_owned())
    );
    assert_eq!(linker_name_from_env(&encoded_override), "mold");

    let driver_with_fuse =
        resolve_rustflags_env(None, Some("-C link-arg=-fuse-ld=mold -C linker=cc"), None);
    assert_eq!(linker_name_from_env(&driver_with_fuse), "mold");
    let ver_driver = resolve_rustflags_env(
        None,
        Some("-C linker=clang-18 -C link-arg=-fuse-ld=mold"),
        None,
    );
    assert_eq!(linker_name_from_env(&ver_driver), "mold");
    let triple_gcc = resolve_rustflags_env(
        None,
        Some("-C linker=x86_64-linux-gnu-gcc -C link-arg=-fuse-ld=mold"),
        None,
    );
    assert_eq!(linker_name_from_env(&triple_gcc), "mold");
    let direct_lld = resolve_rustflags_env(None, Some("-C linker=ld.lld"), Some(MOLD_FLAG));
    assert_eq!(direct_lld, RustflagsEnv::Plain(MOLD_FLAG.to_owned()));
    assert_eq!(linker_name_from_env(&direct_lld), "mold");
    let keep_driver = resolve_rustflags_env(
        None,
        Some("-C linker=clang-18 -C link-arg=-fuse-ld=lld"),
        Some(MOLD_FLAG),
    );
    assert_eq!(
        keep_driver,
        RustflagsEnv::Plain("-C linker=clang-18 -C link-arg=-fuse-ld=mold".to_owned())
    );
    let direct_lld_auto = resolve_rustflags_env(None, Some("-C linker=ld.lld"), None);
    assert_eq!(linker_name_from_env(&direct_lld_auto), "lld");

    let cache_path = resolve_rustflags_env(None, Some("-L native=/tmp/mold-cache"), None);
    assert_eq!(linker_name_from_env(&cache_path), "default");
}
