//! Offline CLI and startup contracts. No listener or sidecar is started.
use serde_json::Value;
use std::{error::Error, ffi::OsString, process::Command};
use visual_lab::{domain::ocr_profile::OcrProfile, shell::visual_daemon::parse_serve_args};

type TestResult = Result<(), Box<dyn Error>>;

const SERVE_ARGS: [&str; 8] = [
    "--socket",
    "/dev/null/visual",
    "--gate2-socket",
    "/dev/null/gate",
    "--models-dir",
    "/models",
    "--runtime",
    "/runtime",
];

#[test]
fn serve_visual_reports_the_operator_profile_at_startup() -> TestResult {
    for (flags, profile, label) in [
        (&[][..], OcrProfile::Strict, "strict"),
        (&["--ocr-profile", "strict"], OcrProfile::Strict, "strict"),
        (
            &["--ocr-profile", "dense-form"],
            OcrProfile::DenseForm,
            "dense_form",
        ),
    ] {
        let args = parse_serve_args(
            SERVE_ARGS
                .into_iter()
                .chain(flags.iter().copied())
                .map(OsString::from),
        )?;
        assert_eq!(args.ocr_profile, profile);
        let ready = args.readiness("0123456789abcdef");
        assert_eq!(ready["status"], "ready");
        assert_eq!(ready["protocol"], "broxy.visual.v1");
        assert_eq!(ready["ocr_profile"], label);
    }
    Ok(())
}

#[test]
fn serve_visual_rejects_missing_empty_unknown_and_repeated_profiles_before_startup() -> TestResult {
    for flags in [
        &["--ocr-profile"][..],
        &["--ocr-profile", ""],
        &["--ocr-profile", "unknown"],
        &["--ocr-profile", "dense_form"],
        &["--ocr-profile", "strict", "--ocr-profile", "dense-form"],
        &["--ocr-profile", "dense-form", "--ocr-profile", "dense-form"],
    ] {
        let output = Command::new(env!("CARGO_BIN_EXE_visual-lab"))
            .arg("serve-visual")
            .args(SERVE_ARGS)
            .args(flags)
            .output()?;
        assert_eq!(output.status.code(), Some(1), "{flags:?}");
        assert!(output.stderr.is_empty());
        assert_eq!(output.stdout, b"{\"error\":\"Usage\"}\n");
    }
    Ok(())
}

#[test]
fn only_strict_can_use_the_fast_orientation_classifier() {
    let classifier = Some("configured");
    assert_eq!(
        OcrProfile::Strict.orientation_classifier(classifier),
        classifier
    );
    assert_eq!(OcrProfile::Strict.orientation_classifier(None::<()>), None);
    assert_eq!(
        OcrProfile::DenseForm.orientation_classifier(classifier),
        None
    );
}

#[test]
fn blocked_batch_has_no_false_successes() -> TestResult {
    let output = Command::new(env!("CARGO_BIN_EXE_visual-lab"))
        .args(["--socket", "/dev/null/missing.sock", "--rounds", "2"])
        .output()?;
    assert!(output.status.success() && output.stderr.is_empty());
    let json: Value = serde_json::from_slice(&output.stdout)?;
    assert_eq!(json.pointer("/pages").ok_or("missing metric")?, 16);
    assert_eq!(json.pointer("/blocked").ok_or("missing metric")?, 16);
    assert_eq!(json.pointer("/protected").ok_or("missing metric")?, 0);
    assert_eq!(json.pointer("/guard_block").ok_or("missing metric")?, 2);
    assert_eq!(
        json.pointer("/guard_reasons/gate2_marker")
            .ok_or("missing metric")?,
        2
    );
    assert_eq!(
        json.pointer("/guard_reasons/actor_error")
            .ok_or("missing metric")?,
        0
    );
    assert_eq!(json.pointer("/ocr_block").ok_or("missing metric")?, 2);
    assert_eq!(json.pointer("/residue_block").ok_or("missing metric")?, 12);
    assert_eq!(json.pointer("/cpu/pixel_hits").ok_or("missing metric")?, 14);
    assert_eq!(json.pointer("/cpu/tile_hits").ok_or("missing metric")?, 12);
    assert_eq!(
        json.pointer("/restoration/byte_exact")
            .ok_or("missing metric")?,
        0
    );
    assert_eq!(
        json.pointer("/latency_ns/total/n")
            .ok_or("missing metric")?,
        16
    );
    Ok(())
}

#[test]
fn arbitrary_inputs_and_ambiguous_options_are_rejected() -> TestResult {
    for args in [
        ["--input", "dummy.pgm"],
        ["--rounds", "0"],
        ["--rounds", "65"],
        ["--socket", "/dev/null"],
    ] {
        let output = Command::new(env!("CARGO_BIN_EXE_visual-lab"))
            .args(["--socket", "/dev/null"])
            .args(args)
            .output()?;
        assert!(!output.status.success());
        assert!(output.stdout == b"{\"error\":\"Usage\"}\n");
    }
    Ok(())
}

#[test]
#[ignore = "requires an explicitly supplied local Gate 2 v1 socket accepting the synthetic scan"]
fn two_live_gates_and_local_recovery() -> TestResult {
    let socket = std::env::var_os("VISUAL_LAB_TEST_SOCKET").ok_or("socket required")?;
    let output = Command::new(env!("CARGO_BIN_EXE_visual-lab"))
        .arg("--socket")
        .arg(socket)
        .args(["--rounds", "1"])
        .output()?;
    assert!(output.status.success() && output.stderr.is_empty());
    let json: Value = serde_json::from_slice(&output.stdout)?;
    assert_eq!(json.pointer("/protected").ok_or("missing metric")?, 1);
    assert_eq!(json.pointer("/blocked").ok_or("missing metric")?, 7);
    assert_eq!(
        json.pointer("/verified_substitutions")
            .ok_or("missing metric")?,
        1
    );
    assert_eq!(
        json.pointer("/restoration/byte_exact")
            .ok_or("missing metric")?,
        1
    );
    assert_eq!(
        json.pointer("/restoration/reply_exact")
            .ok_or("missing metric")?,
        1
    );
    assert_eq!(
        json.pointer("/restoration/vault_burned")
            .ok_or("missing metric")?,
        1
    );
    Ok(())
}
