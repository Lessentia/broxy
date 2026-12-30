//! Active counters track this build. Migration fixtures retain their historical names.

use super::{Result, cli};
use std::{fs, os::unix::fs::PermissionsExt};

const ACTIVE: &str = concat!(env!("CARGO_PKG_VERSION"), "-impact1.json");
const ARCHIVE: &str = concat!(env!("CARGO_PKG_VERSION"), "-impact1.archive.json");

#[test]
fn legacy_report_is_read_only_and_rollover_preserves_active_day() -> Result {
    let tmp = tempfile::tempdir()?;
    let root = tmp.path();
    let dir = root.join(".local/state/broxy/feedback");
    fs::create_dir_all(&dir)?;
    fs::set_permissions(
        root.join(".local/state/broxy"),
        fs::Permissions::from_mode(0o700),
    )?;
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))?;

    let w4_path = dir.join("0.2.7-w4.json");
    let w4_body = r#"{"1":{"bugs":{},"suggestions":{},"usage":{}}}"#;
    fs::write(&w4_path, w4_body)?;
    fs::set_permissions(&w4_path, fs::Permissions::from_mode(0o600))?;

    let empty_report = cli(root).args(["feedback", "report"]).output()?;
    assert!(empty_report.status.success());
    let today = serde_json::from_slice::<serde_json::Value>(&empty_report.stdout)?["utc_day"]
        .as_u64()
        .ok_or("utc_day")?;

    let mut legacy = serde_json::Map::new();
    for offset in 0..31u64 {
        legacy.insert(
            (today - offset).to_string(),
            serde_json::json!({
                "impact": {
                    "pairs": 2,
                    "input_bytes": 1000,
                    "output_bytes": 200,
                    "log_read_bytes": 50,
                    "expanded": 0,
                    "truncated": 0,
                    "privacy_marks": 1,
                    "identifier_marks": 1
                },
                "bugs": {"pipeline": 1},
                "suggestions": {},
                "usage": {"run": {"calls": 2, "errors": 0, "elapsed_ms": 10}}
            }),
        );
    }
    let legacy_path = dir.join(ACTIVE);
    fs::write(&legacy_path, serde_json::Value::Object(legacy).to_string())?;
    fs::set_permissions(&legacy_path, fs::Permissions::from_mode(0o600))?;

    // Read-only report reads legacy JSON without modifying files on disk.
    let before = cli(root).args(["feedback", "report"]).output()?;
    assert!(before.status.success());
    let before_json: serde_json::Value = serde_json::from_slice(&before.stdout)?;
    assert_eq!(before_json["days"].as_object().ok_or("days")?.len(), 30);
    assert_eq!(before_json["estimate_7d"]["net_bytes"], 750 * 7);
    assert!(legacy_path.exists());
    assert!(!dir.join(ARCHIVE).exists());

    // First write migrates legacy counters into compact hot/cold files and drops expired day.
    let out = cli(root)
        .args(["feedback", "bug", "--case", "false-block"])
        .output()?;
    assert!(out.status.success());
    let current: serde_json::Value = serde_json::from_slice(&fs::read(&legacy_path)?)?;
    assert_eq!(current.as_object().ok_or("active")?.len(), 1);
    assert_eq!(
        current[&today.to_string()],
        serde_json::json!([
        [2,1000,200,50,0,0,1,1],{"pipeline":1,"false-block":1},{},{"run":[2,0,10]}])
    );
    assert!(dir.join(ARCHIVE).exists());
    assert_eq!(fs::read_to_string(&w4_path)?, w4_body);

    let after = cli(root).args(["feedback", "report"]).output()?;
    assert!(after.status.success());
    let after_json: serde_json::Value = serde_json::from_slice(&after.stdout)?;
    assert_eq!(after_json["days"].as_object().ok_or("days")?.len(), 30);
    assert_eq!(after_json["estimate_7d"]["net_bytes"], 750 * 7);
    assert_eq!(after_json["last_7_days"]["bugs"]["pipeline"], 7);
    assert_eq!(after_json["last_7_days"]["bugs"]["false-block"], 1);
    Ok(())
}

#[test]
fn corrupt_archive_fails_closed_without_leaking_text_and_never_breaks_run() -> Result {
    let tmp = tempfile::tempdir()?;
    let root = tmp.path();
    assert!(
        cli(root)
            .args(["feedback", "bug", "--case", "pipeline"])
            .output()?
            .status
            .success()
    );
    let dir = root.join(".local/state/broxy/feedback");
    let arc = dir.join(ARCHIVE);
    fs::write(&arc, "corrupt_secret_payload\n")?;
    fs::set_permissions(&arc, fs::Permissions::from_mode(0o600))?;

    let rep = cli(root).args(["feedback", "report"]).output()?;
    assert_eq!(rep.status.code(), Some(2));
    assert!(rep.stdout.is_empty());
    assert!(!String::from_utf8(rep.stderr)?.contains("corrupt_secret_payload"));

    let run = cli(root)
        .env("BROXY_FEEDBACK", "1")
        .args(["run", "--", "printf", "ok"])
        .output()?;
    assert!(run.status.success() && run.stdout == b"ok");
    Ok(())
}

#[test]
fn a_replayed_day_is_counted_once_and_bad_tuples_are_rejected() -> Result {
    let tmp = tempfile::tempdir()?;
    let root = tmp.path();
    let dir = root.join(".local/state/broxy/feedback");
    let submit = || {
        cli(root)
            .args(["feedback", "bug", "--case", "pipeline"])
            .output()
    };
    let report = || cli(root).args(["feedback", "report"]).output();
    assert!(submit()?.status.success());
    let active = dir.join(ACTIVE);
    let archive = dir.join(ARCHIVE);
    let value: serde_json::Value = serde_json::from_slice(&report()?.stdout)?;
    let today = value["utc_day"].as_u64().ok_or("today")?;
    let yesterday = serde_json::json!({(today-1).to_string():value["days"][today.to_string()]});
    fs::write(&active, yesterday.to_string())?;
    // Crash between archive and active replacement. Both contain the same prior day.
    fs::copy(&active, &archive)?;
    assert!(submit()?.status.success());
    let after: serde_json::Value = serde_json::from_slice(&report()?.stdout)?;
    assert_eq!(after["last_7_days"]["bugs"]["pipeline"], 2);
    // Clock skew must not destroy future counters on an attempted update.
    let future =
        serde_json::json!({(today+1).to_string():value["days"][today.to_string()]}).to_string();
    fs::write(&active, &future)?;
    assert!(!submit()?.status.success());
    assert_eq!(fs::read_to_string(&active)?, future);
    let bad = serde_json::json!({today.to_string():[[1,2],{},{},{}]}).to_string();
    fs::write(&active, &bad)?;
    assert!(!report()?.status.success());
    assert!(!submit()?.status.success());
    assert_eq!(fs::read_to_string(active)?, bad);
    Ok(())
}
