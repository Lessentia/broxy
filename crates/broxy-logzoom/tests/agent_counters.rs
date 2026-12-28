//! Only the counter changes. The raw records must still be available by line number.

use broxy_logzoom::{
    ExitOutcome, LogStore, RedactedTranscript, ReportMode, TranscriptCapture,
    domain::window::LineMap,
};
use broxy_vault::{RefHandle, RefKind};

type Result<T = ()> = std::result::Result<T, Box<dyn std::error::Error>>;

fn report(stdout: String, stderr: &str) -> Result<String> {
    let mut store = LogStore::new();
    let handle = RefHandle::build(RefKind::Log, "0123456789abcdef", b"log")?;
    let key = handle.as_str().to_owned();
    let transcript = RedactedTranscript {
        capture: TranscriptCapture::Separated {
            stdout,
            stderr: stderr.to_owned(),
        },
        outcome: ExitOutcome::ExitCode(1),
        truncated: false,
    };
    let out = transcript.report(
        LineMap::default(),
        Some((&mut store, handle, 1)),
        ReportMode::Agent,
    );
    if out.contains("full log stored") {
        assert!(out.contains(&key));
        let TranscriptCapture::Separated { stdout, stderr } = &transcript.capture else {
            return Err("expected separate streams".into());
        };
        for (index, line) in stdout.lines().chain(stderr.lines()).enumerate() {
            let n = index + 1;
            assert_eq!(store.slice_at(&key, n, n, 2)?, format!("{n}: {line}\n"));
        }
    }
    Ok(out)
}

#[test]
fn proof_between_two_runs_survives_the_first_report() -> Result {
    let mut raw = String::from("E       assert 7432 == 5120\n");
    for i in 0..2_400 {
        if i == 1_200 {
            raw.push_str("proof ticket-lime offset=4321\n");
        }
        raw.push_str(&format!("INFO batch trace record {i} work in progress\n"));
    }
    let out = report(raw, "ERROR job failed\n")?;
    assert!(out.contains("folded=2400 summarized (full log stored)"));
    assert!(out.contains(concat!(
        "E       assert 7432 == 5120\n",
        "L2..1201 [x1200 ~] INFO batch trace record 0..1199 work in progress\n",
        "proof ticket-lime offset=4321\n",
        "L1203..2402 [x1200 ~] INFO batch trace record 1200..2399 work in progress\n",
        "ERROR job failed\n",
    )));
    Ok(())
}

#[test]
fn counters_must_not_expand_an_oversized_literal_into_the_report() -> Result {
    for width in [15_900, 16_100, 16_200] {
        let mut raw = String::from("E       assert 7432 == 5120\n");
        for i in 0..100 {
            raw.push_str(&format!("INFO stage job seq={i} pending\n"));
        }
        raw.push_str(&"x".repeat(width));
        raw.push_str("\nproof ticket-lime offset=4321\n");
        let out = report(raw, "")?;
        assert!(out.contains("assert 7432 == 5120"));
        assert!(out.contains("proof ticket-lime offset=4321"));
        assert!(!out.contains(&"x".repeat(width)));
    }
    Ok(())
}

#[test]
fn only_one_crlf_terminates_a_record() -> Result {
    for (width, fits) in [(15_900, false), (239, true), (240, false)] {
        let mut raw = String::from("E       assert 7432 == 5120\n");
        for i in 0..100 {
            raw.push_str(&format!("INFO stage job seq={i} pending\n"));
        }
        let payload = format!("x{}", "\r".repeat(width));
        raw.push_str(&payload);
        raw.push_str("\r\nproof ticket-lime offset=4321\n");
        let mut store = LogStore::new();
        let handle = RefHandle::build(RefKind::Log, "cafe", b"log")?;
        let tx = RedactedTranscript {
            capture: TranscriptCapture::Combined(raw),
            outcome: ExitOutcome::ExitCode(1),
            truncated: false,
        };
        let out = tx.report(
            LineMap::default(),
            Some((&mut store, handle, 1)),
            ReportMode::Agent,
        );
        if width == 15_900 {
            assert!(!out.contains(&payload));
        }
        assert_eq!(out.contains("seq=0..99"), fits);
        assert!(out.contains("proof ticket-lime offset=4321"));
    }
    Ok(())
}

#[test]
fn alternating_pairs_stay_literal_beside_a_complete_range() -> Result {
    let pair = "INFO row 0 queued\nINFO row 1 queued\n".repeat(10);
    let mut raw = String::from(pair.as_str());
    for i in 2..18 {
        raw.push_str(&format!("INFO seq={i} stage pending\n"));
    }
    let out = report(raw, "")?;
    assert!(out.contains(&pair));
    assert!(out.contains("seq=2..17 stage pending"));
    Ok(())
}

#[test]
fn gaps_resets_and_streams_end_the_range() -> Result {
    let mut raw = String::new();
    for n in ["008", "009", "010", "012", "013", "8", "9", "10", "11"] {
        raw.push_str(&format!("DEBUG seq={n} stage pending\r\n"));
    }
    let out = report(
        raw,
        "DEBUG seq=12 stage pending\r\nDEBUG seq=13 stage pending\r\n",
    )?;
    assert!(out.ends_with(concat!(
        "L1..3 [x3 ~] DEBUG seq=008..010 stage pending\r\n",
        "DEBUG seq=012 stage pending\r\nDEBUG seq=013 stage pending\r\n",
        "L6..9 [x4 ~] DEBUG seq=8..11 stage pending\r\n",
        "DEBUG seq=12 stage pending\r\nDEBUG seq=13 stage pending\r\n",
    )));
    Ok(())
}

#[test]
fn keep_changes_to_other_fields_alerts_and_ambiguous_numbers() -> Result {
    let mut raw = String::new();
    // Save more than the header costs, so the literal rows exercise the compact path.
    for n in 1..=12 {
        raw.push_str(&format!("INFO row {n} preparing data for delivery\n"));
    }
    let mut protected = String::new();
    for pattern in [
        "INFO seq={} errors=1\n",
        "INFO record {} warning\n",
        "INFO step={} item=17\n",
        "INFO id={} pending\n",
        "INFO item {}ms pending\n",
        "ERROR batch {} failed\n",
        "INFO not_record={} pending\n",
    ] {
        for i in ["1", "2", "3"] {
            protected.push_str(&pattern.replace("{}", i));
        }
    }
    protected.push_str(concat!(
        "INFO row 008 ready\nINFO row 009 ready\nINFO row 10 ready\n",
        "INFO row 8 ok\nINFO row 9 ok\nINFO row 010 ok\n",
        "INFO job 0 ready\nINFO job 1 stopped\nINFO job 2 ready\n",
        "INFO item 1 done\nINFO item 2 done\nINFO item 3 done",
    ));
    raw.push_str(&protected);
    let out = report(raw, "")?;
    assert!(out.contains("folded=12 summarized"));
    assert!(out.ends_with(&protected));
    Ok(())
}

#[test]
fn a_patch_on_stdout_cannot_disable_scrubbing_on_stderr() -> Result {
    let mut raw = String::new();
    for i in 0..40 {
        raw.push_str(&format!("INFO record {i} downloading package\n"));
    }
    let patch = "@@ -1,3 +1,3 @@\n INFO row 1 ok\n INFO row 2 ok\n INFO row 3 ok\n@@ -1 +1 @@\n";
    raw.push_str(patch);
    let out = report(raw, " INFO tenant=SampleName ready\n")?;
    assert!(out.contains("folded=40 summarized"));
    assert!(out.contains(patch));
    assert!(out.contains("<redacted>") && !out.contains("SampleName"));
    Ok(())
}

#[test]
fn a_scrubbed_record_stops_the_counter() -> Result {
    let mut raw = String::new();
    for n in 0..20 {
        raw.push_str(&format!("TRACE record {n} queued\n"));
    }
    for n in 20..26 {
        raw.push_str(&format!("TRACE record {n} tenant=SampleName queued\n"));
    }
    let out = report(raw, "")?;
    assert!(out.contains("folded=20 summarized"));
    assert!(out.contains("record 0..19 queued"));
    assert_eq!(out.matches("<redacted>").count(), 6);
    assert!(!out.contains("SampleName"));
    Ok(())
}

#[test]
fn a_range_needs_a_complete_stored_agent_report() -> Result {
    let mut raw = String::new();
    for i in 0..100 {
        raw.push_str(&format!("INFO record {i} work in progress\n"));
    }
    let mut tx = RedactedTranscript {
        capture: TranscriptCapture::Combined(raw),
        outcome: ExitOutcome::Success,
        truncated: false,
    };
    let offline = tx.report(LineMap::default(), None, ReportMode::Agent);
    assert!(offline.contains("record 49 work in progress"));
    for (mode, map, omitted, truncated) in [
        (ReportMode::Plain, LineMap::default(), 0, false),
        (ReportMode::Triage, LineMap::default(), 0, false),
        (
            ReportMode::Agent,
            LineMap::new(vec![(51, 2)], 100)?,
            0,
            false,
        ),
        (ReportMode::Agent, LineMap::default(), 1, false),
        (ReportMode::Agent, LineMap::default(), 0, true),
    ] {
        let mut store = LogStore::new();
        tx.truncated = truncated;
        let handle = RefHandle::build(RefKind::Log, "0123456789abcdef", b"log")?;
        let out = tx.report_partial(map, omitted, Some((&mut store, handle, 1)), mode);
        assert!(!out.contains("record 0..99") && !out.contains("full log stored"));
    }
    Ok(())
}
