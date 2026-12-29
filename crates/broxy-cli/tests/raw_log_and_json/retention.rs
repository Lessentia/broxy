use super::*;

pub(super) fn incompressible_noise_lines(rng: &mut u64, line_count: usize) -> String {
    // 19 lowercase consonants (omits vowels and 'h'): never triggers secret entropy
    // detectors or diagnostic error keywords, while remaining incompressible in 32 KiB LZ blocks.
    const ALPHA: &[u8] = b"bcdfgjklmnpqrstvwxz";
    let mut out = String::with_capacity(line_count * 80);
    for _ in 0..line_count {
        for word_idx in 0..16 {
            if word_idx > 0 {
                out.push(' ');
            }
            for _ in 0..4 {
                *rng ^= *rng << 13;
                *rng ^= *rng >> 7;
                *rng ^= *rng << 17;
                let idx =
                    usize::try_from(*rng % u64::try_from(ALPHA.len()).unwrap_or(19)).unwrap_or(0);
                if let Some(&b) = ALPHA.get(idx) {
                    out.push(char::from(b));
                }
            }
        }
        out.push('\n');
    }
    out
}

fn parse_retained_ranges(stderr: &str) -> Result<Vec<(usize, usize)>> {
    let after = stderr
        .split_once("retained lines ")
        .map(|(_, rest)| rest)
        .ok_or_else(|| format!("missing 'retained lines ' in stderr: {stderr}"))?;
    let body = after.split([';', ']']).next().unwrap_or("");
    let mut ranges = Vec::new();
    for item in body.split(", ") {
        let (lo, hi) = item
            .split_once("..=")
            .ok_or_else(|| format!("invalid retained range '{item}' in stderr: {stderr}"))?;
        ranges.push((lo.parse()?, hi.parse()?));
    }
    Ok(ranges)
}

#[test]
fn long_build_preserves_cause_context_tail_and_redaction() -> Result {
    let tmp = support::runtime()?;
    let dir = tmp.path();
    let daemon = SessionDaemon::spawn(Default::default(), Default::default(), Default::default())?;
    let ipc = IpcServer::bind(dir.join("live"), daemon.client())?;
    let pad = "building\n".repeat(70_000);
    let secret = concat!("sk_live_", "0123456789abcdefghijklmnop");
    let log =
        format!("{pad}error: MIDDLE {secret}\n  --> src/start.rs:5\n{pad}panic: FINAL_CAUSE\n");
    std::fs::write(dir.join("build"), log)?;
    for socket in ["absent", "live"] {
        let out = cli(dir)
            .args([
                "run",
                "--socket",
                socket,
                "--shell",
                "--",
                "cat build; exit 7",
            ])
            .output()?;
        assert_eq!(out.status.code(), Some(7));
        let summary = String::from_utf8(out.stdout)?;
        for part in ["MIDDLE", "src/start.rs:5", "FINAL_CAUSE", "70001", "140003"] {
            assert!(summary.contains(part), "missing {part} in {summary}");
        }
        assert!(!summary.contains(secret));
        if socket == "absent" {
            assert!(
                summary.contains("capture truncated"),
                "missing capture truncated in {summary}"
            );
        } else {
            assert!(
                summary.contains("summary excerpt (full archive retained)")
                    && !summary.contains("capture truncated"),
                "live compressible build must disclose full archive retained: {summary}"
            );
            let handle = extract_log_ref(&summary).ok_or("missing log reference")?;
            let grep_out = cli(dir)
                .args(["log", "grep", "--socket", socket, &handle, "FINAL_CAUSE"])
                .output()?;
            assert!(grep_out.status.success() && grep_out.stderr.is_empty());
            assert_eq!(
                String::from_utf8(grep_out.stdout)?,
                "140003: panic: FINAL_CAUSE\n"
            );
            let slice = success(
                cli(dir)
                    .args(["log", "slice", "--socket", socket, &handle, "70001..70002"])
                    .output()?,
            )?;
            assert!(
                slice.starts_with("70001: error: MIDDLE ")
                    && slice.contains("70002:   --> src/start.rs:5")
            );
            assert!(!slice.contains(secret));
            let mid = cli(dir)
                .args([
                    "log",
                    "slice",
                    "--raw",
                    "--socket",
                    socket,
                    &handle,
                    "60001..60003",
                ])
                .output()?;
            assert!(mid.status.success() && mid.stderr.is_empty());
            assert_eq!(
                String::from_utf8(mid.stdout)?,
                "building\nbuilding\nbuilding\n"
            );
            let all = cli(dir)
                .args([
                    "log",
                    "slice",
                    "--raw",
                    "--socket",
                    socket,
                    &handle,
                    "1..140003",
                ])
                .output()?;
            assert!(all.status.success());
            let all_stdout = String::from_utf8(all.stdout)?;
            let all_stderr = String::from_utf8(all.stderr)?;
            assert!(
                all_stdout.len() <= 512 * 1024 && !all_stdout.contains("[broxy log truncated:")
            );
            assert!(
                all_stderr.contains("response limit")
                    && all_stderr.contains("archive complete 1..=140003"),
                "expected bounded response notice on complete archive: {all_stderr}"
            );
        }
    }
    ipc.shutdown();
    daemon.shutdown();
    Ok(())
}

#[test]
fn long_incompressible_build_evicts_middle_and_discloses_retained_ranges() -> Result {
    let tmp = support::runtime()?;
    let dir = tmp.path();
    let daemon = SessionDaemon::spawn(Default::default(), Default::default(), Default::default())?;
    let ipc = IpcServer::bind(dir.join("live"), daemon.client())?;
    let mut rng = 0x7171_2323_abcd_ef01u64;
    // 410 lines of 80 B = 32,800 B (~1 block); 14*410 + 50 keeps MIDDLE + context in one error block.
    let prefix_lines = 410 * 14 + 50;
    let suffix_lines = 410 * 14 + 50;
    let mid_line = prefix_lines + 1;
    let ctx_line = mid_line + 1;
    let total_lines = prefix_lines + 2 + suffix_lines + 1;
    let secret = concat!("sk_live_", "0123456789abcdefghijklmnop");
    let mut log = String::with_capacity((prefix_lines + suffix_lines) * 80 + 256);
    log.push_str(&incompressible_noise_lines(&mut rng, prefix_lines));
    log.push_str(&format!("error: MIDDLE {secret}\n  --> src/start.rs:5\n"));
    log.push_str(&incompressible_noise_lines(&mut rng, suffix_lines));
    log.push_str("panic: FINAL_CAUSE\n");
    std::fs::write(dir.join("build_noise"), log)?;

    let mid_s = mid_line.to_string();
    let total_s = total_lines.to_string();
    for socket in ["absent", "live"] {
        let out = cli(dir)
            .args([
                "run",
                "--socket",
                socket,
                "--shell",
                "--",
                "cat build_noise; exit 7",
            ])
            .output()?;
        assert_eq!(out.status.code(), Some(7));
        let summary = String::from_utf8(out.stdout)?;
        for part in [
            "MIDDLE",
            "src/start.rs:5",
            "FINAL_CAUSE",
            mid_s.as_str(),
            total_s.as_str(),
            "capture truncated",
        ] {
            assert!(
                summary.contains(part),
                "socket={socket} missing {part} in {summary}"
            );
        }
        assert!(!summary.contains(secret));
        if socket == "live" {
            let handle = extract_log_ref(&summary).ok_or("missing log reference")?;
            let grep_out = cli(dir)
                .args([
                    "log",
                    "grep",
                    "--from",
                    "1",
                    "--socket",
                    socket,
                    &handle,
                    "FINAL_CAUSE",
                ])
                .output()?;
            assert!(grep_out.status.success());
            assert_eq!(
                String::from_utf8(grep_out.stdout)?,
                format!("{total_lines}: panic: FINAL_CAUSE\n")
            );
            let grep_err = String::from_utf8(grep_out.stderr)?;
            assert!(
                grep_err.contains("capture incomplete"),
                "expected incomplete grep notice on evicted archive: {grep_err}"
            );
            let mid_range = format!("{mid_line}..{ctx_line}");
            let slice = success(
                cli(dir)
                    .args(["log", "slice", "--socket", socket, &handle, &mid_range])
                    .output()?,
            )?;
            assert!(
                slice.starts_with(&format!("{mid_line}: error: MIDDLE "))
                    && slice.contains(&format!("{ctx_line}:   --> src/start.rs:5")),
                "{slice}"
            );
            assert!(!slice.contains(secret));
            let all_range = format!("1..{total_lines}");
            let all = cli(dir)
                .args([
                    "log", "slice", "--raw", "--socket", socket, &handle, &all_range,
                ])
                .output()?;
            assert!(all.status.success() && all.stdout.len() <= 512 * 1024);
            let all_stderr = String::from_utf8(all.stderr)?;
            assert!(all_stderr.contains("retained lines"), "{all_stderr}");
            let ranges = parse_retained_ranges(&all_stderr)?;
            let mid_idx = ranges
                .iter()
                .position(|&(lo, hi)| lo <= mid_line && mid_line <= hi)
                .ok_or_else(|| format!("mid_line {mid_line} not retained in {ranges:?}"))?;
            assert!(
                mid_idx > 0,
                "expected evicted gap before mid error block: {ranges:?}"
            );
            let gap_start = ranges[mid_idx - 1].1 + 1;
            let gap_end = ranges[mid_idx].0 - 1;
            assert!(gap_start <= gap_end, "expected non-empty gap in {ranges:?}");
            let gap_range = format!("{gap_start}..{}", gap_start.saturating_add(2).min(gap_end));
            let gap = cli(dir)
                .args([
                    "log", "slice", "--raw", "--socket", socket, &handle, &gap_range,
                ])
                .output()?;
            assert!(gap.status.success() && gap.stdout.is_empty());
            assert!(String::from_utf8(gap.stderr)?.contains("retained lines"));
        }
    }
    ipc.shutdown();
    daemon.shutdown();
    Ok(())
}
