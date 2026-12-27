use super::{
    AnalysisAcc, BlockKind, CodeMatch, DiagnosticKind, FrameKey, FrameMap, LineSpan, RepoLoc,
    ScrubbedExcerpt, SegmentState, SourceLoc, classify_line, collect_assert_excerpt,
    collect_rustc_excerpt, extract_location, extract_repo_location, find_headless_python_loc,
    has_diagnostic_substance, is_rustc_pointer_host, record_frame, scan_go_panic_loc,
};

pub(super) fn record_coded(
    buf: &str,
    seg: &[LineSpan],
    idx: usize,
    codes: Vec<CodeMatch>,
    state: &mut SegmentState,
    acc: &mut AnalysisAcc,
) -> usize {
    let line = seg.get(idx).map_or("", |s| s.text(buf));
    let mut loc = resolve_coded_location(buf, seg, idx, state);
    let is_rustc =
        codes.iter().any(|c| c.category == "rustc") && BlockKind::is_rustc_diagnostic_head(line);
    let is_rust_assert =
        codes.iter().any(|c| c.code == "ASSERTION_FAILED") && BlockKind::is_rust_assert_head(line);

    let (excerpt, owner_code, next_idx) = if is_rustc {
        let (ex, end_idx) = collect_rustc_excerpt(buf, seg, idx, &mut acc.incomplete);
        (ex, None, end_idx)
    } else if is_rust_assert {
        let (ex, end_idx) = collect_assert_excerpt(buf, seg, idx, &mut acc.incomplete);
        if !loc.has_repo_file()
            && let Some(&last) = seg.get(end_idx.saturating_sub(1))
            && let Some(found) = extract_repo_location(last.text(buf))
        {
            loc = found.into_source_loc();
        }
        (ex, Some("ASSERTION_FAILED"), end_idx)
    } else {
        (None, None, idx + 1)
    };
    emit_coded_group(&mut acc.frames, codes, loc, excerpt, owner_code);
    next_idx
}

fn resolve_coded_location(
    buf: &str,
    seg: &[LineSpan],
    idx: usize,
    state: &mut SegmentState,
) -> SourceLoc {
    let line = seg.get(idx).map_or("", |s| s.text(buf));
    let self_loc = extract_location(line).unwrap_or_default();
    if self_loc.has_repo_file() {
        return self_loc;
    }
    let context_loc = if let Some(test_name) = BlockKind::parse_go_fail_name(line) {
        state
            .go
            .resolve_go_fail(buf, seg, idx, state.claimed_end, test_name)
    } else if let Some(ptr) = rustc_pointer_loc(buf, seg, idx) {
        Some(ptr.into_source_loc())
    } else if let Some(py_loc) = find_headless_python_loc(buf, seg, state.claimed_end, idx) {
        Some(py_loc.into_source_loc())
    } else {
        BlockKind::pytest_failed_file(line).and_then(SourceLoc::file_only)
    };
    self_loc.or_prefer_repo(context_loc)
}

fn rustc_pointer_loc(buf: &str, seg: &[LineSpan], idx: usize) -> Option<RepoLoc> {
    if !is_rustc_pointer_host(seg.get(idx)?.text(buf)) {
        return None;
    }
    let next = seg.get(idx + 1)?.text(buf);
    next.trim_start()
        .starts_with("--> ")
        .then(|| extract_repo_location(next))
        .flatten()
}

pub(super) fn record_unclassified(
    buf: &str,
    seg: &[LineSpan],
    idx: usize,
    acc: &mut AnalysisAcc,
) -> usize {
    let Some(&span) = seg.get(idx) else {
        return idx + 1;
    };
    let line = span.text(buf);
    acc.unclassified_errors += 1;
    let pointer = rustc_pointer_loc(buf, seg, idx);
    let (excerpt, next_idx) = if pointer.is_some() {
        collect_rustc_excerpt(buf, seg, idx, &mut acc.incomplete)
    } else {
        (
            ScrubbedExcerpt::from_raw(line, &mut acc.incomplete),
            idx + 1,
        )
    };
    let loc = extract_location(line)
        .unwrap_or_default()
        .or_prefer_repo(pointer.map(RepoLoc::into_source_loc))
        .or_prefer_repo(scan_go_panic_loc(buf, seg, idx).map(RepoLoc::into_source_loc));
    emit_unclassified_excerpt(excerpt, loc, span.source_line, acc);
    next_idx
}

pub(super) fn emit_unclassified_excerpt(
    excerpt: Option<ScrubbedExcerpt>,
    loc: SourceLoc,
    seen_at: usize,
    acc: &mut AnalysisAcc,
) {
    if let Some(ex) = excerpt
        && has_meaningful_substance(ex.as_str())
    {
        record_frame(
            &mut acc.frames,
            FrameKey {
                category: "unclassified",
                code: "UNCLASSIFIED".into(),
                file: loc.file,
                line: loc.line.or(Some(seen_at)),
                col: loc.col,
                excerpt: Some(ex),
            },
        );
    } else {
        acc.incomplete = true;
    }
}

fn has_meaningful_substance(excerpt: &str) -> bool {
    has_diagnostic_substance(excerpt)
        && excerpt.split_whitespace().any(|w| {
            let low = w
                .trim_matches(|c: char| !c.is_ascii_alphanumeric() && c != '_')
                .to_ascii_lowercase();
            !low.is_empty()
                && !w.starts_with('<')
                && !w.contains("=<")
                && !matches!(
                    low.as_str(),
                    "error"
                        | "fatal"
                        | "warn"
                        | "info"
                        | "crit"
                        | "critical"
                        | "fail"
                        | "failed"
                        | "failure"
                        | "for"
                        | "in"
                        | "on"
                        | "by"
                        | "of"
                        | "to"
                        | "from"
                        | "with"
                )
        })
}

pub(super) fn collect_codes(primary: CodeMatch, extra: Vec<CodeMatch>) -> Vec<CodeMatch> {
    let mut codes = Vec::with_capacity(1 + extra.len());
    codes.push(primary);
    codes.extend(extra);
    codes
}

pub(super) fn push_coded_from_line(line: &str, out: &mut Vec<CodeMatch>) {
    if let Some(DiagnosticKind::Coded { primary, extra }) = classify_line(line) {
        for item in std::iter::once(primary).chain(extra) {
            if !out
                .iter()
                .any(|m| m.category == item.category && m.code == item.code)
            {
                out.push(item);
            }
        }
    }
}

pub(super) fn emit_coded_group(
    frames: &mut FrameMap,
    codes: Vec<CodeMatch>,
    loc: SourceLoc,
    mut excerpt: Option<ScrubbedExcerpt>,
    owner_code: Option<&str>,
) {
    let (mut file, total) = (loc.file, codes.len());
    for (idx, m) in codes.into_iter().enumerate() {
        let attach = match owner_code {
            Some(code) => m.code == code,
            None => m.category == "rustc",
        };
        record_frame(
            frames,
            FrameKey {
                category: m.category,
                code: m.code,
                file: if idx + 1 == total {
                    file.take()
                } else {
                    file.clone()
                },
                line: loc.line,
                col: loc.col,
                excerpt: if attach { excerpt.take() } else { None },
            },
        );
    }
}
