use super::*;

#[test]
fn budget_uses_whole_rows_and_suggests_progress_at_utf8_boundaries() -> Result {
    let mut store = log("λ\nabc\nabc\nabc\nd\n", vec![])?;
    let page = |store: &mut LogStore, first, cap| -> Result<RawSlice> {
        Ok(store.view_at(
            KEY,
            LogView::Slice {
                lines: LineRange::try_from((first, 5))?,
                budget: ByteBudget::try_from(cap)?,
            },
            1,
        )?)
    };
    let too_small = page(&mut store, 1, 5)?;
    assert!(too_small.text.is_empty());
    assert!(
        too_small
            .truncation_notice
            .is_some_and(|n| n.contains("--raw") && n.contains("1..1"))
    );
    let exact = page(&mut store, 1, 6)?;
    assert_eq!(exact.text, "1: λ\n");
    assert!(exact.truncation_notice.is_some_and(|n| n.contains("2..5")));
    let rest = page(&mut store, 2, 15)?;
    assert_eq!(rest.text, "2..4: abc\n5: d\n");
    assert_eq!(rest.truncation_notice, None);
    let search = grep(
        &mut store,
        "abc",
        1,
        ViewFormat::Numbered(ByteBudget::try_from(13)?),
    )?;
    assert_eq!(search.text, "1: λ\n2: abc\n");
    let note = search.truncation_notice.ok_or("missing continuation")?;
    assert!(note.contains("3..3") && !note.contains("abc"));
    assert_eq!(store.slice_raw(KEY, 1, 5)?.text, "λ\nabc\nabc\nabc\nd\n");
    Ok(())
}

#[test]
fn fragmented_matching_context_never_folds_across_gaps_or_loses_the_last_coordinate() -> Result {
    let mut store = log("same\nsame\nsame\nsame\n", vec![(3, usize::MAX - 4)])?;
    let last = usize::MAX;
    let previous = last - 1;
    let page = store.view_at(
        KEY,
        LogView::Slice {
            lines: LineRange::try_from((1, last))?,
            budget: ByteBudget::try_from(128)?,
        },
        1,
    )?;
    assert_eq!(page.text, format!("1..2: same\n{previous}..{last}: same\n"));
    let found = grep(
        &mut store,
        "same",
        32,
        ViewFormat::Numbered(ByteBudget::try_from(128)?),
    )?;
    assert_eq!(
        found.text,
        format!("1: same\n2: same\n{previous}: same\n{last}: same\n")
    );
    let missing = store.view_at(
        KEY,
        LogView::Slice {
            lines: LineRange::try_from((3, 42))?,
            budget: ByteBudget::try_from(128)?,
        },
        1,
    )?;
    assert!(missing.text.is_empty() && missing.truncation_notice.is_some());
    Ok(())
}

#[test]
fn multiline_match_context_is_ordered_and_errors_hide_the_pattern() -> Result {
    let mut store = log("left\na\nb\nright\n\nλ\n", vec![])?;
    let found = grep(&mut store, "(?m)^a\\nb$", 1, ViewFormat::Raw)?;
    assert_eq!(found.text, "left\na\nb\nright\n");
    let blank = grep(&mut store, "(?m)^$", 1, ViewFormat::Raw)?;
    assert_eq!(blank.text, "right\n\nλ\n");
    let Err(err) = grep(&mut store, "private-marker[", 1, ViewFormat::Raw) else {
        return Err("invalid pattern accepted".into());
    };
    assert!(!err.to_string().contains("private-marker"));
    assert!(
        grep(&mut store, "missing", 3, ViewFormat::Raw)?
            .text
            .is_empty()
    );
    Ok(())
}

#[test]
fn section_index_obeys_gaps_and_a_constant_size_limit() -> Result {
    let mut store = LogStore::new();
    let text = "diff --git left right\n+line\n+line\n".repeat(180);
    let map = LineMap::new(vec![(2, 100)], text.lines().count())?;
    let handle = RefHandle::build(RefKind::Log, "cafe", b"log")?;
    let input = RedactedTranscript {
        capture: TranscriptCapture::Combined(text),
        outcome: ExitOutcome::Success,
        truncated: true,
    };
    let report = input.render(map, Some((&mut store, handle, 0)));
    let index = report
        .lines()
        .find(|line| line.starts_with("[SECTIONS]"))
        .ok_or("no index")?;
    assert!(index.starts_with("[SECTIONS] diff 104..106"));
    assert_eq!(index.matches("diff ").count(), 6);
    assert!(index.len() <= 222 && index.ends_with("..."));
    Ok(())
}

#[test]
fn retention_before_a_later_jump_must_not_create_empty_context_rows() -> Result {
    let mut store = LogStore::with_config(broxy_logzoom::LogStoreConfig {
        max_total_bytes: 6,
        ..Default::default()
    });
    let capture = RedactedTranscript {
        capture: TranscriptCapture::Combined("a\nhit\nc\nd\ne\n".into()),
        outcome: ExitOutcome::Success,
        truncated: true,
    };
    let handle = RefHandle::build(RefKind::Log, "cafe", b"log")?;
    capture.render(
        LineMap::new(vec![(5, 40)], 5)?,
        Some((&mut store, handle, 0)),
    );
    let budget = ByteBudget::try_from(128)?;
    let page = grep(&mut store, "hit", 3, ViewFormat::Numbered(budget))?;
    assert_eq!(page.text, "1: a\n2: hit\n");
    assert!(page.truncation_notice.is_some());
    let slice = store.view_at(
        KEY,
        LogView::Slice {
            lines: LineRange::try_from((1, 4))?,
            budget,
        },
        1,
    )?;
    assert_eq!(slice.text, page.text);
    assert!(slice.truncation_notice.is_some());
    Ok(())
}
