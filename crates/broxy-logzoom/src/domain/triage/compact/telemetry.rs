//! Typed telemetry run folding with MAD duration outlier splitting and range summarization.

use super::fold::FoldedLine;
use super::metrics::{DurationUnit, detect_duration_anomalies, format_duration_range};
use super::telemetry_parse::{SlotTemplate, SlotValue, TelemetryRow, parse_telemetry_row};

const TELEMETRY_ZERO_OUTLIER_NS: u64 = 50_000_000;

#[derive(Clone, Copy, PartialEq, Eq)]
enum SeqMode {
    None,
    Unknown(u64),
    Constant(u64),
    StepOne(u64),
}

#[derive(PartialEq, Eq)]
enum LabeledSeqForm {
    Separate,
    KeyValue(String),
}

struct LabeledSeq {
    slot_idx: usize,
    form: LabeledSeqForm,
    value: u64,
    width: usize,
}

struct ParsedSeqRow {
    row: TelemetryRow,
    labeled_seq: Option<LabeledSeq>,
}

impl ParsedSeqRow {
    fn parse(row_idx: usize, raw: &str) -> Option<Self> {
        let row = parse_telemetry_row(row_idx, raw)?;
        let labeled_seq = extract_labeled_seq(&row);
        Some(Self { row, labeled_seq })
    }

    fn seq_value(&self) -> Option<(u64, usize)> {
        self.row.seq.or_else(|| self.labeled_seq.as_ref().map(|s| (s.value, s.width)))
    }
}

pub(super) struct TelemetryEmission {
    pub consumed: usize,
    pub folded_lines: usize,
    pub folded_spans: usize,
    pub items: Vec<FoldedLine>,
}

pub(super) fn fold_telemetry_run(rows: &[&str], start: usize) -> Option<TelemetryEmission> {
    let first = ParsedSeqRow::parse(start, rows.get(start)?)?;
    let mut seq_mode = match first.seq_value() {
        Some((val, _)) => SeqMode::Unknown(val),
        None => SeqMode::None,
    };
    let mut collected = vec![first];
    let mut cursor = start + 1;

    while let Some(&raw) = rows.get(cursor) {
        let Some(next) = ParsedSeqRow::parse(cursor, raw) else { break; };
        let Some(first_row) = collected.first() else { break; };
        if !rows_compatible(first_row, &next) { break; }
        let Some(updated_seq) = advance_seq_mode(seq_mode, next.seq_value()) else { break; };
        seq_mode = updated_seq;
        collected.push(next);
        cursor += 1;
    }
    if collected.len() < 3 { return None; }

    let (mut items, mut folded_lines, mut folded_spans) = (Vec::new(), 0usize, 0usize);
    emit_segment(rows, &collected, start, true, &mut items, &mut folded_lines, &mut folded_spans);
    (folded_spans > 0).then_some(TelemetryEmission {
        consumed: collected.len(),
        folded_lines,
        folded_spans,
        items,
    })
}

fn extract_labeled_seq(row: &TelemetryRow) -> Option<LabeledSeq> {
    if row.seq.is_some() { return None; }
    let mut found: Option<LabeledSeq> = None;
    for (idx, slot) in row.template.iter().enumerate() {
        let SlotTemplate::Exact(tok) = slot else { continue; };
        let candidate = parse_kv_seq(idx, tok)
            .or_else(|| parse_separate_seq(&row.template, idx, tok));
        if let Some(seq) = candidate {
            if found.is_some() { return None; }
            found = Some(seq);
        }
    }
    found
}

fn parse_kv_seq(slot_idx: usize, tok: &str) -> Option<LabeledSeq> {
    let (key, digits) = tok.split_once('=')?;
    if !is_seq_label(key) { return None; }
    let (value, width) = parse_seq_digits(digits)?;
    Some(LabeledSeq { slot_idx, form: LabeledSeqForm::KeyValue(key.to_owned()), value, width })
}

fn parse_separate_seq(template: &[SlotTemplate], slot_idx: usize, tok: &str) -> Option<LabeledSeq> {
    let SlotTemplate::Exact(label) = template.get(slot_idx.checked_sub(1)?)? else { return None; };
    if !is_seq_label(label) { return None; }
    let (value, width) = parse_seq_digits(tok)?;
    Some(LabeledSeq { slot_idx, form: LabeledSeqForm::Separate, value, width })
}

fn is_seq_label(label: &str) -> bool {
    const LABELS: &[&str] = &[
        "record", "item", "row", "chunk", "batch", "step", "entry", "iter",
        "seq", "idx", "page", "task", "job", "event", "msg",
    ];
    LABELS.iter().any(|k| label.eq_ignore_ascii_case(k))
}

fn parse_seq_digits(tok: &str) -> Option<(u64, usize)> {
    if tok.is_empty() || tok.len() > 10 || !tok.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    Some((tok.parse::<u64>().ok()?, tok.len()))
}

fn rows_compatible(first: &ParsedSeqRow, next: &ParsedSeqRow) -> bool {
    if next.row.level != first.row.level
        || next.row.timestamp.is_some() != first.row.timestamp.is_some()
    {
        return false;
    }
    match (&first.labeled_seq, &next.labeled_seq) {
        (None, None) => next.row.template == first.row.template,
        (Some(a), Some(b)) => {
            a.slot_idx == b.slot_idx
                && a.form == b.form
                && templates_match_except(&first.row.template, &next.row.template, a.slot_idx)
        }
        (Some(_), None) | (None, Some(_)) => false,
    }
}

fn templates_match_except(a: &[SlotTemplate], b: &[SlotTemplate], skip_idx: usize) -> bool {
    a.len() == b.len()
        && a.iter().zip(b.iter()).enumerate().all(|(i, (sa, sb))| i == skip_idx || sa == sb)
}

fn advance_seq_mode(mode: SeqMode, next: Option<(u64, usize)>) -> Option<SeqMode> {
    match (mode, next) {
        (SeqMode::None, None) => Some(SeqMode::None),
        (SeqMode::Unknown(prev) | SeqMode::Constant(prev), Some((val, _))) if val == prev => {
            Some(SeqMode::Constant(val))
        }
        (SeqMode::Unknown(prev) | SeqMode::StepOne(prev), Some((val, _)))
            if prev.checked_add(1) == Some(val) =>
        {
            Some(SeqMode::StepOne(val))
        }
        _ => None,
    }
}

fn emit_segment(
    rows: &[&str], segment: &[ParsedSeqRow], base_idx: usize, allow_recurse: bool,
    out: &mut Vec<FoldedLine>, folded_lines: &mut usize, folded_spans: &mut usize,
) {
    if segment.len() < 3 {
        push_literals(rows, segment, out);
        return;
    }
    let anomalies = mark_duration_anomalies(segment);
    if !anomalies.iter().any(|&flag| flag) {
        emit_clean_slice(rows, segment, base_idx, out, folded_lines, folded_spans);
        return;
    }

    let mut pos = 0usize;
    while pos < segment.len() {
        let is_anom = anomalies.get(pos).copied().unwrap_or(false);
        let mut end = pos + 1;
        while anomalies.get(end).copied() == Some(is_anom) { end += 1; }
        let slice = segment.get(pos..end).unwrap_or(&[]);
        if !is_anom {
            emit_clean_slice(rows, slice, base_idx + pos, out, folded_lines, folded_spans);
        } else if allow_recurse && slice.len() >= 3 {
            emit_segment(rows, slice, base_idx + pos, false, out, folded_lines, folded_spans);
        } else {
            push_literals(rows, slice, out);
        }
        pos = end;
    }
}

fn emit_clean_slice(
    rows: &[&str], slice: &[ParsedSeqRow], base_idx: usize,
    out: &mut Vec<FoldedLine>, folded_lines: &mut usize, folded_spans: &mut usize,
) {
    if slice.len() < 3 {
        push_literals(rows, slice, out);
        return;
    }
    let scrubbed = slice.iter().any(|entry| entry.row.scrubbed);
    let text = render_summary(slice, base_idx + 1, base_idx + slice.len());
    out.push(FoldedLine::Folded { text, scrubbed });
    *folded_lines += slice.len();
    *folded_spans += 1;
}

fn push_literals(rows: &[&str], slice: &[ParsedSeqRow], out: &mut Vec<FoldedLine>) {
    for entry in slice {
        if let Some(&raw) = rows.get(entry.row.row_idx) {
            out.push(FoldedLine::Literal(raw.to_owned()));
        }
    }
}

fn mark_duration_anomalies(segment: &[ParsedSeqRow]) -> Vec<bool> {
    let mut flags = vec![false; segment.len()];
    let Some(first) = segment.first() else { return flags; };
    for (col, slot) in first.row.template.iter().enumerate() {
        if !matches!(slot, SlotTemplate::Duration(_)) { continue; }
        let col_ns: Vec<u64> = segment
            .iter()
            .map(|entry| match entry.row.values.get(col) {
                Some(SlotValue::Duration { ns, .. }) => *ns,
                _ => 0,
            })
            .collect();
        let col_flags = detect_duration_anomalies(&col_ns, TELEMETRY_ZERO_OUTLIER_NS);
        for (dst, src) in flags.iter_mut().zip(col_flags) { *dst |= src; }
    }
    flags
}

fn render_summary(segment: &[ParsedSeqRow], start: usize, end: usize) -> String {
    let Some(first) = segment.first() else { return String::new(); };
    let mut out = format!("L{start}..{end} [x{} ~]", segment.len());
    if let (Some(ts_a), Some(ts_b)) = (
        first.row.timestamp.as_deref(),
        segment.last().and_then(|r| r.row.timestamp.as_deref()),
    ) {
        out.push(' ');
        out.push_str(&format_ts_span(ts_a, ts_b));
    }
    out.push(' ');
    out.push_str(first.row.level.label());
    if let (Some((a, w)), Some((b, _))) = (first.row.seq, segment.last().and_then(|r| r.row.seq)) {
        out.push(' ');
        push_seq_range(a, b, w, &mut out);
    }
    let labeled_end = segment.last().and_then(|r| r.labeled_seq.as_ref());
    for (col, slot) in first.row.template.iter().enumerate() {
        out.push(' ');
        if let (Some(a), Some(b)) = (first.labeled_seq.as_ref(), labeled_end) && col == a.slot_idx {
            render_labeled_seq(a, b.value, &mut out);
        } else {
            render_slot(segment, col, slot, &mut out);
        }
    }
    out.push('\n');
    out
}

fn push_seq_range(a: u64, b: u64, w: usize, out: &mut String) {
    if a == b { out.push_str(&format!("{a:0w$}")); } else { out.push_str(&format!("{a:0w$}..{b:0w$}")); }
}

fn render_labeled_seq(first: &LabeledSeq, last_val: u64, out: &mut String) {
    match &first.form {
        LabeledSeqForm::Separate => {}
        LabeledSeqForm::KeyValue(key) => {
            out.push_str(key);
            out.push('=');
        }
    }
    push_seq_range(first.value, last_val, first.width, out);
}

fn format_ts_span(first: &str, last: &str) -> String {
    if first == last { return first.to_owned(); }
    if first.len() >= 11 && last.len() >= 11
        && first.get(..11) == last.get(..11)
        && first.as_bytes().get(10) == Some(&b'T')
    {
        return format!("{first}..{}", last.get(11..).unwrap_or(last));
    }
    format!("{first}..{last}")
}

fn render_slot(segment: &[ParsedSeqRow], col: usize, slot: &SlotTemplate, out: &mut String) {
    match slot {
        SlotTemplate::Exact(lit) => out.push_str(lit),
        SlotTemplate::Index(key) => render_index_slot(segment, col, key, out),
        SlotTemplate::Duration(key) => render_duration_slot(segment, col, key, out),
        SlotTemplate::Correlation(key) => render_correlation_slot(segment, col, key, out),
    }
}

fn render_index_slot(segment: &[ParsedSeqRow], col: usize, key: &str, out: &mut String) {
    let (mut min_v, mut max_v) = (u64::MAX, 0u64);
    for entry in segment {
        if let Some(SlotValue::Index(v)) = entry.row.values.get(col) {
            min_v = min_v.min(*v);
            max_v = max_v.max(*v);
        }
    }
    if min_v == max_v { out.push_str(&format!("{key}={min_v}")); }
    else { out.push_str(&format!("{key}={min_v}..{max_v}")); }
}

fn render_duration_slot(segment: &[ParsedSeqRow], col: usize, key: &str, out: &mut String) {
    let (mut min_ns, mut max_ns, mut preferred) = (u64::MAX, 0u64, DurationUnit::Ms);
    for entry in segment {
        if let Some(SlotValue::Duration { ns, unit }) = entry.row.values.get(col) {
            min_ns = min_ns.min(*ns);
            max_ns = max_ns.max(*ns);
            preferred = *unit;
        }
    }
    out.push_str(&format!("{key}={}", format_duration_range(min_ns, max_ns, preferred)));
}

fn render_correlation_slot(segment: &[ParsedSeqRow], col: usize, key: &str, out: &mut String) {
    let first_val = segment.first().and_then(|r| match r.row.values.get(col) {
        Some(SlotValue::Correlation(s)) => Some(s.as_str()),
        _ => None,
    });
    let all_same = first_val.is_some_and(|f| {
        segment.iter().all(|r| match r.row.values.get(col) {
            Some(SlotValue::Correlation(s)) => s == f,
            _ => false,
        })
    });
    if let (true, Some(val)) = (all_same, first_val) { out.push_str(&format!("{key}={val}")); }
    else { out.push_str(&format!("{key}=*")); }
}
