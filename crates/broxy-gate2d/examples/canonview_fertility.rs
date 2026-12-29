//! Standalone CanonView P0+P1 BPE fertility & mid-UTF-8 split measurement on the 240 republic-script
//! probes. Requires explicit `BROXY_R4_TOKENIZER` and `BROXY_PROBES_JSONL` environment variables.
//!
//! Usage:
//!   BROXY_R4_TOKENIZER=/path/to/tokenizer.json \
//!   BROXY_PROBES_JSONL=/path/to/probes_multiethnic_1300.jsonl \
//!   cargo run -p broxy-gate2d --example canonview_fertility

use broxy_gate2d::{domain::canonview::normalize_p0_p1, shell::Result};
use tokenizers::Tokenizer;

const EXPECTED_DOCS: usize = 240;
const MIN_FERTILITY_REDUCTION_PCT: f64 = 30.0;
const MIN_SPLIT_REDUCTION_PCT: f64 = 70.0;

#[derive(Default)]
struct Metrics {
    docs: usize,
    words: usize,
    tok_raw: usize,
    tok_p1: usize,
    split_raw: usize,
    split_p1: usize,
    doc_raw: usize,
    doc_p1: usize,
}

fn require_env(name: &str) -> Result<String> {
    let value = std::env::var(name).map_err(|_| format!("missing required env var {name}"))?;
    if value.trim().is_empty() {
        return Err(format!("empty required env var {name}").into());
    }
    Ok(value)
}

fn count_toks_and_splits(tok: &Tokenizer, s: &str) -> Result<(usize, usize)> {
    let enc = tok.encode(s, false)?;
    let offs = enc.get_offsets();
    let mut splits = 0usize;
    for w in offs.windows(2) {
        if let [a, b] = w
            && b.0 < a.1
        {
            splits += 1;
        }
    }
    Ok((enc.len(), splits))
}

fn accumulate_probe_line(tok: &Tokenizer, line: &str, m: &mut Metrics) -> Result<()> {
    let val: serde_json::Value = serde_json::from_str(line)?;
    if val
        .get("is_republic_script")
        .and_then(serde_json::Value::as_bool)
        != Some(true)
    {
        return Ok(());
    }
    m.docs += 1;
    let text = val
        .get("text")
        .and_then(serde_json::Value::as_str)
        .ok_or("missing text field in probe row")?;
    let view = normalize_p0_p1(text, &[])?;
    m.doc_raw += count_toks_and_splits(tok, text)?.0;
    m.doc_p1 += count_toks_and_splits(tok, view.text())?.0;
    let target_raw = if let Some(arr) = val.get("gold_spans").and_then(serde_json::Value::as_array)
        && !arr.is_empty()
    {
        arr.iter()
            .filter_map(|g| g.get("substring").and_then(serde_json::Value::as_str))
            .collect::<Vec<_>>()
            .join(" ")
    } else {
        text.to_owned()
    };
    for w in target_raw.split(|c: char| !c.is_alphabetic() && !matches!(c, '-' | '‑' | '–')) {
        if w.chars().count() < 2 {
            continue;
        }
        let w_p1 = normalize_p0_p1(w, &[])?;
        let (tr, sr) = count_toks_and_splits(tok, w)?;
        let (tp, sp) = count_toks_and_splits(tok, w_p1.text())?;
        m.words += 1;
        m.tok_raw += tr;
        m.tok_p1 += tp;
        m.split_raw += sr;
        m.split_p1 += sp;
    }
    Ok(())
}

fn verify_and_report(m: &Metrics) -> Result<()> {
    if m.docs != EXPECTED_DOCS {
        return Err(format!(
            "expected {EXPECTED_DOCS} republic-script probes, observed {}",
            m.docs
        )
        .into());
    }
    if m.words == 0 || m.tok_raw == 0 || m.split_raw == 0 {
        return Err("insufficient probe words, tokens, or mid-UTF8 splits".into());
    }
    let fert_raw = f64::from(u32::try_from(m.tok_raw)?) / f64::from(u32::try_from(m.words)?);
    let fert_p1 = f64::from(u32::try_from(m.tok_p1)?) / f64::from(u32::try_from(m.words)?);
    let fert_red = 100.0 * (1.0 - fert_p1 / fert_raw);
    let split_red = 100.0
        * (1.0 - f64::from(u32::try_from(m.split_p1)?) / f64::from(u32::try_from(m.split_raw)?));
    println!(
        "rust_canonview_bpe: docs={} words={} tok={}->{} fert={fert_raw:.3}->{fert_p1:.3} ({fert_red:.2}%) splits={}->{} ({split_red:.2}%) doc_tok={}->{}",
        m.docs, m.words, m.tok_raw, m.tok_p1, m.split_raw, m.split_p1, m.doc_raw, m.doc_p1
    );
    if !fert_red.is_finite() || fert_red < MIN_FERTILITY_REDUCTION_PCT {
        return Err(format!(
            "fertility reduction too low: {fert_red:.2}% < {MIN_FERTILITY_REDUCTION_PCT:.2}%"
        )
        .into());
    }
    if !split_red.is_finite() || split_red < MIN_SPLIT_REDUCTION_PCT {
        return Err(format!(
            "mid-UTF8 split reduction too low: {split_red:.2}% < {MIN_SPLIT_REDUCTION_PCT:.2}%"
        )
        .into());
    }
    Ok(())
}

fn main() -> Result<()> {
    let tok_path = require_env("BROXY_R4_TOKENIZER")?;
    let probes_path = require_env("BROXY_PROBES_JSONL")?;
    let mut tok = Tokenizer::from_file(tok_path)?;
    tok.with_truncation(None)?.with_padding(None);
    let content = std::fs::read_to_string(probes_path)?;
    let mut metrics = Metrics::default();
    for line in content.lines() {
        if !line.trim().is_empty() {
            accumulate_probe_line(&tok, line, &mut metrics)?;
        }
    }
    verify_and_report(&metrics)
}
