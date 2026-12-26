//! Dataset preflight verification against tokenizer offsets and corpus span geometry.

use super::super::Result;
use std::path::Path;
use tokenizers::Tokenizer;

pub fn preflight(tokenizer: &Path, dataset: &Path, limit: usize) -> Result<()> {
    if !(512..=4096).contains(&limit) {
        return Err("invalid context".into());
    }
    use crate::domain::corpus::{decode, validate};
    let mut tokenizer = Tokenizer::from_file(tokenizer)?;
    tokenizer.with_truncation(None)?.with_padding(None);
    let mut max_len = 0;
    let mut count = 0usize;
    for line in std::fs::read_to_string(dataset)?.lines() {
        let case = decode(line)?;
        validate(&case).map_err(|e| format!("{}: {e}", case.id))?;
        let enc = tokenizer.encode(case.text.as_str(), true)?;
        let offsets = crate::domain::tag::content_offsets(enc.get_tokens(), enc.get_offsets())?;
        let empty = vec![0_f32; enc.len() * 11];
        crate::domain::tag::regions(&case.text, &offsets, &empty)
            .map_err(|e| format!("{}: {e}", case.id))?;
        max_len = max_len.max(enc.len());
        if enc.len() > limit {
            return Err("too many tokens".into());
        }
        let mut owners = std::collections::BTreeMap::new();
        for hit in &case.gold_spans {
            for (start, value) in case.text.match_indices(&hit.substring) {
                let end = start + value.len();
                let mut covered = std::collections::BTreeSet::new();
                for &(a, b) in &offsets {
                    if a >= end || b <= start {
                        continue;
                    }
                    let before = case
                        .text
                        .get(a..start.min(b))
                        .is_some_and(|s| s.chars().any(char::is_alphanumeric));
                    let after = case
                        .text
                        .get(end.max(a)..b)
                        .is_some_and(|s| s.chars().any(char::is_alphanumeric));
                    if before || after {
                        return Err(format!("label crosses token {}", case.id).into());
                    }
                    let part = case
                        .text
                        .get(a.max(start)..b.min(end))
                        .ok_or("invalid token offsets")?;
                    for (i, c) in part.char_indices().filter(|(_, c)| !c.is_whitespace()) {
                        covered.insert((a.max(start) + i, c));
                        if owners
                            .insert((a, b), start)
                            .is_some_and(|previous| previous != start)
                        {
                            return Err(format!("token spans two labels {}", case.id).into());
                        }
                    }
                }
                if covered.is_empty()
                    || value
                        .char_indices()
                        .any(|(i, c)| !c.is_whitespace() && !covered.contains(&(start + i, c)))
                {
                    return Err(format!("unrepresentable span {}", case.id).into());
                }
            }
        }
        count += 1;
    }
    if count == 0 {
        return Err("no examples".into());
    }
    println!("validated {count} cases, longest {max_len} tokens");
    Ok(())
}
