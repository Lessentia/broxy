use super::*;

// ---------------------------------------------------------------------------
// Exact 40d33fc reference oracle (pre-optimization linear algorithms).
// ---------------------------------------------------------------------------

pub(super) fn oracle_breaks(text: &str) -> Vec<usize> {
    let mut points = vec![0];
    for (i, c) in text.char_indices() {
        if matches!(c, '\n' | ';' | '!' | '?')
            || (c == '.'
                && text
                    .get(i + 1..)
                    .and_then(|s| s.chars().next())
                    .is_none_or(char::is_whitespace))
        {
            points.push(i);
            points.push(i + c.len_utf8());
        }
    }
    points.push(text.len());
    points
}

fn oracle_expand(
    text: &str,
    range: Range<usize>,
    points: &[usize],
) -> Result<Range<usize>, &'static str> {
    let left = points
        .iter()
        .copied()
        .take_while(|i| *i <= range.start)
        .last()
        .ok_or("clause head")?;
    let right = points
        .iter()
        .copied()
        .find(|i| *i >= range.end)
        .ok_or("clause tail")?;
    let clause = text.get(left..right).ok_or("bad clause")?;
    Ok(
        (left + clause.len() - clause.trim_start().len()).min(range.start)
            ..(left + clause.trim_end().len()).max(range.end),
    )
}

fn oracle_combine(a: Kind, b: Kind) -> Result<Kind, &'static str> {
    use Kind::{Address, CommercialSecret, Employee, Patient, Person};
    match (a, b) {
        (Person | Address, kind) => Ok(kind),
        (kind, Person | Address) => Ok(kind),
        (Patient, Patient) | (Employee, Employee) | (CommercialSecret, CommercialSecret) => Ok(a),
        (Patient, Employee | CommercialSecret)
        | (Employee, Patient | CommercialSecret)
        | (CommercialSecret, Patient | Employee) => Err("conflicting context classes"),
    }
}

pub(super) fn oracle_prefer(a: Kind, b: Kind) -> Result<Kind, &'static str> {
    Ok(strictest(a, b))
}

fn oracle_marker(kind: Kind, markers: Markers) -> &'static str {
    if matches!(markers, Markers::Blank) {
        return " ";
    }
    if matches!(markers, Markers::Codes) {
        return match kind {
            Kind::Person => "[P]",
            Kind::Employee => "[E]",
            Kind::Patient => "[M]",
            Kind::Address => "[A]",
            Kind::CommercialSecret => "[C]",
        };
    }
    match kind {
        Kind::Person => "[ЛИЦО]",
        Kind::Employee => "[СОТРУДНИК]",
        Kind::Patient => "[ПАЦИЕНТ]",
        Kind::Address => "[АДРЕС]",
        Kind::CommercialSecret => "[УСЛОВИЕ]",
    }
}

fn oracle_exact(
    text: &str,
    hits: Vec<Hit>,
    rule: Option<Resolve>,
) -> Result<Vec<Piece>, &'static str> {
    let resolve = rule.unwrap_or(|_, _| Err("ambiguous overlap"));
    let locks = reverify_ranges(text);
    let mut parts = Vec::new();
    for hit in hits {
        if hit.substring.is_empty() || !text.contains(&hit.substring) {
            return Err("empty prediction");
        }
        for (a, s) in text.match_indices(&hit.substring) {
            let b = a + s.len();
            if parts.len() >= 8192 || locks.iter().any(|r| r.start < b && a < r.end) {
                return Err("unverifiable region");
            }
            parts.push((a..b, hit.kind));
        }
    }
    parts.sort_by_key(|(r, _)| r.start);
    let mut merged: Vec<Piece> = Vec::new();
    for (r, k) in parts {
        if let Some((last, class)) = merged.last_mut()
            && (last.end > r.start
                || (rule.is_some()
                    && *class == k
                    && text.get(last.end..r.start).is_some_and(|s| {
                        s.len() <= 4 && s.chars().all(|c| matches!(c, ' ' | '\u{a0}' | '\t'))
                    })))
        {
            *class = resolve(*class, k)?;
            last.end = last.end.max(r.end);
        } else {
            merged.push((r, k));
        }
    }
    Ok(merged)
}

fn oracle_residual(
    text: &str,
    clause: &Range<usize>,
    parts: &[Piece],
    markers: Markers,
) -> Result<String, &'static str> {
    let mut left = clause.start;
    let mut output = String::new();
    for (r, kind) in parts {
        output.push_str(text.get(left..r.start).ok_or("bad mask head")?);
        output.push_str(oracle_marker(*kind, markers));
        left = r.end;
    }
    output.push_str(text.get(left..clause.end).ok_or("bad mask tail")?);
    Ok(output)
}

fn oracle_widen(
    text: &str,
    clause: Range<usize>,
    kind: Kind,
    result: &mut Vec<Piece>,
) -> Result<(), &'static str> {
    let mut left = clause.start;
    let mut add = |r: Range<usize>| -> Result<(), &'static str> {
        let raw = text.get(r.clone()).ok_or("split lock")?;
        if !raw.trim().is_empty() {
            result.push((
                r.end - raw.trim_start().len()..r.start + raw.trim_end().len(),
                kind,
            ));
        }
        Ok(())
    };
    for r in reverify_ranges(text) {
        if r.start >= clause.end || r.end <= clause.start {
            continue;
        }
        if r.start < clause.start || r.end > clause.end {
            return Err("partial lock");
        }
        if left < r.start {
            add(left..r.start)?;
        }
        left = left.max(r.end);
    }
    add(left..clause.end)
}

fn oracle_merge_with(
    source: &str,
    mut spans: Vec<Piece>,
    resolve: Resolve,
) -> Result<Vec<Hit>, &'static str> {
    spans.sort_by_key(|(range, _)| range.start);
    let mut merged: Vec<Piece> = Vec::new();
    for (range, kind) in spans {
        if range.is_empty() || source.get(range.clone()).is_none() {
            return Err("bad byte range");
        }
        if let Some((last, class)) = merged.last_mut()
            && range.start < last.end
        {
            *class = resolve(*class, kind)?;
            last.end = last.end.max(range.end);
        } else {
            merged.push((range, kind));
        }
    }
    let mut seen = BTreeMap::new();
    let mut result: Vec<Hit> = Vec::new();
    for (range, kind) in merged {
        let value = source.get(range).ok_or("span range")?;
        if let Some(&index) = seen.get(value) {
            let previous: &mut Hit = result.get_mut(index).ok_or("missing span")?;
            previous.kind = resolve(previous.kind, kind)?;
        } else {
            seen.insert(value, result.len());
            result.push(Hit {
                substring: value.into(),
                kind,
            });
        }
    }
    Ok(result)
}

pub(super) fn oracle_review(
    text: &str,
    hits: Vec<Hit>,
    markers: Markers,
    points: Vec<usize>,
    rule: Option<Resolve>,
    mut is_clear: impl FnMut(&str, bool) -> bool,
) -> Result<(Vec<Hit>, usize), &'static str> {
    let resolve = rule.unwrap_or(oracle_combine);
    let parts = oracle_exact(text, hits, rule)?;
    let mut i = 0;
    let mut result = Vec::new();
    let mut promoted = 0;
    while let Some((r, kind)) = parts.get(i) {
        let mut clause = oracle_expand(text, r.clone(), &points)?;
        if rule.is_some() {
            for (other, _) in parts.iter().skip(i + 1) {
                if other.start >= clause.end {
                    break;
                }
                if other.end > clause.end {
                    clause.end = oracle_expand(text, other.clone(), &points)?.end;
                }
            }
        }
        let j = parts.partition_point(|(p, _)| p.start < clause.end);
        let group = parts.get(i..j).ok_or("crossed clauses")?;
        if group.is_empty() || group.iter().any(|(p, _)| p.end > clause.end) {
            return Err("split span");
        }
        let view = oracle_residual(text, &clause, group, markers)?;
        let named = group.iter().any(|(r, k)| {
            *k == Kind::Person
                && text.get(r.clone()).is_some_and(|s| {
                    s.starts_with(char::is_uppercase)
                        && s.chars().nth(1).is_some()
                        && !s.contains(char::is_numeric)
                })
        });
        if is_clear(&view, named) {
            result.extend_from_slice(group);
        } else {
            let class = group
                .iter()
                .try_fold(*kind, |k, (_, other)| resolve(k, *other))?;
            oracle_widen(text, clause, class, &mut result)?;
            promoted += 1;
        }
        i = j;
    }
    Ok((oracle_merge_with(text, result, resolve)?, promoted))
}
