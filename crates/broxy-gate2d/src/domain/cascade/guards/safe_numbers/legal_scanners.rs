//! Typed safe public numeric scanners for statutory citations, GOST/KND standards,
//! template footnotes, tax-form rules, and leading clause numbers.

use super::{SafeNumericKind, SafeNumericSpan, is_word_left, is_word_right};

const LEGAL_REF_PREFIXES: &[&str] = &[
    "ст.", "стать", "п.", "пп.", "пункт", "подпункт", "ч.", "част", "гл.", "глав", "разд.",
    "раздел", "абз.", "приложени", "таблиц", "граф",
];

const STANDARD_CODES: &[&str] = &[
    "ГОСТ", "СанПиН", "СНиП", "СП", "ОКВЭД", "ОКТМО", "ОКПД", "КНД",
];

pub(super) fn skip_inline_ws(s: &str) -> usize {
    s.chars()
        .take_while(|c| matches!(c, ' ' | '\t' | '\u{a0}'))
        .map(char::len_utf8)
        .sum()
}

/// Scans `Федеральн* закон* от DD.MM.YYYY (№|N) D{1,4}-ФЗ` and `(№|N)? D{1,4}-ФЗ`.
pub(super) fn scan_federal_law(text: &str, out: &mut Vec<SafeNumericSpan>) {
    let mut cursor = 0usize;
    while let Some(rel) = text.get(cursor..).and_then(|s| s.find("-ФЗ")) {
        let fz_pos = cursor + rel;
        let fz_end = fz_pos + "-ФЗ".len();
        if !is_word_right(text, fz_end) {
            cursor = fz_end;
            continue;
        }
        let prefix = text.get(..fz_pos).unwrap_or("");
        let num_len = prefix
            .bytes()
            .rev()
            .take_while(u8::is_ascii_digit)
            .count();
        if (1..=4).contains(&num_len) {
            let mut start = fz_pos - num_len;
            let before_num = text.get(..start).unwrap_or("").trim_end();
            if let Some(head) = before_num
                .strip_suffix('№')
                .or_else(|| before_num.strip_suffix('N'))
            {
                start = head.len();
                let before_n = head.trim_end();
                if let Some(date_start) = find_law_date_prefix(before_n) {
                    start = date_start;
                }
            }
            out.push(SafeNumericSpan {
                kind: SafeNumericKind::FederalLawCitation,
                range: start..fz_end,
            });
        }
        cursor = fz_end;
    }
}

fn find_law_date_prefix(before_n: &str) -> Option<usize> {
    if before_n.len() < 10 {
        return None;
    }
    let date_start = before_n.len() - 10;
    let date = before_n.get(date_start..)?.as_bytes();
    let ok = date.len() == 10
        && date.get(0..2).is_some_and(|d| d.iter().all(u8::is_ascii_digit))
        && date.get(2) == Some(&b'.')
        && date.get(3..5).is_some_and(|d| d.iter().all(u8::is_ascii_digit))
        && date.get(5) == Some(&b'.')
        && matches!(date.get(6..8), Some(b"19" | b"20"))
        && date.get(8..10).is_some_and(|d| d.iter().all(u8::is_ascii_digit));
    if !ok {
        return None;
    }
    let head = before_n.get(..date_start)?.trim_end();
    let low = head.to_lowercase();
    if low.ends_with(" от") && low.contains("закон") {
        Some(date_start)
    } else {
        None
    }
}

/// Scans statutory article/clause references (`ст. 15`, `пунктом 3`) and GOST/SanPiN/OKVED/KND.
pub(super) fn scan_regulatory_refs(text: &str, pii_cue: bool, out: &mut Vec<SafeNumericSpan>) {
    scan_standard_codes(text, pii_cue, out);
    scan_article_clauses(text, pii_cue, out);
}

fn scan_standard_codes(text: &str, pii_cue: bool, out: &mut Vec<SafeNumericSpan>) {
    for &code in STANDARD_CODES {
        if pii_cue && !matches!(code, "ГОСТ" | "СанПиН" | "ОКВЭД") {
            continue;
        }
        let mut cur = 0usize;
        while let Some(rel) = text.get(cur..).and_then(|s| s.find(code)) {
            let pos = cur + rel;
            if is_word_left(text, pos) {
                let mut p = pos + code.len();
                p += skip_inline_ws(text.get(p..).unwrap_or(""));
                if let Some(ch) = text.get(p..).and_then(|s| s.chars().next())
                    && matches!(ch, 'Р' | 'P')
                {
                    p += ch.len_utf8();
                    p += skip_inline_ws(text.get(p..).unwrap_or(""));
                }
                let body = text.get(p..).unwrap_or("");
                let blen: usize = body
                    .chars()
                    .take_while(|c| c.is_ascii_digit() || matches!(c, '.' | '-'))
                    .map(char::len_utf8)
                    .sum();
                if blen > 0
                    && body
                        .get(..blen)
                        .is_some_and(|s| s.bytes().any(|b| b.is_ascii_digit()))
                {
                    out.push(SafeNumericSpan {
                        kind: SafeNumericKind::RegulatoryReference,
                        range: pos..p + blen,
                    });
                }
            }
            cur = pos + code.len();
        }
    }
}

fn scan_article_clauses(text: &str, pii_cue: bool, out: &mut Vec<SafeNumericSpan>) {
    let low = text.to_lowercase();
    for (pos, ch) in text.char_indices() {
        if !ch.is_alphabetic() || !is_word_left(text, pos) {
            continue;
        }
        let Some(rest_low) = low.get(pos..) else {
            continue;
        };
        let Some(matched_prefix) = LEGAL_REF_PREFIXES
            .iter()
            .find(|&&p| rest_low.starts_with(p))
        else {
            continue;
        };
        if pii_cue && !matches!(*matched_prefix, "ст." | "стать") {
            continue;
        }
        let orig_rest = text.get(pos..).unwrap_or("");
        let word_end: usize = orig_rest
            .chars()
            .take_while(|c| c.is_alphabetic() || *c == '.')
            .map(char::len_utf8)
            .sum();
        let after_word = pos + word_end;
        let ws = skip_inline_ws(text.get(after_word..).unwrap_or(""));
        if ws == 0 && !orig_rest.get(..word_end).is_some_and(|w| w.ends_with('.')) {
            continue;
        }
        let mut p = after_word + ws;
        if let Some(after_n) = text
            .get(p..)
            .and_then(|s| s.strip_prefix('№').or_else(|| s.strip_prefix('N')))
        {
            p = text.len() - after_n.len();
            p += skip_inline_ws(text.get(p..).unwrap_or(""));
        }
        if !text
            .get(p..)
            .and_then(|s| s.as_bytes().first())
            .is_some_and(u8::is_ascii_digit)
        {
            continue;
        }
        let end = consume_clause_number_list(text, p);
        if end > p {
            out.push(SafeNumericSpan {
                kind: SafeNumericKind::RegulatoryReference,
                range: pos..end,
            });
        }
    }
}

fn consume_clause_number_list(text: &str, start: usize) -> usize {
    let mut end = start;
    let mut last_digit_end = start;
    let bytes = text.as_bytes();
    while let Some(&b) = bytes.get(end) {
        if b.is_ascii_digit() {
            end += 1;
            last_digit_end = end;
        } else if matches!(b, b'.' | b'-' | b',' | b' ') {
            end += 1;
        } else if text.get(end..).is_some_and(|s| s.starts_with("и ")) {
            end += "и ".len();
        } else {
            break;
        }
    }
    last_digit_end
}

/// Scans `<150>` footnote markers and tax-form row equations (`стр. 102 = "2"`, `стр. 143 <= стр. 133 / 2`).
pub(super) fn scan_template_and_form_rules(text: &str, out: &mut Vec<SafeNumericSpan>) {
    let bytes = text.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes.get(i) == Some(&b'<') {
            let mut j = i + 1;
            while bytes.get(j).is_some_and(u8::is_ascii_digit) && j - (i + 1) < 3 {
                j += 1;
            }
            if j > i + 1 && bytes.get(j) == Some(&b'>') {
                out.push(SafeNumericSpan {
                    kind: SafeNumericKind::TemplateOrFormRule,
                    range: i..j + 1,
                });
                i = j + 1;
                continue;
            }
        }
        i += 1;
    }
    let mut cur = 0usize;
    while let Some(rel) = text.get(cur..).and_then(|s| s.find("стр.")) {
        let pos = cur + rel;
        if is_word_left(text, pos) {
            let mut p = pos + "стр.".len();
            p += skip_inline_ws(text.get(p..).unwrap_or(""));
            let dlen = text
                .get(p..)
                .map_or(0, |s| s.bytes().take_while(u8::is_ascii_digit).count());
            if (1..=3).contains(&dlen) {
                let end = extend_form_equation(text, p + dlen);
                out.push(SafeNumericSpan {
                    kind: SafeNumericKind::TemplateOrFormRule,
                    range: pos..end,
                });
                cur = end;
                continue;
            }
        }
        cur = pos + "стр.".len();
    }
}

fn extend_form_equation(text: &str, start: usize) -> usize {
    let mut p = start + skip_inline_ws(text.get(start..).unwrap_or(""));
    let rest = text.get(p..).unwrap_or("");
    let op_len = if rest.starts_with("<=") || rest.starts_with(">=") {
        2
    } else if rest.starts_with(['=', '<', '>']) {
        1
    } else {
        return start;
    };
    p += op_len;
    p += skip_inline_ws(text.get(p..).unwrap_or(""));
    let rhs = text.get(p..).unwrap_or("");
    if let Some(after_q) = rhs.strip_prefix('"') {
        let d = after_q.bytes().take_while(u8::is_ascii_digit).count();
        if d > 0 && after_q.get(d..).is_some_and(|s| s.starts_with('"')) {
            return p + 1 + d + 1;
        }
    }
    if let Some(after_s) = rhs.strip_prefix("стр.") {
        let ws = skip_inline_ws(after_s);
        let d = after_s
            .get(ws..)
            .map_or(0, |s| s.bytes().take_while(u8::is_ascii_digit).count());
        if (1..=3).contains(&d) {
            let mut end = p + "стр.".len() + ws + d;
            let tail = text.get(end..).unwrap_or("");
            let w1 = skip_inline_ws(tail);
            if tail
                .get(w1..)
                .is_some_and(|s| s.starts_with(['/', '+', '-', '*']))
            {
                let after_op = tail.get(w1 + 1..).unwrap_or("");
                let w2 = skip_inline_ws(after_op);
                let d2 = after_op
                    .get(w2..)
                    .map_or(0, |s| s.bytes().take_while(u8::is_ascii_digit).count());
                if (1..=3).contains(&d2) {
                    end += w1 + 1 + w2 + d2;
                }
            }
            return end;
        }
    }
    start
}

/// Scans leading outline/clause numbering (`10.2.`, `3.4.1.`, `21) - 22)`).
pub(super) fn scan_leading_clause_number(text: &str, out: &mut Vec<SafeNumericSpan>) {
    let ws = skip_inline_ws(text);
    let rest = text.get(ws..).unwrap_or("");
    let Some(first_end) = parse_outline_num(rest) else {
        return;
    };
    let mut end = ws + first_end;
    let tail = text.get(end..).unwrap_or("");
    let w1 = skip_inline_ws(tail);
    if let Some(after_dash) = tail.get(w1..).and_then(|s| s.strip_prefix('-')) {
        let w2 = skip_inline_ws(after_dash);
        if let Some(second_end) = parse_outline_num(after_dash.get(w2..).unwrap_or("")) {
            end += w1 + 1 + w2 + second_end;
        }
    }
    out.push(SafeNumericSpan {
        kind: SafeNumericKind::LeadingClauseNumber,
        range: 0..end,
    });
}

fn parse_outline_num(s: &str) -> Option<usize> {
    let mut p = 0usize;
    let mut groups = 0usize;
    while groups < 4 {
        let seg = s.get(p..).unwrap_or("");
        if seg.starts_with('0') {
            return None;
        }
        let d = seg.bytes().take_while(u8::is_ascii_digit).count();
        if !(1..=3).contains(&d) {
            return None;
        }
        p += d;
        groups += 1;
        if s.as_bytes().get(p) == Some(&b'.')
            && s.as_bytes().get(p + 1).is_some_and(u8::is_ascii_digit)
        {
            p += 1;
        } else {
            break;
        }
    }
    if matches!(s.as_bytes().get(p), Some(b'.' | b')')) {
        Some(p + 1)
    } else {
        None
    }
}
