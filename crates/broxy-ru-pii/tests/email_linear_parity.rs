//! Differential parity and linear-time regression tests for `email::scan` against the
//! verbatim `40d33fcb1d21` quadratic `inside_url_authority` reference implementation.

use broxy_ru_pii::domain::detectors::context::{is_left_boundary, is_right_boundary};
use broxy_ru_pii::{
    DetectedRuSpan, DetectionBasis, RuEntityKind, resolve_non_overlapping, scan_ru_pii,
};
use proptest::prelude::*;
use std::time::{Duration, Instant};

/// Verbatim copy of `inside_url_authority` from baseline commit `40d33fcb1d21`.
fn reference_inside_url_authority(text: &str, start: usize) -> bool {
    let Some(before) = text.get(..start) else {
        return false;
    };
    let token_head = before
        .rsplit(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | '(' | '<' | '[' | ','))
        .next()
        .unwrap_or("");
    let Some((_, after_scheme)) = token_head.rsplit_once("://") else {
        return false;
    };
    !after_scheme.contains(['/', '?', '#'])
}

/// Verbatim email detector oracle from `40d33fcb1d21` resolved via `resolve_non_overlapping`.
fn reference_scan_emails(text: &str) -> Vec<DetectedRuSpan> {
    if !text.contains('@') {
        return Vec::new();
    }
    let bytes = text.as_bytes();
    let mut out = Vec::new();
    for (at, _) in text.match_indices('@') {
        let Some(start) = ref_scan_local_start(bytes, at) else {
            continue;
        };
        let Some(end) = ref_scan_domain_end(bytes, at + 1) else {
            continue;
        };
        if !ref_is_left_email_boundary(text, start) || !is_right_boundary(text, end) {
            continue;
        }
        if reference_inside_url_authority(text, start) {
            continue;
        }
        let Some(local) = text.get(start..at) else {
            continue;
        };
        let Some(domain) = text.get(at + 1..end) else {
            continue;
        };
        if ref_valid_local(local) && ref_valid_domain(domain) {
            out.push(DetectedRuSpan {
                start,
                end,
                kind: RuEntityKind::NetworkAddress,
                basis: DetectionBasis::ContextVerified,
                canonical_key: None,
            });
        }
    }
    resolve_non_overlapping(text, out)
}

fn ref_scan_local_start(bytes: &[u8], at: usize) -> Option<usize> {
    let mut start = at;
    while start > 0 && bytes.get(start - 1).is_some_and(|&b| is_local_byte(b)) {
        start -= 1;
    }
    let len = at.checked_sub(start)?;
    (1..=64).contains(&len).then_some(start)
}

fn ref_scan_domain_end(bytes: &[u8], after_at: usize) -> Option<usize> {
    let mut end = after_at;
    while bytes.get(end).is_some_and(|&b| is_domain_byte(b)) {
        end += 1;
    }
    while end > after_at && bytes.get(end - 1) == Some(&b'.') {
        end -= 1;
    }
    let len = end.checked_sub(after_at)?;
    (4..=253).contains(&len).then_some(end)
}

fn is_local_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'%' | b'+' | b'-')
}

fn is_domain_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-')
}

fn ref_is_left_email_boundary(text: &str, pos: usize) -> bool {
    if pos == 0 {
        return true;
    }
    if text.get(..pos).is_some_and(|s| s.ends_with("mailto:")) {
        return true;
    }
    is_left_boundary(text, pos)
        && text
            .get(..pos)
            .and_then(|s| s.chars().next_back())
            .is_some_and(|ch| !matches!(ch, '/' | '@'))
}

fn ref_valid_local(local: &str) -> bool {
    !local.starts_with('.') && !local.ends_with('.') && !local.contains("..")
}

fn ref_valid_domain(domain: &str) -> bool {
    let mut count = 0usize;
    let mut last = "";
    for label in domain.split('.') {
        if label.is_empty() || label.len() > 63 || label.starts_with('-') || label.ends_with('-') {
            return false;
        }
        count += 1;
        last = label;
    }
    count >= 2 && ref_valid_tld(last)
}

fn ref_valid_tld(label: &str) -> bool {
    if !(2..=63).contains(&label.len()) {
        return false;
    }
    if label.bytes().all(|b| b.is_ascii_alphabetic()) {
        return true;
    }
    label.len() >= 5
        && label
            .get(..4)
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case("xn--"))
        && label
            .get(4..)
            .is_some_and(|rest| rest.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-'))
}

fn actual_email_spans(text: &str) -> Vec<DetectedRuSpan> {
    scan_ru_pii(text)
        .into_iter()
        .filter(|span| {
            span.kind == RuEntityKind::NetworkAddress
                && text
                    .get(span.start..span.end)
                    .is_some_and(|s| s.contains('@'))
        })
        .collect()
}

fn synth(template: &str) -> String {
    template
        .replace("<SCH>", "https://")
        .replace("<AT>", "@")
        .replace("<COL>", ":")
}

fn build_curated_cases() -> Vec<String> {
    let raw_cases = [
        "",
        "<AT>",
        "<AT><AT>",
        "a<AT>b.ru",
        "a<AT>b.ru.",
        "a<AT>b.ru..",
        ".a<AT>b.ru",
        "a.<AT>b.ru",
        "a..b<AT>c.ru",
        "mailto<COL>a<AT>b.ru",
        "mailto<COL>a<AT>b.ru;mailto<COL>c<AT>d.ru",
        "<SCH>user<COL>pass<AT>host.ru/path",
        "<SCH>user<AT>host.ru/path",
        "<SCH>user;1<AT>host.ru",
        "<SCH>user;a<AT>b.ru",
        "<SCH>host/x;a<AT>b.ru",
        "<SCH>host?x;a<AT>b.ru",
        "<SCH>host#x;a<AT>b.ru",
        "<SCH>host/a<AT>b.ru;c<AT>d.ru",
        "<SCH>a<AT>b.ru;c<AT>d.ru",
        "<SCH>a<AT>b.ru/c<AT>d.ru;e<AT>f.ru",
        "<SCH>a<AT>b.ru?x=c<AT>d.ru;e<AT>f.ru#g<AT>h.ru",
        "<SCH>a<AT>b.ru#x;c<AT>d.ru;<SCH>e<AT>f.ru;g<AT>h.ru",
        "<SCH>example.test/?next=<SCH>user<AT>host.example/",
        "<SCH>example.test/x;<SCH>user<AT>host.example/y",
        "<SCH>u<COL>p<COL><COL>//a<AT>b.ru",
        "<SCH>mailto<COL>a<AT>b.ru",
        "<SCH>host/mailto<COL>a<AT>b.ru",
        "<SCH>host?to=mailto<COL>a<AT>b.ru",
        "<SCH>host#mailto<COL>a<AT>b.ru",
        "<SCH>user,mailto<COL>a<AT>b.ru",
        "<COL>//a<AT>b.ru",
        "<COL>//<COL>a<AT>b.ru",
        "<COL>//<COL>/a<AT>b.ru",
        "<COL>//<COL>//a<AT>b.ru",
        "<COL>//<COL>///a<AT>b.ru",
        "<COL><COL>//a<AT>b.ru",
        "<COL>/a<AT>b.ru",
        "<SCH>/a<AT>b.ru",
        "a<AT>b.ru<AT>c.ru",
        "<SCH>a<AT>b.ru<AT>c.ru",
        "a<AT>b<AT>c.ru",
        "<AT><AT>a<AT>b.ru<AT><AT>",
        "a<AT>b.ru;c<AT>d.ru;e<AT>f.ru",
        "a<AT>b.ru,c<AT>d.ru,e<AT>f.ru",
        "привет<COL>//иван<COL>user<AT>example.ru",
        "привет<COL>//иван/тест;user<AT>example.ru",
        "я<COL>//a<AT>b.ru",
        "я/a<AT>b.ru",
        "я;a<AT>b.ru",
        "почта<COL>иван<AT>example.ru",
        "почта<COL>user<AT>example.ru;контакт<COL>admin<AT>corp.ru",
        "<SCH>юзер\u{00A0}user<AT>example.ru",
        "<SCH>юзер;user<AT>example.ru",
        "<SCH>пример.рф/путь?email=a<AT>corp.xn--p1ai;b<AT>corp.ru",
        "Текст<COL>a<AT>b.ru;б<AT>в.рф;c<AT>d.ru;<SCH>юзер<AT>хост.ru;d<AT>e.ru",
    ];
    let mut cases: Vec<String> = raw_cases.into_iter().map(synth).collect();
    cases.push(format!("{}@corp.ru;ok@corp.ru", "a".repeat(64)));
    cases.push(format!("{}@corp.ru;ok@corp.ru", "a".repeat(65)));

    let prefixes = [
        "",
        "<SCH>",
        "<SCH>user<COL>",
        "<SCH>user;1",
        "<SCH>host/p",
        "<SCH>host?q=",
        "<SCH>host#f=",
        "<COL>//",
        "<COL>//<COL>/",
        "<COL>//<COL>//",
        "mailto<COL>",
        "я<COL>//",
    ];
    let separators = [
        "", " ", "\t", "\n", "\r", "\x0b", "\x0c", "\u{00A0}", "\u{2003}", "\u{3000}", "\"", "'",
        "(", "<", "[", ",", ";", ")", ">", "]", "=", "&", "/", "?", "#", ":", "://",
    ];
    let tails = [
        "a<AT>b.ru",
        "a<AT>b.ru;c<AT>d.ru",
        "a<AT>b.ru/c<AT>d.ru;e<AT>f.ru",
        "a<AT>b.ru;<SCH>c<AT>d.ru;e<AT>f.ru",
    ];
    for prefix in prefixes {
        for sep in separators {
            for tail in tails {
                cases.push(format!("{}{sep}{}", synth(prefix), synth(tail)));
            }
        }
    }
    cases
}

#[test]
fn curated_corpus_matches_40d33fcb1d21_oracle_byte_for_byte() {
    let cases = build_curated_cases();
    assert!(
        cases.len() > 1_000,
        "expected rich differential corpus, got {}",
        cases.len()
    );
    for sample in &cases {
        let expected = reference_scan_emails(sample);
        let actual = actual_email_spans(sample);
        assert_eq!(actual, expected, "parity mismatch on sample: {sample:?}");
    }
}

#[test]
fn five_thousand_semicolon_emails_detected_accurately_and_fast() {
    let count = 5_000usize;
    let mut list = String::with_capacity(count * 14);
    let mut expected_ranges = Vec::with_capacity(count);
    for i in 0..count {
        if i > 0 {
            list.push(';');
        }
        let start = list.len();
        let entry = format!("a{i:04}@corp.ru");
        list.push_str(&entry);
        let end = list.len();
        expected_ranges.push((start, end));
    }

    let started = Instant::now();
    let spans = scan_ru_pii(&list);
    let elapsed = started.elapsed();

    assert_eq!(spans.len(), count);
    for (idx, (span, (exp_start, exp_end))) in spans.iter().zip(expected_ranges).enumerate() {
        assert_eq!(span.start, exp_start, "start mismatch at index {idx}");
        assert_eq!(span.end, exp_end, "end mismatch at index {idx}");
        assert_eq!(span.kind, RuEntityKind::NetworkAddress);
        assert_eq!(span.basis, DetectionBasis::ContextVerified);
        assert_eq!(span.canonical_key, None);
    }
    assert!(
        elapsed < Duration::from_secs(5),
        "5000 semicolon-separated emails took too long: {elapsed:?}"
    );

    // Same 5000 semicolon-separated candidates inside an unbroken URL authority:
    // exercises 5000 authority checks with zero resolved spans (pure email::scan timing).
    let authority_list = format!("https://prefix;{list}");
    let auth_started = Instant::now();
    let auth_spans = actual_email_spans(&authority_list);
    let auth_elapsed = auth_started.elapsed();
    assert!(
        auth_spans.is_empty(),
        "candidates inside unbroken URL authority must stay suppressed"
    );
    assert!(
        auth_elapsed < Duration::from_secs(2),
        "5000 authority-suppressed candidates took too long: {auth_elapsed:?}"
    );

    // Same 5000 emails after a URL path delimiter: all 5000 must be detected.
    let path_list = format!("https://host/prefix;{list}");
    let path_spans = actual_email_spans(&path_list);
    assert_eq!(path_spans.len(), count);
}

fn atom_strategy() -> impl Strategy<Value = &'static str> {
    prop_oneof![
        Just("https://"),
        Just("http://"),
        Just("://"),
        Just(":///"),
        Just(":://"),
        Just(":/"),
        Just(":"),
        Just("/"),
        Just("?"),
        Just("#"),
        Just(";"),
        Just(","),
        Just(" "),
        Just("\t"),
        Just("\n"),
        Just("\x0b"),
        Just("\u{00A0}"),
        Just("\""),
        Just("'"),
        Just("("),
        Just(")"),
        Just("<"),
        Just(">"),
        Just("["),
        Just("]"),
        Just("="),
        Just("mailto:"),
        Just("@"),
        Just("я"),
        Just("привет"),
        Just("a@b.ru"),
        Just("u.1@corp.xn--p1ai"),
        Just("user"),
        Just("pass@host.test"),
        Just("x@y"),
    ]
}

proptest! {
    #[test]
    fn prop_linear_email_scan_matches_reference_oracle(
        parts in proptest::collection::vec(atom_strategy(), 0..24)
    ) {
        let text: String = parts.concat();
        let expected = reference_scan_emails(&text);
        let actual = actual_email_spans(&text);
        prop_assert_eq!(actual, expected, "mismatch on input {:?}", text);
    }
}
