//! Compare contextual masking with the scanner from 40d33fcb1d21.

#[path = "secrets_fastpath_parity/baseline/mod.rs"]
mod baseline;
#[path = "secrets_fastpath_parity/context.rs"]
mod context;
#[path = "secrets_fastpath_parity/labels.rs"]
mod labels;
#[path = "secrets_fastpath_parity/session.rs"]
mod session;

use broxy_ru_pii::shell::session::secrets;

fn assert_parity(tag: &str, input: &str) {
    let fast = secrets::ranges(input);
    let oracle = baseline::ranges(input);
    assert_eq!(fast, oracle, "parity mismatch on case: {tag}");
}

const LONG_VALUE: &str = "aaaaaaaaaaaaaaaaaaaaaaa1";

// 24 distinct bytes with both cases and digits for the entropy checks.
fn mixed_sample() -> String {
    ('A'..='H').chain('a'..='h').chain('0'..='7').collect()
}

// Pad only with spaces so an unrelated trigger cannot hide a false negative.
fn check_cutoff(fragment: &str, offset: usize, hits: usize) {
    let visible_bytes = fragment
        .chars()
        .filter(|&ch| !broxy_ru_pii::is_invisible(ch))
        .map(char::len_utf8)
        .sum::<usize>();
    for size in 8191..=8193 {
        let mut input = " ".repeat(offset);
        input.push_str(fragment);
        input.push_str(&" ".repeat(size - offset - visible_bytes));
        let oracle = baseline::ranges(&input);
        assert_eq!(oracle.len(), hits, "{fragment:?} at {offset} of {size}");
        assert_eq!(
            secrets::ranges(&input),
            oracle,
            "{fragment:?} at {offset} of {size}"
        );
    }
}

#[test]
fn split_words_and_clipped_pin_at_chunk_edges() {
    let clipped = format!("xPIN{}1234", " ".repeat(125));
    for edge in [1936, 2048, 3872, 3984] {
        for start in edge - 1..=edge + 1 {
            check_cutoff(&format!("svc_api: {LONG_VALUE}"), start - "svc_".len(), 1);
            check_cutoff(&format!("мой_ключ: {LONG_VALUE}"), start - "мой_".len(), 1);
            check_cutoff(&clipped, start - 1, 1);
        }
    }
}

#[test]
fn nearby_separators_on_either_side_of_trigger() {
    // Mixed case and high entropy also exercise cross-sentence recognition.
    let value = mixed_sample();
    let separators = (' '..='~')
        .filter(|c| !c.is_ascii_alphanumeric())
        .chain("\t\r\n\u{0b}\u{0c}«»—–№\u{00a0}".chars());
    for sep in separators {
        let hits = usize::from(!matches!(sep, '{' | '}' | '<' | '>'));
        check_cutoff(&format!("svc{sep}api: {value}"), 2044, hits);
        check_cutoff(&format!("api{sep}svc: {value}"), 1935, hits);
    }
    for left in ["_", "-", " ", ".", "/", "\\"] {
        for right in ["_", "-", " ", ".", "/", "\\"] {
            let label = format!("мой{left}ключ{right}сервиса");
            check_cutoff(&format!("{label}: {value}"), 2039, 1);
        }
    }
}

#[test]
fn window_can_cut_off_the_left_neighbor() {
    // Rounding to a UTF-8 boundary also discards a partially visible neighbor.
    check_cutoff(&format!("яPIN{}1234", " ".repeat(124)), 2045, 1);
    let gap = " ".repeat(140);
    check_cutoff(&format!("яapi{gap}{LONG_VALUE}"), 1935, 1);
    let sample = mixed_sample();
    for (label, value) in [
        ("PIN", "1234"),
        ("ПИН", "1234"),
        ("key", sample.as_str()),
        ("auth", sample.as_str()),
    ] {
        for width in 127..=129 {
            let gap = " ".repeat(width - label.len());
            check_cutoff(
                &format!("x{label}{gap}{value}"),
                2046,
                usize::from(width == 128),
            );
        }
    }
    for word in ["api", "ключ", "код", "кода", "кодом"] {
        for width in 143..=145 {
            let gap = " ".repeat(width - word.len());
            let fragment = format!("x{word}{gap}{LONG_VALUE}");
            check_cutoff(&fragment, 1934, usize::from(width == 144));
        }
    }
}

#[test]
fn card_words_in_different_chunks_share_the_nearby_window() {
    for (first, second) in [("карты", "проверки"), ("проверки", "карты")]
    {
        for width in 143..=145 {
            let gap = " ".repeat(width - first.len() - second.len() - 1);
            // The first letter ends at 1936, so the next chunk starts
            // on the second letter. The other word starts after 2048.
            let fragment = format!("{first}{gap}{second} 047");
            check_cutoff(&fragment, 1934, usize::from(width <= 144));
        }
    }
}

#[test]
fn invisible_labels_and_values_keep_original_repeat_spans_at_cutoff() {
    for inv in [
        "", "\u{00AD}", "\u{200B}", "\u{200C}", "\u{200D}", "\u{2060}", "\u{FEFF}",
    ] {
        let value = interleave(LONG_VALUE, inv);
        for label in ["svc_api", "мой_ключ"] {
            let key = interleave(label, inv);
            let fragment = format!("{LONG_VALUE} {key}: {value} {LONG_VALUE}");
            check_cutoff(&fragment, 2017, 3);
        }
        let gap = " ".repeat(125);
        let clipped = format!("1234 xP{inv}IN{gap}12{inv}34 1234");
        check_cutoff(&clipped, 2041, 1);
    }
}

fn interleave(raw: &str, sep: &str) -> String {
    let mut out = String::new();
    for (i, ch) in raw.chars().enumerate() {
        if i > 0 {
            out.push_str(sep);
        }
        out.push(ch);
    }
    out
}

fn mixed_case(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for (i, ch) in raw.chars().enumerate() {
        if i.is_multiple_of(2) {
            for up in ch.to_uppercase() {
                out.push(up);
            }
        } else {
            for low in ch.to_lowercase() {
                out.push(low);
            }
        }
    }
    out
}
