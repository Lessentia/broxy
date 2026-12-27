//! Exhaustive parity oracle comparing fast `secrets::ranges` against verbatim
//! baseline `40d33fcb1d21` semantics across clean 1C text, all 78 labels,
//! all `nearby` patterns, invisible Unicode, special case-folding, and edge cases.

use broxy_ru_pii::{
    AuditDay, RuPiiError, RuPiiSession, SessionDictionary, iter_semantic_tokens,
    shell::session::secrets,
};
use broxy_vault::{RefKind, Vault, VaultConfig, iter_handles};
use std::fmt::Write as _;
use std::ops::Range;

/// Verbatim baseline scanner from commit `40d33fcb1d21` used as an exact oracle.
mod baseline {
    use broxy_ru_pii::{
        domain::fields::normalize_field_key,
        domain::homoglyph::{is_invisible, strip_invisibles},
    };
    use broxy_vault::iter_handles;
    use std::collections::HashSet;
    use std::ops::Range;
    use zeroize::{Zeroize, Zeroizing};

    enum Label {
        Verification,
        CardDigits4To6,
        Credential,
        Authentication,
    }

    pub fn ranges(text: &str) -> Vec<Range<usize>> {
        if !text.chars().any(is_invisible) {
            return scan(text);
        }
        let mut view = strip_invisibles(text);
        let mut hits = Vec::new();
        for r in scan(&view.text) {
            if let Some((start, end)) = view.map_span(r.start, r.end) {
                hits.push(start..end);
            }
        }
        view.text.zeroize();
        hits
    }

    fn scan(text: &str) -> Vec<Range<usize>> {
        let mut hits = Vec::new();
        let mut repeats = HashSet::new();
        for (span, value) in words(text) {
            let Some(prefix) = text.get(..span.start) else {
                continue;
            };
            let Some(kind) = context(prefix).or_else(|| nearby_label(prefix, value)) else {
                continue;
            };
            if !accepts(kind, value) || text.get(span.end..).is_some_and(|s| s.starts_with('(')) {
                continue;
            }
            if value.len() >= 8 {
                repeats.insert(value);
            } else {
                hits.push(span);
            }
        }
        if !repeats.is_empty() {
            for (span, value) in words(text) {
                if repeats.contains(value) {
                    hits.push(span);
                }
            }
            hits.sort_unstable_by_key(|r| r.start);
        }
        hits
    }

    fn label(raw: &str) -> Option<Label> {
        if raw.len() > 96 {
            return None;
        }
        let name = Zeroizing::new(normalize_field_key(raw));
        match name.as_str() {
            "cvv"
            | "cvc"
            | "cvv2"
            | "cvc2"
            | "cvvcvc"
            | "cvccvv"
            | "cvv2cvc2"
            | "cvc2cvv2"
            | "кодcvv"
            | "кодcvc"
            | "cvcкодкарты"
            | "cvvкодкарты"
            | "картойкодбезопасности"
            | "оплатыкодбезопасности"
            | "картакодбезопасности"
            | "cvvкод"
            | "cvcкод"
            | "cvvкарты"
            | "cvcкарты"
            | "cvv2карты"
            | "cvc2карты"
            | "кодбезопасностикарты"
            | "кодпроверкикарты"
            | "коднаоборотекарты"
            | "кодсобратнойстороныкарты"
            | "cardsecuritycode"
            | "cardcvv"
            | "cardcvc" => Some(Label::Verification),
            "pin"
            | "pincode"
            | "пин"
            | "пинкод"
            | "pinкод"
            | "pinкарты"
            | "cardpin"
            | "пинкарты"
            | "пинкодкарты"
            | "pinкодкарты" => Some(Label::CardDigits4To6),
            "token"
            | "accesstoken"
            | "refreshtoken"
            | "authtoken"
            | "apitoken"
            | "bearertoken"
            | "bottoken"
            | "apikey"
            | "xapikey"
            | "bearer"
            | "secret"
            | "secretkey"
            | "clientsecret"
            | "apisecret"
            | "ключ"
            | "ключapi"
            | "apiключ"
            | "секрет"
            | "секретныйключ"
            | "ключдоступа"
            | "токен"
            | "токендоступа"
            | "токенавторизации"
            | "токенapi"
            | "apiтокен"
            | "токенсессии"
            | "токенинтеграции"
            | "ключинтеграции"
            | "коддоступа"
            | "кодавторизации"
            | "кодподтверждения"
            | "кодактивации"
            | "кодинтеграции"
            | "кодверификации"
            | "секретныйкод" => Some(Label::Credential),
            "authorization" | "авторизация" | "auth" | "key" | "авторизации" => {
                Some(Label::Authentication)
            }
            _ => None,
        }
    }

    fn accepts(kind: Label, value: &str) -> bool {
        let digits = value.bytes().all(|b| b.is_ascii_digit());
        match kind {
            Label::Verification => digits && (3..=4).contains(&value.len()),
            Label::CardDigits4To6 => digits && (4..=6).contains(&value.len()),
            Label::Authentication => !uuid(value) && high_entropy(value),
            Label::Credential => {
                let variable = value.strip_prefix('$').is_some_and(|s| {
                    s.bytes()
                        .all(|b| b.is_ascii_uppercase() || b == b'_' || b.is_ascii_digit())
                });
                let lookup = ["process.env.", "config.", "os.environ.", "std.env."]
                    .iter()
                    .any(|prefix| value.starts_with(prefix));
                if variable || lookup || value.len() < 8 || uuid(value) || value.starts_with("//") {
                    return false;
                }
                value.len() >= 12
                    || value.bytes().any(|b| !b.is_ascii_alphabetic())
                    || value
                        .as_bytes()
                        .windows(2)
                        .all(|pair| pair.first() == pair.last())
            }
        }
    }

    fn high_entropy(value: &str) -> bool {
        if value.len() < 16 || value.bytes().all(|b| b.is_ascii_hexdigit()) {
            return false;
        }
        let mut counts = [0_u32; 128];
        let mut total = 0_u32;
        for byte in value.bytes().take(256) {
            let Some(count) = counts.get_mut(usize::from(byte)) else {
                return false;
            };
            *count += 1;
            total += 1;
        }
        let mut bits = 0.0;
        for count in counts.into_iter().filter(|n| *n > 0) {
            let p = f64::from(count) / f64::from(total);
            bits -= p * p.log2();
        }
        bits >= 3.5 && value.bytes().any(|b| b.is_ascii_digit())
    }

    fn context(prefix: &str) -> Option<Label> {
        let window = prefix.get(prefix.ceil_char_boundary(prefix.len().saturating_sub(128))..)?;
        let trim = |c: char| {
            c.is_whitespace() || matches!(c, '"' | '\'' | '«' | '»' | '\x60' | '—' | '–' | '№')
        };
        let head = window.trim_end_matches(trim);
        let before = match head.strip_suffix(['=', ':']) {
            Some(s) => s.trim_end_matches(trim),
            None => head,
        };
        if before.len() == window.len() || before.ends_with(['=', ':', '.']) {
            return None;
        }
        let before = before.rsplit([',', ';', '{', '(', '[']).next()?;
        let mut start = before.len();
        let mut found = None;
        for word in before.split_whitespace().rev().take(5) {
            let clean = word.trim_start_matches(['[', '(', '{', '\'', '"', '«', '\x60']);
            start = before
                .get(..start)?
                .trim_end()
                .len()
                .checked_sub(clean.len())?;
            let phrase = before.get(start..)?;
            if let Some(kind) = label(phrase) {
                found = Some(kind);
            }
            if clean.len() != word.len() {
                break;
            }
        }
        found
    }

    fn candidate(c: char) -> bool {
        c.is_ascii_alphanumeric()
            || matches!(
                c,
                '_' | '-' | '.' | '+' | '/' | '~' | '%' | '!' | '@' | '$' | '*' | '^' | '#'
            )
    }

    fn uuid(value: &str) -> bool {
        value.len() == 36
            && value.bytes().enumerate().all(|(i, b)| {
                if matches!(i, 8 | 13 | 18 | 23) {
                    b == b'-'
                } else {
                    b.is_ascii_hexdigit()
                }
            })
    }

    fn words(text: &str) -> impl Iterator<Item = (Range<usize>, &str)> {
        let mut cursor = 0;
        let separators = text
            .match_indices(|c| !candidate(c))
            .map(|(i, c)| (i, c.len()));
        let mut locks = iter_handles(text).peekable();
        separators
            .chain(std::iter::once((text.len(), 0)))
            .filter_map(move |(end, skip)| {
                if end < cursor {
                    return None;
                }
                let start = cursor;
                cursor = end + skip;
                if let Some(raw) = quoted(text, start) {
                    let last = start + raw.len();
                    cursor = last + 1;
                    return Some((start..last, raw));
                }
                if end - start < 3 {
                    return None;
                }
                while locks.peek().is_some_and(|h| h.end <= start) {
                    locks.next();
                }
                if locks.peek().is_some_and(|h| h.start < end) {
                    return None;
                }
                let body = text.get(start..end)?.trim_end_matches('.');
                let bare = body.trim_end_matches('!');
                let body = if bare.bytes().all(|b| b.is_ascii_digit()) {
                    bare
                } else {
                    body
                };
                let mut last = start + body.len();
                if last == end {
                    last += text
                        .get(end..)?
                        .bytes()
                        .take(2)
                        .take_while(|b| *b == b'=')
                        .count();
                }
                let value = text.get(start..last)?;
                (value.len() >= 3).then_some((start..last, value))
            })
    }

    fn opaque(value: &str) -> bool {
        !value.contains("://")
            && !value.contains(['{', '}', '"', '\'', '\\'])
            && value.bytes().all(|b| b.is_ascii_graphic())
    }

    fn quoted(text: &str, start: usize) -> Option<&str> {
        let prefix = text.get(..start)?;
        let quote = prefix.chars().next_back()?;
        if !matches!(quote, '"' | '\'')
            || !matches!(
                context(prefix),
                Some(Label::Credential | Label::Authentication)
            )
        {
            return None;
        }
        let (raw, _) = text.get(start..)?.split_once(quote)?;
        (opaque(raw) && raw.len() >= 8).then_some(raw)
    }

    const STOPWORDS: &[&str] = &[
        "год",
        "года",
        "году",
        "порта",
        "порт",
        "артикул",
        "товара",
        "версии",
        "кодировка",
        "uuid",
        "хэш",
        "хеш",
        "sha",
        "sha256",
        "md5",
        "checksum",
        "digest",
        "commit",
        "коммит",
        "контрольная",
        "контрольной",
        "url",
        "id",
        "const",
        "let",
        "var",
        "отпечаток",
    ];

    fn nearby_label(prefix: &str, value: &str) -> Option<Label> {
        let numeric = (3..=4).contains(&value.len()) && value.bytes().all(|b| b.is_ascii_digit());
        if !numeric
            && (value.len() < 16
                || value.starts_with("//")
                || uuid(value)
                || value.contains('/')
                || value.contains('.')
                || !value.bytes().any(|b| b.is_ascii_digit()))
        {
            return None;
        }
        if ["sk-", "ghp_", "github_pat_", "xoxb-", "xoxp-", "glpat-"]
            .iter()
            .any(|mark| value.starts_with(mark))
            && high_entropy(value)
        {
            return Some(Label::Credential);
        }
        let start = prefix.ceil_char_boundary(prefix.len().saturating_sub(144));
        let window = prefix.get(start..)?;
        let tail = window.rsplit(['.', ';', '!', '?', '\n']).next()?;
        if tail.contains("://")
            || tail.contains(['{', '}', '<', '>'])
            || tail.trim_end().ends_with('(')
        {
            return None;
        }
        let low = Zeroizing::new(tail.to_lowercase());
        let words: Vec<_> = low
            .split(|c: char| !c.is_alphanumeric())
            .filter(|w| !w.is_empty())
            .rev()
            .take(10)
            .collect();
        if words.iter().any(|w| STOPWORDS.contains(w)) {
            return None;
        }
        if let Some(found) = nearby_classify(&words, numeric, value) {
            return Some(found);
        }
        nearby_cross_sentence(window, tail, &words, numeric, value)
    }

    fn nearby_classify(words: &[&str], numeric: bool, value: &str) -> Option<Label> {
        if numeric {
            if words.iter().any(|s| s.chars().any(char::is_numeric)) {
                return None;
            }
            if words
                .iter()
                .any(|w| matches!(*w, "cvc" | "cvv" | "cvc2" | "cvv2"))
                || (words.iter().any(|w| {
                    matches!(
                        *w,
                        "карты" | "картой" | "карте" | "карта" | "оплаты" | "платежа"
                    )
                }) && words.iter().any(|w| {
                    matches!(
                        *w,
                        "проверки"
                            | "безопасности"
                            | "обороте"
                            | "обратной"
                            | "защитный"
                            | "кодом"
                            | "стороны"
                            | "проверочный"
                            | "верификации"
                    )
                }))
            {
                return Some(Label::Verification);
            }
            return None;
        }
        if words.iter().any(|w| nearby_cred_word(w, value.len()))
            && (high_entropy(value)
                || (value.len() >= 24 && value.bytes().any(|b| b.is_ascii_alphabetic())))
        {
            return Some(Label::Credential);
        }
        None
    }

    fn nearby_cred_word(word: &str, len: usize) -> bool {
        matches!(
            word,
            "ключ"
                | "ключа"
                | "ключом"
                | "ключи"
                | "токену"
                | "доступа"
                | "авторизации"
                | "secret"
                | "token"
                | "токен"
                | "токена"
                | "токеном"
                | "bearer"
                | "api"
                | "секрет"
                | "токены"
        ) || (len >= 24
            && matches!(
                word,
                "код"
                    | "кода"
                    | "кодом"
                    | "подтверждения"
                    | "активации"
                    | "интеграции"
                    | "верификации"
                    | "сессии"
            ))
    }

    fn nearby_cross_sentence(
        window: &str,
        tail: &str,
        words: &[&str],
        numeric: bool,
        value: &str,
    ) -> Option<Label> {
        let head = window.get(..window.len().checked_sub(tail.len())?)?;
        if head.is_empty() {
            return None;
        }
        let prev = Zeroizing::new(head.to_lowercase());
        let prev_words: Vec<_> = prev
            .split(|c: char| !c.is_alphanumeric())
            .filter(|w| !w.is_empty())
            .rev()
            .take(10)
            .collect();
        if numeric {
            let short_reply = words.len() <= 4
                && !words.iter().any(|s| s.chars().any(char::is_numeric))
                && head.trim_end().ends_with(['?', '\n'])
                && !prev_words.iter().any(|w| STOPWORDS.contains(w));
            if short_reply
                && prev_words
                    .iter()
                    .any(|w| matches!(*w, "cvc" | "cvv" | "cvc2" | "cvv2"))
            {
                return Some(Label::Verification);
            }
            return None;
        }
        let mixed_high_entropy = value.len() >= 24
            && high_entropy(value)
            && value.bytes().any(|b| b.is_ascii_uppercase())
            && value.bytes().any(|b| b.is_ascii_lowercase());
        if mixed_high_entropy && prev_words.iter().any(|w| nearby_cred_word(w, value.len())) {
            return Some(Label::Credential);
        }
        None
    }
}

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

#[test]
fn clean_1c_document_corpus_matches_baseline_with_zero_hits() -> Result<(), std::fmt::Error> {
    let mut doc = String::new();
    for row in 0..140_u32 {
        writeln!(
            doc,
            "{{\"Document_control\":4096,\"Row\":{row},\"Ref_Key\":\"3a5f1b2c-4d5e-6f7a-8b9c-0d1e2f3a4b5c\",\
            \"Организация_Key\":\"11111111-2222-3333-4444-555555555555\",\"Код\":\"0000{row:04}\",\
            \"КодВалюты\":\"643\",\"ДатаДокумента\":\"2026-12-19T10:30:00\",\"СчетДт\":\"60.01\",\
            \"СчетКт\":\"51\",\"СтавкаНДС\":\"20%\",\"Сумма\":12500.50,\"Проведен\":true,\
            \"Комментарий\":\"Оплата по договору № {row} от 19.12.2026, включая НДС, ключевой \
            документ, автор проверки: бухгалтерия, mapping capital spin, год 2026, порт 8080\"}}"
        )?;
    }
    assert!(doc.len() >= 8192);
    assert!(secrets::ranges(&doc).is_empty());
    assert_parity("clean_1c_140_rows_long", &doc);

    let short_doc: String = doc.lines().take(8).collect::<Vec<_>>().join("\n");
    assert!(short_doc.len() < 8192);
    assert!(secrets::ranges(&short_doc).is_empty());
    assert_parity("clean_1c_8_rows_short", &short_doc);

    let with_oplaty = doc
        .replace("Оплата", "Дата оплаты")
        .replace("проверки", "контроля");
    assert!(secrets::ranges(&with_oplaty).is_empty());
    assert_parity("clean_1c_oplaty_only", &with_oplaty);

    let distant_pair = format!(
        "Дата оплаты по накладной 123. {} Итоги проверки отдела 456.",
        "Журнал учёта документов 1С. ".repeat(12)
    );
    assert!(secrets::ranges(&distant_pair).is_empty());
    assert_parity("distant_card_a_and_b", &distant_pair);
    Ok(())
}

#[test]
fn all_78_labels_variants_separators_and_chunk_boundaries_match_baseline() {
    let groups: &[(&[&str], &str)] = &[
        (
            &[
                "cvv",
                "cvc",
                "cvv2",
                "cvc2",
                "cvvcvc",
                "cvccvv",
                "cvv2cvc2",
                "cvc2cvv2",
                "кодcvv",
                "кодcvc",
                "cvcкодкарты",
                "cvvкодкарты",
                "картойкодбезопасности",
                "оплатыкодбезопасности",
                "картакодбезопасности",
                "cvvкод",
                "cvcкод",
                "cvvкарты",
                "cvcкарты",
                "cvv2карты",
                "cvc2карты",
                "кодбезопасностикарты",
                "кодпроверкикарты",
                "коднаоборотекарты",
                "кодсобратнойстороныкарты",
                "cardsecuritycode",
                "cardcvv",
                "cardcvc",
            ],
            "047",
        ),
        (
            &[
                "pin",
                "pincode",
                "пин",
                "пинкод",
                "pinкод",
                "pinкарты",
                "cardpin",
                "пинкарты",
                "пинкодкарты",
                "pinкодкарты",
            ],
            "135790",
        ),
        (
            &[
                "token",
                "accesstoken",
                "refreshtoken",
                "authtoken",
                "apitoken",
                "bearertoken",
                "bottoken",
                "apikey",
                "xapikey",
                "bearer",
                "secret",
                "secretkey",
                "clientsecret",
                "apisecret",
                "ключ",
                "ключapi",
                "apiключ",
                "секрет",
                "секретныйключ",
                "ключдоступа",
                "токен",
                "токендоступа",
                "токенавторизации",
                "токенapi",
                "apiтокен",
                "токенсессии",
                "токенинтеграции",
                "ключинтеграции",
                "коддоступа",
                "кодавторизации",
                "кодподтверждения",
                "кодактивации",
                "кодинтеграции",
                "кодверификации",
                "секретныйкод",
            ],
            "aB3dE5fG7hI9jK1l",
        ),
        (
            &["authorization", "авторизация", "auth", "key", "авторизации"],
            "8Zd7XmS14LvN6G2pWs5K",
        ),
    ];

    let total: usize = groups.iter().map(|(list, _)| list.len()).sum();
    assert_eq!(total, 78);

    let chunk_pad = "Ж".repeat(4100);
    assert!(chunk_pad.len() >= 8192);
    for &(labels, sample_val) in groups {
        for &lbl in labels {
            let forms = [
                lbl.to_owned(),
                lbl.to_uppercase(),
                mixed_case(lbl),
                lbl.replace('е', "ё"),
                lbl.replace('е', "Ё").to_uppercase(),
                interleave(lbl, "_"),
                interleave(lbl, "-"),
                interleave(lbl, "."),
                interleave(lbl, "/"),
                interleave(lbl, "\\"),
            ];
            for form in &forms {
                for (delim, close) in [
                    (": ", ""),
                    ("=", ""),
                    (" ", ""),
                    ("\t", ""),
                    ("\n", ""),
                    (": \"", "\""),
                ] {
                    let line = format!("{form}{delim}{sample_val}{close}");
                    assert_parity(lbl, &line);
                    let overlap_trap = format!("ma {form}{delim}{sample_val}{close}");
                    assert_parity(lbl, &overlap_trap);
                }
            }
            if lbl.chars().count() <= 5 {
                let spaced = interleave(lbl, " ");
                assert_parity(lbl, &format!("{spaced}: {sample_val}"));
                let dashed = interleave(lbl, " - ");
                assert_parity(lbl, &format!("{dashed}: {sample_val}"));
            }
            let straddle = format!("{chunk_pad} {}: {sample_val}", lbl.to_uppercase());
            assert_parity(lbl, &straddle);
            assert!(
                !secrets::ranges(&straddle).is_empty(),
                "expected hit for straddling label: {lbl}"
            );
        }
    }
}

#[test]
fn nearby_patterns_and_bidirectional_repeats_match_baseline() {
    let long_pad = "Ж".repeat(4100);
    for prefix in [
        concat!("s", "k-"),
        concat!("gh", "p_"),
        concat!("github_", "pat_"),
        concat!("xo", "xb-"),
        concat!("xo", "xp-"),
        concat!("gl", "pat-"),
    ] {
        let tok = format!("{prefix}demo70Zvr94FaQsHdWlm");
        let short_in = format!("Повторю {tok} и ещё {tok}");
        let long_in = format!("{long_pad} {short_in}");
        assert_parity("direct_prefix_short", &short_in);
        assert_parity("direct_prefix_long", &long_in);
        assert_eq!(secrets::ranges(&short_in).len(), 2);
        assert_eq!(secrets::ranges(&long_in).len(), 2);
        assert_parity(
            "direct_prefix_low_ent",
            &format!("пример {prefix}aaaaaaaaaaaaaaa"),
        );
    }

    for word in ["cvc", "cvv", "cvc2", "cvv2"] {
        for variant in [word.to_owned(), word.to_uppercase(), mixed_case(word)] {
            assert_parity(
                "nearby_cvx",
                &format!("Укажите {variant} вашей банковской 047"),
            );
            assert_parity(
                "nearby_cvx_q",
                &format!("Какой у карты {variant}?\nКод 047"),
            );
            assert_parity("nearby_cvx_stop", &format!("Год 2026 {variant} 047"));
        }
    }

    let card_a = ["карты", "картой", "карте", "карта", "оплаты", "платежа"];
    let card_b = [
        "проверки",
        "безопасности",
        "обороте",
        "обратной",
        "защитный",
        "кодом",
        "стороны",
        "проверочный",
        "верификации",
    ];
    for a in card_a {
        for b in card_b {
            let fwd = format!("Для {a} нужен {b} номер 047");
            let rev = format!(
                "На {} у {} указано 0478",
                b.to_uppercase(),
                a.to_uppercase()
            );
            assert_parity("card_pair_fwd", &fwd);
            assert_parity("card_pair_rev", &rev);
            assert_eq!(secrets::ranges(&fwd).len(), 1);
            assert_eq!(secrets::ranges(&rev).len(), 1);
        }
    }

    let cred_16 = [
        "ключ",
        "ключа",
        "ключом",
        "ключи",
        "токену",
        "доступа",
        "авторизации",
        "secret",
        "token",
        "токен",
        "токена",
        "токеном",
        "bearer",
        "api",
        "секрет",
        "токены",
    ];
    let val_16 = "8Zd7XmS14LvN6G2pWs5K";
    let val_32 = "aB3dE5fG7hI9jK1lM3nO5pQ7rS9tU1vW";
    for w in cred_16 {
        assert_parity(
            "cred16",
            &format!("Новый {} для сервиса: {val_16}", w.to_uppercase()),
        );
        assert_parity(
            "cred16_cross",
            &format!("Обновили {}. Значение: {val_32}", mixed_case(w)),
        );
    }

    let cred_24 = [
        "код",
        "кода",
        "кодом",
        "подтверждения",
        "активации",
        "интеграции",
        "верификации",
        "сессии",
    ];
    let val_24 = "aB3dE5fG7hI9jK1lM3nO5pQ7";
    for w in cred_24 {
        let same = format!("Пришлите {} пожалуйста {val_24}.", w.to_uppercase());
        assert_parity("cred24_dot", &same);
        assert_eq!(secrets::ranges(&same).len(), 1);
        let same_long = format!("{long_pad}. {same}");
        assert_parity("cred24_dot_long", &same_long);
        assert_eq!(secrets::ranges(&same_long).len(), 1);
        let padded = format!("Новый {w} здесь {val_24}==");
        assert_parity("cred24_b64", &padded);
        assert_eq!(secrets::ranges(&padded).len(), 1);
        let short = format!("Короткий {w} 1234567890abcdef12");
        assert_parity("cred24_short", &short);
    }

    let rep = "ZX9qW8eR7tY6uI5oP4aS3dF2";
    let bidir = format!("До {rep}, затем токен={rep}, и после {rep}. А CVV 047 и снова 047.");
    assert_parity("bidirectional_repeats", &bidir);
    assert_eq!(secrets::ranges(&bidir).len(), 4);
}

#[test]
fn invisible_unicode_and_special_casefolding_match_baseline() {
    for inv in [
        "\u{00AD}", "\u{200B}", "\u{200C}", "\u{200D}", "\u{2060}", "\u{FEFF}",
    ] {
        let in_label = format!("К оплате C{inv}VV: 047");
        let in_value = format!("ПИН-код: 12{inv}34");
        let both = format!("ТО{inv}КЕН: aB3d{inv}E5fG7hI9jK1l");
        let clean = format!("Документ{inv} контрольный № 12345");
        assert_parity("inv_label", &in_label);
        assert_parity("inv_value", &in_value);
        assert_parity("inv_both", &both);
        assert_parity("inv_clean", &clean);
        assert_eq!(secrets::ranges(&in_label).len(), 1);
        assert_eq!(secrets::ranges(&in_value).len(), 1);
        assert_eq!(secrets::ranges(&both).len(), 1);
        assert!(secrets::ranges(&clean).is_empty());
    }

    for mark in [
        "\u{200E}", "\u{200F}", "\u{202A}", "\u{202E}", "\u{00A0}", "\u{202F}",
    ] {
        assert_parity(
            "dir_or_space",
            &format!("cvv:{mark}047 и токен:{mark}aB3dE5fG7hI9jK1l"),
        );
    }

    let long_pad = "Ж".repeat(4100);
    for special in [
        "\u{212A}ey: 8Zd7XmS14LvN6G2pWs5K",
        "API_\u{212A}ey: aB3dE5fG7hI9jK1l",
        "to\u{212A}en: aB3dE5fG7hI9jK1l",
        "AP\u{0130} для доступа 8Zd7XmS14LvN6G2pWs5K",
        "P\u{0130}N: 1234",
    ] {
        assert_parity("special_unicode_short", special);
        assert_parity("special_unicode_long", &format!("{long_pad}. {special}"));
    }
}

#[test]
fn edge_cases_quotes_parens_handles_multibyte_and_long_labels_match_baseline() {
    let tok = concat!("tok", "en");
    let sample = "aB3dE5fG7hI9jK1l";
    let high = "8Zd7XmS14LvN6G2pWs5K";
    let ref_open = concat!("{{", "ref:");
    let ref_close = "}}";
    let cvv = concat!("c", "vv");
    let bearer = concat!("Bea", "rer");
    let auth_hdr = concat!("Authori", "zation");
    let b64_val = "gX7_4L9-+vQ2/RS==";
    let sec_tag = concat!("se", "c_01234567");
    let pii_tag = concat!("pi", "i_deadbeef");
    let boundary_96 = format!("{}{tok}: abcdefgh12", "_".repeat(91));
    let boundary_97 = format!("{}{tok}: abcdefgh12", "_".repeat(92));
    let emoji_chunk = format!("{} 🔐 {tok}: {sample}", "🚀".repeat(2050));
    assert_eq!(secrets::ranges(&boundary_96).len(), 1);
    assert!(secrets::ranges(&boundary_97).is_empty());
    assert_eq!(secrets::ranges(&emoji_chunk).len(), 1);

    let owned_cases = [
        String::new(),
        "a".to_owned(),
        "cvv 12".to_owned(),
        "123456".to_owned(),
        "cvv 123".to_owned(),
        format!("{tok}: \"ab:cd123456\""),
        format!("{tok}: 'ab:cd123456'"),
        format!("{tok}: \"authorization\"{high}\""),
        format!("{tok}: \"\"{sample}\""),
        format!("{tok}\"{sample}\""),
        format!("{tok}: \":{sample}\""),
        format!("{tok}: \"unclosed12345678"),
        format!("{tok}: \"https://example.test/a1b2c3d4\""),
        format!("{tok}: \"has{{brace}}123456\""),
        format!("{tok}: {sample}(arg)"),
        format!("{tok}={ref_open}{sec_tag}{ref_close} {cvv}={ref_open}{pii_tag}{ref_close}"),
        format!("{bearer}: {b64_val}\"next"),
        format!("{bearer}: {b64_val}=next"),
        format!("CVV: 047! PIN: 1357! {tok}: {sample}!"),
        format!("{tok}: $ACCESS_TOKEN_123"),
        format!("{auth_hdr}: $ACCESS_TOKEN_123XYZ"),
        format!("{tok}: process.env.SECRET_VALUE_123"),
        format!("{tok}: config.api_key_value"),
        format!("{tok}: //not_a_secret_comment"),
        "key: 123e4567-e89b-12d3-a456-426614174000".to_owned(),
        format!("{cvv}: \"047\", {}: \"0042\"", concat!("p", "in")),
        format!("«токен» — «{sample}» № 42"),
        "a pin: 1234".to_owned(),
        "ma pin: 1234".to_owned(),
        format!("x_api_k_e_y: {sample}"),
        "c_a_r_d_p_i_n: 1234".to_owned(),
        format!("к_л_ю_ч: {sample}"),
        boundary_96,
        boundary_97,
        emoji_chunk,
    ];

    for (idx, case) in owned_cases.iter().enumerate() {
        assert_parity(&format!("edge_{idx}"), case);
    }
}

fn push_labeled_secret(
    buf: &mut String,
    expected: &mut Vec<Range<usize>>,
    prefix: &str,
    secret: &str,
    suffix: &str,
) {
    buf.push_str(prefix);
    let start = buf.len();
    buf.push_str(secret);
    let end = buf.len();
    expected.push(start..end);
    buf.push_str(suffix);
}

fn build_e2e_fixture(clean_prefix: &str) -> (String, Vec<Range<usize>>) {
    let mut text = String::from(clean_prefix);
    let mut expected = Vec::new();
    let sep = ". Контроль строки учёта.\n";

    let api_lbl = concat!("api_", "key");
    let tok_lbl = concat!("ток", "ен доступа");
    let confirm_lbl = concat!("код ", "подтверждения");
    let cvv_lbl = concat!("C", "VV");
    let cvc2_lbl = concat!("C", "VC2");
    let card_sec_lbl = concat!("код ", "безопасности карты");
    let pin_lbl = concat!("P", "IN");
    let ru_pin_lbl = concat!("ПИН-", "код карты");
    let auth_lbl = concat!("Authori", "zation");
    let sk_tok = format!("{}demo70Zvr94FaQsHdWlm", concat!("s", "k-"));
    let ghp_tok = format!("{}demo70Zvr94FaQsHdWlm", concat!("gh", "p_"));

    // Positive: Credential (>= 8 bytes), Verification (3..=4 digits), CardDigits4To6 (4..=6 digits),
    // Authentication (>= 16 bytes high entropy), and direct token prefixes.
    push_labeled_secret(
        &mut text,
        &mut expected,
        &format!("{api_lbl}: \""),
        "aB3dE5fG7hI9jK1l",
        &format!("\"{sep}"),
    );
    push_labeled_secret(
        &mut text,
        &mut expected,
        &format!("{tok_lbl}: "),
        "zQ9wX8cV7bN6",
        sep,
    );
    push_labeled_secret(
        &mut text,
        &mut expected,
        &format!("{confirm_lbl}: "),
        "98765432",
        sep,
    );
    push_labeled_secret(
        &mut text,
        &mut expected,
        &format!("{cvv_lbl}: "),
        "047",
        sep,
    );
    push_labeled_secret(
        &mut text,
        &mut expected,
        &format!("{cvc2_lbl}: "),
        "0478",
        sep,
    );
    push_labeled_secret(
        &mut text,
        &mut expected,
        &format!("{card_sec_lbl}: "),
        "109",
        sep,
    );
    push_labeled_secret(
        &mut text,
        &mut expected,
        &format!("{pin_lbl}: "),
        "1357",
        sep,
    );
    push_labeled_secret(
        &mut text,
        &mut expected,
        &format!("{ru_pin_lbl}: "),
        "135790",
        sep,
    );
    push_labeled_secret(
        &mut text,
        &mut expected,
        &format!("{auth_lbl}: "),
        "8Zd7XmS14LvN6G2pWs5K",
        sep,
    );
    push_labeled_secret(&mut text, &mut expected, "Передаю ", &sk_tok, sep);
    push_labeled_secret(&mut text, &mut expected, "Маркер CI ", &ghp_tok, sep);

    // Negative contract checks: 6-digit numbers under Credential labels (< 8 bytes),
    // unregistered sms/otp labels, and clean 1C JSON row must remain unmasked.
    for negative in [
        format!("{confirm_lbl}: 482910{sep}"),
        format!("{}: 654321{sep}", concat!("код ", "доступа")),
        format!("{}: 519283{sep}", concat!("ток", "ен")),
        format!("смс код: 591827{sep}"),
        format!("{}: 6049{sep}", concat!("o", "tp")),
        "{\"Document_control\":4096,\"Ref_Key\":\"3a5f1b2c-4d5e-6f7a-8b9c-0d1e2f3a4b5c\",\"Код\":\"00004096\",\"СчетДт\":\"60.01\",\"СтавкаНДС\":\"20%\"}\n".to_owned(),
    ] {
        text.push_str(&negative);
    }

    (text, expected)
}

fn verify_session_masking(
    tag: &str,
    input: &str,
    expected: &[Range<usize>],
) -> Result<(), RuPiiError> {
    let fast = secrets::ranges(input);
    let oracle = baseline::ranges(input);
    assert_eq!(fast, oracle, "oracle mismatch ({tag})");
    assert_eq!(fast, expected, "expected spans mismatch ({tag})");

    let mut session = RuPiiSession::new(
        Vault::new(VaultConfig::default())?,
        SessionDictionary::empty(),
    );
    let day = AuditDay::from_ymd(2026, 12, 27)?;
    let out = session.pseudonymize_for_cloud(input, 10, day)?;
    assert_eq!(
        out.replacements,
        expected.len(),
        "replacement count mismatch ({tag})"
    );
    assert_eq!(
        iter_semantic_tokens(&out.text).count(),
        0,
        "unexpected PII semantic token ({tag})"
    );

    let handles: Vec<_> = iter_handles(&out.text).collect();
    assert_eq!(
        handles.len(),
        expected.len(),
        "handle count mismatch ({tag})"
    );
    let mut rebuilt = String::with_capacity(out.text.len());
    let mut cursor = 0;
    for (span, hit) in expected.iter().zip(&handles) {
        assert_eq!(hit.handle.kind(), RefKind::Secret);
        rebuilt.push_str(
            input
                .get(cursor..span.start)
                .ok_or(RuPiiError::InvalidSemanticToken)?,
        );
        rebuilt.push_str(hit.handle.as_str());
        cursor = span.end;
    }
    rebuilt.push_str(
        input
            .get(cursor..)
            .ok_or(RuPiiError::InvalidSemanticToken)?,
    );
    assert!(
        out.text == rebuilt,
        "masked text drifted from expected spans ({tag})"
    );
    assert!(
        !session.has_residual_pii(&out.text, 11)?,
        "residual secret detected ({tag})"
    );
    Ok(())
}

#[test]
fn end_to_end_session_masking_short_and_long_inputs_match_contract_and_baseline()
-> Result<(), RuPiiError> {
    let clean_row = "{\"Document_control\":4096,\"Ref_Key\":\"3a5f1b2c-4d5e-6f7a-8b9c-0d1e2f3a4b5c\",\"Код\":\"000001\",\"СчетДт\":\"60.01\",\"СтавкаНДС\":\"20%\",\"Комментарий\":\"Оплата по договору № 12, включая НДС\"}\n";
    let clean_short = clean_row.repeat(8);
    let clean_long = clean_row.repeat(48);
    assert!(clean_short.len() < 8192);
    assert!(clean_long.len() >= 8192);

    verify_session_masking("clean_1c_short", &clean_short, &[])?;
    verify_session_masking("clean_1c_long", &clean_long, &[])?;

    let (short_mixed, short_expected) = build_e2e_fixture("");
    assert!(short_mixed.len() < 8192);
    assert_eq!(short_expected.len(), 11);
    verify_session_masking("mixed_secrets_short", &short_mixed, &short_expected)?;

    let (long_mixed, long_expected) = build_e2e_fixture(&clean_long);
    assert!(long_mixed.len() >= 8192);
    assert_eq!(long_expected.len(), 11);
    verify_session_masking("mixed_secrets_long", &long_mixed, &long_expected)?;
    Ok(())
}
