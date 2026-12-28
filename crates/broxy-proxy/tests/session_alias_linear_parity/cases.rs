use broxy_ru_pii::iter_semantic_tokens;
use broxy_vault::{HANDLE_PREFIX, HANDLE_SUFFIX, iter_handles};
use proptest::prelude::*;

pub(super) fn wire_handle(body: &str) -> String {
    format!("{HANDLE_PREFIX}{body}{HANDLE_SUFFIX}")
}

pub(super) fn wire_sem(tag: &str, body: &str) -> String {
    format!("[{tag}:{HANDLE_PREFIX}{body}{HANDLE_SUFFIX}]")
}

pub(super) fn gate_cases(default: u32) -> u32 {
    std::env::var("BROXY_GATE_CASES")
        .ok()
        .and_then(|v| v.parse::<u32>().ok())
        .filter(|&n| n > 0)
        .map_or(default, |n| n.max(default))
}

pub(super) fn assert_iterators_strictly_ordered(text: &str) {
    let sem_spans: Vec<_> = iter_semantic_tokens(text).collect();
    let mut prev_sem_end = 0usize;
    for (idx, span) in sem_spans.iter().enumerate() {
        assert!(span.start < span.end, "empty semantic span: {span:?}");
        assert!(span.end <= text.len(), "semantic span out of bounds");
        assert!(text.is_char_boundary(span.start));
        assert!(text.is_char_boundary(span.end));
        assert_eq!(
            text.get(span.start..span.end),
            Some(span.token.as_str()),
            "semantic slice mismatch"
        );
        if idx > 0 {
            assert!(
                prev_sem_end <= span.start,
                "semantic spans not strictly non-overlapping: prev_end={prev_sem_end}, cur={span:?}"
            );
        }
        prev_sem_end = span.end;
    }

    let handle_spans: Vec<_> = iter_handles(text).collect();
    let mut prev_handle_end = 0usize;
    for (idx, span) in handle_spans.iter().enumerate() {
        assert!(span.start < span.end, "empty handle span: {span:?}");
        assert!(span.end <= text.len(), "handle span out of bounds");
        assert!(text.is_char_boundary(span.start));
        assert!(text.is_char_boundary(span.end));
        assert_eq!(
            text.get(span.start..span.end),
            Some(span.handle.as_str()),
            "handle slice mismatch"
        );
        if idx > 0 {
            assert!(
                prev_handle_end <= span.start,
                "handle spans not strictly non-overlapping: prev_end={prev_handle_end}, cur={span:?}"
            );
        }
        prev_handle_end = span.end;

        for sem in &sem_spans {
            let disjoint = span.end <= sem.start || span.start >= sem.end;
            let enclosed = span.start >= sem.start && span.end <= sem.end;
            assert!(
                disjoint || enclosed,
                "partial overlap between handle {span:?} and semantic token {sem:?}"
            );
        }
    }
}

fn fragment_strategy() -> impl Strategy<Value = String> {
    prop_oneof![
        // Semantic tokens (all alias groups)
        (0u8..4).prop_map(|n| wire_sem("ООО", &format!("org_0000000{n}"))),
        (0u8..3).prop_map(|n| wire_sem("ИП", &format!("org_1000000{n}"))),
        (0u8..4).prop_map(|n| wire_sem("ФизЛицо", &format!("pii_2000000{n}"))),
        (0u8..3).prop_map(|n| wire_sem("Пациент", &format!("pat_3000000{n}"))),
        (0u8..3).prop_map(|n| wire_sem("Р/С", &format!("acc_4000000{n}"))),
        // Bare handles (including passport preview and tainted/clean kinds)
        (0u8..4).prop_map(|n| wire_handle(&format!("sha_5000000{n}"))),
        (0u8..3).prop_map(|n| wire_handle(&format!("sha_6000000{n}|len=64|abcd..ef01"))),
        (0u8..4).prop_map(|n| wire_handle(&format!("pii_7000000{n}"))),
        (0u8..3).prop_map(|n| wire_handle(&format!("org_8000000{n}"))),
        (0u8..2).prop_map(|n| wire_handle(&format!("sec_9000000{n}"))),
        (0u8..2).prop_map(|n| wire_handle(&format!("uuid_a000000{n}"))),
        // Malformed semantic tokens wrapping valid/invalid handles
        Just(wire_sem("ООО", "sha_50000001")),
        Just(format!("[ООО:{}", wire_handle("org_00000001"))),
        Just(format!("[ООО:{} ]", wire_handle("org_00000001"))),
        Just(format!("[{}]", wire_sem("ООО", "org_00000001"))),
        Just(wire_sem("ООО", "org_12")),
        Just(format!(
            "{HANDLE_PREFIX}sha_{}{HANDLE_SUFFIX}",
            wire_handle("sha_50000002")
        )),
        Just("[ООО:".to_owned()),
        Just(format!("{HANDLE_PREFIX}sha_")),
        // Live / unknown / escaped micro-tokens, homoglyphs, and emails
        prop::sample::select(vec![
            "@O1".to_owned(),
            "@O2".to_owned(),
            "@I1".to_owned(),
            "@P1".to_owned(),
            "@P2".to_owned(),
            "@M1".to_owned(),
            "@A1".to_owned(),
            "@H1".to_owned(),
            "@H2".to_owned(),
            "@X9".to_owned(),
            "@O0".to_owned(),
            "@О1".to_owned(),
            "@@О1".to_owned(),
            "@Я1".to_owned(),
            "@🚀1".to_owned(),
            "@P".to_owned(),
            "@".to_owned(),
            "@@".to_owned(),
            "@@@".to_owned(),
            "@@@@".to_owned(),
            "@@O1".to_owned(),
            "@@P1".to_owned(),
            "@@@O1".to_owned(),
            "@@H1".to_owned(),
            "user@P1.example".to_owned(),
            "abc@O1".to_owned(),
            "@P1.example".to_owned(),
            "foo_@O1".to_owned(),
            "@H1-bar".to_owned(),
            "a@b@P1@c".to_owned(),
        ]),
        // Cyrillic, emoji, punctuation, empty, short ASCII
        prop::sample::select(vec![
            "".to_owned(),
            " ".to_owned(),
            "\n".to_owned(),
            "\t".to_owned(),
            ":".to_owned(),
            ",".to_owned(),
            ".".to_owned(),
            "(".to_owned(),
            ")".to_owned(),
            "[".to_owned(),
            "]".to_owned(),
            "a".to_owned(),
            "Я".to_owned(),
            "🚀".to_owned(),
            "🔒".to_owned(),
            "привет".to_owned(),
            "мир".to_owned(),
            "привет@P1мир".to_owned(),
            "🚀@O1🚀".to_owned(),
            "ООО «Вектор» — акт №1".to_owned(),
        ]),
    ]
}

pub(super) fn turn_strategy() -> impl Strategy<Value = String> {
    prop::collection::vec(fragment_strategy(), 0..=14).prop_map(|parts| parts.concat())
}
