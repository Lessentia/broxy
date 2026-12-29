use super::*;
use proptest::prelude::*;

#[test]
fn financial_priority_suppression_yo_and_large_clean_prompts_match_baseline() {
    for pair in baseline_40d33fc::FINANCIAL_DEAL_PHRASES.windows(2) {
        if let [first, second] = pair {
            let reversed = format!("{second} и {first}");
            assert_details_parity(&reversed);
        }
    }
    for &public in baseline_40d33fc::PUBLIC_COMMERCIAL_PHRASES {
        let before = format!("{public} с упоминанием оклада и бонусная схема");
        assert_details_parity(&before);
        let after = format!("оклад и платёжное поручение, но это {public}");
        assert_details_parity(&after);
    }
    for text in [
        "бонусная схема и оклад",
        "откат и зарплата",
        "маржинальность и маржа",
        "платёжное поручение по расчётному счёту, счёт № 42, скан счёта",
        "под NDA обсуждается спеццена",
    ] {
        assert_details_parity(text);
    }

    // Large clean Russian/Latin prompts with and without dots and `Ё`/`ё`.
    let clean_no_dots =
        "Обычный технический текст про архитектуру сервисов и надёжную сборку без точек "
            .repeat(300);
    assert_details_parity(&clean_no_dots);
    let clean_with_dots =
        "Предложение с точкой, ёлкой, т.е. обычными сокращениями т.д. и без ПДн. ".repeat(300);
    assert_details_parity(&clean_with_dots);
}

#[test]
fn short_and_long_inputs_match_baseline() {
    let pad = "нейтральный текст для проверки порога автомата ".repeat(110);
    assert!(pad.len() > 8192);

    let scenarios = [
        "эпикриз и выписной эпикриз",
        "справка врачебная, а потом выписной эпикриз",
        "согласно рекомендациям минздрава описана гемофилия и цирроз",
        "инфаркт миокарда, смотри референсный интервал",
        "минздрав, но у пациента подтверждён диагноз цирроз",
        "минздрав, оформлена справка врачебная",
        "инфаркт миокарда и гемофилия",
        "гепатит b и гепатит с",
        "антигемофилия и саркома",
        "саркома и антигемофилия",
        "а.гемофилия и anti-цирроз и abc/цирроз",
        "...гемофилия. и _цирроз и ТУБЕРКУЛЁЗ",
        "неинсульт сначала, а потом инсульт",
        "по фамилии на К",
        "фамилия начинается с П",
        "имя начинается на Ё",
        "инициалы КС",
        "иниц. АВ",
        "И.И. и инициалы КС",
        "бонусная схема и оклад",
        "откат и зарплата",
        "маржинальность и маржа",
        "платёжное поручение по расчётному счёту",
        "публичная оферта с упоминанием оклада и бонусная схема",
        "оклад и платёжное поручение, но это открытый прайс",
    ];

    for case in scenarios {
        assert!(case.len() < 8192);
        assert_details_parity(case);

        // Place the signal at both ends of a long input.
        let tail_case = format!("{pad}{case}");
        assert!(tail_case.len() >= 8192);
        assert_details_parity(&tail_case);

        let head_case = format!("{case} {pad}");
        assert!(head_case.len() >= 8192);
        assert_details_parity(&head_case);
    }

    // Check exact UTF-8 byte lengths around 8 KiB.
    let marker = " бонусная схема и оклад";
    for target_len in [8191usize, 8192, 8193] {
        let prefix_len = target_len.saturating_sub(marker.len());
        let boundary = format!("{}{marker}", "a".repeat(prefix_len));
        assert_eq!(boundary.len(), target_len);
        assert_details_parity(&boundary);
    }
}

#[test]
fn matrix_6x9_slots_and_tag_trace_match_baseline_across_sizes() {
    let left_phrases = [
        "",
        "Анамнез",
        "выписной эпикриз",
        "референсные значения",
        "типовой шаблон",
        "инициалы ",
    ];
    let right_phrases = [
        "",
        "..гемофилия",
        "а.гемофилия",
        "а/гемофилия",
        "оклад",
        "зарплата",
        "имя начинается",
        "эпикриз",
        "миастения",
    ];
    let sizes = [128usize, 8191, 8192, 8193, 65_536];
    let filler_unit = "нейтральный текст ";
    let filler_len = filler_unit.len();

    for &target_size in &sizes {
        for left in left_phrases {
            for right in right_phrases {
                let core = format!("{left} {right}");
                let needed = target_size.saturating_sub(core.len());
                let repeats = needed / filler_len;
                let rem = needed % filler_len;
                let mut input = String::with_capacity(target_size.max(core.len()));
                for _ in 0..repeats {
                    input.push_str(filler_unit);
                }
                for _ in 0..rem {
                    input.push(' ');
                }
                input.push_str(&core);
                assert!(input.len() >= target_size);
                if core.len() <= target_size {
                    assert_eq!(input.len(), target_size);
                }

                // Compare both details slots and the full callback sequence `tag(category, key)`.
                let mut full_out: [Option<ExtractedSignal<String>>; CATEGORY_COUNT] =
                    std::array::from_fn(|_| None);
                let mut full_tags = Vec::new();
                extract_turn_signals(
                    &input,
                    |cat, key| {
                        full_tags.push((cat, key.to_owned()));
                        key.to_owned()
                    },
                    &mut full_out,
                );
                let [_, _, _, clinical, initials, financial] = full_out;
                let (base_slots, base_tags) = baseline_40d33fc::extract_details(&input);
                assert_eq!(
                    [clinical, initials, financial],
                    base_slots,
                    "matrix slots mismatch at size={target_size} pair=({left:?}, {right:?})"
                );
                assert_eq!(
                    full_tags, base_tags,
                    "matrix tag trace mismatch at size={target_size} pair=({left:?}, {right:?})"
                );
            }
        }
    }
}

const MIXED_TOKENS: &[&str] = &[
    "И.И.",
    "А.-Б.",
    "А.",
    "Б.",
    "Ё.",
    "Т.Е.",
    "Т.Ё.",
    "И.Т.Д.",
    "им.",
    "музей",
    "пациент",
    "гр-н.",
    "гр.",
    "обычное",
    "слово.",
    "выписной эпикриз",
    "эпикриз",
    "справка врачебн",
    "минздрав",
    "референсный интервал",
    "гемофилия",
    "антигемофилия",
    "...цирроз.",
    "а.цирроз",
    "инфаркт миокарда",
    "гепатит с",
    "оклад",
    "бонусная схема",
    "платёжное поручение",
    "публичная оферта",
    "открытый прайс",
    "иниц. ",
    "по фамилии на ",
    ".",
    "-",
    "/",
    "\"",
];

const MIXED_SEPS: &[&str] = &[" ", ", ", ". ", " — ", "\n"];

proptest! {
    #[test]
    fn prop_arbitrary_utf8_matches_40d33fc_baseline(text in ".*") {
        prop_assert_eq!(actual_details(&text), baseline_40d33fc::extract_details(&text));
    }

    #[test]
    fn prop_mixed_lexicon_and_initials_tokens_match_40d33fc_baseline(
        parts in prop::collection::vec(proptest::sample::select(MIXED_TOKENS), 0..18),
        sep in proptest::sample::select(MIXED_SEPS),
    ) {
        let text = parts.join(sep);
        prop_assert_eq!(actual_details(&text), baseline_40d33fc::extract_details(&text));
    }
}
