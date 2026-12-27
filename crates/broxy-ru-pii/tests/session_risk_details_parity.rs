//! Differential parity oracle verifying 100% equivalence between optimized
//! `broxy_ru_pii::domain::session_risk::extract::details` and the verbatim `40d33fc` baseline.

use broxy_ru_pii::domain::session_risk::{
    CATEGORY_COUNT, ExtractedSignal, QuasiCategory, extract_turn_signals, is_eponym_word, push_best,
};
use proptest::prelude::*;

type DetailsTriple = [Option<ExtractedSignal<String>>; 3];
type TagTrace = Vec<(QuasiCategory, String)>;

fn is_details_category(cat: QuasiCategory) -> bool {
    matches!(
        cat,
        QuasiCategory::ClinicalHint
            | QuasiCategory::InitialsOrNameFragment
            | QuasiCategory::FinancialDealHint
    )
}

fn actual_details(text: &str) -> (DetailsTriple, TagTrace) {
    let mut out: [Option<ExtractedSignal<String>>; CATEGORY_COUNT] = std::array::from_fn(|_| None);
    let mut tags = Vec::new();
    extract_turn_signals(
        text,
        |cat, key| {
            if is_details_category(cat) {
                tags.push((cat, key.to_owned()));
            }
            key.to_owned()
        },
        &mut out,
    );
    let [_, _, _, clinical, initials, financial] = out;
    ([clinical, initials, financial], tags)
}

fn assert_details_parity(text: &str) {
    let (actual_slots, actual_tags) = actual_details(text);
    let (baseline_slots, baseline_tags) = baseline_40d33fc::extract_details(text);
    assert_eq!(
        actual_slots, baseline_slots,
        "session_risk details slots mismatch for input: {text:?}"
    );
    assert_eq!(
        actual_tags, baseline_tags,
        "session_risk details tag trace mismatch for input: {text:?}"
    );
}

/// Verbatim `40d33fcb1d21` reference implementation of `extract/details.rs` and its lexicons.
mod baseline_40d33fc {
    use super::{DetailsTriple, ExtractedSignal, QuasiCategory, TagTrace, push_best};

    pub(super) const RARE_CLINICAL_STEMS: &[&str] = &[
        "гемофил",
        "фенилкетонур",
        "муковисцид",
        "миастени",
        "орфанн",
        "прогери",
        "гентингтон",
        "гоше",
        "лейкоз",
        "фибрилляц",
        "эпилепс",
        "рассеянный склероз",
        "системная красная волчанк",
        "цирроз",
        "туберкулез",
        "гепатит с",
        "гепатит b",
        "онкологич",
        "саркома",
        "лимфома",
        "инсульт",
        "инфаркт миокард",
    ];

    pub(super) const PERSONAL_CLINICAL_PHRASES: &[&str] = &[
        "выписной эпикриз",
        "эпикриз",
        "анамнез",
        "наблюдается у",
        "наблюдается с",
        "состоит на учете",
        "госпитализирован",
        "проходит лечение",
        "проходит химиотерап",
        "назначен препарат",
        "назначена терап",
        "жалобы на",
        "после операц",
        "перенес операц",
        "перенесла операц",
        "инвалидност",
        "медкарт",
        "история болезн",
        "лечащий врач",
        "поставлен диагноз",
        "подтвержден диагноз",
        "подтверждена ",
        "результаты анализ",
        "направлен на мрт",
        "направлена на мрт",
        "направлен на кт",
        "направлена на кт",
        "у пациента",
        "у пациентки",
        "больной ",
        "больная ",
        "скан справки",
        "скан выписки",
        "лабораторное заключение",
        "анализы крови",
        "справка врачебн",
    ];

    pub(super) const PUBLIC_MEDICAL_NORM_PHRASES: &[&str] = &[
        "референсный интервал",
        "референсные значения",
        "клиническим рекомендац",
        "нормальный уровень",
        "согласно рекомендац",
        "минздрав",
        "учебное пособие",
        "в популяции",
        "профилактика заболеван",
        "нормативы",
    ];

    pub(super) const FINANCIAL_DEAL_PHRASES: &[&str] = &[
        "оклад",
        "зарплат",
        "заработн",
        "премирова",
        "размер прем",
        "выплата прем",
        "надбавк",
        "матпомощ",
        "персональная скидк",
        "индивидуальная скидк",
        "индивидуальный тариф",
        "спеццен",
        "себестоим",
        "маржа",
        "маржинальн",
        "закрытый тендер",
        "закрытого тендер",
        "вне прайс",
        "под nda",
        "под нда",
        "гриф дсп",
        "для служебного пользован",
        "коммерческая тайн",
        "коммерческой тайн",
        "конфиденциальные услов",
        "эксклюзивные услов",
        "непубличн",
        "не разглаш",
        "договор №",
        "контракт №",
        "счет №",
        "акт №",
        "накладная №",
        "платежное поручен",
        "кредитный договор",
        "ипотечн",
        "банковские реквизит",
        "расчетный счет",
        "скан счета",
        "скан договора",
        "сумма сделк",
        "размер вознагражден",
        "откат",
        "бонусная схем",
    ];

    pub(super) const PUBLIC_COMMERCIAL_PHRASES: &[&str] = &[
        "публичная оферт",
        "публичной оферт",
        "открытый прайс",
        "типовой шаблон",
        "возврат товара надлежащего",
        "тариф доставки",
    ];

    pub(super) const PERSON_REF_PRECEDERS: &[&str] = &[
        "пациент",
        "пациентка",
        "пациента",
        "пациентки",
        "сотрудник",
        "сотрудница",
        "сотрудника",
        "коллега",
        "гражданин",
        "гражданка",
        "подписант",
        "клиент",
        "клиента",
        "кандидат",
        "исполнитель",
        "заявитель",
        "иниц",
        "инициалы",
        "г-н",
        "г-жа",
        "гр-н",
        "гр-ка",
        "врач",
        "директор",
        "менеджер",
        "инженер",
        "специалист",
        "фигурант",
    ];

    pub(super) const EPONYM_EXACT: &[&str] = &[
        "имени",
        "им",
        "труды",
        "трудов",
        "трудах",
        "трудам",
        "трудами",
    ];

    pub(super) const EPONYM_STEMS: &[&str] = &[
        "музе",
        "библиотек",
        "университет",
        "институт",
        "академи",
        "театр",
        "таблиц",
        "творчеств",
        "произведен",
        "памятник",
        "преми",
        "чтени",
        "методик",
        "теори",
        "теорем",
        "формул",
        "учебник",
        "цитат",
        "наследи",
        "биограф",
        "классик",
        "экспозиц",
    ];

    pub(super) const NON_INITIAL_ABBREVS: &[&str] = &[
        "т.д.", "т.п.", "т.е.", "н.э.", "г.г.", "п.п.", "с.г.", "в.в.", "г.р.", "к.т.", "д.р.",
    ];

    pub(super) fn extract_details(text: &str) -> (DetailsTriple, TagTrace) {
        let folded = text.to_lowercase().replace('ё', "е");
        let words: Vec<&str> = folded
            .split(|c: char| !c.is_alphanumeric() && !matches!(c, '-' | '.' | '/'))
            .filter(|w| !w.is_empty())
            .collect();
        let mut tags = Vec::new();
        let mut tag = |cat: QuasiCategory, key: &str| {
            tags.push((cat, key.to_owned()));
            key.to_owned()
        };
        let mut out: DetailsTriple = [None, None, None];
        let [clinical, initials, financial] = &mut out;
        extract_clinical(&folded, &words, &mut tag, clinical);
        extract_initials_or_name(text, &folded, &mut tag, initials);
        extract_financial(&folded, &mut tag, financial);
        (out, tags)
    }

    fn extract_clinical<T, F>(
        folded: &str,
        words: &[&str],
        tag: &mut F,
        slot: &mut Option<ExtractedSignal<T>>,
    ) where
        F: FnMut(QuasiCategory, &str) -> T,
    {
        let personal = PERSONAL_CLINICAL_PHRASES
            .iter()
            .find(|&&p| folded.contains(p))
            .copied();
        let public_norm = PUBLIC_MEDICAL_NORM_PHRASES
            .iter()
            .any(|p| folded.contains(p));
        if public_norm && personal.is_none() {
            return;
        }
        for &stem in RARE_CLINICAL_STEMS {
            let matched = if stem.contains(' ') {
                folded.contains(stem)
            } else {
                words.iter().any(|w| w.trim_matches('.').starts_with(stem))
            };
            if matched {
                push_best(
                    slot,
                    ExtractedSignal {
                        category: QuasiCategory::ClinicalHint,
                        bucket_tag: tag(QuasiCategory::ClinicalHint, stem),
                        bits: 10,
                    },
                );
                return;
            }
        }
        if let Some(phrase) = personal {
            push_best(
                slot,
                ExtractedSignal {
                    category: QuasiCategory::ClinicalHint,
                    bucket_tag: tag(QuasiCategory::ClinicalHint, phrase),
                    bits: 8,
                },
            );
        }
    }

    fn extract_initials_or_name<T, F>(
        text: &str,
        folded: &str,
        tag: &mut F,
        slot: &mut Option<ExtractedSignal<T>>,
    ) where
        F: FnMut(QuasiCategory, &str) -> T,
    {
        if let Some(init_key) = detect_initials(text) {
            push_best(
                slot,
                ExtractedSignal {
                    category: QuasiCategory::InitialsOrNameFragment,
                    bucket_tag: tag(QuasiCategory::InitialsOrNameFragment, &init_key),
                    bits: 8,
                },
            );
        } else if [
            "по фамилии на ",
            "фамилия начинается",
            "имя начинается",
            "инициалы ",
            "иниц. ",
        ]
        .iter()
        .any(|k| folded.contains(k))
        {
            push_best(
                slot,
                ExtractedSignal {
                    category: QuasiCategory::InitialsOrNameFragment,
                    bucket_tag: tag(QuasiCategory::InitialsOrNameFragment, "name_frag"),
                    bits: 8,
                },
            );
        }
    }

    fn detect_initials(text: &str) -> Option<String> {
        let tokens: Vec<&str> = text
            .split(|c: char| {
                c.is_whitespace() || matches!(c, ',' | ';' | '(' | ')' | ':' | '«' | '»')
            })
            .filter(|t| !t.is_empty())
            .collect();
        for (idx, &tok) in tokens.iter().enumerate() {
            let trimmed = tok.trim_matches(['"', '\'', '!', '?']);
            if is_pair_initials(trimmed) {
                if !preceded_by_eponym(&tokens, idx) {
                    return Some(format!("init_pair:{trimmed}"));
                }
                continue;
            }
            if is_single_initial(trimmed)
                && let Some(prev_idx) = idx.checked_sub(1)
                && let Some(&prev) = tokens.get(prev_idx)
            {
                if is_single_initial(prev) {
                    if !preceded_by_eponym(&tokens, prev_idx) {
                        return Some(format!("init_seq:{prev}{trimmed}"));
                    }
                    continue;
                }
                let prev_low = prev.trim_matches('.').to_lowercase().replace('ё', "е");
                if PERSON_REF_PRECEDERS.contains(&prev_low.as_str()) {
                    return Some(format!("init_role:{trimmed}"));
                }
            }
        }
        None
    }

    pub(super) fn is_eponym_word(word: &str) -> bool {
        let low = word.trim_matches('.').to_lowercase().replace('ё', "е");
        EPONYM_EXACT.contains(&low.as_str())
            || EPONYM_STEMS.iter().any(|stem| low.starts_with(stem))
    }

    fn preceded_by_eponym(tokens: &[&str], idx: usize) -> bool {
        let start = idx.saturating_sub(3);
        tokens
            .get(start..idx)
            .is_some_and(|window| window.iter().any(|tok| is_eponym_word(tok)))
    }

    fn is_single_initial(tok: &str) -> bool {
        let Some(stem) = tok.strip_suffix('.') else {
            return false;
        };
        let mut chars = stem.chars();
        matches!((chars.next(), chars.next()), (Some(c), None) if !c.is_ascii() && c.is_uppercase())
    }

    fn is_pair_initials(tok: &str) -> bool {
        let low = tok.to_lowercase().replace('ё', "е");
        if NON_INITIAL_ABBREVS.contains(&low.as_str()) {
            return false;
        }
        let parts: Vec<&str> = tok.split('.').collect();
        matches!(parts.as_slice(), [a, b, ""] if single_cyr_upper(a) && single_cyr_upper(b))
            || matches!(
                parts.as_slice(),
                [a, b, ""] if single_cyr_upper(a) && b.strip_prefix('-').is_some_and(single_cyr_upper)
            )
    }

    fn single_cyr_upper(seg: &str) -> bool {
        let mut chars = seg.chars();
        matches!((chars.next(), chars.next()), (Some(c), None) if !c.is_ascii() && c.is_uppercase())
    }

    fn extract_financial<T, F>(folded: &str, tag: &mut F, slot: &mut Option<ExtractedSignal<T>>)
    where
        F: FnMut(QuasiCategory, &str) -> T,
    {
        if PUBLIC_COMMERCIAL_PHRASES.iter().any(|p| folded.contains(p)) {
            return;
        }
        for &phrase in FINANCIAL_DEAL_PHRASES {
            if folded.contains(phrase) {
                push_best(
                    slot,
                    ExtractedSignal {
                        category: QuasiCategory::FinancialDealHint,
                        bucket_tag: tag(QuasiCategory::FinancialDealHint, phrase),
                        bits: 8,
                    },
                );
                return;
            }
        }
    }
}

#[test]
fn initials_eponyms_abbrevs_and_dotless_inputs_match_baseline() {
    let cases = [
        "",
        "Обычный запрос без точек и чувствительных признаков",
        "Простая фраза с буквой Ё и ёжиком без точек",
        "По фамилии на К без точек",
        "Фамилия начинается с П",
        "Имя начинается на Ё",
        "Инициалы КС указаны в карточке",
        "Иниц. АВ записаны в журнале",
        "Приём вёл И.И. вчера",
        "Подписал А.-Б. в акте",
        "Согласовано с А. Б. утром",
        "Указан гр. И. в ведомости",
        "Указан гр-н И. в ведомости",
        "Указан гр-н. И. в ведомости",
        "Заявитель Ё. подтвердил",
        "ПАЦИЕНТКА Ё. пришла на приём",
        "им. И.И. Мечникова",
        "имени А. С. Пушкина",
        "Музей истории города А. С. Пушкина",
        "Музей великой истории города А. С. Пушкина",
        "Музей одного города И.И. Сидорова",
        "Музей одного большого города И.И. Сидорова",
        "им. И.И. Мечникова, а позже зашёл П.К.",
        "Сокращения Т.Е., Т.Ё., Т.Д., Т.П., Н.Э., Г.Г., П.П., С.Г., В.В., Г.Р., К.Т., Д.Р. и И.Т.Д.",
        "Т.-Е. и Ё.Ё. и А.-Ё. и Ö.Ü. и İ.İ. и A.B. и А.Б.В. и А.. и .А.",
        "\"И.И.\" 'А.-Б.'! А. \"Б.\" \"А.\" \"Б.\"",
        "Пациент И.И. и врач Ё.",
        "Инициалы П. не совпадают с Т.Е.",
    ];
    for text in cases {
        assert_details_parity(text);
    }
    for &role in baseline_40d33fc::PERSON_REF_PRECEDERS {
        assert_details_parity(&format!("{role} И."));
        assert_details_parity(&format!("{}. Ё.", role.to_uppercase()));
    }
    for &abbrev in baseline_40d33fc::NON_INITIAL_ABBREVS {
        assert_details_parity(&format!("Указано {} в тексте", abbrev.to_uppercase()));
        assert_details_parity(&format!("Указано {abbrev} в тексте"));
    }
}

#[test]
fn is_eponym_word_and_long_token_fallback_match_baseline() {
    let long_eponym = format!("Музе{}", "й".repeat(48));
    let long_eponym_yo = format!("ТЕАТР{}", "Ё".repeat(48));
    let long_plain = "а".repeat(96);
    let long_non_preceder = format!("{} И.", "Пациент".repeat(12));
    assert_details_parity(&long_non_preceder);

    let words = [
        "",
        ".",
        "им",
        "им.",
        "...ИМ...",
        "ИМЕНИ",
        "Трудами.",
        "Музей",
        "БИБЛИОТЕКА",
        "Теорема",
        "Экспозиция",
        "Ёлка",
        "Учёбник",
        "Учебник",
        "Пациент",
        "Σ",
        "музейΣ",
        &long_eponym,
        &long_eponym_yo,
        &long_plain,
    ];
    for w in words {
        assert_eq!(
            is_eponym_word(w),
            baseline_40d33fc::is_eponym_word(w),
            "is_eponym_word mismatch for {w:?}"
        );
    }
    for &exact in baseline_40d33fc::EPONYM_EXACT {
        assert_eq!(
            is_eponym_word(exact),
            baseline_40d33fc::is_eponym_word(exact)
        );
        let upper = exact.to_uppercase();
        assert_eq!(
            is_eponym_word(&upper),
            baseline_40d33fc::is_eponym_word(&upper)
        );
    }
    for &stem in baseline_40d33fc::EPONYM_STEMS {
        let upper = format!("..{}А..", stem.to_uppercase());
        assert_eq!(
            is_eponym_word(&upper),
            baseline_40d33fc::is_eponym_word(&upper)
        );
    }
}

#[test]
fn clinical_priority_overlaps_boundaries_and_reverse_order_match_baseline() {
    // Overlapping suffix/prefix in personal clinical phrases (both orders).
    for text in [
        "выписной эпикриз",
        "эпикриз",
        "эпикриз и выписной эпикриз",
        "выписной эпикриз и эпикриз",
        "справка врачебная, а потом выписной эпикриз",
        "больная жаловалась, а больной ушёл",
        "подтверждена реакция и поставлен диагноз",
        "подтверждён диагноз, состоит на учёте, перенёс операцию",
        "Скан выписки и анамнез по медкартам",
    ] {
        assert_details_parity(text);
    }

    // Every adjacent reverse-ordered pair in PERSONAL_CLINICAL_PHRASES.
    for pair in baseline_40d33fc::PERSONAL_CLINICAL_PHRASES.windows(2) {
        if let [first, second] = pair {
            let reversed = format!("{second} затем {first}");
            assert_details_parity(&reversed);
        }
    }

    // Public medical norm suppression vs personal clinical override.
    for &norm in baseline_40d33fc::PUBLIC_MEDICAL_NORM_PHRASES {
        let suppressed = format!("{norm}: описана гемофилия и цирроз");
        assert_details_parity(&suppressed);
        let suppressed_rev = format!("инфаркт миокарда, смотри {norm}");
        assert_details_parity(&suppressed_rev);
        let overridden = format!("{norm}, но у пациента подтверждён диагноз цирроз");
        assert_details_parity(&overridden);
        let overridden_personal_only = format!("{norm}, оформлена справка врачебная");
        assert_details_parity(&overridden_personal_only);
    }

    // Rare clinical stems in reverse order and with word-start boundary edge cases.
    for pair in baseline_40d33fc::RARE_CLINICAL_STEMS.windows(2) {
        if let [first, second] = pair {
            let reversed = format!("{second}, а также {first}");
            assert_details_parity(&reversed);
        }
    }
    for text in [
        "инфаркт миокарда и гемофилия",
        "гепатит b и гепатит с",
        "антигемофилия без совпадения",
        "а.гемофилия не должна сработать",
        "...гемофилия. с точками по краям",
        "диагноз: ..гемофилия",
        "anti-цирроз и -цирроз и abc/цирроз и abc/.цирроз и -.цирроз",
        "_цирроз (лимфома) [саркома]",
        "неинсульт сначала, а потом инсульт",
        "саркома и антигемофилия",
        "антигемофилия и саркома",
        "ТУБЕРКУЛЁЗ в выписке",
        "рассеянный склероз после негемофилии",
    ] {
        assert_details_parity(text);
    }
}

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
fn below_and_above_ac_threshold_branches_match_baseline() {
    // 9+ KiB neutral padding guarantees `folded.len() >= AC_MIN_BYTES (8192)` to exercise the
    // ContiguousNFA Aho-Corasick branch, while unpadded inputs exercise the `< AC_MIN_BYTES` path.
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
        // Branch 1: short input (< AC_MIN_BYTES, linear scan without LazyLock init).
        assert!(case.len() < 8192);
        assert_details_parity(case);

        // Branch 2: long input (>= AC_MIN_BYTES, ContiguousNFA Aho-Corasick branch),
        // placing signal at both the end and the start of the buffer.
        let tail_case = format!("{pad}{case}");
        assert!(tail_case.len() >= 8192);
        assert_details_parity(&tail_case);

        let head_case = format!("{case} {pad}");
        assert!(head_case.len() >= 8192);
        assert_details_parity(&head_case);
    }

    // Exact UTF-8 byte lengths straddling the 8192-byte threshold (8191, 8192, 8193 bytes).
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
