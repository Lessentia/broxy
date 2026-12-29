//! Compare extracted details and ordered tag calls with the 40d33fc implementation.

#[path = "session_risk_details_parity/baseline_40d33fc.rs"]
mod baseline_40d33fc;
#[path = "session_risk_details_parity/lexicon.rs"]
mod lexicon;
#[path = "session_risk_details_parity/matrix.rs"]
mod matrix;

use broxy_ru_pii::domain::session_risk::{
    CATEGORY_COUNT, ExtractedSignal, QuasiCategory, extract_turn_signals, is_eponym_word, push_best,
};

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
