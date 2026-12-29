use super::*;

#[test]
fn drug_table_rows_distinguish_inn_from_surnames_keep_byte_scoped_numbers_and_protect_severin()
-> Result<(), &'static str> {
    let priors = Priors::new()?;
    let cfg = strict_cascade_cfg();
    let cal = fit_dummy_calibration(&priors)?;

    // Exact dosage-table rows stay clean AND numeric spans cover ONLY numeric/unit bytes.
    for (clean_drug, expected_head) in [
        ("Прегабалин 0,066 мг 300 54 000", "Прегабалин "),
        ("Карбамазепин 0,00088 мг 400 72 000", "Карбамазепин "),
        ("Инсулин лизпро 0,25 МЕ 48 17 520", "Инсулин лизпро "),
        (
            "Инсулин-изофан [человеческий генно-инженерный] 0,034 МЕ 30 10 950",
            "Инсулин-изофан [человеческий генно-инженерный] ",
        ),
        ("Амитриптилин 0,00055 мг 100 36 500", "Амитриптилин "),
        ("Трамадол 0,00055 мг 100 1 400", "Трамадол "),
        ("Глюкагон 0,12 мг 1 1", "Глюкагон "),
        (
            "Фактор роста эпидермальный 0,0005 мкг 75 375",
            "Фактор роста эпидермальный ",
        ),
        (
            "Ацетилсалициловая кислота 0,01 мг 100 19 400",
            "Ацетилсалициловая кислота ",
        ),
        ("Метформин 0,5 мг 1 000 30 000", "Метформин "),
    ] {
        let ctx = priors.assess(clean_drug);
        assert_eq!(ctx.genre, Genre::Medical, "expected Medical: {clean_drug}");
        assert!(
            !ctx.has_person_name,
            "clean INN row set person name: {clean_drug}"
        );
        assert_eq!(
            ctx.anchor,
            Anchor::Absent,
            "clean INN row anchored: {clean_drug}"
        );
        assert!(!has_unmasked_digit_sequence(clean_drug));
        let spans = safe_numeric_spans(clean_drug);
        assert!(!spans.is_empty());
        assert!(
            spans.iter().all(|s| s.range.start >= expected_head.len()),
            "numeric safe span MUST NOT cover leading drug word in {clean_drug}: {spans:?}"
        );
        assert_eq!(
            evaluate_fast_exit(
                clean_drug,
                SmallSummary {
                    ctx,
                    peak_small: 0.0005,
                    small_hits_empty: true,
                    session_escalate: false,
                },
                &cfg,
            ),
            CascadeDecision::FastSafe,
            "verified INN drug row should FastSafe: {clean_drug}"
        );
        // Never suppress Person/Employee/CommercialSecret hits via medical catalog shortcut!
        let person_hit = vec![Hit {
            substring: expected_head.trim().to_owned(),
            kind: Kind::Person,
        }];
        let obs = Observation {
            ctx,
            peaks: [0.90, 0.90],
            kinds: [Some(Kind::Person), Some(Kind::Person)],
        };
        assert_ne!(
            decide_guarded_or_precision(clean_drug, obs, &person_hit, &cal),
            Decision::Safe,
            "medical catalog shortcut must NEVER suppress Person hit: {clean_drug}"
        );
    }

    // Multi-line clean medical catalog + dosage-row pairs keep has_person_name=false,
    // while multi-line surname/patient records remain anchored!
    for clean_multiline in [
        "Карбамазепин 0,00088 мг 400 72 000\nКод заболевания: рубрика стандарта E10.2",
        "Код заболевания: рубрика стандарта E10.2\nАторвастатин 0,22 мг 40 14 600",
    ] {
        let mctx = priors.assess(clean_multiline);
        assert!(
            !mctx.has_person_name,
            "clean multi-line dosage control set person name: {clean_multiline}"
        );
        assert_eq!(
            mctx.anchor,
            Anchor::Absent,
            "clean multi-line dosage control anchored: {clean_multiline}"
        );
    }
    for risky_multiline in [
        "Иванов 0,066 мг 300 54 000\nКод заболевания: рубрика стандарта E10.2",
        "Карбамазепин 0,00088 мг 400 72 000\nПациент Иванов И.И.",
        "Карбамазепин 0,00088 мг 400 72 000\nКод заболевания: пациент П-311, диагноз E10.2",
    ] {
        assert_ne!(
            priors.assess(risky_multiline).anchor,
            Anchor::Absent,
            "multi-line sensitive record must remain anchored: {risky_multiline}"
        );
    }

    // Personal names, hyphenated compounds, suffix traps (`Шабалин`), bare/partial `Фактор`
    // MUST ALL fail closed!
    for person_row in [
        "Иванов 0,066 мг 300 54 000",
        "Петров 0,25 МЕ 48 17 520",
        "Северин 0,066 мг 300 54 000",
        "Шабалин 0,066 мг 300 54 000",
        "Опарин 0,066 мг 300 54 000",
        "Инсулин-Иванов 0,066 мг 300 54 000",
        "Прегабалин Иванов 0,066 мг 300 54 000",
        "Фактор роста Иванов 0,0005 мкг 75 375",
        "Фактор роста эпидермальный Иванов 0,0005 мкг 75 375",
        "A05.10.008 Иванов 0,00036 1",
    ] {
        let ctx = priors.assess(person_row);
        assert!(
            ctx.has_person_name,
            "missed person name in numeric row: {person_row}"
        );
        assert_ne!(
            ctx.anchor,
            Anchor::Absent,
            "person numeric row must stay anchored: {person_row}"
        );
        assert_ne!(
            evaluate_fast_exit(
                person_row,
                SmallSummary {
                    ctx,
                    peak_small: 0.0005,
                    small_hits_empty: true,
                    session_escalate: false,
                },
                &cfg,
            ),
            CascadeDecision::FastSafe,
            "person numeric row MUST NEVER FastSafe: {person_row}"
        );
    }
    for rejected_dosage in [
        "Иванов 0,066 мг 300 54 000",
        "Шабалин 0,066 мг 300 54 000",
        "Инсулин-Иванов 0,066 мг 300 54 000",
        "Инсулин-иванов 0,066 мг 300 54 000",
        "Инсулин иванов 0,066 мг 300 54 000",
        "Фактор 0,0005 мкг 75 375",
        "Фактор роста 0,0005 мкг 75 375",
        "Инсулин 0,066 мг 4512 890123",
        "Прегабалин 0,066 мг 4276 3800 1234 5678",
        "Карбамазепин 0,066 мг 123 456 789 01",
        "Аспирин 0,066 мг 770123456789",
        "Аспирин 0,066 мг 8 999 123 45 67",
        "Прегабалин 0,066 мг 300 54 000 4276 3800",
        "Прегабалин 0,066 мг 0012 3456",
        "Прегабалин 0,066 мг 900 10",
        "Прегабалин 0,066 мг 300",
        "A05.10.008 Регистрация электрокардиограммы 4276 3800 1234 5678 0,5 1",
    ] {
        assert!(
            has_unmasked_digit_sequence(rejected_dosage),
            "rejected dosage row must NOT whitelist trailing dosage integers: {rejected_dosage}"
        );
        assert_ne!(
            evaluate_fast_exit(
                rejected_dosage,
                SmallSummary {
                    ctx: priors.assess(rejected_dosage),
                    peak_small: 0.0005,
                    small_hits_empty: true,
                    session_escalate: false,
                },
                &cfg,
            ),
            CascadeDecision::FastSafe,
            "rejected dosage row must NEVER FastSafe: {rejected_dosage}"
        );
    }
    // Middle personal-name injection inside Minzdrav service line must stay anchored!
    let injected_service = "A05.10.008 Регистрация электрокардиограммы 0,5 Иванов 1";
    assert!(priors.assess(injected_service).has_person_name);
    assert_ne!(priors.assess(injected_service).anchor, Anchor::Absent);

    assert!(has_unmasked_digit_sequence(
        "Пин-код 1234 записан отдельно."
    ));
    assert!(has_unmasked_digit_sequence("пин 0,066 мг 300 54 000"));

    // Canonical fixed scientific/medical eponyms stay recognized without admitting arbitrary names!
    for valid_sci in [
        "В справочнике описан синдром Марфана и критерии его диагностики.",
        "Применима проба Манту в плановом скрининге.",
        "Использована таблица Менделеева.",
        "Изучен ряд Фурье.",
        "Применён закон Ома.",
    ] {
        assert!(
            !find_public_place_spans(valid_sci).is_empty(),
            "canonical fixed scientific eponym should match: {valid_sci}"
        );
        assert!(is_standalone_public_eponym_doc(valid_sci, &[]));
        assert_eq!(priors.assess(valid_sci).anchor, Anchor::Absent);
    }

    // Arbitrary capitalized names/surnames (including feminine `-ова`, indeclinable, and given names)
    // after scientific nouns, bare `памятник`, or bare admin nouns MUST NEVER be cleared as eponyms!
    for (trap, target_person) in [
        ("Пробу Иванова сдала утром", "Иванова"),
        ("Проблему Манту решил", "Манту"),
        ("Болезнь Сидорова перенесла тяжело", "Сидорова"),
        ("Таблицу Мария заполнила", "Мария"),
        ("Закон Коваленко нарушила", "Коваленко"),
        ("Памятник Иванова сфотографировала", "Иванова"),
        ("Аул Иванова посетила", "Иванова"),
        ("Улус Петров осмотрел", "Петров"),
        ("Проблему Иванов решил", "Иванов"),
        ("Рядом Иванов сидел", "Иванов"),
        ("Закончил Иванов работу", "Иванов"),
        ("Пробу Иванов сдал утром", "Иванов"),
        ("Закон Петров нарушил", "Петров"),
        ("Болезненный Сидоров пришёл", "Сидоров"),
    ] {
        assert!(
            find_public_place_spans(trap).is_empty(),
            "arbitrary neighbor name MUST NOT match public place/eponym: {trap}"
        );
        let tctx = priors.assess(trap);
        assert!(tctx.has_person_name, "missed person name in: {trap}");
        assert_ne!(tctx.anchor, Anchor::Absent, "must stay anchored: {trap}");
        let p_hit = vec![Hit {
            substring: target_person.to_owned(),
            kind: Kind::Person,
        }];
        assert!(
            !is_standalone_public_eponym_doc(trap, &p_hit),
            "must NEVER clear Person hit on arbitrary neighbor trap: {trap}"
        );
        let obs = Observation {
            ctx: tctx,
            peaks: [0.85, 0.85],
            kinds: [Some(Kind::Person), Some(Kind::Person)],
        };
        assert_ne!(
            decide_guarded_or_precision(trap, obs, &p_hit, &cal),
            Decision::Safe,
            "decide_guarded_or_precision must NEVER clear Person on: {trap}"
        );
    }

    // Global INN suffix exemptions (like `-верин`, `-филин`, `-ронин`, `-амин`, `-азин`) are gone:
    // real surnames MUST trigger `has_person_name` and `Anchor::Individual` globally!
    for surname_sent in [
        "Северин подписал договор.",
        "Аверин передал акт.",
        "Каверин прислал смету.",
        "Воронин согласовал заявку.",
        "Филин отправил отчёт.",
        "Шамин подтвердил встречу.",
        "Разин подписал протокол.",
    ] {
        let ctx = priors.assess(surname_sent);
        assert!(
            ctx.has_person_name,
            "surname was wrongly suppressed by global INN rule: {surname_sent}"
        );
        assert_eq!(ctx.anchor, Anchor::Individual);
    }
    Ok(())
}
