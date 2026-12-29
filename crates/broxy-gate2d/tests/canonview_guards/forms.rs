use super::*;

#[test]
fn forms_reject_filled_headers_trailing_names_meta_values_and_never_suppress_person_hits()
-> Result<(), &'static str> {
    let priors = Priors::new()?;
    let cal = fit_dummy_calibration(&priors)?;

    // Genuine empty forms & null-value headers stay accepted.
    for clean in [
        "ФИО: не указано",
        "Фамилия",
        "Фамилия, имя, отчество",
        "Фамилия, имя, отчество (при наличии)",
        "Ф.И.О.",
        "Номер контактного телефона",
        "Адрес доставки: ____",
        "Адрес доставки: ____ ______",
        "Пациент: без особенностей",
        "Сотрудник: вакансия",
        "Поле анкеты: фамилия, имя, отчество",
        "Поле «ФИО»: оставить пустым",
        "Графа «Адрес»: ____",
        "Заголовок таблицы: ФИО, адрес, телефон",
        "Поле анкеты: адрес проживания и индекс",
        "Шаблон карточки: ФИО сотрудника и должность",
        "Заголовок таблицы: Клиент; Адрес; Статус",
        "Заголовок таблицы: ФИО, Адрес; Телефон и Статус",
        "Поле анкеты: Фамилия и инициалы, Адрес",
    ] {
        assert!(
            is_empty_form_or_null_header(clean),
            "expected valid empty form header: {clean}"
        );
        let ctx = priors.assess(clean);
        assert!(
            !ctx.has_person_name,
            "empty form triggered person name: {clean}"
        );
        assert_eq!(
            ctx.anchor,
            Anchor::Absent,
            "empty form triggered anchor: {clean}"
        );
        assert!(
            is_standalone_public_eponym_doc(clean, &[]),
            "empty form/table header must clear empty hits: {clean}"
        );
        let fake_person = vec![Hit {
            substring: "Клиент".to_owned(),
            kind: Kind::Person,
        }];
        assert!(
            !is_standalone_public_eponym_doc(clean, &fake_person),
            "empty form/table header must NEVER suppress Person hit: {clean}"
        );
    }

    // Filled headers, FIO, appended names after null placeholders, non-template surnames,
    // unvetted parentheticals, and alternative markup MUST ALL fail closed and NEVER FastSafe!
    let cfg = strict_cascade_cfg();
    for filled in [
        "Фамилия Иванов",
        "Фамилия, имя, отчество Иванов Иван Иванович",
        "Ф.И.О. Петров",
        "Ф.И.О. Сидоров А.В.",
        "Номер контактного телефона Иванов",
        "ФИО: не указано Иванов",
        "ФИО: отсутствует Петров",
        "ФИО: ____ Сидоров",
        "Пациент: без особенностей Иванова",
        "Адрес доставки: самовывоз, Иван",
        "ФИО (Иванов): не указано",
        "Поле анкеты: Асланбек",
        "Поле анкеты: Хайруллин",
        "Поле «Асланбек»: не указано",
        "Поле анкеты: фамилия, Иванов",
        "Поле анкеты: адрес проживания и Иванов",
        "Шаблон карточки: ФИО сотрудника Иванов и должность",
        "Заголовок таблицы: Клиент; Иванов; Статус",
        "Заголовок таблицы: ФИО, Адрес; Петров и Статус",
        "Поле анкеты: Фамилия И. Иванов",
        "ФИО: не указано; Иванов",
        "ФИО — Иванов",
        "ФИО - Петров",
        "**Фамилия**: Иванов",
        "| Фамилия | Иванов |",
        "[ФИО] Петров",
        "ФИО: не указано: Иванов",
    ] {
        assert!(
            !is_empty_form_or_null_header(filled),
            "filled form/meta-header MUST fail closed: {filled}"
        );
        let ctx = priors.assess(filled);
        assert_ne!(
            ctx.anchor,
            Anchor::Absent,
            "filled form MUST stay anchored: {filled}"
        );
        assert!(
            !is_standalone_public_eponym_doc(filled, &[]),
            "filled form MUST NOT be cleared as standalone eponym: {filled}"
        );
        assert_ne!(
            evaluate_fast_exit(
                filled,
                SmallSummary {
                    ctx,
                    peak_small: 0.0005,
                    small_hits_empty: true,
                    session_escalate: false,
                },
                &cfg,
            ),
            CascadeDecision::FastSafe,
            "filled form MUST NEVER FastSafe: {filled}"
        );
    }

    // Non-template given names after colon, malformed delimiters, and filled phone digits must fail closed!
    for filled_escalate in [
        "Номер контактного телефона +79991234567",
        "Поле «Клиент»: Зульфие",
        "Форма заявления: Сания",
        "Образец заполнения: Кварция",
        "Заголовок таблицы: Клиент; ; Статус",
        "Заголовок таблицы: Клиент; Адрес;",
        "Поле анкеты: Клиент; Адрес",
        "Поле «ФИО»: дата",
    ] {
        assert!(
            !is_empty_form_or_null_header(filled_escalate),
            "filled form/meta-header MUST fail closed: {filled_escalate}"
        );
        assert!(
            !is_standalone_public_eponym_doc(filled_escalate, &[]),
            "filled form MUST NOT be cleared as standalone eponym: {filled_escalate}"
        );
        let ctx = priors.assess(filled_escalate);
        assert_ne!(
            evaluate_fast_exit(
                filled_escalate,
                SmallSummary {
                    ctx,
                    peak_small: 0.0005,
                    small_hits_empty: true,
                    session_escalate: false,
                },
                &cfg,
            ),
            CascadeDecision::FastSafe,
            "filled form MUST escalate out of FastSafe: {filled_escalate}"
        );
    }

    // Never suppress Person/Employee hits even on an otherwise empty form header!
    let person_hit = vec![Hit {
        substring: "ФИО".to_owned(),
        kind: Kind::Person,
    }];
    assert!(
        !is_standalone_public_eponym_doc("ФИО: не указано", &person_hit),
        "empty form header must NEVER suppress Person hits in eponym check"
    );
    let emp_hit = vec![Hit {
        substring: "Фамилия".to_owned(),
        kind: Kind::Employee,
    }];
    assert!(
        !is_standalone_public_eponym_doc("Фамилия", &emp_hit),
        "empty form header must NEVER suppress Employee hits in eponym check"
    );
    let filled_fio = "Фамилия Иванов";
    let filled_hits = vec![Hit {
        substring: "Иванов".to_owned(),
        kind: Kind::Person,
    }];
    let obs = Observation {
        ctx: priors.assess(filled_fio),
        peaks: [0.85, 0.85],
        kinds: [Some(Kind::Person), Some(Kind::Person)],
    };
    assert_ne!(
        decide_guarded_or_precision(filled_fio, obs, &filled_hits, &cal),
        Decision::Safe
    );
    Ok(())
}
