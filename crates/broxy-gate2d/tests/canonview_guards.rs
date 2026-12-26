//! Track 6B tests: CanonView P0+P1+P3 exact inverse projection, B_surgical non-name suffixes,
//! standalone public hodonym/eponym/toponym safety vs concrete addresses & natural persons,
//! and typed safe public numbers in `cascade::guards` with `refs > 0 => explicit_anchor`.

use broxy_gate2d::domain::{
    adjudicate::{
        Anchor, Genre, Priors, find_public_place_spans, is_empty_form_or_null_header,
        is_standalone_public_eponym_doc,
    },
    calibration::{Calibration, Decision, Observation, decide_guarded_or_precision},
    canonview::{
        build_p3_translit_view, detect_p3_structured_hits, extend_postal_index_and_particles,
        normalize_p0_p1, select_translit_hits,
    },
    cascade::{
        CascadeConfig, CascadeDecision, SafeNumericKind, SmallSummary, evaluate_fast_exit,
        has_suspicious_code_text_token, has_unmasked_digit_sequence, has_unvetted_initial_cap,
        safe_numeric_spans,
    },
    window::{project_canon_spans, project_normalized_spans},
    wire::{Hit, Kind},
};

fn fit_dummy_calibration(priors: &Priors) -> Result<Calibration, &'static str> {
    let clean = Observation {
        ctx: priors.assess("Открытая публичная оферта."),
        peaks: [0.05, 0.05],
        kinds: [None, None],
    };
    let positive = Observation {
        ctx: priors.assess("Клиент Лесов Ян подписал акт."),
        peaks: [0.95, 0.92],
        kinds: [Some(Kind::Person), Some(Kind::Person)],
    };
    Calibration::fit(&[(clean, false), (positive, true)].repeat(340))
}

fn strict_cascade_cfg() -> CascadeConfig {
    CascadeConfig {
        t_safe_low: 0.002,
        confidence: 0.95,
        crc_alpha_upper: 0.0408,
        crc_expected_risk: 0.0137,
        cal_positives: 72,
        cal_clean: 356,
    }
}

#[test]
fn canonview_p0_p1_projects_republic_scripts_and_maps_utf8_bytes_exactly()
-> Result<(), &'static str> {
    let raw = concat!(
        "Клиент: Әлфия Җәлилова, И\u{00ad}ван0в—Хайрулл1н и Цæллагты @P7 {{",
        "ref:sec_a1b2}}."
    );
    let locks = broxy_proxy::domain::gate2_proto::armored_ranges(raw);
    let view = normalize_p0_p1(raw, &locks)?;
    assert!(view.text().contains("Алфия Жалилова"), "view={}", view.text());
    assert!(view.text().contains("Иванов-Хайруллин"), "view={}", view.text());
    assert!(view.text().contains("Цаллагты"), "view={}", view.text());
    assert!(view.text().contains(concat!("@P7 {{", "ref:sec_a1b2}}")));

    for (needle, expected_orig) in [
        ("Алфия Жалилова", "Әлфия Җәлилова"),
        ("Иванов-Хайруллин", "И\u{00ad}ван0в—Хайрулл1н"),
        ("Цаллагты", "Цæллагты"),
    ] {
        let start = view.text().find(needle).ok_or("missing projected needle")?;
        let orig = view.original(start..start + needle.len())?;
        assert_eq!(raw.get(orig), Some(expected_orig));
    }

    // Any span touching an armored lock MUST fail closed.
    let lock_pos = view.text().find("@P7").ok_or("lock missing")?;
    assert!(view.original(lock_pos..lock_pos + 3).is_err());
    assert!(view.original(lock_pos.saturating_sub(2)..lock_pos + 2).is_err());
    assert!(view.original(0..0).is_err());

    // Punctuation-delimited segmentation must NOT fold ASCII `contractors` in `contractors.ИНН`.
    let sql = "select contractors.ИНН from Справочник.Контрагенты as contractors";
    let sql_view = normalize_p0_p1(sql, &[])?;
    assert_eq!(sql_view.text(), sql);
    Ok(())
}

#[test]
fn canonview_p3_detects_mrz_pnr_snake_case_and_translit_without_breaking_code_or_locks() {
    let mrz = "Строка паспорта P<RUSKHAIRULLIN<<RUSTEM<<<<<<<<<<<<<< проверена.";
    let mrz_hits = detect_p3_structured_hits(mrz, &[]);
    assert!(
        mrz_hits
            .iter()
            .any(|h| h.kind == Kind::Person && h.substring.starts_with("P<RUSKHAIRULLIN<<RUSTEM")),
        "missed MRZ hit (count={})",
        mrz_hits.len()
    );

    let pnr = "Бронь рейса PAX: MAGOMEDOV/RASUL MR подтверждена.";
    let pnr_hits = detect_p3_structured_hits(pnr, &[]);
    assert!(
        pnr_hits
            .iter()
            .any(|h| h.kind == Kind::Person && h.substring == "MAGOMEDOV/RASUL"),
        "missed PNR hit (count={})",
        pnr_hits.len()
    );

    let log_line = "event=checkin user_fio=rustem_khairullin status=ok";
    let snake_hits = detect_p3_structured_hits(log_line, &[]);
    assert!(
        snake_hits
            .iter()
            .any(|h| h.kind == Kind::Person && h.substring == "rustem_khairullin"),
        "missed snake_case person hit (count={})",
        snake_hits.len()
    );

    // Armored lock inside P3 candidate MUST never be emitted.
    let locked_line = concat!("user_fio={{", "ref:sec_deadbeef}} status=ok");
    let locks = broxy_proxy::domain::gate2_proto::armored_ranges(locked_line);
    assert!(detect_p3_structured_hits(locked_line, &locks).is_empty());

    // Translit view runs for Business prose, but is strictly disabled for Code genre.
    let translit = "Please forward contract to Rustem Khairullin before Friday.";
    let view = build_p3_translit_view(translit, Genre::Business, &[]);
    assert!(view.is_some());
    assert!(build_p3_translit_view(translit, Genre::Code, &[]).is_none());

    // Postal index and trailing republic particle extension preserves armored locks.
    let addr = "Отправить по адресу 420111, РТ, г. Казань, ул. Баумана, д. 15, кв. 4.";
    let extended = extend_postal_index_and_particles(
        addr,
        vec![Hit {
            substring: "г. Казань, ул. Баумана, д. 15".into(),
            kind: Kind::Address,
        }],
        &[],
    );
    assert!(
        extended
            .iter()
            .any(|h| h.substring.starts_with("420111") && h.substring.contains("кв. 4")),
        "postal/apt extension failed (count={})",
        extended.len()
    );
}

#[test]
fn surgical_non_name_suffixes_catch_colliding_names_while_keeping_abstract_nouns()
-> Result<(), &'static str> {
    let priors = Priors::new()?;
    // Personal names colliding with removed short suffixes (-ания/-ция/-ие/-ее/-ые/-ости/-асти)
    for sensitive in [
        "Перешли смету Дания до конца рабочего дня.",
        "У Сания сегодня плановый выходной.",
        "Заявка на возврат оформлена на Зульфие в отделении.",
        "Перешли смету Сергее до конца рабочего дня.",
        "Документы подписал Кварция вчера вечером.",
        "У Насти сохраняется тахикардия.",
        "Письмо прислали Белые сегодня утром.",
    ] {
        let ctx = priors.assess(sensitive);
        assert!(
            ctx.has_person_name,
            "surgical B must detect colliding personal name in: {sensitive}"
        );
        assert_ne!(ctx.anchor, Anchor::Absent);
    }

    // Long Russian abstract nouns and neuter/plural adjectives MUST remain non-person!
    for clean in [
        "2. Информация предоставляется в соответствии с федеральным законом.",
        "3. Организация обязана соблюдать требования настоящего положения.",
        "5. Особенности эксплуатации государственных информационных систем.",
        "A05.10.008 Холтеровское мониторирование сердечного ритма 0,00036 1",
    ] {
        let ctx = priors.assess(clean);
        assert!(
            !ctx.has_person_name,
            "surgical B must keep abstract Russian noun/adj non-person in: {clean}"
        );
    }
    Ok(())
}

#[test]
fn standalone_public_eponyms_and_toponyms_are_safe_while_concrete_addresses_and_people_stay_guarded()
-> Result<(), &'static str> {
    let priors = Priors::new()?;
    let cal = fit_dummy_calibration(&priors)?;

    for clean in [
        "пр. Салавата Юлаева",
        "ул. Гагарина",
        "Намский улус",
        "Ремонт дорожного покрытия на пр. Салавата Юлаева завершится в октябре.",
        "Встреча рабочей группы назначена на ул. Гагарина возле остановки.",
        "Намский улус подготовил план весеннего паводка.",
        "В Сунтарском улусе приступили к строительству нового моста.",
        "Премьера спектакля состоится в театре им. Галиасгара Камала.",
        "Конференция открылась в университете им. М.К. Аммосова.",
        "В справочнике описан синдром Марфана и критерии его диагностики.",
        "ФИО: не указано",
    ] {
        let ctx = priors.assess(clean);
        assert!(
            !ctx.has_person_name,
            "standalone public place/eponym/form must not set has_person_name: {clean}"
        );
        assert_eq!(
            ctx.anchor,
            Anchor::Absent,
            "standalone public place/eponym/form must have Anchor::Absent: {clean}"
        );
        assert!(
            is_empty_form_or_null_header(clean) || !find_public_place_spans(clean).is_empty(),
            "expected verified public place or empty form for: {clean}"
        );
        let hits = vec![Hit {
            substring: clean.to_owned(),
            kind: Kind::Address,
        }];
        assert!(is_standalone_public_eponym_doc(clean, &hits));
        let obs = Observation {
            ctx,
            peaks: [0.85, 0.80],
            kinds: [Some(Kind::Address), Some(Kind::Address)],
        };
        assert_eq!(
            decide_guarded_or_precision(clean, obs, &hits, &cal),
            Decision::Safe,
            "decide_guarded_or_precision must mark standalone public eponym/toponym Safe: {clean}"
        );
    }

    // Concrete house numbers, postal indices, natural persons, and quasi-IDs MUST stay protected!
    for sensitive in [
        "пр. Салавата Юлаева, д. 12",
        "пр. Салавата Юлаева, 12",
        "Иван Петров, пр. Салавата Юлаева",
        "ул. Гагарина, д. 5",
        "ул. Гагарина, 12",
        "Сидоров живёт на ул. Гагарина",
        "Намский улус, с. Намцы, ул. Ленина, д. 3",
        "Иванов, Намский улус",
        "Доставка по адресу пр. Салавата Юлаева, д. 14, кв. 8.",
        "450000, г. Уфа, пр. Салавата Юлаева, д. 14.",
        "Иван Петров живёт на ул. Гагарина.",
        "Иванов приехал в Намский улус вчера.",
        "пр. Салавата Юлаева Иванов",
        "пр. Салавата Юлаева Дзуццати",
        "пр. Салавата Юлаева @P1",
        "ул. Гагарина. Иванов пришёл.",
        "пр. Салавата Юлаева. Иванов пришёл.",
        "пр. Салавата Юлаева. Дзуццати пришёл.",
        "ул. Гагарина. Цаллагты приехал.",
        "Намский улус! Дьулустан приехал.",
        "Театр им. А.С. Пушкина? Кыргыс ответил.",
        "В справочнике описан синдром Марфана. Дзуццати прочитал.",
        "пр. Салавата Юлаева.\nДзуццати пришёл.",
        "Театр им. А.С. Пушкина. Иванов пришёл.",
        "Намский улус. Иванов пришёл.",
        "У пациента синдром Марфана.",
        "Пробу Манту Иванов сдал.",
        "Адрес: ул. Гагарина, д. 5",
        "Пациент проживает в Намском улусе, 42 года.",
        "Аул и гемофилия",
    ] {
        let ctx = priors.assess(sensitive);
        assert_ne!(
            ctx.anchor,
            Anchor::Absent,
            "concrete address / person / quasi-ID must stay anchored: {sensitive}"
        );
        assert!(
            !is_standalone_public_eponym_doc(sensitive, &[]),
            "must fail closed for sensitive text: {sensitive}"
        );
    }

    let lower_person_on_street = "иван встретил друга на пр. Салавата Юлаева";
    let lower_hit = vec![Hit {
        substring: "иван".to_owned(),
        kind: Kind::Person,
    }];
    assert!(
        !is_standalone_public_eponym_doc(lower_person_on_street, &lower_hit),
        "lowercase Person hit outside public place must never be cleared as safe"
    );
    assert!(
        is_standalone_public_eponym_doc("Театр им. А.С. Пушкина", &[]),
        "compact initials inside public venue eponym must be recognized"
    );
    // Sentence boundary `.` after hodonym MUST stop `consume_cap_run` before next sentence surname!
    let street_then_person = "ул. Гагарина. Иванов пришёл.";
    let st_spans = find_public_place_spans(street_then_person);
    assert_eq!(st_spans.len(), 1);
    let st_first = st_spans.first().ok_or("expected hodonym span")?;
    assert_eq!(
        street_then_person.get(st_first.range.clone()),
        Some("ул. Гагарина"),
        "hodonym span must stop before sentence-ending period and never swallow Иванов"
    );
    let ivanov_hit = vec![Hit {
        substring: "Иванов".to_owned(),
        kind: Kind::Person,
    }];
    assert!(priors.assess(street_then_person).has_person_name);
    assert!(!is_standalone_public_eponym_doc(street_then_person, &ivanov_hit));
    assert_ne!(
        decide_guarded_or_precision(
            street_then_person,
            Observation {
                ctx: priors.assess(street_then_person),
                peaks: [0.85, 0.85],
                kinds: [Some(Kind::Person), Some(Kind::Person)],
            },
            &ivanov_hit,
            &cal,
        ),
        Decision::Safe
    );
    // Regression 2: unknown surname starting a new sentence after place + terminal punctuation
    // MUST stay guarded with empty hits, WITHOUT expanding the hodonym span past `.`, while
    // multi-sentence clean places/vetted starters stay Safe.
    let cfg = strict_cascade_cfg();
    let place_dot_unknown = "пр. Салавата Юлаева. Дзуццати пришёл.";
    let pd_spans = find_public_place_spans(place_dot_unknown);
    assert_eq!(pd_spans.len(), 1);
    let pd_first = pd_spans.first().ok_or("expected hodonym span before period")?;
    assert_eq!(
        place_dot_unknown.get(pd_first.range.clone()),
        Some("пр. Салавата Юлаева"),
        "hodonym span must NOT expand past sentence-ending period"
    );
    for trailing_unknown in [
        "пр. Салавата Юлаева. Дзуццати пришёл.",
        "Дзуццати пришёл. пр. Салавата Юлаева.",
        "ул. Гагарина. Цаллагты приехал.",
        "Намский улус! Дьулустан приехал.",
        "Театр им. А.С. Пушкина? Кыргыс ответил.",
        "В справочнике описан синдром Марфана. Дзуццати прочитал.",
        "пр. Салавата Юлаева.\nДзуццати пришёл.",
        "Хорошее место . Дзуццати пришёл. пр. Салавата Юлаева.",
    ] {
        let uctx = priors.assess(trailing_unknown);
        assert!(uctx.has_person_name, "missed unknown surname after place: {trailing_unknown}");
        assert_ne!(uctx.anchor, Anchor::Absent, "must stay anchored: {trailing_unknown}");
        assert!(!is_standalone_public_eponym_doc(trailing_unknown, &[]));
        assert_eq!(
            decide_guarded_or_precision(
                trailing_unknown,
                Observation {
                    ctx: uctx,
                    peaks: [0.001, 0.001],
                    kinds: [None, None],
                },
                &[],
                &cal,
            ),
            Decision::Block,
            "unknown surname after place + punctuation with empty hits MUST NOT be Safe: {trailing_unknown}"
        );
        assert_ne!(
            evaluate_fast_exit(
                trailing_unknown,
                SmallSummary {
                    ctx: uctx,
                    peak_small: 0.0005,
                    small_hits_empty: true,
                    session_escalate: false,
                },
                &cfg,
            ),
            CascadeDecision::FastSafe
        );
    }
    for clean_multi in [
        "пр. Салавата Юлаева. Намский улус.",
        "Намский улус. Встреча назначена на завтра.",
        "пр. Салавата Юлаева. Остановка открыта.",
        "Остановка открыта. пр. Салавата Юлаева.",
        "Хорошее место . пр. Салавата Юлаева.",
    ] {
        let mctx = priors.assess(clean_multi);
        assert_eq!(mctx.anchor, Anchor::Absent, "clean multi-place/vetted starter anchored: {clean_multi}");
        assert!(is_standalone_public_eponym_doc(clean_multi, &[]));
        assert_eq!(
            decide_guarded_or_precision(
                clean_multi,
                Observation {
                    ctx: mctx,
                    peaks: [0.01, 0.01],
                    kinds: [None, None],
                },
                &[],
                &cal,
            ),
            Decision::Safe
        );
    }

    // Regression 1: Kind::Patient in eponym path MUST lie wholly inside a fixed scientific span
    // for EVERY occurrence, and lowercase Patient outside span MUST NOT pass via public+hits_non_personal!
    for (clean_sci, pat_sub) in [
        (
            "В справочнике описан синдром Марфана и критерии его диагностики.",
            "синдром Марфана",
        ),
        (
            "В справочнике описан синдром Марфана и критерии его диагностики.",
            "Марфана",
        ),
        ("В справочнике описан синдром Марфана.", "синдром Марфана."),
    ] {
        let hit = vec![Hit {
            substring: pat_sub.to_owned(),
            kind: Kind::Patient,
        }];
        assert!(
            is_standalone_public_eponym_doc(clean_sci, &hit),
            "Patient wholly inside fixed scientific span should stay Safe: {clean_sci} / {pat_sub}"
        );
        let sctx = priors.assess(clean_sci);
        assert_eq!(
            decide_guarded_or_precision(
                clean_sci,
                Observation {
                    ctx: sctx,
                    peaks: [0.001, 0.85],
                    kinds: [None, Some(Kind::Patient)],
                },
                &hit,
                &cal,
            ),
            Decision::Safe
        );
    }
    for (outside_doc, pat_sub) in [
        ("у иванова синдром Марфана.", "иванова"),
        ("у иванова синдром Марфана, требуется диагностика.", "иванова"),
        ("у дзуццати синдром Марфана, требуется диагностика.", "дзуццати"),
        ("синдром и синдром Марфана, требуется диагностика.", "синдром"),
        ("у иванова синдром Марфана.", "иванова синдром Марфана"),
        ("аритмия у дзуццати, синдром Марфана.", "аритмия у дзуццати"),
        ("аритмия 123, требуется диагностика.", "аритмия 123"),
        ("Театр им. А.С. Пушкина", "Пушкина"),
    ] {
        let hit = vec![Hit {
            substring: pat_sub.to_owned(),
            kind: Kind::Patient,
        }];
        assert!(
            !is_standalone_public_eponym_doc(outside_doc, &hit),
            "Patient outside or partially outside fixed scientific span MUST fail closed: {outside_doc} / {pat_sub}"
        );
        let octx = priors.assess(outside_doc);
        for kinds in [
            [None, Some(Kind::Patient)],
            [Some(Kind::Patient), Some(Kind::Patient)],
        ] {
            assert_eq!(
                decide_guarded_or_precision(
                    outside_doc,
                    Observation {
                        ctx: octx,
                        peaks: [0.001, 0.85],
                        kinds,
                    },
                    &hit,
                    &cal,
                ),
                Decision::Exact,
                "real decision MUST NOT clear Patient({pat_sub}) via eponym or public+hits_non_personal: {outside_doc}"
            );
        }
    }
    Ok(())
}

#[test]
fn typed_safe_numbers_allow_public_standards_and_block_pii_numbers_and_preserve_refs_anchor()
-> Result<(), &'static str> {
    let priors = Priors::new()?;
    let cfg = strict_cascade_cfg();

    // Typed safe public numeric classes
    let law = "В соответствии со ст. 15 Федерального закона от 27.07.2006 № 152-ФЗ и ГОСТ Р 7.0.97-2016.";
    let law_spans = safe_numeric_spans(law);
    assert!(
        law_spans
            .iter()
            .any(|s| s.kind == SafeNumericKind::FederalLawCitation)
    );
    assert!(
        law_spans
            .iter()
            .any(|s| s.kind == SafeNumericKind::RegulatoryReference
                && law.get(s.range.clone()) == Some("ГОСТ Р 7.0.97-2016")),
        "standard code at sentence end must exclude trailing period while keeping internal digits: {law_spans:?}"
    );
    assert!(!has_unmasked_digit_sequence(law));
    assert!(!has_unmasked_digit_sequence("Код по ОКВЭД 62.01."));
    assert!(has_unmasked_digit_sequence("ГОСТ 4276380012345678."));

    let med = "B03.016.006 Общий (клинический) анализ мочи 0,28 1";
    let med_spans = safe_numeric_spans(med);
    assert!(
        med_spans
            .iter()
            .any(|s| s.kind == SafeNumericKind::MedicalCatalogCode)
    );
    assert!(!has_unmasked_digit_sequence(med));
    assert_eq!(priors.assess(med).genre, Genre::Medical);
    assert_eq!(priors.assess(med).anchor, Anchor::Absent);

    for clean_med in [
        "E10.7 Инсулинзависимый сахарный диабет с множественными осложнениями",
        "N03AX Другие противоэпилептические препараты",
        "Прегабалин 0,066 мг 300 54 000",
    ] {
        let mctx = priors.assess(clean_med);
        assert_eq!(mctx.genre, Genre::Medical, "expected Medical: {clean_med}");
        assert_eq!(mctx.anchor, Anchor::Absent, "expected Absent: {clean_med}");
        assert!(!has_unmasked_digit_sequence(clean_med), "digit guard: {clean_med}");
        assert_eq!(
            evaluate_fast_exit(
                clean_med,
                SmallSummary {
                    ctx: mctx,
                    peak_small: 0.0005,
                    small_hits_empty: true,
                    session_escalate: false,
                },
                &cfg,
            ),
            CascadeDecision::FastSafe,
            "expected FastSafe for public medical catalog row: {clean_med}"
        );
    }

    for risky_med in [
        "A10AE Мария получила рецепт",
        "E10.7 Иванов 45 лет",
        "A10AE внутренний прайс 500 рублей",
    ] {
        assert_ne!(
            priors.assess(risky_med).anchor,
            Anchor::Absent,
            "person/secret after medical code must stay anchored: {risky_med}"
        );
    }

    let bsl_cond = "Если тест.Сумма <> 0 Тогда";
    let bctx = priors.assess(bsl_cond);
    assert_eq!(bctx.genre, Genre::Code);
    assert_eq!(bctx.anchor, Anchor::Absent);

    let form = "для стр. 102 = \"2\": стр. 143 <= стр. 133 / 2";
    assert!(!has_unmasked_digit_sequence(form));

    let footnote = "10. Обеспечение исполнения Контракта <158>";
    assert!(!has_unmasked_digit_sequence(footnote));

    let query_1c = "\"ВЫБРАТЬ\n|\tСтатьиРасходов.Ссылка КАК Ссылка\n|ИЗ\n|\tСправочник.СтатьиРасходов КАК СтатьиРасходов\n|ГДЕ";
    let q_ctx = priors.assess(query_1c);
    assert_eq!(q_ctx.genre, Genre::Code);
    assert_eq!(q_ctx.anchor, Anchor::Absent);
    assert!(!has_suspicious_code_text_token(query_1c, q_ctx.genre));
    assert_eq!(
        evaluate_fast_exit(
            query_1c,
            SmallSummary {
                ctx: q_ctx,
                peak_small: 0.0005,
                small_hits_empty: true,
                session_escalate: false,
            },
            &cfg,
        ),
        CascadeDecision::FastSafe
    );

    // Fail-closed numeric guards: patient ICD-10, 6-digit postal index, house/apt, PIN, %, refs > 0!
    for risky in [
        "Код заболевания: пациент П-310, диагноз I12.0",
        "Индекс 420111 указан на конверте.",
        "Доставка на ул. Ленина, д. 12, кв. 4.",
        "Код безопасности 847 записан отдельно.",
        "Код подтверждения 1995 записан отдельно.",
        "Серия 2024 указана в документе.",
        "Скидка составляет 15%.",
        "Договор № 735 подписан.",
        "ст. 123-456-789 01",
        "п. 4276 3800 1234 5678",
        "ст. 4512 890123",
        "ст. 15 4276 3800 1234 5678",
        "п. 192.168.1.5",
        "ГОСТ 4276380012345678",
        "ГОСТ 123-456-789",
        "КНД 770123456789",
        "4276380012345678 мг",
        "Коэффициент 0,5 482 917",
        "Дата(2025, 4276, 3800, 1234, 5678)",
        "для стр. 102 = \"4276380012345678\"",
    ] {
        assert!(
            has_unmasked_digit_sequence(risky),
            "risky numeric sequence must NOT be whitelisted: {risky}"
        );
    }
    assert!(!has_unmasked_digit_sequence("Дата(1970, 1, 1)"));
    assert!(!has_unmasked_digit_sequence("ст. 15, 16 и 17"));
    assert!(!has_unmasked_digit_sequence("ч. 1-3 и КНД 1151006"));

    // Invariant: refs > 0 MUST ALWAYS keep explicit_anchor = true!
    for with_ref in [
        "@H91 Отметка перенесена с оборота. Q87.4",
        concat!("{{", "ref:sec_abcd6789}} возврат 1347812.43 руб."),
        "Клиент @P1 уточнил статус заказа.",
    ] {
        let ctx = priors.assess(with_ref);
        assert!(ctx.refs > 0);
        assert!(
            ctx.explicit_anchor,
            "refs > 0 MUST preserve explicit_anchor=true for: {with_ref}"
        );
        assert_ne!(ctx.anchor, Anchor::Absent);
    }
    Ok(())
}

#[test]
fn canonview_boundary_and_inverse_projection_edge_cases() -> Result<(), &'static str> {
    // Empty input & ASCII-only identity
    let empty = normalize_p0_p1("", &[])?;
    assert_eq!(empty.text(), "");
    assert!(empty.original(0..0).is_err());

    // Interior vs edge invisibles & exotic spaces & OCR digits in ALL-CAPS
    let raw = "Х\u{200b}АЙРУЛЛ1Н\u{00a0}ИВАН0В\u{2014}ОГЛЫ";
    let view = normalize_p0_p1(raw, &[])?;
    assert_eq!(view.text(), "ХАЙРУЛЛИН ИВАНОВ-ОГЛЫ");
    let full = view.original(0..view.text().len())?;
    assert_eq!(raw.get(full), Some(raw));
    let second_start = view.text().find("ИВАНОВ-ОГЛЫ").ok_or("second")?;
    let second_orig = view.original(second_start..view.text().len())?;
    assert_eq!(raw.get(second_orig), Some("ИВАН0В\u{2014}ОГЛЫ"));

    // Latin-block Chuvash/Ossetian graphemes MUST NOT fold inside pure Western Latin words
    let latin_word = "façade Æther";
    let latin_view = normalize_p0_p1(latin_word, &[])?;
    assert_eq!(latin_view.text(), latin_word);

    // Chuvash / Ossetian Cyrillic-anchored words MUST fold cleanly
    let chuvash = "Чĕкеç Илемпи ывăлĕ и Цæллагты";
    let ch_view = normalize_p0_p1(chuvash, &[])?;
    assert_eq!(ch_view.text(), "Чекес Илемпи ывале и Цаллагты");
    let name_pos = ch_view.text().find("Цаллагты").ok_or("ossetian")?;
    assert_eq!(
        chuvash.get(ch_view.original(name_pos..name_pos + "Цаллагты".len())?),
        Some("Цæллагты")
    );

    let priors = Priors::new()?;
    // Contextual sentence-initial unhit-name narrowing (without expanding strict B_surgical tables)
    // plus nearest-opposite checks: unhit surname, hit rare first name, mid-sentence unhit name.
    {
        let text = "Лекцию провела Надежда Зимова по просьбе редакции.";
        let hits = vec![Hit {
            substring: "провела Надежда Зимова по просьбе".to_owned(),
            kind: Kind::Employee,
        }];
        let broxy_gate2d::domain::prose::Review::Names(narrowed) =
            broxy_gate2d::domain::prose::assess(text, priors.assess(text), &hits)?
        else {
            return Err("expected Names narrowing");
        };
        assert!(narrowed.iter().any(|h| h.substring == "Надежда Зимова"));
        assert!(!narrowed.iter().any(|h| h.substring == "Лекцию"));

        // Place-prefix protection: narrowing must never chop off `"площади "` from `"площади Восстания"`.
        let sq = "Встретимся у памятника на площади Восстания";
        let sq_hits = vec![Hit {
            substring: "площади Восстания".to_owned(),
            kind: Kind::Person,
        }];
        let sq_rev = broxy_gate2d::domain::prose::assess(sq, priors.assess(sq), &sq_hits)?;
        if let broxy_gate2d::domain::prose::Review::Names(ns) = sq_rev {
            assert!(
                ns.iter().any(|h| h.substring == "площади Восстания"),
                "narrowing must not chop off hodonym prefix 'площади '"
            );
        }

        // Nearest opposite 1: sentence-initial feminine accusative personal name `-ицию`/`-рцию` MUST stay redacted.
        for (opp_text, expected_name) in [
            (
                "Алицию встретила Надежда Зимова по просьбе редакции.",
                "Алицию",
            ),
            (
                "Кварцию пригласила Надежда Зимова по просьбе редакции.",
                "Кварцию",
            ),
            ("Трамп и Путин сделали совместное заявление.", "Трамп"),
            ("1044;Сания;М.Р.;Казань;в работе", "Сания"),
        ] {
            let opp_hits = vec![Hit {
                substring: if opp_text.contains("Надежда Зимова") {
                    "Надежда Зимова"
                } else if opp_text.contains("Путин") {
                    "Путин"
                } else {
                    "М.Р."
                }
                .to_owned(),
                kind: Kind::Person,
            }];
            let broxy_gate2d::domain::prose::Review::Names(ns) =
                broxy_gate2d::domain::prose::assess(opp_text, priors.assess(opp_text), &opp_hits)?
            else {
                return Err("expected Names narrowing for opposite");
            };
            assert!(
                ns.iter().any(|h| h.substring == expected_name),
                "nearest-opposite personal name must remain protected: {opp_text}"
            );
        }

        // Fail-closed macro-geo vs IP/URL: IP + macro-region MUST NOT be cleared as public eponym.
        assert!(
            !is_standalone_public_eponym_doc(
                "DNS указывает на 192.168.1.5. Сайт администрации Якутии области: https://example.com",
                &[]
            ),
            "IP/URL alongside macro-geo must fail closed"
        );

        // Tech-log envelope timestamp must not cause quasi-ID FP on public vacancy summary,
        // while paired private rural-settlement record remains quasi-ID positive.
        assert!(
            !broxy_gate2d::domain::defense::quasi(
                "2025-05-01,12:05.0001,EXCP,0,Сообщение='Сводка вакансий по всем округам. обходчики маяков'"
            ),
            "machine EXCP log timestamp must not trigger quasi-ID on public summary"
        );
        assert!(
            broxy_gate2d::domain::defense::quasi(
                "2025-05-01,12:05.0001,EXCP,0,Сообщение='Во всей округе такой один. обходчик маяка из с. Таёжное'"
            ),
            "rural settlement marker 'из с. Таёжное' + rare role must remain quasi-ID positive"
        );

        // Strict B_surgical: unauthorized `-яция` (>=9) must NOT be admitted for FastSafe,
        // while approved B_surgical `-ация` (>=9, `Информация`) stays admitted.
        let cfg = strict_cascade_cfg();
        for rejected in [
            "Фибрилляция предсердий относится к нарушениям ритма сердца.",
            "Фибрилляция предсердий относится к распространённым нарушениям ритма сердца и требует оценки риска тромбоэмболических осложнений.",
            "Апелляция подана в установленный срок.",
            "Кварция подала заявление вчера.",
        ] {
            assert!(
                has_unvetted_initial_cap(rejected, Genre::Medical),
                "-яция / short -ция must NOT pass strict B_surgical cascade starter guard: {rejected}"
            );
            assert_ne!(
                evaluate_fast_exit(
                    rejected,
                    SmallSummary {
                        ctx: priors.assess(rejected),
                        peak_small: 0.0005,
                        small_hits_empty: true,
                        session_escalate: false,
                    },
                    &cfg,
                ),
                CascadeDecision::FastSafe,
                "must not FastSafe outside approved B_surgical: {rejected}"
            );
        }
        let approved_b = "Информация предоставляется в соответствии с федеральным законом.";
        assert!(!has_unvetted_initial_cap(approved_b, Genre::Public));

        // Narrow clinical pathology context (without B_surgical or `-яция` changes):
        // unanchored Medical reference sentence with Base-only `Patient` hit on `Фибрилляция` -> Safe,
        // while `Person` hit or patient/person anchor MUST stay protected!
        let cal = fit_dummy_calibration(&priors)?;
        let e6_med = "Фибрилляция предсердий относится к распространённым нарушениям ритма сердца и требует оценки риска тромбоэмболических осложнений.";
        let e6_ctx = priors.assess(e6_med);
        assert_eq!(e6_ctx.genre, Genre::Medical);
        assert_eq!(e6_ctx.anchor, Anchor::Absent);
        let pat_hit = vec![Hit {
            substring: "Фибрилляция предсердий".to_owned(),
            kind: Kind::Patient,
        }];
        let pat_obs = Observation {
            ctx: e6_ctx,
            peaks: [0.001, 0.80],
            kinds: [None, Some(Kind::Patient)],
        };
        assert_eq!(
            decide_guarded_or_precision(e6_med, pat_obs, &pat_hit, &cal),
            Decision::Safe
        );
        let person_hit = vec![Hit {
            substring: "Фибрилляция".to_owned(),
            kind: Kind::Person,
        }];
        let person_obs = Observation {
            ctx: e6_ctx,
            peaks: [0.001, 0.80],
            kinds: [None, Some(Kind::Person)],
        };
        assert_ne!(
            decide_guarded_or_precision(e6_med, person_obs, &person_hit, &cal),
            Decision::Safe,
            "clinical pathology rule must NEVER suppress Kind::Person hits"
        );
        for soft_individual_med in [
            "Пациент наблюдается при осмотре. Фибрилляция предсердий сохраняется.",
            "Больной поступил на осмотр. Фибрилляция предсердий сохраняется.",
        ] {
            let actx = priors.assess(soft_individual_med);
            assert_eq!(actx.genre, Genre::Medical);
            assert!(!actx.has_person_name);
            assert_eq!(
                actx.anchor,
                Anchor::Individual,
                "expected soft Individual anchor: {soft_individual_med}"
            );
            assert!(
                !actx.explicit_anchor,
                "fixture must exercise soft Individual (explicit_anchor=false): {soft_individual_med}"
            );
            for pat_sub in ["Фибрилляция предсердий", "предсердий", "Пациент"] {
                let soft_pat_hit = vec![Hit {
                    substring: pat_sub.to_owned(),
                    kind: Kind::Patient,
                }];
                for kinds in [
                    [None, Some(Kind::Patient)],
                    [Some(Kind::Address), Some(Kind::Patient)],
                ] {
                    assert_eq!(
                        decide_guarded_or_precision(
                            soft_individual_med,
                            Observation {
                                ctx: actx,
                                peaks: [0.001, 0.80],
                                kinds,
                            },
                            &soft_pat_hit,
                            &cal,
                        ),
                        Decision::Exact,
                        "soft Individual Patient({pat_sub}) MUST NEVER become Safe on model disagreement: {soft_individual_med}"
                    );
                }
            }
        }
        for explicit_med in [
            "У пациента выявлена фибрилляция предсердий.",
            "Иванов поступил с фибрилляцией предсердий.",
        ] {
            let pctx = priors.assess(explicit_med);
            assert_ne!(pctx.anchor, Anchor::Absent);
            assert_ne!(
                decide_guarded_or_precision(
                    explicit_med,
                    Observation {
                        ctx: pctx,
                        peaks: [0.001, 0.80],
                        kinds: [None, Some(Kind::Patient)],
                    },
                    &pat_hit,
                    &cal,
                ),
                Decision::Safe,
                "explicitly anchored clinical record must NEVER become Safe: {explicit_med}"
            );
        }
    }

    // Latin transliterated patronymic particles must survive `prose::assess` narrowing intact!
    for (tr_text, expected_span) in [
        (
            "Contract signed with Gasanov Rustam ogly for Q3 delivery.",
            "Gasanov Rustam ogly",
        ),
        (
            "Forward the invoice to Rakhimov Alisher ugli before Friday.",
            "Rakhimov Alisher ugli",
        ),
    ] {
        let ctx = priors.assess(tr_text);
        let hits = vec![Hit {
            substring: expected_span.to_owned(),
            kind: Kind::Person,
        }];
        let review = broxy_gate2d::domain::prose::assess(tr_text, ctx, &hits)?;
        if let broxy_gate2d::domain::prose::Review::Names(narrowed) = review {
            assert!(
                narrowed.iter().any(|h| h.substring == expected_span),
                "prose narrowing dropped Latin patronymic particle in: {tr_text}"
            );
        }
    }

    // Short Asian ALL-CAPS must escalate and trigger NameScanState
    for asian in [
        "1044;Цой;Д.М.;Казань",
        "Согласовал КИМ вчера.",
        "Передал документы ПАК в архив.",
        "Хан прислал акт сверки.",
        "Согласовал ЛИ вчера.",
        "1044;ЛИ;А.В.;Москва",
    ] {
        let ctx = priors.assess(asian);
        assert!(ctx.has_person_name, "missed short Asian surname in: {asian}");
    }
    // ALL-CAPS Russian particle/acronym `ЛИ`/`АН` before ALL-CAPS Russian word must not false-trigger.
    assert!(!priors.assess("ЕСТЬ ЛИ ОГРАНИЧЕНИЯ").has_person_name);
    assert!(!priors.assess("АН РФ").has_person_name);
    // Commented-out BSL with generic noun `Данные` vs real surname `Иванов`.
    let bsl_data = "//Если НЕ ВыполнитьЗагрузку(Данные, пДатаС, пДатаПо) Тогда";
    assert!(!priors.assess(bsl_data).has_person_name);
    assert_eq!(priors.assess(bsl_data).anchor, Anchor::Absent);
    let bsl_person = "//Если НЕ ВыполнитьЗагрузку(Иванов, пДатаС, пДатаПо) Тогда";
    assert!(priors.assess(bsl_person).has_person_name);
    assert_eq!(priors.assess(bsl_person).anchor, Anchor::Individual);
    // Removed over-broad `-джер` and excluded IT `-ауты` words while keeping Ходжер.
    assert!(!priors.assess("Мессенджер обновил протокол.").has_person_name);
    assert!(!priors.assess("Таймауты увеличены до 30 секунд.").has_person_name);
    assert!(priors.assess("Ходжер подписал акт.").has_person_name);
    Ok(())
}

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
        assert!(!ctx.has_person_name, "empty form triggered person name: {clean}");
        assert_eq!(ctx.anchor, Anchor::Absent, "empty form triggered anchor: {clean}");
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
        ("Инсулин-изофан [человеческий генно-инженерный] 0,034 МЕ 30 10 950", "Инсулин-изофан [человеческий генно-инженерный] "),
        ("Амитриптилин 0,00055 мг 100 36 500", "Амитриптилин "),
        ("Трамадол 0,00055 мг 100 1 400", "Трамадол "),
        ("Глюкагон 0,12 мг 1 1", "Глюкагон "),
        ("Фактор роста эпидермальный 0,0005 мкг 75 375", "Фактор роста эпидермальный "),
        ("Ацетилсалициловая кислота 0,01 мг 100 19 400", "Ацетилсалициловая кислота "),
        ("Метформин 0,5 мг 1 000 30 000", "Метформин "),
    ] {
        let ctx = priors.assess(clean_drug);
        assert_eq!(ctx.genre, Genre::Medical, "expected Medical: {clean_drug}");
        assert!(!ctx.has_person_name, "clean INN row set person name: {clean_drug}");
        assert_eq!(ctx.anchor, Anchor::Absent, "clean INN row anchored: {clean_drug}");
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
        assert!(!mctx.has_person_name, "clean multi-line dosage control set person name: {clean_multiline}");
        assert_eq!(mctx.anchor, Anchor::Absent, "clean multi-line dosage control anchored: {clean_multiline}");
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
        assert!(ctx.has_person_name, "missed person name in numeric row: {person_row}");
        assert_ne!(ctx.anchor, Anchor::Absent, "person numeric row must stay anchored: {person_row}");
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

    assert!(has_unmasked_digit_sequence("Пин-код 1234 записан отдельно."));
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

#[test]
fn canonview_p1_and_p3_exact_byte_projection_disambiguates_collisions_and_enforces_locks()
-> Result<(), &'static str> {
    fn hit_pairs(hits: &[Hit]) -> Vec<(&str, Kind)> {
        hits.iter().map(|h| (h.substring.as_str(), h.kind)).collect()
    }

    // 0. P0 Latin/Cyrillic homoglyph collision (`Ивaнов` with Latin 'a' vs `Иванов` Cyrillic 'а').
    let raw_p0 = "Ивaнов встретил Иванов";
    let norm_p0 = broxy_ru_pii::domain::orthography::normalize(raw_p0, &[])?;
    assert_eq!(norm_p0.text(), "Иванов встретил Иванов");
    let p0_first_end = "Иванов".len();
    let p0_second_start = norm_p0.text().rfind("Иванов").ok_or("second Ivanov")?;
    let p0_second_end = p0_second_start + "Иванов".len();
    let p0_only_first =
        project_normalized_spans(raw_p0, &norm_p0, vec![(0..p0_first_end, Kind::Person)])?;
    assert_eq!(
        hit_pairs(&p0_only_first),
        vec![("Ивaнов", Kind::Person)],
        "P0 occurrence 1 must map ONLY to Latin-a Ивaнов, never Cyrillic Иванов"
    );
    let p0_only_second = project_normalized_spans(
        raw_p0,
        &norm_p0,
        vec![(p0_second_start..p0_second_end, Kind::Person)],
    )?;
    assert_eq!(
        hit_pairs(&p0_only_second),
        vec![("Иванов", Kind::Person)],
        "P0 occurrence 2 must map ONLY to Cyrillic Иванов, never Latin-a Ивaнов"
    );
    let p0_lock_raw = "Ивaнов @P1 Иванов";
    let p0_locks = broxy_proxy::domain::gate2_proto::armored_ranges(p0_lock_raw);
    let p0_lock_view = broxy_ru_pii::domain::orthography::normalize(p0_lock_raw, &p0_locks)?;
    let p0_lock_pos = p0_lock_view.text().find("@P1").ok_or("p0 lock pos")?;
    let p0_lock_second = p0_lock_view.text().rfind("Иванов").ok_or("p0 second pos")?;
    assert_eq!(
        hit_pairs(&project_normalized_spans(
            p0_lock_raw,
            &p0_lock_view,
            vec![(0..p0_first_end, Kind::Person)]
        )?),
        vec![("Ивaнов", Kind::Person)]
    );
    assert_eq!(
        hit_pairs(&project_normalized_spans(
            p0_lock_raw,
            &p0_lock_view,
            vec![(p0_lock_second..p0_lock_second + "Иванов".len(), Kind::Person)]
        )?),
        vec![("Иванов", Kind::Person)]
    );
    assert!(
        project_normalized_spans(
            p0_lock_raw,
            &p0_lock_view,
            vec![(p0_lock_pos..p0_lock_pos + 3, Kind::Person)]
        )
        .is_err(),
        "P0 span touching armored lock must fail closed"
    );

    // 1. P1 collision: `Әлия` and `Алия` both normalize to `Алия` in `CanonView`.
    let raw = "Әлия встретила Алия";
    let canon = normalize_p0_p1(raw, &[])?;
    assert_eq!(canon.text(), "Алия встретила Алия");
    let first_end = "Алия".len();
    let second_start = canon.text().rfind("Алия").ok_or("second Aliya")?;
    let second_end = second_start + "Алия".len();

    let only_first = project_canon_spans(raw, &canon, vec![(0..first_end, Kind::Person)])?;
    assert_eq!(
        hit_pairs(&only_first),
        vec![("Әлия", Kind::Person)],
        "selecting occurrence 1 must map ONLY to Әлия, never Алия"
    );

    let only_second =
        project_canon_spans(raw, &canon, vec![(second_start..second_end, Kind::Person)])?;
    assert_eq!(
        hit_pairs(&only_second),
        vec![("Алия", Kind::Person)],
        "selecting occurrence 2 must map ONLY to Алия, never Әлия"
    );

    let both = project_canon_spans(
        raw,
        &canon,
        vec![
            (0..first_end, Kind::Person),
            (second_start..second_end, Kind::Person),
        ],
    )?;
    assert_eq!(both.len(), 2);

    // 2. Armored lock enforcement alongside P1 collision.
    let with_lock = "Әлия @P1 Алия";
    let locks = broxy_proxy::domain::gate2_proto::armored_ranges(with_lock);
    let canon_lock = normalize_p0_p1(with_lock, &locks)?;
    let lock_pos = canon_lock.text().find("@P1").ok_or("lock pos")?;
    let second_l = canon_lock.text().rfind("Алия").ok_or("second pos")?;
    let lock_first =
        project_canon_spans(with_lock, &canon_lock, vec![(0..first_end, Kind::Person)])?;
    assert_eq!(hit_pairs(&lock_first), vec![("Әлия", Kind::Person)]);
    let lock_second = project_canon_spans(
        with_lock,
        &canon_lock,
        vec![(second_l..second_l + "Алия".len(), Kind::Person)],
    )?;
    assert_eq!(hit_pairs(&lock_second), vec![("Алия", Kind::Person)]);
    assert!(
        project_canon_spans(
            with_lock,
            &canon_lock,
            vec![(lock_pos..lock_pos + 3, Kind::Person)]
        )
        .is_err(),
        "span touching armored lock must fail closed"
    );

    // 3. P3 translit exact byte-range disambiguation (`Ali Khan` vs `Ali Khanov`) + lock rejection.
    let p3_text = "Please call Ali Khan and Ali Khanov today.";
    let p3_view =
        build_p3_translit_view(p3_text, Genre::Business, &[]).ok_or("expected p3 view")?;
    assert_eq!(p3_view.spans.len(), 2);
    let sp0 = p3_view.spans.first().ok_or("sp0")?;
    let sp1 = p3_view.spans.get(1).ok_or("sp1")?;
    assert_eq!(sp0.orig_sub, "Ali Khan");
    assert_eq!(sp1.orig_sub, "Ali Khanov");
    assert!(sp1.cyr_sub.contains(&sp0.cyr_sub));

    let hit_only_sp0 =
        select_translit_hits(&p3_view, &[], &[(sp0.cyr_range.clone(), Kind::Person)], &[])?;
    assert_eq!(hit_pairs(&hit_only_sp0), vec![("Ali Khan", Kind::Person)]);
    let hit_only_sp1 =
        select_translit_hits(&p3_view, &[], &[], &[(sp1.cyr_range.clone(), Kind::Person)])?;
    assert_eq!(hit_pairs(&hit_only_sp1), vec![("Ali Khanov", Kind::Person)]);
    // Partial prefix overlap (`Али`) inside span 0 must NOT spill onto span 1!
    let partial_sp0 = sp0.cyr_range.start..sp0.cyr_range.start + "Али".len();
    let hit_partial = select_translit_hits(&p3_view, &[], &[(partial_sp0, Kind::Person)], &[])?;
    assert_eq!(hit_pairs(&hit_partial), vec![("Ali Khan", Kind::Person)]);
    // Lock overlapping matched original span fails closed, while unlocked span succeeds!
    let fake_lock_on_sp1 = vec![sp1.orig_range.clone()];
    assert!(
        select_translit_hits(
            &p3_view,
            &fake_lock_on_sp1,
            &[(sp1.cyr_range.clone(), Kind::Person)],
            &[]
        )
        .is_err()
    );
    let unlocked_sp0 = select_translit_hits(
        &p3_view,
        &fake_lock_on_sp1,
        &[(sp0.cyr_range.clone(), Kind::Person)],
        &[],
    )?;
    assert_eq!(hit_pairs(&unlocked_sp0), vec![("Ali Khan", Kind::Person)]);
    Ok(())
}

#[test]
fn acceptance_wave_fixes_cover_word_boundaries_eponyms_settlements_catalogs_clauses_and_windowed_p3()
-> Result<(), &'static str> {
    let priors = Priors::new()?;
    let cfg = strict_cascade_cfg();
    let cal = fit_dummy_calibration(&priors)?;

    // 1. Word-boundary direct-anchor tokens: `каникул.` / `букв.` must NOT trigger `ул.`/`кв.`,
    // while real `ул. Ленина` and `кв. 5` keep their exact anchors.
    let macro_geo = "В РС(Я) и РСО утвердили графики школьных каникул.";
    assert_eq!(priors.assess(macro_geo).anchor, Anchor::Absent);
    assert!(is_standalone_public_eponym_doc(macro_geo, &[]));
    assert_eq!(priors.assess("Список русских букв.").anchor, Anchor::Absent);
    assert_eq!(priors.assess("Доставка на ул. Ленина, д. 5.").anchor, Anchor::Individual);
    assert_eq!(priors.assess("Адрес регистрации кв. 5.").anchor, Anchor::Individual);

    // 2. Hyphenated venue eponyms (`Музей-заповедник им.`), `Государственный` + venue hit,
    // dative monuments (`Памятник Салавату Юлаеву`), and fixed scientific eponyms vs traps.
    for clean_epo in [
        "Музей-заповедник им. Арсеньева запустил новую аудиоэкскурсию.",
        "Государственный ансамбль им. Файзи Гаскарова выступил на гала-концерте.",
        "Памятник Салавату Юлаеву включён в туристический маршрут.",
        "Памятник Пушкину установлен в городском сквере.",
        "Памятник Пушкину стоит в сквере.",
        "Памятник Салавату Юлаеву стоит на центральной площади.",
        "На олимпиаде по физике проверяли знание закона Архимеда.",
        "В гематологии описана проба Кумбса как лабораторный метод.",
        "В курсе алгебры рассматривается неравенство Коши-Буняковского.",
    ] {
        assert!(!find_public_place_spans(clean_epo).is_empty(), "missed eponym: {clean_epo}");
        assert_eq!(priors.assess(clean_epo).anchor, Anchor::Absent, "anchored eponym: {clean_epo}");
        assert!(is_standalone_public_eponym_doc(clean_epo, &[]));
    }
    let gos_text = "Государственный ансамбль им. Файзи Гаскарова выступил на гала-концерте.";
    let gos_hit = vec![Hit {
        substring: "Государственный ансамбль им. Файзи Гаскарова".to_owned(),
        kind: Kind::Employee,
    }];
    assert!(is_standalone_public_eponym_doc(gos_text, &gos_hit));
    for (trap_epo, person_sub) in [
        ("Музей-заповедник Иванов посетил утром.", "Иванов"),
        ("Памятник Ивану Петрову поручили отмыть.", "Ивану Петрову"),
        ("Памятник Ивану Петрову стоит отмыть самому.", "Ивану Петрову"),
        ("Памятник Ивану Петрову стоит в сквере отмыть самому.", "Ивану Петрову"),
        ("Памятник Ивану Петрову стоит на площади осмотреть лично.", "Ивану Петрову"),
        ("Памятник Ивану Петрову стоит в сквере, отмыть самому.", "Ивану Петрову"),
        ("Памятник Ивану Петрову стоит. В сквере красиво.", "Ивану Петрову"),
        ("Памятник Ивану Петрову стоит осмотреть в сквере.", "Ивану Петрову"),
        ("Памятник Ивану Петрову передали на реставрацию.", "Ивану Петрову"),
        ("У памятника Ивану Петрову передали документы.", "Ивану Петрову"),
        ("Памятник Иванова сфотографировала.", "Иванова"),
        ("Памятник Иван Петров осмотрел.", "Иван Петров"),
        ("Памятник Дзуццати осмотрел.", "Дзуццати"),
        ("Памятник Салавату Юлаеву посетил Иванов.", "Иванов"),
        ("Закон Иванов нарушил.", "Иванов"),
        ("Неравенство Петров решил на доске.", "Петров"),
    ] {
        let p_hit = vec![Hit {
            substring: person_sub.to_owned(),
            kind: Kind::Person,
        }];
        assert!(
            !is_standalone_public_eponym_doc(trap_epo, &[]),
            "eponym trap must fail closed (empty hits): {trap_epo}"
        );
        assert!(
            !is_standalone_public_eponym_doc(trap_epo, &p_hit),
            "eponym trap must NEVER hide Person hit: {trap_epo}"
        );
        let obs = Observation {
            ctx: priors.assess(trap_epo),
            peaks: [0.85, 0.85],
            kinds: [Some(Kind::Person), Some(Kind::Person)],
        };
        assert_ne!(
            decide_guarded_or_precision(trap_epo, obs, &p_hit, &cal),
            Decision::Safe,
            "decide_guarded_or_precision must NEVER return Safe on eponym trap: {trap_epo}"
        );
    }

    // 3. Safe nominative rural settlement toponyms vs OVS/adverb/bare-house-number traps.
    for clean_rural in [
        "Станица Вешенская готовится к летнему литературному фестивалю.",
        "Наслег Хатырык подключили к оптоволоконной линии связи.",
        "Сумон Баян-Кол обновил оборудование местного дома культуры.",
        "Арбан Хонделен получил новую дизельную электростанцию.",
        "Аул Хабез в КЧР провёл ежегодный спортивный праздник.",
        "Сомон Оронгой завершил газификацию котельной.",
        "Наслег Октёмцы подготовил площадку под сельскую ярмарку.",
    ] {
        assert!(!find_public_place_spans(clean_rural).is_empty(), "missed rural: {clean_rural}");
        assert_eq!(priors.assess(clean_rural).anchor, Anchor::Absent);
        assert!(is_standalone_public_eponym_doc(clean_rural, &[]));
    }
    for (trap_rural, person_sub) in [
        ("Аул Дзуццати открыл случайно во время экспедиции.", "Дзуццати"),
        ("Аул Дзуццати получил случайно во время экспедиции.", "Дзуццати"),
        ("Аул Дзуццати посетили вчера.", "Дзуццати"),
        ("Аул Иванова посетила.", "Иванова"),
        ("Улус Петров осмотрел.", "Петров"),
        ("Наслег Дзуццати осмотрел.", "Дзуццати"),
        ("Наслег Дзуццати завершил.", "Дзуццати"),
        ("Наслег Дзуццати завершил быстро.", "Дзуццати"),
        ("Наслег Дзуццати завершил за два дня.", "Дзуццати"),
        ("Аул Дзуццати посетил вечером.", "Дзуццати"),
        ("Станицу Вешенскую посетил Иванов.", "Иванов"),
        ("Наслег Хатырык. Дзуццати пришёл.", "Дзуццати"),
    ] {
        assert!(
            find_public_place_spans(trap_rural).is_empty()
                || !is_standalone_public_eponym_doc(trap_rural, &[]),
            "rural OVS/adverb trap must fail closed: {trap_rural}"
        );
        let p_hit = vec![Hit {
            substring: person_sub.to_owned(),
            kind: Kind::Person,
        }];
        assert!(!is_standalone_public_eponym_doc(trap_rural, &p_hit));
        let obs = Observation {
            ctx: priors.assess(trap_rural),
            peaks: [0.85, 0.85],
            kinds: [Some(Kind::Person), Some(Kind::Person)],
        };
        assert_ne!(
            decide_guarded_or_precision(trap_rural, obs, &p_hit, &cal),
            Decision::Safe,
            "rural trap must NEVER return Safe on Person hit: {trap_rural}"
        );
    }
    // Concrete bare & dotless/attached house numbers after rural/admin toponyms must fail closed.
    for bare_house in [
        "Станица Вешенская, 12",
        "Станица Вешенская 12",
        "Станица Вешенская, д 12",
        "Станица Вешенская, д. 12",
        "Станица Вешенская, д12",
        "Станица Вешенская, дом 12",
        "Намский улус, 12",
        "Намский улус, д 12",
        "Аул Хабез, 12",
        "Наслег Хатырык, 5",
        "Наслег Хатырык, д. 5.",
    ] {
        assert!(
            find_public_place_spans(bare_house).is_empty(),
            "house number after settlement must block place span: {bare_house}"
        );
        assert!(
            !is_standalone_public_eponym_doc(bare_house, &[]),
            "house number after settlement must NOT clear as standalone safe: {bare_house}"
        );
    }
    for house_digit_guard in [
        "Станица Вешенская, д 12",
        "Станица Вешенская, д. 12",
        "Станица Вешенская, д12",
        "Станица Вешенская, дом 12",
        "ул. Гагарина, кв 5",
    ] {
        assert!(
            has_unmasked_digit_sequence(house_digit_guard),
            "house marker must trigger unmasked digit guard: {house_digit_guard}"
        );
    }

    // 4. Minzdrav nomenclature tails (`1 460`, `730`, `C-пептида`, `25-OH`), ICD-10 trailing `:`/`;`,
    // spaced statutory clause ranges, long statutory lists, `ДатаВремя(...)`, and form footnote `*`.
    for fast_clean in [
        "A09.05.023 Исследование уровня глюкозы в крови <5> 0,11 1 460",
        "A09.05.023 Исследование уровня глюкозы в крови <4> 0,67 2 190",
        "A09.05.023 Исследование уровня глюкозы в крови <6> 0,22 730",
        "A09.05.205 Исследование уровня C-пептида в крови 0,014 1",
        "A09.05.235 Исследование уровня 25-OH витамина Д в крови 0,028 1",
        "I10 - Эссенциальная [первичная] гипертензия:",
        "I11 - Гипертензивная болезнь сердца [гипертоническая болезнь сердца];",
        "а) за представление документов, указанных в подпунктах 3.1.8 - 3.1.10 пункта 3.1 Контракта",
        "1) в соответствии с положениями частей 8 - 11, 13 - 19, 21 - 23 и 25 статьи 95 настоящего Федерального закона;",
        "10) в соответствии с пунктами 1, 3, 6, 8, 21, 22, 23, 25 статьи 93 закона",
        "select * from Документ.ПоступлениеТоваровУслуг where Дата >= ДатаВремя(2016, 10, 11, 12, 13, 14)",
        "Форма по КНД 1152017",
        "4. Упаковка и маркировка. Условия перевозки <72>",
    ] {
        let ctx = priors.assess(fast_clean);
        assert_eq!(
            evaluate_fast_exit(
                fast_clean,
                SmallSummary {
                    ctx,
                    peak_small: 0.0005,
                    small_hits_empty: true,
                    session_escalate: false,
                },
                &cfg,
            ),
            CascadeDecision::FastSafe,
            "expected FastSafe on clean public/catalog line: {fast_clean}"
        );
    }
    // ICD-10 trailing `:` clears benign non-Person hit via medical catalog rule, while interior `:` stays blocked!
    let icd_colon = "I10 - Эссенциальная [первичная] гипертензия:";
    let icd_hit = vec![Hit {
        substring: "Эссенциальная [первичная] гипертензия:".to_owned(),
        kind: Kind::Patient,
    }];
    let icd_obs = Observation {
        ctx: priors.assess(icd_colon),
        peaks: [0.85, 0.85],
        kinds: [Some(Kind::Patient), Some(Kind::Patient)],
    };
    assert_eq!(decide_guarded_or_precision(icd_colon, icd_obs, &icd_hit, &cal), Decision::Safe);
    for bad_num in [
        "A09.05.023 Исследование уровня глюкозы в крови 0,11 123 456",
        "A09.05.023 Исследование уровня 4512 890123 в крови 0,11 1",
        "A09.05.023 Исследование Иванов в крови 0,11 1",
        "I10 - пациент: Иванов И.И.",
        "подпунктах 123-456-789 пункта 1",
        "подпунктах 123-4567 пункта 1",
        "частей 10 - 20 - 30 статьи 5",
        "пункта 192.168.1.5 регламента",
        "where Дата >= ДатаВремя(9999, 99, 99, 0, 0, 0)",
    ] {
        assert_ne!(
            evaluate_fast_exit(
                bad_num,
                SmallSummary {
                    ctx: priors.assess(bad_num),
                    peak_small: 0.0005,
                    small_hits_empty: true,
                    session_escalate: false,
                },
                &cfg,
            ),
            CascadeDecision::FastSafe,
            "malformed/sensitive numeric line must NEVER FastSafe: {bad_num}"
        );
    }

    // 5. Bare empty form header with single footnote `*` vs filled/markdown traps.
    assert!(is_empty_form_or_null_header("(фамилия, имя, отчество* полностью)"));
    assert!(!is_empty_form_or_null_header("(фамилия, имя, отчество* Иванов)"));
    assert!(!is_empty_form_or_null_header("ФИО: *Иванов*"));
    assert!(!is_empty_form_or_null_header("**Фамилия**: Иванов"));

    // 6. Full P3 translit coverage (>16 pairs, zero truncation), non-colliding stopwords
    // (`Jan Kowalski` / `May Lin` preserved; pure tech log markers filtered), and windowed P3
    // preserving exact UTF-8 byte projection and intact locked ranges on >512B texts.
    let tech_log = "Windows Loader Display Info Virtual Screen Texture Maximum.";
    assert!(
        build_p3_translit_view(tech_log, Genre::Business, &[]).is_none(),
        "pure technical/OS log markers must not trigger P3 translit"
    );
    for real_name in ["Please forward contract to Jan Kowalski.", "Assign ticket to May Lin."] {
        let nv = build_p3_translit_view(real_name, Genre::Business, &[])
            .ok_or("real Latin name must not be dropped by stopwords")?;
        assert_eq!(nv.spans.len(), 1);
    }
    // 17 pairs in a short 225-byte string: ALL 17 pairs must be projected (never capped at 16)!
    let seventeen_short = format!("{}Rustem Khairullin", "Ivan Petrov, ".repeat(16));
    assert!(seventeen_short.len() < 512);
    let sv_short = build_p3_translit_view(&seventeen_short, Genre::Business, &[])
        .ok_or("expected 17-pair short p3")?;
    assert_eq!(sv_short.spans.len(), 17);
    assert_eq!(
        sv_short.spans.last().map(|s| s.orig_sub.as_str()),
        Some("Rustem Khairullin")
    );
    // Windowed >512B doc with armored lock strictly straddling raw ±80B window boundary + UTF-8 boundaries.
    let pad = "service telemetry line ok. ".repeat(80);
    let locked_tok = concat!("{{", "ref:sec_a1b2}}");
    let spacer = "a".repeat(62);
    let long_doc = format!("{pad}Note {locked_tok} {spacer} Contact Rustem Khairullin tomorrow. {pad}");
    let long_locks = broxy_proxy::domain::gate2_proto::armored_ranges(&long_doc);
    let lock = long_locks.first().ok_or("expected single lock")?;
    assert_eq!(long_locks.len(), 1);
    let view = build_p3_translit_view(&long_doc, Genre::Business, &long_locks)
        .ok_or("expected windowed p3")?;
    assert!(
        view.cyrillic_text.len() < 400,
        "windowed P3 text must stay compact on long docs, got {} bytes",
        view.cyrillic_text.len()
    );
    assert_eq!(view.spans.len(), 1);
    let sp = view.spans.first().ok_or("windowed span")?;
    assert_eq!(sp.orig_sub, "Rustem Khairullin");
    assert_eq!(long_doc.get(sp.orig_range.clone()), Some("Rustem Khairullin"));
    assert_eq!(view.cyrillic_text.get(sp.cyr_range.clone()), Some(sp.cyr_sub.as_str()));
    let raw_ws = sp.orig_range.start.saturating_sub(80);
    assert!(
        lock.start < raw_ws && raw_ws < lock.end,
        "test must prove raw ±80B window cut ({raw_ws}) strictly intersects lock {lock:?}"
    );
    assert!(
        view.cyrillic_text.starts_with(locked_tok),
        "window boundary must expand outward to keep straddling locked range intact"
    );
    let mapped = select_translit_hits(&view, &long_locks, &[(sp.cyr_range.clone(), Kind::Person)], &[])?;
    assert_eq!(mapped.first().map(|h| h.substring.as_str()), Some("Rustem Khairullin"));

    // Multibyte Cyrillic padding straddling raw ±80B window edges keeps valid UTF-8 & exact offsets.
    let cyr_pad = "тест строка кириллицы проверка текста. ".repeat(15);
    let utf8_doc = format!("{cyr_pad} Rustem Khairullin {cyr_pad}");
    let utf8_view = build_p3_translit_view(&utf8_doc, Genre::Business, &[])
        .ok_or("expected multibyte windowed p3")?;
    let usp = utf8_view.spans.first().ok_or("utf8 span")?;
    assert_eq!(usp.orig_sub, "Rustem Khairullin");
    assert_eq!(utf8_doc.get(usp.orig_range.clone()), Some("Rustem Khairullin"));
    assert_eq!(utf8_view.cyrillic_text.get(usp.cyr_range.clone()), Some(usp.cyr_sub.as_str()));
    assert!(!utf8_doc.is_char_boundary(usp.orig_range.start - 80));
    assert!(!utf8_doc.is_char_boundary(usp.orig_range.end + 80));

    // 3-word FIO stays one span without losing surname; 4+ consecutive names split 2+2 (0 lost)!
    let three_fio = "Forward Rustem Maratovich Khairullin tomorrow.";
    let tv3 = build_p3_translit_view(three_fio, Genre::Business, &[]).ok_or("3-word FIO p3")?;
    assert_eq!(tv3.spans.len(), 1);
    assert_eq!(
        tv3.spans.first().map(|s| s.orig_sub.as_str()),
        Some("Rustem Maratovich Khairullin")
    );
    let four_names = "Ivan Petrov Rustem Khairullin";
    let tv4 = build_p3_translit_view(four_names, Genre::Business, &[]).ok_or("4-word p3")?;
    assert_eq!(tv4.spans.len(), 2);
    let f0 = tv4.spans.first().ok_or("f0")?;
    let f1 = tv4.spans.get(1).ok_or("f1")?;
    assert_eq!((f0.orig_sub.as_str(), f0.orig_range.clone()), ("Ivan Petrov", 0..11));
    assert_eq!((f1.orig_sub.as_str(), f1.orig_range.clone()), ("Rustem Khairullin", 12..29));
    assert_eq!(four_names.get(f0.orig_range.clone()), Some("Ivan Petrov"));
    assert_eq!(four_names.get(f1.orig_range.clone()), Some("Rustem Khairullin"));
    assert_eq!(tv4.cyrillic_text.get(f0.cyr_range.clone()), Some(f0.cyr_sub.as_str()));
    assert_eq!(tv4.cyrillic_text.get(f1.cyr_range.clone()), Some(f1.cyr_sub.as_str()));
    let f_both = select_translit_hits(
        &tv4,
        &[],
        &[(f0.cyr_range.clone(), Kind::Person)],
        &[(f1.cyr_range.clone(), Kind::Person)],
    )?;
    let f_both_subs: Vec<&str> = f_both.iter().map(|h| h.substring.as_str()).collect();
    assert_eq!(f_both_subs, vec!["Ivan Petrov", "Rustem Khairullin"]);
    let f_second = select_translit_hits(&tv4, &[], &[], &[(f1.cyr_range.clone(), Kind::Person)])?;
    assert_eq!(f_second.len(), 1);
    assert_eq!(f_second.first().map(|h| h.substring.as_str()), Some("Rustem Khairullin"));

    let seventeen_long = format!("{pad}{seventeen_short} {pad}");
    let sv_long = build_p3_translit_view(&seventeen_long, Genre::Business, &[])
        .ok_or("expected 17-pair windowed p3")?;
    assert_eq!(sv_long.spans.len(), 17);
    assert_eq!(
        sv_long.spans.last().map(|s| s.orig_sub.as_str()),
        Some("Rustem Khairullin")
    );
    Ok(())
}

#[test]
#[ignore = "requires frozen R4 tokenizer.json and probes_multiethnic_1300.jsonl"]
fn measure_rust_canonview_bpe_fertility_on_240_republic_probes()
-> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let tok_path = std::env::var("BROXY_R4_TOKENIZER").unwrap_or_else(|_| {
        "/srv/agents/agent-home/.local/share/broxy/current/models/student/tokenizer.json".to_owned()
    });
    let probes_path = std::env::var("BROXY_PROBES_JSONL").unwrap_or_else(|_| {
        "/srv/agents/agent-home/.t3-vint/projects/broxy/.broxy/ambitious-tests-20261225/test2_canonview_guards/probes_multiethnic_1300.jsonl".to_owned()
    });
    let mut tok = tokenizers::Tokenizer::from_file(&tok_path)?;
    tok.with_truncation(None)?.with_padding(None);
    let count_toks_and_splits =
        |s: &str| -> Result<(usize, usize), Box<dyn std::error::Error + Send + Sync>> {
        let enc = tok.encode(s, false)?;
        let offs = enc.get_offsets();
        let mut splits = 0usize;
        for w in offs.windows(2) {
            if let [a, b] = w
                && b.0 < a.1
            {
                splits += 1;
            }
        }
        Ok((enc.len(), splits))
    };
    let mut docs = 0usize;
    let mut words = 0usize;
    let mut tok_raw = 0usize;
    let mut tok_p1 = 0usize;
    let mut split_raw = 0usize;
    let mut split_p1 = 0usize;
    let mut doc_raw = 0usize;
    let mut doc_p1 = 0usize;
    for line in std::fs::read_to_string(&probes_path)?.lines() {
        if line.trim().is_empty() {
            continue;
        }
        let val: serde_json::Value = serde_json::from_str(line)?;
        if val.get("is_republic_script").and_then(serde_json::Value::as_bool) != Some(true) {
            continue;
        }
        docs += 1;
        let text = val
            .get("text")
            .and_then(serde_json::Value::as_str)
            .ok_or("missing text")?;
        let view = normalize_p0_p1(text, &[])?;
        doc_raw += count_toks_and_splits(text)?.0;
        doc_p1 += count_toks_and_splits(view.text())?.0;
        let target_raw = if let Some(arr) = val.get("gold_spans").and_then(serde_json::Value::as_array)
            && !arr.is_empty()
        {
            arr.iter()
                .filter_map(|g| g.get("substring").and_then(serde_json::Value::as_str))
                .collect::<Vec<_>>()
                .join(" ")
        } else {
            text.to_owned()
        };
        for w in target_raw.split(|c: char| !c.is_alphabetic() && !matches!(c, '-' | '‑' | '–')) {
            if w.chars().count() < 2 {
                continue;
            }
            let w_p1 = normalize_p0_p1(w, &[])?;
            let (tr, sr) = count_toks_and_splits(w)?;
            let (tp, sp) = count_toks_and_splits(w_p1.text())?;
            words += 1;
            tok_raw += tr;
            tok_p1 += tp;
            split_raw += sr;
            split_p1 += sp;
        }
    }
    let fert_raw = f64::from(u32::try_from(tok_raw)?) / f64::from(u32::try_from(words.max(1))?);
    let fert_p1 = f64::from(u32::try_from(tok_p1)?) / f64::from(u32::try_from(words.max(1))?);
    let fert_red = 100.0 * (1.0 - fert_p1 / fert_raw);
    let split_red = 100.0
        * (1.0 - f64::from(u32::try_from(split_p1)?) / f64::from(u32::try_from(split_raw.max(1))?));
    println!(
        "rust_canonview_bpe: docs={docs} words={words} tok={tok_raw}->{tok_p1} fert={fert_raw:.3}->{fert_p1:.3} ({fert_red:.2}%) splits={split_raw}->{split_p1} ({split_red:.2}%) doc_tok={doc_raw}->{doc_p1}"
    );
    assert_eq!(docs, 240);
    assert!(fert_red >= 30.0, "fertility reduction too low: {fert_red:.2}%");
    assert!(split_red >= 70.0, "mid-UTF8 split reduction too low: {split_red:.2}%");
    Ok(())
}
