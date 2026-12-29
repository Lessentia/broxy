use super::*;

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
    assert!(!is_standalone_public_eponym_doc(
        street_then_person,
        &ivanov_hit
    ));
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
    let pd_first = pd_spans
        .first()
        .ok_or("expected hodonym span before period")?;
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
        assert!(
            uctx.has_person_name,
            "missed unknown surname after place: {trailing_unknown}"
        );
        assert_ne!(
            uctx.anchor,
            Anchor::Absent,
            "must stay anchored: {trailing_unknown}"
        );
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
        assert_eq!(
            mctx.anchor,
            Anchor::Absent,
            "clean multi-place/vetted starter anchored: {clean_multi}"
        );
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
        (
            "у иванова синдром Марфана, требуется диагностика.",
            "иванова",
        ),
        (
            "у дзуццати синдром Марфана, требуется диагностика.",
            "дзуццати",
        ),
        (
            "синдром и синдром Марфана, требуется диагностика.",
            "синдром",
        ),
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
