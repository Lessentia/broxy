use super::*;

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
            for pat_sub in ["Фибрилляция предсердий", "предсердий", "Пациент"]
            {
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
        assert!(
            ctx.has_person_name,
            "missed short Asian surname in: {asian}"
        );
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
    assert!(
        !priors
            .assess("Мессенджер обновил протокол.")
            .has_person_name
    );
    assert!(
        !priors
            .assess("Таймауты увеличены до 30 секунд.")
            .has_person_name
    );
    assert!(priors.assess("Ходжер подписал акт.").has_person_name);
    Ok(())
}
