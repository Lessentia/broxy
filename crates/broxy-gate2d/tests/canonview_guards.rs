//! Track 6B tests: CanonView P0+P1+P3 exact inverse projection, B_surgical non-name suffixes,
//! standalone public hodonym/eponym/toponym safety vs concrete addresses & natural persons,
//! and typed safe public numbers in `cascade::guards` with `refs > 0 => explicit_anchor`.

#[path = "canonview_guards/boundaries.rs"]
mod boundaries;
#[path = "canonview_guards/context.rs"]
mod context;
#[path = "canonview_guards/drug_tables.rs"]
mod drug_tables;
#[path = "canonview_guards/forms.rs"]
mod forms;
#[path = "canonview_guards/numbers.rs"]
mod numbers;
#[path = "canonview_guards/projection.rs"]
mod projection;
#[path = "canonview_guards/public_places.rs"]
mod public_places;
#[path = "canonview_guards/transliteration.rs"]
mod transliteration;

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
    assert!(
        view.text().contains("Алфия Жалилова"),
        "view={}",
        view.text()
    );
    assert!(
        view.text().contains("Иванов-Хайруллин"),
        "view={}",
        view.text()
    );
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
    assert!(
        view.original(lock_pos.saturating_sub(2)..lock_pos + 2)
            .is_err()
    );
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
fn canonview_p0_p1_local_republic_roundtrip_preserves_utf8_byte_boundaries()
-> Result<(), &'static str> {
    let cases: [(&str, &[(&str, &str)]); 3] = [
        (
            "Запись: Әлфия Җәлилова и Ғәлиәхмәт Ҡаҙыров.",
            &[
                ("Алфия Жалилова", "Әлфия Җәлилова"),
                ("Галиахмат Казыров", "Ғәлиәхмәт Ҡаҙыров"),
            ],
        ),
        (
            "Справка: Ӑнӑҫлӑ Ӗҫленӗ, Өксөкүлээх Үрүҥ, Өңгүр Үгер.",
            &[
                ("Анасла Еслене", "Ӑнӑҫлӑ Ӗҫленӗ"),
                ("Оксокулээх Урун", "Өксөкүлээх Үрүҥ"),
                ("Онгур Угер", "Өңгүр Үгер"),
            ],
        ),
        (
            "Контакт: Цæллагты Æхсар, ХӀажи ПӀатимат, И\u{00ad}вaн0в—Хайрулл1н.",
            &[
                ("Цаллагты Ахсар", "Цæллагты Æхсар"),
                ("Хъажи Пъатимат", "ХӀажи ПӀатимат"),
                ("Иванов-Хайруллин", "И\u{00ad}вaн0в—Хайрулл1н"),
            ],
        ),
    ];
    let lock_tok = concat!("{{", "ref:sec_a1b2}}");
    for (raw_plain, pairs) in cases {
        for (raw, expect_locks) in [
            (raw_plain.to_owned(), false),
            (format!("{raw_plain} @P1 {lock_tok}"), true),
        ] {
            let locks = broxy_proxy::domain::gate2_proto::armored_ranges(&raw);
            assert_eq!(!locks.is_empty(), expect_locks);
            let view = normalize_p0_p1(&raw, &locks)?;
            for &(projected, expected_orig) in pairs {
                let start = view
                    .text()
                    .find(projected)
                    .ok_or("missing projected republic span")?;
                let end = start + projected.len();
                assert!(view.text().is_char_boundary(start) && view.text().is_char_boundary(end));
                let orig = view.original(start..end)?;
                assert!(raw.is_char_boundary(orig.start) && raw.is_char_boundary(orig.end));
                assert_eq!(raw.get(orig), Some(expected_orig));
            }
            for lock in &locks {
                let slice = raw.get(lock.clone()).ok_or("lock slice")?;
                let lpos = view.text().find(slice).ok_or("missing verbatim lock")?;
                assert!(view.original(lpos..lpos + slice.len()).is_err());
            }
        }
    }
    Ok(())
}
