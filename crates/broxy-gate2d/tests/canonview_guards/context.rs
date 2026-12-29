use super::*;

#[test]
fn word_boundaries_eponyms_settlements_catalogs_and_clauses() -> Result<(), &'static str> {
    let priors = Priors::new()?;
    let cfg = strict_cascade_cfg();
    let cal = fit_dummy_calibration(&priors)?;

    // 1. Word-boundary direct-anchor tokens: `каникул.` / `букв.` must NOT trigger `ул.`/`кв.`,
    // while real `ул. Ленина` and `кв. 5` keep their exact anchors.
    let macro_geo = "В РС(Я) и РСО утвердили графики школьных каникул.";
    assert_eq!(priors.assess(macro_geo).anchor, Anchor::Absent);
    assert!(is_standalone_public_eponym_doc(macro_geo, &[]));
    assert_eq!(priors.assess("Список русских букв.").anchor, Anchor::Absent);
    assert_eq!(
        priors.assess("Доставка на ул. Ленина, д. 5.").anchor,
        Anchor::Individual
    );
    assert_eq!(
        priors.assess("Адрес регистрации кв. 5.").anchor,
        Anchor::Individual
    );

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
        assert!(
            !find_public_place_spans(clean_epo).is_empty(),
            "missed eponym: {clean_epo}"
        );
        assert_eq!(
            priors.assess(clean_epo).anchor,
            Anchor::Absent,
            "anchored eponym: {clean_epo}"
        );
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
        (
            "Памятник Ивану Петрову стоит отмыть самому.",
            "Ивану Петрову",
        ),
        (
            "Памятник Ивану Петрову стоит в сквере отмыть самому.",
            "Ивану Петрову",
        ),
        (
            "Памятник Ивану Петрову стоит на площади осмотреть лично.",
            "Ивану Петрову",
        ),
        (
            "Памятник Ивану Петрову стоит в сквере, отмыть самому.",
            "Ивану Петрову",
        ),
        (
            "Памятник Ивану Петрову стоит. В сквере красиво.",
            "Ивану Петрову",
        ),
        (
            "Памятник Ивану Петрову стоит осмотреть в сквере.",
            "Ивану Петрову",
        ),
        (
            "Памятник Ивану Петрову передали на реставрацию.",
            "Ивану Петрову",
        ),
        (
            "У памятника Ивану Петрову передали документы.",
            "Ивану Петрову",
        ),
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
        assert!(
            !find_public_place_spans(clean_rural).is_empty(),
            "missed rural: {clean_rural}"
        );
        assert_eq!(priors.assess(clean_rural).anchor, Anchor::Absent);
        assert!(is_standalone_public_eponym_doc(clean_rural, &[]));
    }
    for (trap_rural, person_sub) in [
        (
            "Аул Дзуццати открыл случайно во время экспедиции.",
            "Дзуццати",
        ),
        (
            "Аул Дзуццати получил случайно во время экспедиции.",
            "Дзуццати",
        ),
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
    assert_eq!(
        decide_guarded_or_precision(icd_colon, icd_obs, &icd_hit, &cal),
        Decision::Safe
    );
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
    assert!(is_empty_form_or_null_header(
        "(фамилия, имя, отчество* полностью)"
    ));
    assert!(!is_empty_form_or_null_header(
        "(фамилия, имя, отчество* Иванов)"
    ));
    assert!(!is_empty_form_or_null_header("ФИО: *Иванов*"));
    assert!(!is_empty_form_or_null_header("**Фамилия**: Иванов"));
    Ok(())
}
