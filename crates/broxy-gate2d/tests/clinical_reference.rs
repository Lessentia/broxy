//! Synthetic provisions and their nearest private counterparts. Keep the model votes
//! fixed so a passing example requires evidence from the text.
use broxy_gate2d::domain::{
    adjudicate::{Anchor, Genre, Priors},
    calibration::{Calibration, Decision, Observation, decide_guarded_or_precision},
    wire::{Hit, Kind},
};

type Test = Result<(), Box<dyn std::error::Error>>;

fn hit(kind: Kind, span: &str) -> Hit {
    Hit {
        kind,
        substring: span.into(),
    }
}

struct Fixture {
    priors: Priors,
    policy: Calibration,
}

impl Fixture {
    fn new() -> Result<Self, Box<dyn std::error::Error>> {
        // Zero cuts prevent the risk model from independently voting Safe.
        let policy = serde_json::from_value(serde_json::json!({
            "temperature": [1., 1.], "weights": ([0.; 18]), "cuts": ([[0.; 6]; 4])
        }))?;
        Ok(Self {
            priors: Priors::new()?,
            policy,
        })
    }

    fn verdict(&self, text: &str, spans: &[&str]) -> Decision {
        let obs = Observation {
            ctx: self.priors.assess(text),
            peaks: [0.001, 0.9],
            kinds: [None, Some(Kind::Patient)],
        };
        let hits: Vec<_> = spans.iter().map(|s| hit(Kind::Patient, s)).collect();
        decide_guarded_or_precision(text, obs, &hits, &self.policy)
    }
}

#[test]
fn clinical_and_statutory_evidence_is_independent_of_the_item_number() -> Test {
    let f = Fixture::new()?;
    for fixture in [
        "медицинское обследование проводится при медицинских показаниях.|обследование",
        "перелом лучевой кости со смещением отломков.|смещением",
        "моментом смерти человека является момент его биологической смерти.|момент его",
        "открытый или закрытый перелом бедренной кости.|бедренной кости",
        "вывих шейного позвонка со сдавлением спинного мозга;|вывих шейного",
        "закрытое повреждение внутреннего органа с разрывом ткани.|повреждение",
        "потеря речи - необратимая утрата способности выражать мысли.|необрати",
        "основное заболевание - заболевание, которое приводит к инвалидности.|заболевание",
        "нежелательная реакция - реакция организма, требующая госпитализации.|реакция",
        "нежелательная реакция - реакция организма, требующая госпитализации.|, требующая госпитализации",
        "страховым случаем является смерть пациента вследствие участия в исследованиях.|смерть пациента",
        "трансплантация органов может быть проведена только в случае угрозы жизни пациента.|трансплантация",
        "не ранее трех дней с момента обращения в медицинскую организацию для прерывания беременности.|прерывания беременности",
        "противоэпидемические мероприятия проводятся в отношении лиц, контактировавших с больным корью.|больным корью",
        "при выявлении очага инфекции в коллектив не принимаются лица, не привитые против кори.|очага инфекции",
    ] {
        let (body, hit) = fixture.split_once('|').ok_or("fixture")?;
        for prefix in ["1.", "23)", "2.1.", "13.7.4.", "7.2.5.3."] {
            let text = format!("{prefix} {body}");
            assert_eq!(f.verdict(&text, &[hit]), Decision::Safe, "{text}");
        }
    }
    Ok(())
}

#[test]
fn only_bounded_sanitary_durations_can_contain_numbers() -> Test {
    let f = Fixture::new()?;
    let label =
        "2. трансплантация органов может быть проведена только в случае угрозы жизни пациента:";
    assert_ne!(f.verdict(label, &["жизни пациента"]), Decision::Safe);
    for duration in [
        "7", "14", "30", "365", "0", "366", "001", "12-34", "1.2", "№2",
    ] {
        let text = format!(
            "5. при выявлении очага инфекции до {duration} дней в коллектив не принимаются лица, не привитые против кори."
        );
        assert_eq!(
            f.verdict(&text, &["очага инфекции"]) == Decision::Safe,
            matches!(duration, "7" | "14" | "30" | "365"),
            "{text}"
        );
    }
    Ok(())
}

#[test]
fn clean_list_accepts_both_directions_and_multiple_partial_model_spans() -> Test {
    let f = Fixture::new()?;
    let text =
        "3.7. вывих грудного позвонка; перелом шейного позвонка со сдавлением спинного мозга.";
    let ctx = f.priors.assess(text);
    assert_eq!(ctx.anchor, Anchor::Individual);
    assert!(!ctx.explicit_anchor);
    let hits = ["вывих грудного позвонка;", "перелом шейн", "позвонка"].map(|s| Hit {
        substring: s.to_owned(),
        kind: Kind::Patient,
    });
    for kinds in [[None, Some(Kind::Patient)], [Some(Kind::Patient), None]] {
        let row = Observation {
            ctx,
            peaks: [0.85, 0.75],
            kinds,
        };
        assert_eq!(
            decide_guarded_or_precision(text, row, &hits, &f.policy),
            Decision::Safe
        );
    }
    Ok(())
}

#[test]
fn item_number_is_bounded_and_never_sufficient() -> Test {
    let f = Fixture::new()?;
    for bad in "|0.|01.|1|1..|1..3.|1.2.3.4.5.|１２.|10000)|+2.|№ 5.|2.)|1.2)".split('|') {
        let text = format!("{bad} открытый или закрытый перелом бедренной кости.");
        assert_ne!(f.verdict(&text, &["перелом"]), Decision::Safe, "{text}");
    }
    let ambiguous = concat!(
        "перелом|перелом у пациента|перелом руки|закрытые условия лечения|",
        "пациента доставили в медицинскую организацию|пациент нуждается в госпитализации|",
        "смерть пациента|внутреннего органа|госпитализация|индивидуальная травма|",
        "позвони в отделение|перелом шеи у больного",
    );
    for body in ambiguous.split('|') {
        let text = format!("3.1. {body}.");
        assert_ne!(f.verdict(&text, &[body]), Decision::Safe, "{text}");
    }
    Ok(())
}

#[test]
fn unverified_neighbors_in_any_position_block_the_whole_item() -> Test {
    let f = Fixture::new()?;
    let head = "открытый или закрытый перелом";
    let tail = "плечевой кости";
    let extras = concat!(
        "у пациента|пациента госпитализировали|у него|сегодня|Иванов|",
        "иванова|М. И. Смирнов|ул. Мира|дом 7|телефон|",
        "позвони|позвоните|внутренний прайс|закрытые условия|секрет|",
        "наш пациент|табельный номер|карта № 12|договор 123|СНИЛС|",
        "адрес|город|диагноз|случай 42|операция назначена|",
        "сотрудник|ключ|@H99|a@b.test|89101234567|",
        "24.06.2025|пациента|чужой текст|осмотрен|перелом у иванова|",
        "перелом\u{200b}кости|",
        "{{",
        "ref:sec_abcd1234}}",
    );
    for extra in extras.split('|') {
        for text in [
            format!("2. {extra}, {head} {tail}."),
            format!("2. {head} {extra} {tail}."),
            format!("2. {head} {tail}, {extra}."),
            format!("2. {head} {tail}; {extra}."),
            format!("2. {head} {tail}. {extra}"),
            format!("2. {head} {tail}\n{extra}"),
        ] {
            assert_ne!(f.verdict(&text, &["перелом"]), Decision::Safe, "{text}");
        }
    }
    Ok(())
}

#[test]
fn every_model_span_and_every_occurrence_must_be_covered() -> Test {
    let f = Fixture::new()?;
    let text = "8.4. открытый или закрытый перелом плечевой кости.";
    assert_eq!(f.verdict(text, &["перелом"]), Decision::Safe);
    // Both clauses are valid. A second match starts inside the adjective.
    let repeated = "4.1. вывих шейного позвонка; травматический разрыв межпозвоночного диска со сдавлением спинного мозга.";
    assert_eq!(f.verdict(repeated, &["позвонка"]), Decision::Safe);
    assert_ne!(f.verdict(repeated, &["позвон"]), Decision::Safe);
    for bad in "| |.|8.4.|или|8.4. открытый|перел|елом|перелом руки".split('|')
    {
        assert_ne!(f.verdict(text, &["перелом", bad]), Decision::Safe, "{bad}");
    }
    for bad in [
        "8.4. открытый или закрытый перелом плечевой кости; перелом у смирнова.",
        "8.4. у смирнова перелом; открытый или закрытый перелом плечевой кости.",
        "8.4. открытый или закрытый перелом плечевой кости и закрытые условия.",
        "8.4. открытый или закрытый перелом плечевой кости и закрытый орган.",
        "8.4. открытый или закрытый перелом плечевой кости и внутреннего пациента.",
        "8.4. открытый или закрытый перелом плечевой кости и перелом 21.",
        "8.4. открытый или закрытый перелом его руки.",
    ] {
        assert_ne!(f.verdict(bad, &["перелом"]), Decision::Safe, "{bad}");
    }
    Ok(())
}

#[test]
fn requires_patient_disagreement_and_rejects_unverified_cohits() -> Test {
    let f = Fixture::new()?;
    let text = "4.3. открытый или закрытый перелом плечевой кости.";
    let ctx = f.priors.assess(text);
    let patient = hit(Kind::Patient, "перелом");
    let spans = std::slice::from_ref(&patient);
    let check = |row, hits: &[Hit]| {
        assert_ne!(
            decide_guarded_or_precision(text, row, hits, &f.policy),
            Decision::Safe
        );
    };
    let mut obs = Observation {
        ctx,
        peaks: [0.9, 0.95],
        kinds: [None, Some(Kind::Patient)],
    };
    for kinds in [
        [Some(Kind::Patient); 2],
        [None, None],
        [None, Some(Kind::Person)],
        [Some(Kind::Address), Some(Kind::Patient)],
    ] {
        obs.kinds = kinds;
        check(obs, spans);
    }
    obs.kinds = [None, Some(Kind::Patient)];
    check(obs, &[]);
    for field in 0..6 {
        obs.ctx = ctx;
        match field {
            0 => obs.ctx.refs = 1,
            1 => obs.ctx.explicit_anchor = true,
            2 => obs.ctx.has_person_name = true,
            3 => obs.ctx.has_multi_word_name = true,
            4 => obs.ctx.anchor = Anchor::Individual,
            _ => obs.ctx.anchor = Anchor::Quasi,
        }
        check(obs, spans);
    }
    obs.ctx = ctx;
    for kind in [
        Kind::Person,
        Kind::Employee,
        Kind::Address,
        Kind::CommercialSecret,
    ] {
        let hits = [hit(Kind::Patient, "перелом"), hit(kind, "кости")];
        check(obs, &hits);
    }
    for genre in [Genre::Business, Genre::Code] {
        obs.ctx.genre = genre;
        check(obs, spans);
    }
    Ok(())
}

#[test]
fn quantified_statutory_roles_do_not_authorize_unrelated_person_spans() -> Test {
    let f = Fixture::new()?;
    let text = "2) медицинская стерилизация может быть проведена только по заявлению гражданина, имеющего не менее трех детей.";
    let obs = Observation {
        ctx: f.priors.assess(text),
        peaks: [0.85, 0.95],
        kinds: [Some(Kind::Employee), Some(Kind::Patient)],
    };
    let mut hits = [
        hit(Kind::Patient, "стерилизация"),
        hit(Kind::Employee, "имеющего не менее трех детей"),
        hit(Kind::Person, "гражданина, имеющего не менее трех детей"),
    ];
    assert_eq!(
        decide_guarded_or_precision(text, obs, &hits, &f.policy),
        Decision::Safe
    );
    hits[1].substring = "гражданина".into();
    assert_ne!(
        decide_guarded_or_precision(text, obs, &hits, &f.policy),
        Decision::Safe
    );
    Ok(())
}

#[test]
fn new_provisions_work_across_subjects_cases_and_parentheses() -> Test {
    let f = Fixture::new()?;
    for fixture in [
        "6.1.3. перелом свода и основания черепа.|перелом свода",
        "6.1.10. ранение сердца или перикарда.|ранение сердца",
        "1. суррогатное материнство - вынашивание и рождение ребенка по договору.|рождение ребенка",
        "1. при выявлении очага инфекции в коллектив не принимаются лица, не привитые против гриппа.|гриппа",
        "6.1.14. повреждение (открытое или закрытое) внутреннего органа с разрывом ткани.|внутреннего органа",
        "2. Под заболеванием понимается нарушение здоровья человека.|заболеванием",
        "5. Медицинская помощь оказывается при наличии показаний.|помощь",
        "3. Фибрилляция предсердий.|Фибрилляция",
        "6. потеря руки, т. е. отделение руки от туловища.|потеря руки",
        "6.1.12. проникающее ранение легкого и перикарда.|ранение легкого",
    ] {
        let (text, hit) = fixture.split_once('|').ok_or("fixture")?;
        assert_eq!(f.verdict(text, &[hit]), Decision::Safe, "{text}");
    }
    let diseases = "гриппа|кори|краснухи|скарлатины|паротита|ангины|ветряной оспы|гепатита|менингита|туберкулёза|дифтерии|коклюша";
    for infection in diseases.split('|') {
        let text = format!("4. при выявлении очага {infection} контактировавшие лица изолируются.");
        assert_eq!(f.verdict(&text, &[infection]), Decision::Safe, "{text}");
    }
    Ok(())
}

#[test]
fn clinical_stems_cannot_authorize_personal_or_confidential_records() -> Test {
    let f = Fixture::new()?;
    for text in [
        "4.2. У пациента Иванова перелом свода и основания черепа.",
        "3) больной поступил 12.05.2025 с переломом свода и основания черепа.",
        "7. перелом свода и основания черепа, позвони пациенту +7 900 123 45 67.",
        "2.1. Внутренние условия договора о лечении пациента.",
        "1.2. пациентка Петрова А.В. направлена на обследование.",
        "6. перелом свода и основания черепа. Иванов госпитализирован.",
        "6. перелом свода и основания черепа, позвонил.",
        "6. перелом свода и основания черепа, переломович.",
        "2. при выявлении очага королева контактировавшие лица изолируются.",
        "6. перелом свода и основания черепа, внутренние документы.",
        "1. обследование проводится при наличии показаний только для медицинской организации.",
        "1. медицинская помощь оказывается при госпитализации.",
        "1. при выявлении очага гриппа больной и контактировавшие лица изолируются.",
        "1. медицинская помощь оказывается при наличии показаний, госпитализация.",
        "4. перелом свода и основания черепа, не для человека.",
        "3. Фибрилляция предсердий. У пациента приступ.",
        "1. Костя, перелом свода и основания черепа.",
        "1. перелом свода и основания черепа, костя.",
        "1. перелом бедренной кости со смещением отломков, косте.",
        "1. перелом ноги и костя.",
        "1. перелом ноги и легко.",
    ] {
        let hit = text
            .split_whitespace()
            .skip(1)
            .find(|w| w.chars().count() > 4)
            .ok_or("hit")?;
        assert_ne!(f.verdict(text, &[hit]), Decision::Safe, "{text}");
    }
    Ok(())
}
