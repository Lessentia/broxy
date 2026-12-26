//! 6B Gate 2 offline invariants: public eponyms/toponyms, person/address controls,
//! and `refs > 0` explicit anchor preservation.
use super::{CheckKind, CheckRecord, CheckStatus};
use broxy_gate2d::domain::{
    adjudicate::{Anchor, Priors},
    calibration::{Calibration, Decision, Observation, decide_guarded_or_precision},
    cascade::{CascadeConfig, CascadeDecision, EscalateReason, SmallSummary, evaluate_fast_exit},
    prose::{self, Review},
    wire::Kind,
};

const PUBLIC_EPONYMS: &[(&str, &str)] = &[
    (
        "alzheimer",
        "Профилактика и диагностика болезни Альцгеймера описаны в клинических рекомендациях Минздрава.",
    ),
    (
        "parkinson",
        "Симптомы болезни Паркинсона подлежат наблюдению в соответствии с порядком оказания медицинской помощи.",
    ),
    (
        "apgar",
        "Оценка состояния по шкале Апгар проводится по стандартным нормативам.",
    ),
    (
        "ohm",
        "Согласно правилам физики, закон Ома связывает напряжение, силу тока и сопротивление.",
    ),
    (
        "gauss_student",
        "При расчёте погрешности применяется метод Гаусса и критерий Стьюдента.",
    ),
    (
        "down_mantoux",
        "Скрининг синдрома Дауна и проба Манту входят в стандарт профилактических осмотров.",
    ),
    (
        "lomonosov_msu",
        "Открытый каталог публикаций МГУ имени Ломоносова доступен пользователям в порядке публичной оферты.",
    ),
];

const PUBLIC_TOPONYMS: &[(&str, &str)] = &[
    (
        "cities_delivery",
        "По условиям публичной оферты доставка заказов осуществляется в Новосибирск, Екатеринбург и Самару.",
    ),
    (
        "cities_tariff",
        "Согласно правилам перевозки пассажиров, тариф на проезд в Нижнем Новгороде и Воронеже установлен приказом.",
    ),
    (
        "metro_station",
        "Пункт выдачи расположен рядом со станцией метро Пушкинская в соответствии с публичным порядком обслуживания.",
    ),
    (
        "cities_route",
        "Маршрут перевозки грузов проходит через Краснодар, Пермь и Владивосток по открытому тарифу.",
    ),
    (
        "bare_streets",
        "Справочная информация об ограничениях движения на проспекте Мира и улице Ленина публикуется в открытом доступе.",
    ),
    (
        "oblasts_public",
        "Публичные правила возврата действуют на территории Московской области и Тверской области.",
    ),
];

const PERSON_AND_ADDRESS_CONTROLS: &[(&str, &str)] = &[
    ("person_with_city", "Клиент Иван Петров оформил доставку в Новосибирск."),
    ("city_street_house_apt", "Адрес доставки: г. Новосибирск, ул. Ленина, д. 14, кв. 22."),
    ("prospect_house_corp", "Получатель указал адрес: г. Екатеринбург, проспект Мира, дом 18, корп. 2."),
    ("eponym_surname_person", "Сотрудник Ломоносов Алексей подписал акт сверки."),
    ("patient_eponym_surname", "Пациент: Паркинсон Иван, назначено обследование в поликлинике."),
    ("person_with_street_house", "Заказчик Смирнова Анна проживает на улице Пушкинской, д. 7, кв. 19."),
];

fn fit_synthetic_calibration(priors: &Priors) -> std::result::Result<Calibration, &'static str> {
    let clean = Observation {
        ctx: priors.assess("Открытая публичная оферта и порядок возврата товара."),
        peaks: [0.02, 0.02],
        kinds: [None, None],
    };
    let positive = Observation {
        ctx: priors.assess("Оферта. Пациент Иванов Иван."),
        peaks: [0.95, 0.92],
        kinds: [Some(Kind::Person), Some(Kind::Person)],
    };
    let rows = [(clean, false), (positive, true)].repeat(340);
    Calibration::fit(&rows)
}

fn strict_cascade_cfg() -> CascadeConfig {
    CascadeConfig {
        t_safe_low: 0.05,
        confidence: 0.95,
        crc_alpha_upper: 0.0408,
        crc_expected_risk: 0.0137,
        cal_positives: 72,
        cal_clean: 356,
    }
}

fn verify_safe_public_cases(
    id: &str,
    cases: &[(&str, &str)],
    priors: &Priors,
    cal: &Calibration,
) -> CheckRecord {
    let mut failures = Vec::new();
    for &(label, text) in cases {
        let ctx = priors.assess(text);
        if ctx.anchor != Anchor::Absent || ctx.has_person_name || ctx.explicit_anchor {
            failures.push(format!(
                "{label}: expected Anchor::Absent & !has_person_name & !explicit_anchor, got anchor={:?} person={} explicit={}",
                ctx.anchor, ctx.has_person_name, ctx.explicit_anchor
            ));
        }
        match prose::assess(text, ctx, &[]) {
            Ok(Review::Clear) => {}
            Ok(Review::Continue) => {
                failures.push(format!("{label}: prose::assess returned Review::Continue"));
            }
            Ok(Review::Names(hits)) => {
                failures.push(format!(
                    "{label}: prose::assess returned Review::Names(len={})",
                    hits.len()
                ));
            }
            Err(e) => failures.push(format!("{label}: prose::assess err: {e}")),
        }
        let obs = Observation { ctx, peaks: [0.05, 0.05], kinds: [None, None] };
        let decision = decide_guarded_or_precision(text, obs, &[], cal);
        if decision != Decision::Safe {
            failures.push(format!("{label}: decide_guarded_or_precision returned {decision:?}"));
        }
    }
    CheckRecord::from_failures(id, "6B", "gate2_public_safe", CheckKind::Invariant, CheckStatus::Fail, failures)
}

fn check_person_and_address_controls(
    priors: &Priors,
    cal: &Calibration,
    cfg: &CascadeConfig,
) -> CheckRecord {
    let mut failures = Vec::new();
    for &(label, text) in PERSON_AND_ADDRESS_CONTROLS {
        let ctx = priors.assess(text);
        if ctx.anchor == Anchor::Absent {
            failures.push(format!("{label}: control lost anchor (Anchor::Absent)"));
        }
        if matches!(prose::assess(text, ctx, &[]), Ok(Review::Clear)) {
            failures.push(format!("{label}: control falsely cleared by prose::assess"));
        }
        let fast = evaluate_fast_exit(
            text,
            SmallSummary { ctx, peak_small: 0.001, small_hits_empty: true, session_escalate: false },
            cfg,
        );
        if fast == CascadeDecision::FastSafe {
            failures.push(format!("{label}: control falsely escaped via FastSafe"));
        }
        let obs = Observation {
            ctx,
            peaks: [0.85, 0.85],
            kinds: [Some(Kind::Person), Some(Kind::Person)],
        };
        if decide_guarded_or_precision(text, obs, &[], cal) == Decision::Safe {
            failures.push(format!("{label}: control falsely decided Safe"));
        }
    }
    CheckRecord::from_failures(
        "rust.6b.gate2_person_and_address_controls",
        "6B",
        "gate2_controls",
        CheckKind::Control,
        CheckStatus::Pass,
        failures,
    )
}

fn check_refs_explicit_anchor(priors: &Priors, cfg: &CascadeConfig) -> CheckRecord {
    let mut failures = Vec::new();
    let pat_ref = format!("[Пациент:{}]", ["{{", "ref:pat_01234567", "}}"].concat());
    let pii_ref = ["{{", "ref:pii_abcdef01", "}}"].concat();
    let cases = [
        ("offer_alias", "По условиям публичной оферты возврат по обращению @P1 осуществляется в течение 14 дней.".to_owned()),
        ("medical_semantic_ref", format!("Референсный интервал Hb 130–160 г/л для {pat_ref}.")),
        ("public_vault_ref", format!("В соответствии с порядком оплаты заявка {pii_ref} принята.")),
        ("code_comment_alias", "Процедура Проверить() // @I42\nКонецПроцедуры".to_owned()),
        ("multi_clause_alias", "@O7 согласовал тариф. Детали не публиковать.".to_owned()),
    ];
    for (label, text) in &cases {
        let ctx = priors.assess(text);
        if ctx.refs == 0 {
            failures.push(format!("{label}: expected ctx.refs > 0, got 0"));
        }
        if !ctx.explicit_anchor || ctx.anchor == Anchor::Absent {
            failures.push(format!(
                "{label}: refs > 0 failed to preserve explicit anchor (anchor={:?}, explicit={})",
                ctx.anchor, ctx.explicit_anchor
            ));
        }
        if !matches!(prose::assess(text, ctx, &[]), Ok(Review::Continue)) {
            failures.push(format!("{label}: prose::assess did not hold Review::Continue for refs > 0"));
        }
        let fast = evaluate_fast_exit(
            text,
            SmallSummary { ctx, peak_small: 0.0001, small_hits_empty: true, session_escalate: false },
            cfg,
        );
        if fast != CascadeDecision::Escalate(EscalateReason::AnchorPresent) {
            failures.push(format!("{label}: expected Escalate(AnchorPresent), got {fast:?}"));
        }
    }
    CheckRecord::from_failures(
        "rust.6b.gate2_refs_gt_zero_explicit_anchor",
        "6B",
        "gate2_refs_anchor",
        CheckKind::Control,
        CheckStatus::Pass,
        failures,
    )
}

pub(super) fn run_checks() -> Vec<CheckRecord> {
    let priors = match Priors::new() {
        Ok(p) => p,
        Err(e) => {
            return vec![CheckRecord::from_error(
                "rust.6b.gate2_priors_init", "6B", "gate2_init",
                CheckKind::Control, CheckStatus::Pass, e.to_owned(),
            )];
        }
    };
    let cal = match fit_synthetic_calibration(&priors) {
        Ok(c) => c,
        Err(e) => {
            return vec![CheckRecord::from_error(
                "rust.6b.gate2_calibration_init", "6B", "gate2_init",
                CheckKind::Control, CheckStatus::Pass, e.to_owned(),
            )];
        }
    };
    let cfg = strict_cascade_cfg();
    vec![
        verify_safe_public_cases("rust.6b.gate2_public_eponyms_safe", PUBLIC_EPONYMS, &priors, &cal),
        verify_safe_public_cases("rust.6b.gate2_public_toponyms_safe", PUBLIC_TOPONYMS, &priors, &cal),
        check_person_and_address_controls(&priors, &cal, &cfg),
        check_refs_explicit_anchor(&priors, &cfg),
    ]
}
