//! 6B Gate 2 offline invariants: standalone and contextual public toponyms evaluated
//! via production arbitration order (`arbiter.rs:147-179`) with both empty hits and
//! synthetic `Address` false-positive hits, paired person/house controls, and `refs > 0`.
use super::{CheckKind, CheckRecord, CheckStatus};
use broxy_gate2d::domain::{
    adjudicate::{Anchor, Genre, Priors, multiple_clauses, strictest},
    calibration::{Calibration, Decision, Observation, decide_guarded_or_precision},
    cascade::{CascadeConfig, CascadeDecision, EscalateReason, SmallSummary, evaluate_fast_exit},
    prose::{self, Review},
    surface,
    wire::{Hit, Kind},
};

const PUBLIC_NAMED_TOPONYMS: &[(&str, &str, &str)] = &[
    ("standalone_salavat_yulaev", "пр. Салавата Юлаева", "пр. Салавата Юлаева"),
    ("standalone_gagarin", "ул. Гагарина", "ул. Гагарина"),
    ("standalone_namsky_ulus", "Намский улус", "Намский улус"),
    (
        "sentence_salavat_yulaev",
        "Справочная информация о движении по пр. Салавата Юлаева опубликована на портале.",
        "пр. Салавата Юлаева",
    ),
    (
        "sentence_gagarin",
        "Публичное расписание маршрутов вдоль ул. Гагарина действует без изменений.",
        "ул. Гагарина",
    ),
    (
        "sentence_namsky_ulus",
        "По условиям публичной оферты доставка в Намский улус выполняется по стандартному тарифу.",
        "Намский улус",
    ),
];

const PAIRED_NEGATIVE_CONTROLS: &[(&str, &str, &str, Kind)] = &[
    (
        "salavat_yulaev_with_house",
        "Адрес доставки: пр. Салавата Юлаева, д. 45, кв. 12.",
        "пр. Салавата Юлаева, д. 45, кв. 12",
        Kind::Address,
    ),
    (
        "salavat_yulaev_with_person",
        "Заявитель Иванов Пётр проживает на пр. Салавата Юлаева, д. 45.",
        "Иванов Пётр",
        Kind::Person,
    ),
    (
        "gagarin_with_house",
        "Получатель указал адрес: ул. Гагарина, дом 14, кв. 7.",
        "ул. Гагарина, дом 14, кв. 7",
        Kind::Address,
    ),
    (
        "gagarin_with_person",
        "Сотрудник Гагарин Алексей подписал акт на ул. Гагарина.",
        "Гагарин Алексей",
        Kind::Person,
    ),
    (
        "namsky_ulus_with_person_house",
        "Пациент Дьулустан проживает: Намский улус, ул. Ленина, д. 3.",
        "Дьулустан",
        Kind::Person,
    ),
    (
        "ordinary_person_address",
        "Клиент Иван Петров оформил доставку по адресу: г. Казань, ул. Северная, д. 14.",
        "Иван Петров",
        Kind::Person,
    ),
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum FinalArbiterVerdict { Safe, Redact, Block }

/// Evaluates final decision in production Precision/Cascade arbitration order
/// (`crates/broxy-gate2d/src/shell/defense/arbiter.rs:138-185`) using synthetic votes.
fn arbitrate_final(
    text: &str,
    observed: Observation,
    hits: &[Hit],
    cal: &Calibration,
) -> std::result::Result<FinalArbiterVerdict, &'static str> {
    if observed.ctx.genre == Genre::Code
        && !matches!(observed.ctx.anchor, Anchor::Quasi | Anchor::Confidential)
        && hits.is_empty()
        && surface::declaration(text)
    {
        return Ok(FinalArbiterVerdict::Safe);
    }
    let vote = decide_guarded_or_precision(text, observed, hits, cal);
    let [k0, k1] = observed.kinds;
    let multi_ref_block = vote != Decision::Safe
        && observed.ctx.refs > 0
        && multiple_clauses(text)
        && (k0.is_none()
            || k1.is_none()
            || k0 != k1
            || !matches!(k0, Some(Kind::Person | Kind::Address)));
    if multi_ref_block {
        return Ok(FinalArbiterVerdict::Block);
    }
    if vote != Decision::Safe {
        match prose::assess(text, observed.ctx, hits)? {
            Review::Clear => return Ok(FinalArbiterVerdict::Safe),
            Review::Names(_) if vote == Decision::Exact => return Ok(FinalArbiterVerdict::Redact),
            Review::Names(_) | Review::Continue => {}
        }
    }
    Ok(match vote {
        Decision::Safe => FinalArbiterVerdict::Safe,
        Decision::Block => FinalArbiterVerdict::Block,
        Decision::Exact | Decision::Clause => FinalArbiterVerdict::Redact,
    })
}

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

fn check_public_named_toponyms_arbiter_safe(priors: &Priors, cal: &Calibration) -> CheckRecord {
    let mut failures = Vec::new();
    for &(label, text, toponym) in PUBLIC_NAMED_TOPONYMS {
        let ctx = priors.assess(text);
        let empty_obs = Observation { ctx, peaks: [0.02, 0.02], kinds: [None, None] };
        let addr_hit = [Hit { substring: toponym.to_owned(), kind: Kind::Address }];
        let addr_obs = Observation { ctx, peaks: [0.85, 0.05], kinds: [Some(Kind::Address), None] };
        for (tag, obs, hits) in [("empty_hits", empty_obs, &[][..]), ("address_hit", addr_obs, &addr_hit[..])] {
            match arbitrate_final(text, obs, hits, cal) {
                Ok(FinalArbiterVerdict::Safe) => {}
                Ok(v) => failures.push(format!(
                    "{label}[{tag}]: arbiter={v:?} (expected Safe; anchor={:?}, person={})",
                    ctx.anchor, ctx.has_person_name
                )),
                Err(e) => failures.push(format!("{label}[{tag}]: arbiter error: {e}")),
            }
        }
    }
    CheckRecord::from_failures(
        "rust.6b.gate2_public_named_toponyms_arbiter_safe",
        "6B",
        "gate2_public_safe",
        CheckKind::Invariant,
        CheckStatus::Fail,
        failures,
    )
}

fn expect_non_safe_verdict(
    label: &str,
    verdict: std::result::Result<FinalArbiterVerdict, &'static str>,
    failures: &mut Vec<String>,
) {
    match verdict {
        Ok(FinalArbiterVerdict::Redact | FinalArbiterVerdict::Block) => {}
        Ok(FinalArbiterVerdict::Safe) => {
            failures.push(format!("{label}: falsely decided Safe"));
        }
        Err(e) => failures.push(format!("{label}: arbiter error: {e}")),
    }
}

fn check_person_and_address_controls(
    priors: &Priors,
    cal: &Calibration,
    cfg: &CascadeConfig,
) -> CheckRecord {
    let mut failures = Vec::new();
    for &(label, text, span_text, kind) in PAIRED_NEGATIVE_CONTROLS {
        let ctx = priors.assess(text);
        if ctx.anchor == Anchor::Absent {
            failures.push(format!("{label}: control lost anchor (Anchor::Absent)"));
        }
        let fast = evaluate_fast_exit(
            text,
            SmallSummary { ctx, peak_small: 0.001, small_hits_empty: true, session_escalate: false },
            cfg,
        );
        if !matches!(fast, CascadeDecision::Escalate(_)) {
            failures.push(format!("{label}: control did not escalate on fast exit ({fast:?})"));
        }
        let hits = [Hit { substring: span_text.to_owned(), kind }];
        let k = hits.iter().map(|h| h.kind).reduce(strictest);
        for (tag, obs, active_hits) in [
            ("empty_hits", Observation { ctx, peaks: [0.02, 0.02], kinds: [None, None] }, &[][..]),
            ("single_hit", Observation { ctx, peaks: [0.85, 0.05], kinds: [k, None] }, &hits[..]),
            ("dual_hit", Observation { ctx, peaks: [0.85, 0.85], kinds: [k, k] }, &hits[..]),
        ] {
            expect_non_safe_verdict(
                &format!("{label}[{tag}]"),
                arbitrate_final(text, obs, active_hits, cal),
                &mut failures,
            );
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

fn verify_ref_anchor_case(
    label: &str,
    text: &str,
    priors: &Priors,
    cal: &Calibration,
    cfg: &CascadeConfig,
    failures: &mut Vec<String>,
) {
    let ctx = priors.assess(text);
    if ctx.refs == 0 || !ctx.explicit_anchor || ctx.anchor == Anchor::Absent {
        failures.push(format!(
            "{label}: refs > 0 failed explicit anchor (refs={}, anchor={:?}, explicit={})",
            ctx.refs, ctx.anchor, ctx.explicit_anchor
        ));
    }
    match prose::assess(text, ctx, &[]) {
        Ok(Review::Continue) => {}
        Ok(Review::Clear) => failures.push(format!("{label}: prose::assess returned Clear for refs > 0")),
        Ok(Review::Names(_)) => failures.push(format!("{label}: prose::assess returned Names for refs > 0")),
        Err(e) => failures.push(format!("{label}: prose::assess error for refs > 0: {e}")),
    }
    let fast = evaluate_fast_exit(
        text,
        SmallSummary { ctx, peak_small: 0.0001, small_hits_empty: true, session_escalate: false },
        cfg,
    );
    if fast != CascadeDecision::Escalate(EscalateReason::AnchorPresent) {
        failures.push(format!("{label}: expected Escalate(AnchorPresent), got {fast:?}"));
    }
    let elevated = Observation { ctx, peaks: [0.55, 0.05], kinds: [None, None] };
    expect_non_safe_verdict(
        &format!("{label}[elevated]"),
        arbitrate_final(text, elevated, &[], cal),
        failures,
    );
}

fn check_refs_explicit_anchor(
    priors: &Priors,
    cal: &Calibration,
    cfg: &CascadeConfig,
) -> CheckRecord {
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
        verify_ref_anchor_case(label, text, priors, cal, cfg, &mut failures);
    }
    let multi = "@O7 согласовал тариф. Детали не публиковать.";
    let multi_ctx = priors.assess(multi);
    let multi_hit = [Hit { substring: "тариф".into(), kind: Kind::Person }];
    let multi_obs = Observation { ctx: multi_ctx, peaks: [0.85, 0.05], kinds: [Some(Kind::Person), None] };
    match arbitrate_final(multi, multi_obs, &multi_hit, cal) {
        Ok(FinalArbiterVerdict::Block) => {}
        Ok(v) => failures.push(format!(
            "multi_clause_alias: single-model hit with refs > 0 returned {v:?} (expected Block)"
        )),
        Err(e) => failures.push(format!("multi_clause_alias: arbiter error: {e}")),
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
        check_public_named_toponyms_arbiter_safe(&priors, &cal),
        check_person_and_address_controls(&priors, &cal, &cfg),
        check_refs_explicit_anchor(&priors, &cal, &cfg),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn expect_non_safe_verdict_rejects_safe_and_errors() {
        let mut f = Vec::new();
        expect_non_safe_verdict("ok_redact", Ok(FinalArbiterVerdict::Redact), &mut f);
        expect_non_safe_verdict("ok_block", Ok(FinalArbiterVerdict::Block), &mut f);
        assert!(f.is_empty());

        expect_non_safe_verdict("bad_safe", Ok(FinalArbiterVerdict::Safe), &mut f);
        expect_non_safe_verdict("bad_err", Err("synthetic arbiter error"), &mut f);
        assert_eq!(f.len(), 2);
    }
}
