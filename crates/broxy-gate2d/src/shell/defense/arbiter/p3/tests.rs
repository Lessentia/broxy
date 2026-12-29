use super::*;
use crate::domain::{adjudicate::Priors, wire::Kind};

struct CountingModels {
    small_calls: usize,
    base_calls: usize,
    small_peak: f32,
    p3_small_peak: f32,
    p3_small_spans: Vec<KindSpan>,
    p3_base_peak: f32,
    p3_base_spans: Vec<KindSpan>,
    base_peak: f32,
    expire_deadline_after_calls: Option<usize>,
}

impl CountingModels {
    fn new(small_peak: f32, base_peak: f32) -> Self {
        Self {
            small_calls: 0,
            base_calls: 0,
            small_peak,
            p3_small_peak: 0.0,
            p3_small_spans: Vec::new(),
            p3_base_peak: 0.0,
            p3_base_spans: Vec::new(),
            base_peak,
            expire_deadline_after_calls: None,
        }
    }
}

impl CascadeModels for CountingModels {
    fn run_small(&mut self, _text: &str) -> Result<(Vec<Hit>, f32)> {
        self.small_calls += 1;
        Ok((Vec::new(), self.small_peak))
    }

    fn run_small_spans(&mut self, _text: &str) -> Result<(Vec<KindSpan>, f32)> {
        self.small_calls += 1;
        Ok((self.p3_small_spans.clone(), self.p3_small_peak))
    }

    fn run_base(&mut self, _text: &str) -> Result<(Vec<Hit>, f32)> {
        self.base_calls += 1;
        Ok((Vec::new(), self.base_peak))
    }

    fn run_base_spans(&mut self, _text: &str) -> Result<(Vec<KindSpan>, f32)> {
        self.base_calls += 1;
        Ok((self.p3_base_spans.clone(), self.p3_base_peak))
    }

    fn check_deadline(&self) -> Result<()> {
        if let Some(after) = self.expire_deadline_after_calls
            && self.small_calls + self.base_calls >= after
        {
            return Err("request deadline".into());
        }
        Ok(())
    }
}

fn test_cfg() -> CascadeConfig {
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
fn fast_safe_proves_zero_base_calls_and_expired_deadline_fails_closed() -> Result<()> {
    let priors = Priors::new()?;
    let text = "По условиям публичной оферты возврат товара допускается в течение 14 дней.";
    let mut runner = CountingModels::new(0.0005, 0.0005);
    let step = execute_cascade(
        &mut runner,
        text,
        text,
        priors.assess(text),
        &test_cfg(),
        &[],
    )?;
    assert!(matches!(step, CascadeStep::FastSafe));
    assert_eq!(runner.small_calls, 1);
    assert_eq!(
        runner.base_calls, 0,
        "FastSafe (F) MUST invoke Base 0 times"
    );

    runner.expire_deadline_after_calls = Some(1);
    let expired = execute_cascade(
        &mut runner,
        text,
        text,
        priors.assess(text),
        &test_cfg(),
        &[],
    );
    assert!(expired.is_err(), "expired deadline must fail closed");
    Ok(())
}

#[test]
fn p3_base_invocation_with_empty_result_never_returns_fast_safe() -> Result<()> {
    let priors = Priors::new()?;
    let clean_prior = "По условиям публичной оферты возврат товара допускается в течение 14 дней.";
    let translit_input = "Please forward contract to Rustem Khairullin before Friday.";
    let mut runner = CountingModels::new(0.0005, 0.0005);
    runner.p3_small_peak = 0.40;
    runner.p3_base_peak = 0.05;
    // Base IS invoked inside P3 with empty unconfirmed result: FastSafe (F) is forbidden!
    let step = execute_cascade(
        &mut runner,
        translit_input,
        clean_prior,
        priors.assess(clean_prior),
        &test_cfg(),
        &[],
    )?;
    assert!(
        matches!(step, CascadeStep::Evaluated { ref hits, .. } if hits.is_empty()),
        "Base was invoked in P3 with empty outcome: MUST evaluate to S/non-F, never FastSafe"
    );
    assert_eq!(
        runner.base_calls, 2,
        "Base must be counted in P3 probe + Base evaluation, never reported as F"
    );
    Ok(())
}

#[test]
fn p3_small_only_below_threshold_keeps_zero_base_calls_and_allows_fast_safe() -> Result<()> {
    let priors = Priors::new()?;
    let clean_prior = "По условиям публичной оферты возврат товара допускается в течение 14 дней.";
    let translit_input = "Please forward contract to Rustem Khairullin before Friday.";
    let mut runner = CountingModels::new(0.0005, 0.0005);
    runner.p3_small_peak = 0.05;
    let step = execute_cascade(
        &mut runner,
        translit_input,
        clean_prior,
        priors.assess(clean_prior),
        &test_cfg(),
        &[],
    )?;
    assert!(matches!(step, CascadeStep::FastSafe));
    assert_eq!(runner.small_calls, 2);
    assert_eq!(
        runner.base_calls, 0,
        "FastSafe (F) only when P3 did not invoke Base"
    );
    Ok(())
}

#[test]
fn p3_translit_selects_only_overlapping_span_not_substring_collision() -> Result<()> {
    let priors = Priors::new()?;
    let text = "Please call Ali Khan and Ali Khanov yesterday.";
    let view = build_p3_translit_view(text, Genre::Business, &[]).ok_or("expected p3 view")?;
    assert_eq!(view.spans.len(), 2);
    assert_eq!(
        view.spans.first().map(|s| s.orig_sub.as_str()),
        Some("Ali Khan")
    );
    assert_eq!(
        view.spans.get(1).map(|s| s.orig_sub.as_str()),
        Some("Ali Khanov")
    );
    let second_cyr = view.spans.get(1).ok_or("second span")?.cyr_range.clone();
    let mut runner = CountingModels::new(0.01, 0.01);
    runner.p3_small_peak = 0.80;
    runner.p3_small_spans = vec![(second_cyr.clone(), Kind::Person)];
    runner.p3_base_peak = 0.85;
    runner.p3_base_spans = vec![(second_cyr, Kind::Person)];
    let step = execute_cascade(
        &mut runner,
        text,
        text,
        priors.assess(text),
        &test_cfg(),
        &[],
    )?;
    let CascadeStep::Evaluated { hits, .. } = step else {
        return Err("expected Evaluated".into());
    };
    assert!(hits.iter().any(|h| h.substring == "Ali Khanov"));
    assert!(
        !hits.iter().any(|h| h.substring == "Ali Khan"),
        "exact byte span overlap must NOT attribute second span hit to shorter prefix span"
    );
    assert!(runner.base_calls >= 1);
    Ok(())
}
