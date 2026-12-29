//! Oracle parity and edge-case test suite for PR-10WH-30 (`extract_clinical_signals`).
//! Compare the streaming inventory with a multipass reference, including decimal
//! commas, adjacent doses, Unicode markers, and oversized tokens.

use std::collections::BTreeSet;

use broxy_medical::{ClinicalSignals, extract_clinical_signals, verify_signal_preservation};
use proptest::prelude::*;

#[path = "signals_perf_parity/reference.rs"]
mod reference;

fn assert_parity(text: &str) -> ClinicalSignals {
    let actual = extract_clinical_signals(text);
    let expected = reference::expected(text);
    assert_eq!(actual, expected, "parity mismatch on input:\n{text}");
    actual
}

fn gate_cases(default: u32) -> u32 {
    std::env::var("BROXY_GATE_CASES")
        .ok()
        .and_then(|v| v.parse::<u32>().ok())
        .filter(|&n| n > 0)
        .map_or(default, |n| n.max(default))
}

#[test]
fn parity_on_large_mixed_russian_latin_discharge_summary() {
    let block = "\
ВЫПИСНОЙ ЭПИКРИЗ (Ёлка/ёлочный приём, отделение пульмонологии, «ГБУЗ № 42» — повторный осмотр).
Диагноз основной: Внебольничная пневмония (J18.9), сопутствующий: I10; E11.9; E75.2A; ..K29.7..;
неверные коды: j18.9, A123, A12.345, J18..9, Я18.9. XML-фрагмент: <code value=\"N18.3\"/>J18.9А.
Объективно:\u{00A0}АД 120/80 mmHg, Ад: 150/95, BP 135/85; ЧСС 78 bpm, чсс 98, HR 72.5, ЧДД 20;
SpO2 94%, spo2 98, SpO2 97%%; t 36.6°C, Т 36,6°С, Temp 38.4C, t 37.2°C°СC, t 37.2c.
Лабораторные показатели: CRP 84↑↑, СРБ=12,5↑, Hb 98↓, Гемоглобин: 132, WBC = 16.4N,
Лейкоциты = = 8,4, PLT=250, Тромбоциты 310, Cr 1.2, Креатинин=95, ALT 42, АЛТ=51,
AST 38, АСТ: 44, ESR 18, СОЭ = 24, Glu 5.4, Глюкоза 5,8, HbA1c 6.5%.
Назначено: Амоксициллин 500 мг, Цефтриаксон 1000мг., Гепарин 5000 МЕ, Инсулин 12 ед.,
Эутирокс 75 мкг, Раствор 5,5 мл, Натрий 0.9 г., Amoxicillin 250 MG, Saline 10 ML,
Vitamin D 2000 IU, Levothyroxine 50.5 mcg., Двойные числа 500 250 мг, 500 250мг, 500.мг, 500..мг.\n";

    let large = block.repeat(40);
    let signals = assert_parity(&large);
    assert!(signals.icd10_codes.contains("J18.9"));
    assert!(signals.icd10_codes.contains("E75.2A"));
    assert!(signals.icd10_codes.contains("N18.3"));
    assert!(signals.dosages.contains("500 мг"));
    assert!(signals.dosages.contains("5000 ме"));
    assert!(signals.dosages.contains("50.5 mcg"));
    assert!(signals.dosages.contains("5,5 мл"));
    assert!(signals.vitals.contains("BP 120/80"));
    assert!(signals.vitals.contains("t 36.6"));
    assert!(signals.vitals.contains("t 36,6"));
    assert!(!signals.vitals.contains("t 36"));
    assert!(signals.vitals.contains("SpO2 94%"));
    assert!(signals.lab_tokens.contains("CRP 84"));
    assert!(signals.lab_tokens.contains("CRP 12,5"));
    assert!(signals.lab_tokens.contains("WBC 16.4"));
    assert!(signals.lab_tokens.contains("WBC 8,4"));
    assert!(!signals.lab_tokens.contains("WBC 8"));
    assert!(signals.lab_tokens.contains("Glu 5.4"));
    assert!(signals.lab_tokens.contains("Glu 5,8"));
    assert!(!signals.lab_tokens.contains("Glu 5"));
    assert!(!signals.lab_tokens.iter().any(|s| s.starts_with("HbA1c")));

    let report = verify_signal_preservation(&large, &large);
    assert!(report.is_fully_preserved());
}

#[test]
fn parity_on_all_signal_families_and_equals_interactions() {
    let cases = [
        // All 10 dosage units (attached, spaced, dotted, mixed case)
        "10 мкг 20 МКГ. 30мкг 40 мг 50 Мг.. 60мг 70 мл 80 МЛ 90мл 100 ме 200 МЕ 300ме",
        "400 ед 500 ЕД. 600ед 1 г 2 Г. 3г 10 mcg 20 MCG 30mcg 40 mg 50 MG 60mg 70 ml 80 ML 90ml 100 iu 200 IU 300iu",
        "500 .мг. 500.мг 500..мг .5 мг 5. мг ,5 мг 500 250 мг 500 250мг 500мг мг",
        // All vitals and edge cases
        "АД 120/80 Ад 110/70 аД 140/90 BP 130/85 bp 100/60 АД 120/80/90 АД /80 АД 120/ АД. 120/80",
        "SpO2 94% spo2 99 SPO2 % SpO2 98%% SpO2 94.5% SpO2 98 мг",
        "ЧСС 80 чсс 72,5 HR 64.5 hr 90 ЧДД 18 t 36.6 T 36,6 т 38.4°C Т 37.5°С temp 37.0C TEMP 39,1°C°С",
        "t t 38.4 t 37.2°C°СC t 37.2c t. 38.4",
        // All 18 lab markers + tricky '=' delimiter boundaries
        "CRP=84 CRP = 84 CRP = = 84 CRP= 84 CRP =84 foo=CRP=84 CRP=84=Hb=98 Hb=Hb=98",
        "АД=120/80 АД = 120/80 t=38.4 t =38.4 500=мг 500 = мг CRP=500 мг CRP 500 мг",
        "CRP=t 38.4 t 38.4=1 CRP 84=foo 500 мг=foo foo=500 мг CRP=↑ Hb 98↓N↑ WBC 8.4N",
        "СРБ=12 ГЕМОГЛОБИН=135 ЛЕЙКОЦИТЫ=9,2 ТРОМБОЦИТЫ=240 КРЕАТИНИН=88 АЛТ=31 АСТ=29 СОЭ=15 ГЛЮКОЗА=5,5",
        "crp 1 hb 2 wbc 3 plt 4 cr 5 alt 6 ast 7 esr 8 glu 9 CRP. 84 HbA1c=6.5",
        // ICD-10 boundary cases
        "(J18.9):I10;E11.9,\"A00.1\" Диагноз=J18.9/I10-E11.9+A00.1 ...B20.1... J18. J18.9.I10 <t>C34.9</t>",
    ];

    for case in cases {
        let _ = assert_parity(case);
    }
}

#[test]
fn parity_on_clean_text_oversized_and_exotic_unicode_tokens() {
    let long_cyr = "Ёлка".repeat(30); // 240 bytes UTF-8
    let long_ascii = "AntibioticTherapyProtocol".repeat(5); // 125 bytes
    let long_digits = "9".repeat(80); // 80 bytes (> STACK_LOWER_CAP)
    let long_dosage = format!("{long_digits} мг {long_digits}мг");
    let long_vitals = format!(
        "АД {long_digits}/{long_digits} SpO2 {long_digits}% ЧСС {long_digits} t {long_digits}°C"
    );
    let long_labs = format!("CRP={long_digits} Гемоглобин={long_digits}↑");
    let exotic = "Чистый текст без клинических сигналов: Ёжик ёлка № 42 — «кавычки» ± ≥ ≤ × µ € 🏥 İu K Ω Å Σ ΑΟΣ а° мг°";

    for input in [
        "",
        "   \n\t\r\u{00A0}  ",
        exotic,
        &long_cyr,
        &long_ascii,
        &long_dosage,
        &long_vitals,
        &long_labs,
    ] {
        let signals = assert_parity(input);
        if input.is_empty()
            || input.trim().is_empty()
            || input == exotic
            || input == long_cyr
            || input == long_ascii
        {
            assert_eq!(signals, ClinicalSignals::default());
        }
    }
}

#[test]
fn exhaustive_unicode_scalar_parity_for_case_folding_guards() {
    // 1) Verify across ALL Unicode scalar values that no char outside ASCII and Russian Cyrillic
    //    lowercases to any character used in dosage/vital/lab markers (proving our byte guards are exact).
    let target_chars = "abceghilmoprstuw2абгдезийклмнопрстцчыэю";
    for cp in 0u32..=0x10_FFFF {
        let Some(ch) = char::from_u32(cp) else {
            continue;
        };
        if ch.is_ascii() || ('А'..='я').contains(&ch) || ch == 'Ё' || ch == 'ё' {
            continue;
        }
        let lowered: String = ch.to_lowercase().collect();
        if lowered.chars().count() == 1
            && let Some(c) = lowered.chars().next()
        {
            assert!(
                !target_chars.contains(c),
                "unexpected Unicode U+{cp:04X} ({ch}) lowercases to target char `{c}`"
            );
        }
    }

    // 2) Full end-to-end oracle parity across Latin/Greek/Cyrillic, Cyrillic Ext-C, Letterlike, and Fullwidth blocks.
    let mut probe = String::with_capacity(16);
    let ranges = [
        0x0080u32..=0x052F,
        0x1C80..=0x1C8F,
        0x2100..=0x214F,
        0xFB00..=0xFB06,
        0xFF00..=0xFF5F,
    ];
    for range in ranges {
        for cp in range {
            let Some(ch) = char::from_u32(cp) else {
                continue;
            };
            probe.clear();
            probe.push(ch);
            probe.push_str(" 12");
            let _ = assert_parity(&probe);

            probe.clear();
            probe.push_str("5 ");
            probe.push(ch);
            let _ = assert_parity(&probe);
        }
    }
}

const CLINICAL_TOKENS: &[&str] = &[
    "АД",
    "Ад",
    "BP",
    "ЧСС",
    "HR",
    "SpO2",
    "t",
    "Т",
    "Temp",
    "CRP",
    "СРБ",
    "Hb",
    "Гемоглобин",
    "WBC",
    "Лейкоциты",
    "Тромбоциты",
    "Креатинин",
    "Глюкоза",
    "АЛТ",
    "АСТ",
    "СОЭ",
    "мг",
    "МГ.",
    "МЕ",
    "мкг",
    "мл",
    "ед",
    "г",
    "mg",
    "ML",
    "IU",
    "mcg",
    "500",
    "500мг",
    "36,6°С",
    "38.4°C",
    "120/80",
    "94%",
    "%",
    "84↑↑",
    "8.4N",
    "=",
    "J18.9",
    "I10",
    "E75.2A",
    "Ёлка",
    "Пациент",
    "№",
    "—",
];

const SEPS: &[&str] = &[
    " ", "\n", "\u{00A0}", ", ", "; ", ": ", "=", " = ", "(", ")", "\"",
];

fn clinical_token_strategy() -> impl Strategy<Value = String> {
    prop_oneof![
        8 => proptest::sample::select(CLINICAL_TOKENS).prop_map(str::to_owned),
        2 => "[A-Za-zА-Яа-яЁё0-9.,/=%°↑↓]{1,12}",
    ]
}

fn sep_strategy() -> impl Strategy<Value = &'static str> {
    proptest::sample::select(SEPS)
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(gate_cases(256)))]

    #[test]
    fn prop_signal_inventory_matches_baseline(
        tokens in prop::collection::vec(clinical_token_strategy(), 0..48),
        seps in prop::collection::vec(sep_strategy(), 0..48),
    ) {
        let mut doc = String::new();
        for (idx, tok) in tokens.iter().enumerate() {
            if idx > 0 {
                doc.push_str(seps.get(idx % seps.len().max(1)).copied().unwrap_or(" "));
            }
            doc.push_str(tok);
        }
        prop_assert_eq!(
            extract_clinical_signals(&doc),
            reference::expected(&doc)
        );
    }
}
