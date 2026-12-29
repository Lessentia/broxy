use super::*;

#[test]
fn typed_safe_numbers_allow_public_standards_and_block_pii_numbers_and_preserve_refs_anchor()
-> Result<(), &'static str> {
    let priors = Priors::new()?;
    let cfg = strict_cascade_cfg();

    // Typed safe public numeric classes
    let law =
        "В соответствии со ст. 15 Федерального закона от 27.07.2006 № 152-ФЗ и ГОСТ Р 7.0.97-2016.";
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
        assert!(
            !has_unmasked_digit_sequence(clean_med),
            "digit guard: {clean_med}"
        );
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
