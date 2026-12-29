use super::{assert_parity, interleave, mixed_case, secrets};
use std::fmt::Write as _;

#[test]
fn clean_1c_document_corpus_matches_baseline_with_zero_hits() -> Result<(), std::fmt::Error> {
    let mut doc = String::new();
    for row in 0..140_u32 {
        writeln!(
            doc,
            "{{\"Document_control\":4096,\"Row\":{row},\"Ref_Key\":\"3a5f1b2c-4d5e-6f7a-8b9c-0d1e2f3a4b5c\",\
            \"Организация_Key\":\"11111111-2222-3333-4444-555555555555\",\"Код\":\"0000{row:04}\",\
            \"КодВалюты\":\"643\",\"ДатаДокумента\":\"2026-12-19T10:30:00\",\"СчетДт\":\"60.01\",\
            \"СчетКт\":\"51\",\"СтавкаНДС\":\"20%\",\"Сумма\":12500.50,\"Проведен\":true,\
            \"Комментарий\":\"Оплата по договору № {row} от 19.12.2026, включая НДС, ключевой \
            документ, автор проверки: бухгалтерия, mapping capital spin, год 2026, порт 8080\"}}"
        )?;
    }
    assert!(doc.len() >= 8192);
    assert!(secrets::ranges(&doc).is_empty());
    assert_parity("clean_1c_140_rows_long", &doc);

    let short_doc: String = doc.lines().take(8).collect::<Vec<_>>().join("\n");
    assert!(short_doc.len() < 8192);
    assert!(secrets::ranges(&short_doc).is_empty());
    assert_parity("clean_1c_8_rows_short", &short_doc);

    let with_oplaty = doc
        .replace("Оплата", "Дата оплаты")
        .replace("проверки", "контроля");
    assert!(secrets::ranges(&with_oplaty).is_empty());
    assert_parity("clean_1c_oplaty_only", &with_oplaty);

    let distant_pair = format!(
        "Дата оплаты по накладной 123. {} Итоги проверки отдела 456.",
        "Журнал учёта документов 1С. ".repeat(12)
    );
    assert!(secrets::ranges(&distant_pair).is_empty());
    assert_parity("distant_card_a_and_b", &distant_pair);
    Ok(())
}

#[test]
fn all_78_labels_variants_separators_and_chunk_boundaries_match_baseline() {
    let groups: &[(&[&str], &str)] = &[
        (
            &[
                "cvv",
                "cvc",
                "cvv2",
                "cvc2",
                "cvvcvc",
                "cvccvv",
                "cvv2cvc2",
                "cvc2cvv2",
                "кодcvv",
                "кодcvc",
                "cvcкодкарты",
                "cvvкодкарты",
                "картойкодбезопасности",
                "оплатыкодбезопасности",
                "картакодбезопасности",
                "cvvкод",
                "cvcкод",
                "cvvкарты",
                "cvcкарты",
                "cvv2карты",
                "cvc2карты",
                "кодбезопасностикарты",
                "кодпроверкикарты",
                "коднаоборотекарты",
                "кодсобратнойстороныкарты",
                "cardsecuritycode",
                "cardcvv",
                "cardcvc",
            ],
            "047",
        ),
        (
            &[
                "pin",
                "pincode",
                "пин",
                "пинкод",
                "pinкод",
                "pinкарты",
                "cardpin",
                "пинкарты",
                "пинкодкарты",
                "pinкодкарты",
            ],
            "135790",
        ),
        (
            &[
                "token",
                "accesstoken",
                "refreshtoken",
                "authtoken",
                "apitoken",
                "bearertoken",
                "bottoken",
                "apikey",
                "xapikey",
                "bearer",
                "secret",
                "secretkey",
                "clientsecret",
                "apisecret",
                "ключ",
                "ключapi",
                "apiключ",
                "секрет",
                "секретныйключ",
                "ключдоступа",
                "токен",
                "токендоступа",
                "токенавторизации",
                "токенapi",
                "apiтокен",
                "токенсессии",
                "токенинтеграции",
                "ключинтеграции",
                "коддоступа",
                "кодавторизации",
                "кодподтверждения",
                "кодактивации",
                "кодинтеграции",
                "кодверификации",
                "секретныйкод",
            ],
            "aB3dE5fG7hI9jK1l",
        ),
        (
            &["authorization", "авторизация", "auth", "key", "авторизации"],
            "8Zd7XmS14LvN6G2pWs5K",
        ),
    ];

    let total: usize = groups.iter().map(|(list, _)| list.len()).sum();
    assert_eq!(total, 78);

    let chunk_pad = "Ж".repeat(4100);
    assert!(chunk_pad.len() >= 8192);
    for &(labels, sample_val) in groups {
        for &lbl in labels {
            let forms = [
                lbl.to_owned(),
                lbl.to_uppercase(),
                mixed_case(lbl),
                lbl.replace('е', "ё"),
                lbl.replace('е', "Ё").to_uppercase(),
                interleave(lbl, "_"),
                interleave(lbl, "-"),
                interleave(lbl, "."),
                interleave(lbl, "/"),
                interleave(lbl, "\\"),
            ];
            for form in &forms {
                for (delim, close) in [
                    (": ", ""),
                    ("=", ""),
                    (" ", ""),
                    ("\t", ""),
                    ("\n", ""),
                    (": \"", "\""),
                ] {
                    let line = format!("{form}{delim}{sample_val}{close}");
                    assert_parity(lbl, &line);
                    let overlap_trap = format!("ma {form}{delim}{sample_val}{close}");
                    assert_parity(lbl, &overlap_trap);
                }
            }
            if lbl.chars().count() <= 5 {
                let spaced = interleave(lbl, " ");
                assert_parity(lbl, &format!("{spaced}: {sample_val}"));
                let dashed = interleave(lbl, " - ");
                assert_parity(lbl, &format!("{dashed}: {sample_val}"));
            }
            let straddle = format!("{chunk_pad} {}: {sample_val}", lbl.to_uppercase());
            assert_parity(lbl, &straddle);
            assert!(
                !secrets::ranges(&straddle).is_empty(),
                "expected hit for straddling label: {lbl}"
            );
        }
    }
}
