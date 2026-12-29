use super::{assert_parity, mixed_case, secrets};

#[test]
fn nearby_patterns_and_bidirectional_repeats_match_baseline() {
    let long_pad = "Ж".repeat(4100);
    for prefix in [
        concat!("s", "k-"),
        concat!("gh", "p_"),
        concat!("github_", "pat_"),
        concat!("xo", "xb-"),
        concat!("xo", "xp-"),
        concat!("gl", "pat-"),
    ] {
        let tok = format!("{prefix}demo70Zvr94FaQsHdWlm");
        let short_in = format!("Повторю {tok} и ещё {tok}");
        let long_in = format!("{long_pad} {short_in}");
        assert_parity("direct_prefix_short", &short_in);
        assert_parity("direct_prefix_long", &long_in);
        assert_eq!(secrets::ranges(&short_in).len(), 2);
        assert_eq!(secrets::ranges(&long_in).len(), 2);
        assert_parity(
            "direct_prefix_low_ent",
            &format!("пример {prefix}aaaaaaaaaaaaaaa"),
        );
    }

    for word in ["cvc", "cvv", "cvc2", "cvv2"] {
        for variant in [word.to_owned(), word.to_uppercase(), mixed_case(word)] {
            assert_parity(
                "nearby_cvx",
                &format!("Укажите {variant} вашей банковской 047"),
            );
            assert_parity(
                "nearby_cvx_q",
                &format!("Какой у карты {variant}?\nКод 047"),
            );
            assert_parity("nearby_cvx_stop", &format!("Год 2026 {variant} 047"));
        }
    }

    let card_a = ["карты", "картой", "карте", "карта", "оплаты", "платежа"];
    let card_b = [
        "проверки",
        "безопасности",
        "обороте",
        "обратной",
        "защитный",
        "кодом",
        "стороны",
        "проверочный",
        "верификации",
    ];
    for a in card_a {
        for b in card_b {
            let fwd = format!("Для {a} нужен {b} номер 047");
            let rev = format!(
                "На {} у {} указано 0478",
                b.to_uppercase(),
                a.to_uppercase()
            );
            assert_parity("card_pair_fwd", &fwd);
            assert_parity("card_pair_rev", &rev);
            assert_eq!(secrets::ranges(&fwd).len(), 1);
            assert_eq!(secrets::ranges(&rev).len(), 1);
        }
    }

    let cred_16 = [
        "ключ",
        "ключа",
        "ключом",
        "ключи",
        "токену",
        "доступа",
        "авторизации",
        "secret",
        "token",
        "токен",
        "токена",
        "токеном",
        "bearer",
        "api",
        "секрет",
        "токены",
    ];
    let val_16 = "8Zd7XmS14LvN6G2pWs5K";
    let val_32 = "aB3dE5fG7hI9jK1lM3nO5pQ7rS9tU1vW";
    for w in cred_16 {
        assert_parity(
            "cred16",
            &format!("Новый {} для сервиса: {val_16}", w.to_uppercase()),
        );
        assert_parity(
            "cred16_cross",
            &format!("Обновили {}. Значение: {val_32}", mixed_case(w)),
        );
    }

    let cred_24 = [
        "код",
        "кода",
        "кодом",
        "подтверждения",
        "активации",
        "интеграции",
        "верификации",
        "сессии",
    ];
    let val_24 = "aB3dE5fG7hI9jK1lM3nO5pQ7";
    for w in cred_24 {
        let same = format!("Пришлите {} пожалуйста {val_24}.", w.to_uppercase());
        assert_parity("cred24_dot", &same);
        assert_eq!(secrets::ranges(&same).len(), 1);
        let same_long = format!("{long_pad}. {same}");
        assert_parity("cred24_dot_long", &same_long);
        assert_eq!(secrets::ranges(&same_long).len(), 1);
        let padded = format!("Новый {w} здесь {val_24}==");
        assert_parity("cred24_b64", &padded);
        assert_eq!(secrets::ranges(&padded).len(), 1);
        let short = format!("Короткий {w} 1234567890abcdef12");
        assert_parity("cred24_short", &short);
    }

    let rep = "ZX9qW8eR7tY6uI5oP4aS3dF2";
    let bidir = format!("До {rep}, затем токен={rep}, и после {rep}. А CVV 047 и снова 047.");
    assert_parity("bidirectional_repeats", &bidir);
    assert_eq!(secrets::ranges(&bidir).len(), 4);
}

#[test]
fn invisible_unicode_and_special_casefolding_match_baseline() {
    for inv in [
        "\u{00AD}", "\u{200B}", "\u{200C}", "\u{200D}", "\u{2060}", "\u{FEFF}",
    ] {
        let in_label = format!("К оплате C{inv}VV: 047");
        let in_value = format!("ПИН-код: 12{inv}34");
        let both = format!("ТО{inv}КЕН: aB3d{inv}E5fG7hI9jK1l");
        let clean = format!("Документ{inv} контрольный № 12345");
        assert_parity("inv_label", &in_label);
        assert_parity("inv_value", &in_value);
        assert_parity("inv_both", &both);
        assert_parity("inv_clean", &clean);
        assert_eq!(secrets::ranges(&in_label).len(), 1);
        assert_eq!(secrets::ranges(&in_value).len(), 1);
        assert_eq!(secrets::ranges(&both).len(), 1);
        assert!(secrets::ranges(&clean).is_empty());
    }

    for mark in [
        "\u{200E}", "\u{200F}", "\u{202A}", "\u{202E}", "\u{00A0}", "\u{202F}",
    ] {
        assert_parity(
            "dir_or_space",
            &format!("cvv:{mark}047 и токен:{mark}aB3dE5fG7hI9jK1l"),
        );
    }

    let long_pad = "Ж".repeat(4100);
    for special in [
        "\u{212A}ey: 8Zd7XmS14LvN6G2pWs5K",
        "API_\u{212A}ey: aB3dE5fG7hI9jK1l",
        "to\u{212A}en: aB3dE5fG7hI9jK1l",
        "AP\u{0130} для доступа 8Zd7XmS14LvN6G2pWs5K",
        "P\u{0130}N: 1234",
    ] {
        assert_parity("special_unicode_short", special);
        assert_parity("special_unicode_long", &format!("{long_pad}. {special}"));
    }
}

#[test]
fn edge_cases_quotes_parens_handles_multibyte_and_long_labels_match_baseline() {
    let tok = concat!("tok", "en");
    let sample = "aB3dE5fG7hI9jK1l";
    let high = "8Zd7XmS14LvN6G2pWs5K";
    let ref_open = concat!("{{", "ref:");
    let ref_close = "}}";
    let cvv = concat!("c", "vv");
    let bearer = concat!("Bea", "rer");
    let auth_hdr = concat!("Authori", "zation");
    let b64_val = "gX7_4L9-+vQ2/RS==";
    let sec_tag = concat!("se", "c_01234567");
    let pii_tag = concat!("pi", "i_deadbeef");
    let boundary_96 = format!("{}{tok}: abcdefgh12", "_".repeat(91));
    let boundary_97 = format!("{}{tok}: abcdefgh12", "_".repeat(92));
    let emoji_chunk = format!("{} 🔐 {tok}: {sample}", "🚀".repeat(2050));
    assert_eq!(secrets::ranges(&boundary_96).len(), 1);
    assert!(secrets::ranges(&boundary_97).is_empty());
    assert_eq!(secrets::ranges(&emoji_chunk).len(), 1);

    let owned_cases = [
        String::new(),
        "a".to_owned(),
        "cvv 12".to_owned(),
        "123456".to_owned(),
        "cvv 123".to_owned(),
        format!("{tok}: \"ab:cd123456\""),
        format!("{tok}: 'ab:cd123456'"),
        format!("{tok}: \"authorization\"{high}\""),
        format!("{tok}: \"\"{sample}\""),
        format!("{tok}\"{sample}\""),
        format!("{tok}: \":{sample}\""),
        format!("{tok}: \"unclosed12345678"),
        format!("{tok}: \"https://example.test/a1b2c3d4\""),
        format!("{tok}: \"has{{brace}}123456\""),
        format!("{tok}: {sample}(arg)"),
        format!("{tok}={ref_open}{sec_tag}{ref_close} {cvv}={ref_open}{pii_tag}{ref_close}"),
        format!("{bearer}: {b64_val}\"next"),
        format!("{bearer}: {b64_val}=next"),
        format!("CVV: 047! PIN: 1357! {tok}: {sample}!"),
        format!("{tok}: $ACCESS_TOKEN_123"),
        format!("{auth_hdr}: $ACCESS_TOKEN_123XYZ"),
        format!("{tok}: process.env.SECRET_VALUE_123"),
        format!("{tok}: config.api_key_value"),
        format!("{tok}: //not_a_secret_comment"),
        "key: 123e4567-e89b-12d3-a456-426614174000".to_owned(),
        format!("{cvv}: \"047\", {}: \"0042\"", concat!("p", "in")),
        format!("«токен» — «{sample}» № 42"),
        "a pin: 1234".to_owned(),
        "ma pin: 1234".to_owned(),
        format!("x_api_k_e_y: {sample}"),
        "c_a_r_d_p_i_n: 1234".to_owned(),
        format!("к_л_ю_ч: {sample}"),
        boundary_96,
        boundary_97,
        emoji_chunk,
    ];

    for (idx, case) in owned_cases.iter().enumerate() {
        assert_parity(&format!("edge_{idx}"), case);
    }
}
