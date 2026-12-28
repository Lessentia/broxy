use broxy_vault::{HANDLE_PREFIX, HANDLE_SUFFIX, MAX_HANDLE_BYTES};
use broxy_wire_opt::{
    EntropyLoad,
    TokenizationProfile::{Cl100kCalibrated, O200kCalibrated},
    estimate_entropy_load, estimate_tokens,
};

#[test]
fn handle_limit_includes_the_closing_delimiter() {
    let start = format!("{HANDLE_PREFIX}sha_a101|");
    let room = MAX_HANDLE_BYTES - start.len() - HANDLE_SUFFIX.len();
    let exact = format!("{start}{}{HANDLE_SUFFIX}", "x".repeat(room));
    let over = format!("{start}{}{HANDLE_SUFFIX}", "x".repeat(room + 1));
    let short = format!("{HANDLE_PREFIX}env_a101{HANDLE_SUFFIX}");
    let crossing = format!(
        "{short}{}🟢",
        " ".repeat(MAX_HANDLE_BYTES - short.len() - 1)
    );

    for profile in [O200kCalibrated, Cl100kCalibrated] {
        let expected = EntropyLoad {
            handle_hex_tokens: estimate_tokens("a101", profile),
            ..EntropyLoad::default()
        };
        assert_eq!(estimate_entropy_load(&exact, profile), expected);
        assert_eq!(
            estimate_entropy_load(&over, profile),
            EntropyLoad::default()
        );
        assert_eq!(estimate_entropy_load(&crossing, profile), expected);
    }
}

#[test]
fn incomplete_prefixes_do_not_hide_raw_digits_or_inner_handles() {
    let prefixes = HANDLE_PREFIX.repeat(10_000);
    let digits = "1234567890";
    let inner = format!("{HANDLE_PREFIX}env_b202{HANDLE_SUFFIX}");
    let text = format!("{prefixes} {digits} {HANDLE_PREFIX}{inner}{prefixes}");

    for profile in [O200kCalibrated, Cl100kCalibrated] {
        let expected = EntropyLoad {
            tax_or_oms_ids_exposed: 1,
            shattered_tokens: estimate_tokens(digits, profile),
            handle_hex_tokens: estimate_tokens("b202", profile),
            ..EntropyLoad::default()
        };
        assert_eq!(estimate_entropy_load(&text, profile), expected);
    }
}
