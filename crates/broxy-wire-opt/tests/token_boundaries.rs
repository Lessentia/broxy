use broxy_wire_opt::{
    TokenizationProfile::{self, Cl100kCalibrated, O200kCalibrated},
    WireOptError, compute_prefix_cache_metrics, estimate_tokens, tokenize_calibrated,
};

fn check(profile: TokenizationProfile, text: &str, expected: &[&str]) {
    let tokens = tokenize_calibrated(text, profile);
    assert_eq!(tokens, expected);
    assert_eq!(estimate_tokens(text, profile), tokens.len());
    assert_eq!(tokens.concat(), text);
}

#[test]
fn remaining_suffix_can_start_or_stop_splitting_into_pairs() {
    for profile in [O200kCalibrated, Cl100kCalibrated] {
        check(profile, " Z1234abcd", &[" Z", "12", "34", "abcd"]);
        check(profile, "a1234567", &["a1", "234", "567"]);
        check(profile, "a123456", &["a", "123", "456"]);
        check(profile, "1234567Z", &["123", "456", "7", "Z"]);
        check(
            profile,
            "  1234abcd! 🟢",
            &["  ", "12", "34", "abcd", "!", " 🟢"],
        );
        check(
            profile,
            "123456789012345678901234",
            &["12", "345", "678", "901", "234", "567", "890", "123", "4"],
        );
        check(
            profile,
            "12345678901234567890123",
            &["123", "456", "789", "012", "345", "678", "901", "23"],
        );
    }
}

#[test]
fn one_space_attaches_to_exactly_one_token_across_scripts() {
    let text = " abcdefghи Кирилл {{🙂}}\t ";
    check(
        O200kCalibrated,
        text,
        &[
            " abcdefgh",
            "и",
            " Кир",
            "илл",
            " {{",
            "🙂",
            "}}",
            "\t",
            " ",
        ],
    );
    check(
        Cl100kCalibrated,
        text,
        &[
            " abcde", "fgh", "и", " Ки", "ри", "лл", " {{", "🙂", "}}", "\t", " ",
        ],
    );
}

#[test]
fn extending_a_trailing_space_changes_only_the_last_prefix_token() -> Result<(), WireOptError> {
    let prefix = "x ".repeat(1024);
    let turns = [prefix.to_owned(), format!("{prefix}a1b2c3d4")];
    for profile in [O200kCalibrated, Cl100kCalibrated] {
        let metrics = compute_prefix_cache_metrics(&turns, profile)?;
        assert_eq!(metrics.total_cached_tokens, 1024);
        assert_eq!(metrics.total_block_aligned_cached_tokens, 1024);
        assert_eq!(metrics.total_tokens, 1025 + 1031);
        assert_eq!(metrics.total_billable_cost_tenths, 1032 * 10 + 1024);
    }
    Ok(())
}
