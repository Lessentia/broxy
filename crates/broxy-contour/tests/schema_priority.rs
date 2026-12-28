use broxy_contour::{
    ClassificationPolicy, ClassificationRule, FieldDescriptor, FieldType, RedactionAction,
    SecurityClass, classify_field,
};

#[test]
fn priority_follows_the_lexicon_even_when_a_lower_rule_matches_earlier()
-> Result<(), Box<dyn std::error::Error>> {
    for (name, token, rule) in [
        (
            "price_email_INN",
            "inn",
            ClassificationRule::DirectPiiIdentifier,
        ),
        ("SSN-ИНН", "инн", ClassificationRule::DirectPiiIdentifier),
        (
            "phonePatient.Name",
            "patient_name",
            ClassificationRule::DirectPiiIdentifier,
        ),
        (
            "notesEmailPhone",
            "phone",
            ClassificationRule::DirectPiiContactOrBank,
        ),
        (
            "цена-расчётный_счёт",
            "расчётныйсчёт",
            ClassificationRule::DirectPiiContactOrBank,
        ),
    ] {
        let field = FieldDescriptor::new(name, FieldType::Text, false)?;
        let hit = classify_field("orders", &field, ClassificationPolicy::standard());
        assert_eq!(hit.class, SecurityClass::DirectPii, "{name}");
        assert_eq!(hit.action, RedactionAction::MaskSemanticToken, "{name}");
        assert_eq!(hit.rule, rule, "{name}");
        assert_eq!(hit.matched_token.as_deref(), Some(token), "{name}");
    }
    Ok(())
}

#[test]
fn compact_hits_keep_original_spelling_and_byte_overlap_is_not_a_match()
-> Result<(), Box<dyn std::error::Error>> {
    let policy = ClassificationPolicy::high_compliance();
    for (name, expected) in [
        ("X.BIRTH-date", "birth_date"),
        ("zipCode", "zip_code"),
        ("sex_age", "sex"),
    ] {
        let field = FieldDescriptor::new(name, FieldType::Integer, false)?;
        let hit = classify_field("orders", &field, policy);
        assert_eq!(hit.class, SecurityClass::QuasiId, "{name}");
        assert_eq!(hit.matched_token.as_deref(), Some(expected), "{name}");
    }

    // Same bytes as "email" in another order. No match means the unknown-text
    // policy must still apply, even with separators and non-ASCII input.
    for name in ["liame", "l-i_a.m/e", "λliame🟢", "___"] {
        let field = FieldDescriptor::new(name, FieldType::Text, false)?;
        let hit = classify_field("orders", &field, policy);
        assert_eq!(hit.matched_token, None, "{name}");
        assert_eq!(
            hit.rule,
            ClassificationRule::UnknownTextFailClosed,
            "{name}"
        );
        assert_eq!(hit.action, RedactionAction::DropFreeText, "{name}");
    }
    Ok(())
}
