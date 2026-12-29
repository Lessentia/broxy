use super::*;

#[test]
fn windowed_p3_preserves_every_pair_and_locked_range() -> Result<(), &'static str> {
    // 6. Full P3 translit coverage (>16 pairs, zero truncation), non-colliding stopwords
    // (`Jan Kowalski` / `May Lin` preserved; pure tech log markers filtered), and windowed P3
    // preserving exact UTF-8 byte projection and intact locked ranges on >512B texts.
    let tech_log = "Windows Loader Display Info Virtual Screen Texture Maximum.";
    assert!(
        build_p3_translit_view(tech_log, Genre::Business, &[]).is_none(),
        "pure technical/OS log markers must not trigger P3 translit"
    );
    for real_name in [
        "Please forward contract to Jan Kowalski.",
        "Assign ticket to May Lin.",
    ] {
        let nv = build_p3_translit_view(real_name, Genre::Business, &[])
            .ok_or("real Latin name must not be dropped by stopwords")?;
        assert_eq!(nv.spans.len(), 1);
    }
    // 17 pairs in a short 225-byte string: ALL 17 pairs must be projected (never capped at 16)!
    let seventeen_short = format!("{}Rustem Khairullin", "Ivan Petrov, ".repeat(16));
    assert!(seventeen_short.len() < 512);
    let sv_short = build_p3_translit_view(&seventeen_short, Genre::Business, &[])
        .ok_or("expected 17-pair short p3")?;
    assert_eq!(sv_short.spans.len(), 17);
    assert_eq!(
        sv_short.spans.last().map(|s| s.orig_sub.as_str()),
        Some("Rustem Khairullin")
    );
    // Windowed >512B doc with armored lock strictly straddling raw ±80B window boundary + UTF-8 boundaries.
    let pad = "service telemetry line ok. ".repeat(80);
    let locked_tok = concat!("{{", "ref:sec_a1b2}}");
    let spacer = "a".repeat(62);
    let long_doc =
        format!("{pad}Note {locked_tok} {spacer} Contact Rustem Khairullin tomorrow. {pad}");
    let long_locks = broxy_proxy::domain::gate2_proto::armored_ranges(&long_doc);
    let lock = long_locks.first().ok_or("expected single lock")?;
    assert_eq!(long_locks.len(), 1);
    let view = build_p3_translit_view(&long_doc, Genre::Business, &long_locks)
        .ok_or("expected windowed p3")?;
    assert!(
        view.cyrillic_text.len() < 400,
        "windowed P3 text must stay compact on long docs, got {} bytes",
        view.cyrillic_text.len()
    );
    assert_eq!(view.spans.len(), 1);
    let sp = view.spans.first().ok_or("windowed span")?;
    assert_eq!(sp.orig_sub, "Rustem Khairullin");
    assert_eq!(
        long_doc.get(sp.orig_range.clone()),
        Some("Rustem Khairullin")
    );
    assert_eq!(
        view.cyrillic_text.get(sp.cyr_range.clone()),
        Some(sp.cyr_sub.as_str())
    );
    let raw_ws = sp.orig_range.start.saturating_sub(80);
    assert!(
        lock.start < raw_ws && raw_ws < lock.end,
        "test must prove raw ±80B window cut ({raw_ws}) strictly intersects lock {lock:?}"
    );
    assert!(
        view.cyrillic_text.starts_with(locked_tok),
        "window boundary must expand outward to keep straddling locked range intact"
    );
    let mapped = select_translit_hits(
        &view,
        &long_locks,
        &[(sp.cyr_range.clone(), Kind::Person)],
        &[],
    )?;
    assert_eq!(
        mapped.first().map(|h| h.substring.as_str()),
        Some("Rustem Khairullin")
    );

    // Multibyte Cyrillic padding straddling raw ±80B window edges keeps valid UTF-8 & exact offsets.
    let cyr_pad = "тест строка кириллицы проверка текста. ".repeat(15);
    let utf8_doc = format!("{cyr_pad} Rustem Khairullin {cyr_pad}");
    let utf8_view = build_p3_translit_view(&utf8_doc, Genre::Business, &[])
        .ok_or("expected multibyte windowed p3")?;
    let usp = utf8_view.spans.first().ok_or("utf8 span")?;
    assert_eq!(usp.orig_sub, "Rustem Khairullin");
    assert_eq!(
        utf8_doc.get(usp.orig_range.clone()),
        Some("Rustem Khairullin")
    );
    assert_eq!(
        utf8_view.cyrillic_text.get(usp.cyr_range.clone()),
        Some(usp.cyr_sub.as_str())
    );
    assert!(!utf8_doc.is_char_boundary(usp.orig_range.start - 80));
    assert!(!utf8_doc.is_char_boundary(usp.orig_range.end + 80));

    // 3-word FIO stays one span without losing surname; 4+ consecutive names split 2+2 (0 lost)!
    let three_fio = "Forward Rustem Maratovich Khairullin tomorrow.";
    let tv3 = build_p3_translit_view(three_fio, Genre::Business, &[]).ok_or("3-word FIO p3")?;
    assert_eq!(tv3.spans.len(), 1);
    assert_eq!(
        tv3.spans.first().map(|s| s.orig_sub.as_str()),
        Some("Rustem Maratovich Khairullin")
    );
    let four_names = "Ivan Petrov Rustem Khairullin";
    let tv4 = build_p3_translit_view(four_names, Genre::Business, &[]).ok_or("4-word p3")?;
    assert_eq!(tv4.spans.len(), 2);
    let f0 = tv4.spans.first().ok_or("f0")?;
    let f1 = tv4.spans.get(1).ok_or("f1")?;
    assert_eq!(
        (f0.orig_sub.as_str(), f0.orig_range.clone()),
        ("Ivan Petrov", 0..11)
    );
    assert_eq!(
        (f1.orig_sub.as_str(), f1.orig_range.clone()),
        ("Rustem Khairullin", 12..29)
    );
    assert_eq!(four_names.get(f0.orig_range.clone()), Some("Ivan Petrov"));
    assert_eq!(
        four_names.get(f1.orig_range.clone()),
        Some("Rustem Khairullin")
    );
    assert_eq!(
        tv4.cyrillic_text.get(f0.cyr_range.clone()),
        Some(f0.cyr_sub.as_str())
    );
    assert_eq!(
        tv4.cyrillic_text.get(f1.cyr_range.clone()),
        Some(f1.cyr_sub.as_str())
    );
    let f_both = select_translit_hits(
        &tv4,
        &[],
        &[(f0.cyr_range.clone(), Kind::Person)],
        &[(f1.cyr_range.clone(), Kind::Person)],
    )?;
    let f_both_subs: Vec<&str> = f_both.iter().map(|h| h.substring.as_str()).collect();
    assert_eq!(f_both_subs, vec!["Ivan Petrov", "Rustem Khairullin"]);
    let f_second = select_translit_hits(&tv4, &[], &[], &[(f1.cyr_range.clone(), Kind::Person)])?;
    assert_eq!(f_second.len(), 1);
    assert_eq!(
        f_second.first().map(|h| h.substring.as_str()),
        Some("Rustem Khairullin")
    );

    let seventeen_long = format!("{pad}{seventeen_short} {pad}");
    let sv_long = build_p3_translit_view(&seventeen_long, Genre::Business, &[])
        .ok_or("expected 17-pair windowed p3")?;
    assert_eq!(sv_long.spans.len(), 17);
    assert_eq!(
        sv_long.spans.last().map(|s| s.orig_sub.as_str()),
        Some("Rustem Khairullin")
    );
    Ok(())
}
