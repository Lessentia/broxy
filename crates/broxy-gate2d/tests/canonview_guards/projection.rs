use super::*;

#[test]
fn canonview_p1_and_p3_exact_byte_projection_disambiguates_collisions_and_enforces_locks()
-> Result<(), &'static str> {
    fn hit_pairs(hits: &[Hit]) -> Vec<(&str, Kind)> {
        hits.iter()
            .map(|h| (h.substring.as_str(), h.kind))
            .collect()
    }

    // 0. P0 Latin/Cyrillic homoglyph collision (`Ивaнов` with Latin 'a' vs `Иванов` Cyrillic 'а').
    let raw_p0 = "Ивaнов встретил Иванов";
    let norm_p0 = broxy_ru_pii::domain::orthography::normalize(raw_p0, &[])?;
    assert_eq!(norm_p0.text(), "Иванов встретил Иванов");
    let p0_first_end = "Иванов".len();
    let p0_second_start = norm_p0.text().rfind("Иванов").ok_or("second Ivanov")?;
    let p0_second_end = p0_second_start + "Иванов".len();
    let p0_only_first =
        project_normalized_spans(raw_p0, &norm_p0, vec![(0..p0_first_end, Kind::Person)])?;
    assert_eq!(
        hit_pairs(&p0_only_first),
        vec![("Ивaнов", Kind::Person)],
        "P0 occurrence 1 must map ONLY to Latin-a Ивaнов, never Cyrillic Иванов"
    );
    let p0_only_second = project_normalized_spans(
        raw_p0,
        &norm_p0,
        vec![(p0_second_start..p0_second_end, Kind::Person)],
    )?;
    assert_eq!(
        hit_pairs(&p0_only_second),
        vec![("Иванов", Kind::Person)],
        "P0 occurrence 2 must map ONLY to Cyrillic Иванов, never Latin-a Ивaнов"
    );
    let p0_lock_raw = "Ивaнов @P1 Иванов";
    let p0_locks = broxy_proxy::domain::gate2_proto::armored_ranges(p0_lock_raw);
    let p0_lock_view = broxy_ru_pii::domain::orthography::normalize(p0_lock_raw, &p0_locks)?;
    let p0_lock_pos = p0_lock_view.text().find("@P1").ok_or("p0 lock pos")?;
    let p0_lock_second = p0_lock_view.text().rfind("Иванов").ok_or("p0 second pos")?;
    assert_eq!(
        hit_pairs(&project_normalized_spans(
            p0_lock_raw,
            &p0_lock_view,
            vec![(0..p0_first_end, Kind::Person)]
        )?),
        vec![("Ивaнов", Kind::Person)]
    );
    assert_eq!(
        hit_pairs(&project_normalized_spans(
            p0_lock_raw,
            &p0_lock_view,
            vec![(
                p0_lock_second..p0_lock_second + "Иванов".len(),
                Kind::Person
            )]
        )?),
        vec![("Иванов", Kind::Person)]
    );
    assert!(
        project_normalized_spans(
            p0_lock_raw,
            &p0_lock_view,
            vec![(p0_lock_pos..p0_lock_pos + 3, Kind::Person)]
        )
        .is_err(),
        "P0 span touching armored lock must fail closed"
    );

    // 1. P1 collision: `Әлия` and `Алия` both normalize to `Алия` in `CanonView`.
    let raw = "Әлия встретила Алия";
    let canon = normalize_p0_p1(raw, &[])?;
    assert_eq!(canon.text(), "Алия встретила Алия");
    let first_end = "Алия".len();
    let second_start = canon.text().rfind("Алия").ok_or("second Aliya")?;
    let second_end = second_start + "Алия".len();

    let only_first = project_canon_spans(raw, &canon, vec![(0..first_end, Kind::Person)])?;
    assert_eq!(
        hit_pairs(&only_first),
        vec![("Әлия", Kind::Person)],
        "selecting occurrence 1 must map ONLY to Әлия, never Алия"
    );

    let only_second =
        project_canon_spans(raw, &canon, vec![(second_start..second_end, Kind::Person)])?;
    assert_eq!(
        hit_pairs(&only_second),
        vec![("Алия", Kind::Person)],
        "selecting occurrence 2 must map ONLY to Алия, never Әлия"
    );

    let both = project_canon_spans(
        raw,
        &canon,
        vec![
            (0..first_end, Kind::Person),
            (second_start..second_end, Kind::Person),
        ],
    )?;
    assert_eq!(both.len(), 2);

    // 2. Armored lock enforcement alongside P1 collision.
    let with_lock = "Әлия @P1 Алия";
    let locks = broxy_proxy::domain::gate2_proto::armored_ranges(with_lock);
    let canon_lock = normalize_p0_p1(with_lock, &locks)?;
    let lock_pos = canon_lock.text().find("@P1").ok_or("lock pos")?;
    let second_l = canon_lock.text().rfind("Алия").ok_or("second pos")?;
    let lock_first =
        project_canon_spans(with_lock, &canon_lock, vec![(0..first_end, Kind::Person)])?;
    assert_eq!(hit_pairs(&lock_first), vec![("Әлия", Kind::Person)]);
    let lock_second = project_canon_spans(
        with_lock,
        &canon_lock,
        vec![(second_l..second_l + "Алия".len(), Kind::Person)],
    )?;
    assert_eq!(hit_pairs(&lock_second), vec![("Алия", Kind::Person)]);
    assert!(
        project_canon_spans(
            with_lock,
            &canon_lock,
            vec![(lock_pos..lock_pos + 3, Kind::Person)]
        )
        .is_err(),
        "span touching armored lock must fail closed"
    );

    // 3. P3 translit exact byte-range disambiguation (`Ali Khan` vs `Ali Khanov`) + lock rejection.
    let p3_text = "Please call Ali Khan and Ali Khanov today.";
    let p3_view =
        build_p3_translit_view(p3_text, Genre::Business, &[]).ok_or("expected p3 view")?;
    assert_eq!(p3_view.spans.len(), 2);
    let sp0 = p3_view.spans.first().ok_or("sp0")?;
    let sp1 = p3_view.spans.get(1).ok_or("sp1")?;
    assert_eq!(sp0.orig_sub, "Ali Khan");
    assert_eq!(sp1.orig_sub, "Ali Khanov");
    assert!(sp1.cyr_sub.contains(&sp0.cyr_sub));

    let hit_only_sp0 =
        select_translit_hits(&p3_view, &[], &[(sp0.cyr_range.clone(), Kind::Person)], &[])?;
    assert_eq!(hit_pairs(&hit_only_sp0), vec![("Ali Khan", Kind::Person)]);
    let hit_only_sp1 =
        select_translit_hits(&p3_view, &[], &[], &[(sp1.cyr_range.clone(), Kind::Person)])?;
    assert_eq!(hit_pairs(&hit_only_sp1), vec![("Ali Khanov", Kind::Person)]);
    // Partial prefix overlap (`Али`) inside span 0 must NOT spill onto span 1!
    let partial_sp0 = sp0.cyr_range.start..sp0.cyr_range.start + "Али".len();
    let hit_partial = select_translit_hits(&p3_view, &[], &[(partial_sp0, Kind::Person)], &[])?;
    assert_eq!(hit_pairs(&hit_partial), vec![("Ali Khan", Kind::Person)]);
    // Lock overlapping matched original span fails closed, while unlocked span succeeds!
    let fake_lock_on_sp1 = vec![sp1.orig_range.clone()];
    assert!(
        select_translit_hits(
            &p3_view,
            &fake_lock_on_sp1,
            &[(sp1.cyr_range.clone(), Kind::Person)],
            &[]
        )
        .is_err()
    );
    let unlocked_sp0 = select_translit_hits(
        &p3_view,
        &fake_lock_on_sp1,
        &[(sp0.cyr_range.clone(), Kind::Person)],
        &[],
    )?;
    assert_eq!(hit_pairs(&unlocked_sp0), vec![("Ali Khan", Kind::Person)]);
    Ok(())
}
