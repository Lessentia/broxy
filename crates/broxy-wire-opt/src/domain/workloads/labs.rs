use super::LabSample;

pub(super) fn build_lab_samples() -> Vec<LabSample> {
    let patients = [
        (
            "env_c301",
            "c1000000-0000-4000-8000-000000000101",
            "7745123456789012",
        ),
        (
            "env_c302",
            "c1000000-0000-4000-8000-000000000102",
            "7745987654321098",
        ),
        (
            "env_c303",
            "c1000000-0000-4000-8000-000000000103",
            "5012345678901234",
        ),
        (
            "env_c304",
            "c1000000-0000-4000-8000-000000000104",
            "7809112233445566",
        ),
    ];
    let specs: [(&str, &str, i64, i64, [i64; 5]); 4] = [
        ("СРБ (CRP)", "мг/л", 0, 50, [680, 420, 210, 85, 32]),
        (
            "Креатинин",
            "мкмоль/л",
            620,
            1060,
            [940, 1020, 1180, 1290, 1010],
        ),
        ("Лейкоциты", "10^9/л", 40, 90, [142, 118, 96, 81, 68]),
        ("Глюкоза", "ммоль/л", 39, 61, [74, 69, 62, 57, 54]),
    ];
    let days: [(u16, &str, u8); 5] = [
        (0, "2026-10-03T08:15:00+03:00", 1),
        (3, "2026-10-06T08:20:00+03:00", 1),
        (7, "2026-10-10T09:00:00+03:00", 2),
        (14, "2026-10-17T08:45:00+03:00", 2),
        (21, "2026-10-24T10:10:00+03:00", 3),
    ];
    let mut rows = Vec::new();
    for (p_idx, (ptag, puuid, oms)) in patients.iter().enumerate() {
        for (d_idx, (offset, iso, batch)) in days.iter().enumerate() {
            if p_idx == 3 && *batch == 1 {
                continue;
            }
            for (m_idx, (marker, unit, lo, hi, curve)) in specs.iter().enumerate() {
                let adj = match (p_idx, m_idx) {
                    (0, 1) => 0,
                    (1, 1) if d_idx >= 2 => 260,
                    (2, 0) => -220,
                    (3, 2) => 35,
                    _ => i64::try_from(p_idx).unwrap_or(0) * 5,
                };
                let Some(&base_val) = curve.get(d_idx) else {
                    continue;
                };
                let val = (base_val + adj).max(10);
                let flag = if val > *hi {
                    if val > *hi * 2 { "HH" } else { "H" }
                } else if val < *lo {
                    "L"
                } else {
                    "N"
                };
                rows.push(LabSample {
                    batch: *batch,
                    patient_tag: (*ptag).to_string(),
                    patient_uuid: (*puuid).to_string(),
                    oms_number: (*oms).to_string(),
                    encounter_uuid: format!(
                        "d2000000-0000-4000-8000-00000000{:02}{:02}",
                        p_idx + 1,
                        offset
                    ),
                    semd_iso: (*iso).to_string(),
                    day_offset: *offset,
                    marker: (*marker).to_string(),
                    unit: (*unit).to_string(),
                    value_tenths: val,
                    ref_low_tenths: *lo,
                    ref_high_tenths: *hi,
                    flag: flag.to_string(),
                    note: if flag == "HH" {
                        "Выраженное отклонение по СЭМД"
                    } else {
                        "Плановый контроль"
                    }
                    .to_string(),
                });
            }
        }
    }
    rows
}
