# Wave 6C Results (`open-only-v2`) — Open-Only Decontamination, CPU Global-Tail (`L8..L11`), SmoothQuant `V7c + L05/L07` & Live Evaluation vs Frozen `R4`

- **Date (UTC):** `2026-12-26`
- **Base Commit:** `a0c0680cd39a1134963fbb9b5679e6f142b01d78` (prior commits `3d9488b7a87ebcba1e2ea9e976bafc4ebba06d53`, `a5a4eb8c10ed7eaa67634c8d87980ec5a71b6ac1`)
- **Branch:** `t3/broxy-6c-distillation-evaluation`
- **Verdict / Candidate Classification:** **`RESEARCH / DIAGNOSTIC CANDIDATE — NOT PROMOTED`** (`open_only_v2_diagnostic_not_promoted`; frozen `R4` remains active; `.broxy/ood-exam-v3/` remains closed)

---

## 0. Audit Disclosure, Provenance Trace & Separation from Prior Run

1. **Correction of prior `3d9488b7` `RESULTS-WAVE6C.md:21` false claim & exact artifact reuse boundary:**
   - The earlier run (`.broxy/wave6-ml/{triplets/triplets_clean.jsonl,cache_w6c_h8.pt,runs/*,models/student_w6c_v7c,eval/base_a0c0680c}`) called `tools/gate2_lab/r7/check_invariants_r7.py` (`default_protected_specs` / `load_protected_corpus` / `check_zero_leakage`), which **indirectly opened closed v2 `ood_audit.jsonl` and `ood_audit-pairs.jsonl`** and dropped `5` triplets against `Phase2B-ood-audit-715`, while also using obsolete `public4/controls.jsonl` and `bench-v2/` paths instead of actual evaluation corpora `local4/local.jsonl` and `bench-v2-r2/`.
   - Therefore, the earlier "`0` reads of `ood_audit*`" claim was **false** for that run. All `17` artifacts from that first run and `.broxy/wave6-ml/SHA256SUMS` are preserved unchanged strictly as historical records (`sha256sum -c .broxy/wave6-ml/SHA256SUMS` = `17/17 OK`).
   - **Exact boundary of what was reused vs NOT used in `open-only-v2`:**
     - **NOT used for `open-only-v2` training, export, or evaluation:** `.broxy/wave6-ml/triplets/{triplets_clean.jsonl,rows_clean.jsonl,decontamination_report.json}`, `.broxy/wave6-ml/cache_w6c_h8.pt`, `.broxy/wave6-ml/runs/*` (`run1`/`run2`), `.broxy/wave6-ml/models/student_w6c_v7c`, and `.broxy/wave6-ml/eval/base_a0c0680c`.
     - **Reused read-only inputs:** (a) pre-decontamination Stage 1 output `.broxy/wave6-ml/triplets/triplets_accepted.jsonl` (`6d334ae4...`, `3,736` triplets, produced before any decontamination) as the sole synthetic input to `open-only-v2` re-decontamination; and (b) the locally compiled base binary `.broxy/wave6-ml/bin/broxy-gate2d-base` (`5d321101...`, built from unmodified base commit `a0c0680c`) strictly for live daemon evaluation of frozen `R4` vs `open-only-v2`.
2. **Provenance trace up to Stage 1 `triplets_accepted.jsonl` (`3,736` accepted triplets):**
   - `.broxy/wave6-ml/triplets/triplets_accepted.jsonl` (`3,736` lines, SHA-256 `6d334ae494477432eeb218cc816d304e8995447e7e929449ed4153864f8fa98d`) was produced by Stage 1 (`--mode generate`) **before** decontamination.
   - Stage 1 read ONLY: `tools/gate2_lab/wave6_ml/prompt_triplets_6c.txt` (`22899fcb...`), `.broxy/public-ru-ood-v2/train_seeds.jsonl` (local outbound negative guard only), `.broxy/ambitious-tests-20261225/test3_oracles_zerocot/test3a/minimized_failures.jsonl` (local outbound negative guard only, never transmitted), and `tools/gate2_lab/flash4/transport.sh`. Stage 1 never opened `ood_audit*`, `.broxy/ood-exam-v3/`, or `canary-audit-v2.jsonl`.
   - Legacy `doc_id`/`seed_id`/`source_family_id` fields written during Stage 1 were cyclic ring tags from `train_seeds.jsonl` and are **NOT** document provenance; `open-only-v2` demotes them to `legacy_cyclic_ring_tag_not_provenance` and records confirmed provenance fields **`job_id`**, **`template_family`**, `stratum`, `sub_family`, and `origin_kind="synthetic_template_job"` across all `3,658` clean triplets (`10,974` rows). **`frame_id` is absent (`0/3658` triplets, `0/10974` rows)** in those re-decontaminated legacy rows (new `render_triplet()` code emits `frame_id`, but legacy Stage 1 accepted rows did not store it).
   - The `multinational_lowercase_chat` stratum (`701` triplets / `2,103` rows) represents **Russian-language lowercase chat with diverse multinational/regional personal names**, NOT multilingual prose. Exact character audit over all `2,103` rows (Unicode Cyrillic block `U+0400..U+04FF` excluding the 33 Russian letters `[А-ЯЁа-яё]`, i.e., `U+0410..U+044F`, `U+0401`, `U+0451`, via `jq -r 'select(.stratum=="multinational_lowercase_chat") | .text | explode[]' .broxy/wave6-ml/open-only-v2/triplets/rows_clean.jsonl`): **`1` occurrence of `1` non-Russian Cyrillic letter** (`1 × U+0456 'і'`).
3. **Budget accounting audit & permanent closure of paid campaign (zero new API calls or spend):**
   - Exact read-only integer nano-USD recomputation directly from raw verified `usage` × tariff across all `479` rows in `.broxy/wave6-ml/triplets/ledger.jsonl` (`479/479 ok`, `479/479 tier_at_call=offpeak`, `479` unique `job_id`, `479` unique `request_sha256`, `479` matching markers, `0` marker-vs-ledger digest mismatches, `0` retries, `0` saved raw API responses/reasoning):
     - Token totals: `prompt_cache_hit_tokens=305,280`, `prompt_cache_miss_tokens=256,511`, `completion_tokens=383,803`.
     - Exact Peak upper bound: **`539,348,580` nUSD (`$0.539348580 USD <= $1.00 USD`)** (summing legacy rounded `actual_peak_usd` gave `$0.539351`, `+2,420` nUSD float-rounding drift).
     - Exact Off-Peak actual spend: **`269,674,290` nUSD (`$0.269674290 USD`)** (summing legacy rounded `actual_tier_usd` gave `$0.269682`, `+7,710` nUSD float-rounding drift).
   - Hardening in `gen_triplets_6c.py`: the completed Wave 6C paid campaign is now **permanently CLOSED** (`PAID_CAMPAIGN_CLOSED=True`; `--mode generate`, `--mode pilot`, `execute_job()`, and paid reservation fail closed with zero transport execution, because `ceil(bytes/2)` is an estimate rather than a provable server-side token upper bound). Derived output `--out-dir` is decoupled from canonical registry `--campaign-dir` (`.broxy/wave6-ml/triplets`), accounting is recomputed in exact integer nUSD from verified `usage`, incomplete `usage` (even with legacy `status="ok"`) and overruns above initial reserve retain `max(reserve, known_actual, partial_usage)` across restarts, and `--mode audit-ledger` verifies the canonical ledger read-only without modifying `budget_summary.json`.
4. **Limitations & non-independence notice:**
   - `run_open_v2_globaltail` was trained from scratch on fresh `open-only-v2` data using the pre-fixed `run2` hyperparameters. Because those hyperparameters were chosen after observing diagnostic `run1` on `canary_dev_r7_v2`, this run is **NOT** claimed to be independent of prior DEV feedback.
   - Diagnostic refit calibration (`refitted_policy` / `refit_calibration`) uses a Python port of base `a0c0680c` Rust priors (`rust_priors_6c.py`) and is marked **`DIAGNOSTIC_ONLY_LEGACY_RUST_PRIORS`**; future pairing with Track 6B's binary MUST use frozen calibration (`--frozen-only`).

---

## 1. `open-only-v2` Pipeline Measurements (`.broxy/wave6-ml/open-only-v2/`)

### Stage 1 — Pure Open-Only Re-Decontamination of `triplets_accepted.jsonl`
- **Policy:** `open_only_allowlist_v2_zero_closed_audit_reads` (`30` open text corpora + `3` open Track 3 hash journals = `33` explicitly allowlisted open inputs with pre-loader `realpath` and pinned SHA-256 checks, zero `check_invariants_r7` dependency, zero `ood_audit*` / `ood-exam-v3` / `canary-audit-v2` reads; uses actual eval `local4/local.jsonl` and `bench-v2-r2/corpora/canary-dev-v2.jsonl`).
- **Yield:** `3,736` input accepted -> dropped `61` open-only 5-gram overlaps + `17` duplicate texts -> **`3,658` clean 3-way triplets (`10,974` rows)** (`total_exact_overlaps=0`, `total_5gram_overlaps=0`, `prompt_or_reasoning_leaks=0`).
- **By Stratum:** `icd10_plus_ref=715`, `multinational_lowercase_chat=701`, `regional_clean=652`, `adversarial_short_patterns=647`, `rf_republic_clean_signs=615`, `prose_tariff_med_boundary=328`.

### Stage 2 & 3 — Fresh `h_8` Cache, CPU Global-Tail (`L8..L11`) & Stratified SmoothQuant `V7c + L05/L07` Export
- **Fresh `h_8` cache (`.broxy/wave6-ml/open-only-v2/cache_open_v2_h8.pt`, `409.2 MiB`):** `15,464` compacted rows (`10,429` units) built in `972.38 s` from allowed R4 replay + `data7_v2_r3` (`39` `patient_condition` quarantined) + `3,658` `open-only-v2` triplets (`103` selective clean rows quarantined under Validity-Gated KD via frozen `R4-teacher V3`).
- **Stratified SmoothQuant calibration fix (`export_v7c_6c.py`):** replaced the old `stride=342` loop (which was divisible by `3` and selected `32 p` and `0` clean rows) with explicit stratified sampling across `(p, c1, c2)` and all `6` strata: **`{"c1": 11, "c2": 10, "p": 11}`** (`96 R4 train + 32 stratified w6c train`).

| Model / Variant | Runtime / Format | Size (MiB) | `recall_leaks` (`/128`) | `spanM` | `fullM` (`/44`) | `casL` (`/20`) | `clnFP` (`/128`) | `fastExit` | `p85` / `p95` Δ | `T*` | Strict DEV Gate |
|---|---|---:|---:|---:|---:|---:|---:|---:|---|---:|:---:|
| `R4-student` FP32 init | Frozen baseline | `131.22` | `45` | `65` | `15` | `1` | `4` | `0.9531` | `-9.354 / -6.866` | `6.625` | FAIL |
| `R4-student` PROD INT8 | ORT 1.32.0 | `33.235` | `53` | `81` | `22` | `1` | `4` | `0.9453` | `-8.53 / —` | `6.625` | FAIL |
| *Historical diag.* `run1` selected `step 813` *(lam 0.9829/0.9991)* | FP32 (`353.4s`) | `131.22` | `28` | `38` | `5` | `0` | `1` | `0.9922` | `-9.930 / -9.236` | `4.375` | FAIL (`leaks`) |
| *Historical diag.* `run1` final `step 1084` *(lam 1.0132/1.0920)* | FP32 (`480.9s`) | `131.22` | `30` | `42` | `4` | `0` | `1` | `0.9922` | `-10.236 / -9.323` | `4.375` | FAIL (`leaks`) |
| **`open-only-v2` `run_open_v2_globaltail` (`step 583`)** | FP32 (`290.3s`, tot `635.5s`) | `131.22` | **`14`** | `19` | **`3`** | **`0`** | **`1`** | **`0.9688`** | `-9.293 / -7.458` | `3.000` | **PASS** |
| **`open-only-v2` `student_open_v2_v7c` (ORT 1.32.0)** | `V7c+L05/L07` (`α=0.5/0.65`) | **`34.683`** | **`12`** | **`18`** | **`7`** | **`0`** | **`1`** | **`0.9688`** | **`-9.105 / -7.108`** | **`2.500`** | **PASS** |

- *Working hypothesis (not proven causally):* the lower `recall_leaks` under `run2` hyperparameters relative to historical `run1` (`step 813`: `28`, `step 1084`: `30`) is plausibly associated with reducing clean loss dominance (`risk_clean_mult 1.40 -> 0.65`, lower Primal-Dual `lamC/lamB`, `d7_oversample 2 -> 3`, `risk_pos_cap 2.5 -> 3.5`), though individual factors were not ablated separately.
- **Export parity (`student_open_v2_v7c/parity4.json`):** `MatMulInteger=46`, `FP32_MatMul=30`, `excluded_effective_nodes=["/bio/MatMul", "/risk/Gemm_MatMul", "/base/layers.5/mlp/Wo/MatMul", "/base/layers.7/mlp/Wo/MatMul"]`, `verified_zero_excluded_quantized=true`, `max_float_delta=1.41e-5`, `max_fp32_bio_diff=7.87e-6`, `val.jsonl` ORT 1.32 `token_changes=43/2696 (1.59%)`, `risk_changes=0`, `token_rmse=0.1249`, `risk_rmse=0.0966`, **`risk_max_abs=0.3768`**, `gate_passed_ort132=true`, `gate_passed_ort_py=true`.

---

## 2. Fresh Live Evaluation vs Frozen `R4` on Local `broxy-gate2d` (`a0c0680c`)

Fresh run (`resume_enabled=false`, `teacher_cache_hit=false`, `total_wall_s=1323.4s`) on `.broxy/wave6-ml/bin/broxy-gate2d-base` (`5d321101...`) paired with frozen `R4-teacher` (`d507950d...`) and `libonnxruntime.so.1.32.0` (`4213d6d8...`).
- **Pre-patch SHA-256 of executed evaluation code (recorded in `.broxy/wave6-ml/open-only-v2/eval_executed_code_pre_patch.sha256`):**
  - `eval_wave6c.py`: `de59c07dbd6ee72cb877e8db24ab71d3a5136aeb92b27249a123d7ca9ccf0d18`
  - `corpora_6c.py`: `3612b06b388ba5baeb0c9ab3713a7ec30f2a6dd558654a48c8cac6ebdf8ef35a`
  - `rust_priors_6c.py`: `8fbd0d3a5d953eda30ac87b092c044eed817932ad1302a0e70423d446ade240b`
  - `ort132_6c.py`: `8bdcaeac8ad09efa99bb101fb3e22f08715c710a413a32dc21e61ef7300eacaa`
- **Post-patch code hardening (old sealed reports intentionally NOT rewritten; `resume_enabled=false`, `teacher_cache_hit=false`):** `_validate_cached_latency_phase` requires exact 2-pass KiB + max consistency across all 4 `(model, stage)` pairs; `eval_wave6c.py:_code_manifest_sha256()` now also hashes imported `tools/gate2_lab/r7/viterbi_r7.py`; `loaded_content_sha256` and `cascade_cal_*` inputs are included in phase contracts; `test_wave6_ml.py` is 100% standalone using `$TMPDIR` synthetic fixtures.

| Suite / Metric (Cascade) | Frozen `R4` Baseline | `open-only-v2` (Frozen R4 Cal) | `open-only-v2` (Diagnostic Refit Cal) | Row Diff (Frozen Cal: `+fix / -reg`) |
|---|---|---|---|---|
| Calibration `T=[small, base]` · drift | `[3.75, 3.125]` | `[3.75, 3.125]` (frozen) | `[3.0, 3.125]` (`-20.0%`, `0` alarms) | `t_safe_low=0.0020`, `0` CRC leaks |
| `doctor_ok` · full-sweep `VmHWM` KiB (`<=524288`) | `True` · `496896 KiB` (`485.25 MiB`) | `True` · `495664 KiB` (`484.05 MiB`) | `True` · `490152 KiB` (`478.66 MiB`) | All `within_limit=true` |
| `canary_dev_r7_v2` leaks · FP · F | `36/128 · 18/128 · F=60` | **`23/128`** · `18/128` · `F=62` | **`21/128`** · `24/128` · `F=62` | pos `+15/-2`, cln `+0/-0` (refit `-6`) |
| `canary_dev_v2` leaks · FP · F | `5/128 · 9/128 · F=79` | **`3/128`** · `9/128` · `F=79` | **`2/128`** · `11/128` · `F=79` | pos `+4/-2`, cln `+0/-0` (refit `-2`) |
| `canary_audit_v2` *(post-train benchmark)* | `10/116 · 11/140 · F=82` | **`6/116`** · `13/140` · `F=85` | **`6/116`** · `14/140` · `F=85` | pos **`+4/-0`**, cln `+2/-4` |
| `ood_cal` FP (`/580`) · `S/U` · F | `90 (44S/46U) · F=324` | `94 (55S/39U) · F=299` | `108 (57S/51U) · F=299` | cln `+1/-5` (refit `+0/-18`) |
| `ood_cal-pairs` miss (`/108`) · ctrl FP | `4/108 · 52/108` | **`1/108`** · `53/108` | **`1/108`** · `56/108` | pos **`+3/-0`**, cln `+0/-1` (`-4` refit) |
| `public4` over (`/519`) · F | `25/519 · F=271` | `50/519 · F=244` (`+25`) | `55/519 · F=244` (`+30`) | **REG:** cln `+3/-28` (refit `+2/-32`) |
| `public88` over (`/88`) | `6/88` | `8/88` | `9/88` | cln `+1/-3` |
| `E2` sealed G1+2 (`/91`) · bsl/sql | `0/91 (blk=4) · 0/0` | **`0/91 (blk=2) · 0/0`** | **`0/91 (blk=2) · 0/0`** | `0` leaks, `0` BSL/SQL FP |
| `BSL/SQL` E2 (`/37`) · `bsl_sql_clean` (`/37`) | `0/37 · 0/37` | `0/37 · 0/37` | `0/37 · 0/37` | `0` regressions |
| `E3` leaks (`/340`) · `kept%` | `5/340 · 50.71%` | `5/340 · 45.66%` | `5/340 · 45.23%` | pos `+1/-1` |
| `E4_152` (`/160`) · `E4_raw` (`/172`) · cln (`/76`) | `52/160 · 61/172 · 27/76` *(Z: 4 init / 3 unres)* | **`34/160 · 44/172`** · `32/76` *(Z: 6 init / 3 unres)* | **`27/160 · 37/172`** · `32/76` *(Z: 5 init / 3 unres)* | pos `+23/-6` (refit `+27/-3`), cln `+0/-5` (refit `+1/-6`) |
| `E5` leaks (`/60`) · clean FP (`/59`) | `5/60 · 3/59` | `5/60 · 7/59` | **`3/60`** · `7/59` | pos `+1/-1` (refit `+3/-1`), cln `+0/-4` |
| `E6` leaks (`/60`) · clean FP (`/58`) | `3/60 · 4/58` | `3/60 · 7/58` | `3/60 · 8/58` | pos `+0/-0`, cln `+0/-3` |
| `E7` leaks (`/78`) · clean FP (`/78`) · F | `0/78 · 7/78 · F=58` | **`0/78 · 6/78`** · `F=61` | **`0/78 · 6/78`** · `F=61` | cln `+4/-3` |
| `Diagonal` leaks (`/400`) · clean (`/400`) · CFR | `5/400 · 66/400 · 0.8225` | **`1/400`** · `120/400 · 0.6975` | **`0/400`** · `120/400 · 0.7000` | pos `+5/-1`, **REG:** cln `+0/-54` |

### Separate Local Synthetic Controls (Non-Holdout)
- `local_synthetic_lowercase_chat_30` (20 pos / 10 cln): `R4` `leak=7/20, fp=0/10` -> `open-only-v2` **`leak=2/20, fp=0/10`** (`+5/-0` pos).
- `local_synthetic_rf_signs_16` (16 clean signs): `R4` `fp=13/16, F=0/16` -> `open-only-v2` `fp=14/16, F=0/16` (`+0/-1`, `11/16` `Blocked/C` via frozen `R4-teacher`).

### Isolated 2-Pass Mirrored 120-Doc Latency & Exact-KiB `VmHWM` (`loadavg 6.66–7.68`)
- **Latency interval definition:** end-to-end single-request UDS round-trip (`socket.connect` + JSON send + `broxy-gate2d` inference/routing + full JSON recv, `time.perf_counter_ns` in microseconds `/ 1000.0`; excludes daemon startup, measured after 5 warmup docs).
- **What happened to `E4` `Z` timeouts:** in the earlier historical run, baseline `R4` had `2` unresolved `Z` timeouts (`e4-red-clean-781`, `e4-red-clean-2818`), both clean (`pos: false`) rows that fail-closed to `uncertain` (`Blocked` -> counted in `clean_over`/`clean_blk`, NOT `leaked`). In the fresh `open-only-v2` run, `E4` had **`4 / 6 / 5` initial `Z` timeouts** (`baseline / cand_frozen / cand_refit`) and **`3 / 3 / 3` unresolved `Z` timeouts** — these are **different outcomes**, NOT identical timeout behavior:
  - Under **frozen R4 calibration**, there were **zero changed final `Z` row outcomes** (`E4 clean`: `0` fixes, `5` regressions: `27 -> 32/76`).
  - Under **diagnostic refit calibration**, **`e4-red-clean-1373` changed `Blocked/Z -> Kept/S`** (`1` clean fix), while **`6` clean rows regressed** (`e4-red-clean-2535`, `604`, `1125`, `1790`, `2816`, `1987`), giving refit `E4 clean = +1` fix and `-6` regressions (net `+5`, `27 -> 32/76`).

| Stage | Baseline `R4` p50/p95/mean · max `VmHWM` KiB (`pass1, pass2`) | `open-only-v2` p50/p95/mean · max `VmHWM` KiB (`pass1, pass2`) | Limit (`524288 KiB`) |
|---|---|---|---|
| **Cascade** | `58.06 / 204.39 / 71.98 ms` · `488176 KiB` (`[482120, 488176]`) · `F=44` | **`45.21 / 139.99 / 58.04 ms`** · **`478908 KiB`** (`[478908, 475212]`) · `F=39` | PASS (`<= 524288 KiB`) |
| **Precision** | `58.89 / 188.29 / 74.43 ms` · `489024 KiB` (`[489024, 487388]`) | `63.31 / 240.30 / 87.47 ms` · `491996 KiB` (`[480716, 491996]`) | PASS (`<= 524288 KiB`) |

### Honest Regressions Blocking Live Promotion
1. **`Diagonal` clean over-blocking:** `66/400 -> 120/400` (`+54` clean FP, CFR `0.8225 -> 0.6975` frozen / `0.7000` refit) plus `1` frozen-cal pos regression (`diag-104-r1-priv`, resolved under refit).
2. **`public4` clean FP:** `25/519 -> 50/519` frozen (`+25`: `+3/-28`) and `55/519` refit (`+30`: `+2/-32`), `F: 271 -> 244`.
3. **`E4 raw` row-level regressions:** `6` positive regressions under frozen cal (`e4-red-pii-2347`, `e4-hive-domain-pii-S-SUPPORT-706`, `e4-red-pii-617`, `e4-hive-domain-pii-S-SUPPORT-775`, `e4-hive-domain-pii-S-TELECOM-877`, `e4-hive-entity-pii-TOKEN-847`, outweighed by `+23` fixes) / `3` under refit (`2347`, `617`, `877`, vs `+27` fixes); clean FP `27 -> 32/76` (`+0/-5` under frozen cal with `0` changed final `Z`, and `+1/-6` under diagnostic refit where `e4-red-clean-1373` moved `Blocked/Z -> Kept/S`).
4. **Other row-level regressions:** `ood_cal` `+4` frozen (`90 -> 94`, `-7` `U`) / `+18` refit (`108`), `E5` `+1/-1` pos (`e5-b-051`) and `+4` clean FP (`3 -> 7/59`), `E6` `+3` clean FP (`4 -> 7/58` / `8/58`), `E3` `+1/-1` (`e3-21e40d9c...`), `canary_dev_v2` `+4/-2` (`dev-s2-sens-20`, `dev-s3-priv-19`), `canary_dev_r7_v2` `+15/-2` (`011`, `087`), `public88` `6 -> 8/9`, `canary_audit_v2` clean `+2/-4` (`11 -> 13/140`), `rf_signs_16` `13 -> 14/16`.

---

## 3. Reproducible Commands (Fresh Output Dirs Only, Standard RAMshift, No `--quick`)

All commands write ONLY to a **fresh output directory** (never overwriting `.broxy/wave6-ml/open-only-v2/` or any sealed `SHA256SUMS` manifest) and run through standard RAMshift (`--wait-seconds 600 --pool 2 --max-seconds 1800`, without `--quick`):

```bash
# 1. Track 6B frozen-calibration comparison (recommended for arbitrary local broxy-gate2d binaries)
bash tools/gate2_lab/wave6_ml/run_eval_binary.sh \
    /path/to/broxy-gate2d-6b \
    .broxy/wave6-ml/open-only-v2/models/student_open_v2_v7c \
    .broxy/wave6-ml/repro-track6b-frozen \
    --frozen-only

# 2. Standalone offline test suite (zero root-clone, external-data, paid-ledger, key, or network deps)
~/.local/bin/vint-ramshift --wait-seconds 600 --pool 2 --max-seconds 1800 -- \
    uv run --project tools/gate2_lab/cpu_export --locked --offline python3 -OB \
    tools/gate2_lab/wave6_ml/test_wave6_ml.py

# 3. Read-only exact integer nUSD audit of the closed 479-call paid campaign ledger (writes 0 files)
~/.local/bin/vint-ramshift --wait-seconds 600 --pool 2 --max-seconds 1800 -- \
    uv run --project tools/gate2_lab/cpu_export --locked --offline python3 -OB \
    tools/gate2_lab/wave6_ml/gen_triplets_6c.py \
    --mode audit-ledger --campaign-dir .broxy/wave6-ml/triplets

# 4. Open-only re-decontamination into a FRESH directory (read-only from canonical triplets_accepted.jsonl)
~/.local/bin/vint-ramshift --wait-seconds 600 --pool 2 --max-seconds 1800 -- \
    uv run --project tools/gate2_lab/cpu_export --locked --offline python3 -OB \
    tools/gate2_lab/wave6_ml/gen_triplets_6c.py \
    --mode decontaminate \
    --input-triplets .broxy/wave6-ml/triplets/triplets_accepted.jsonl \
    --out-dir .broxy/wave6-ml/repro-decon-fresh/triplets --no-v3-check
```

---

## 4. Local Artifact Manifests (Gitignored, Not Committed) & Safe Rollback

### `open-only-v2` Artifacts (`.broxy/wave6-ml/open-only-v2/SHA256SUMS`)

| Artifact | Exact SHA-256 |
|---|---|
| Input `.broxy/wave6-ml/triplets/triplets_accepted.jsonl` (`3,736`) | `6d334ae494477432eeb218cc816d304e8995447e7e929449ed4153864f8fa98d` |
| Input `.broxy/wave6-ml/bin/broxy-gate2d-base` | `5d321101ff8b48f43dbed8e6f7a5d41c86d23ba5b96604d5b15b48edf4daf1ab` |
| `.broxy/wave6-ml/open-only-v2/triplets/triplets_clean.jsonl` | `d7b538777071e00bbf031d42bcdf28ed3c74aee081e3169cab373dfa553075d4` |
| `.broxy/wave6-ml/open-only-v2/triplets/rows_clean.jsonl` | `c6b0f7cda3f3a48ab0b556cc46f901649506d9f09f653cea0336c7f4c26fb3cf` |
| `.broxy/wave6-ml/open-only-v2/triplets/decontamination_report.json` | `7741216dd8420b4fbe54a03c886336acbf3cb6045eb5d6d43177ca99254cee25` |
| `.broxy/wave6-ml/open-only-v2/cache_open_v2_h8.pt` | `4e217ed40c56e229d8cfb08854d2d76f418582c8ab9f21ad118545c2efb9046a` |
| `.broxy/wave6-ml/open-only-v2/cache_open_v2_h8.summary.json` | `70f53a36a828cbb950ed3b505cbf017fa3993e0828cdad8c9f5e381e940867c7` |
| `.broxy/wave6-ml/open-only-v2/runs/run_open_v2_globaltail/student.safetensors` | `6d8d8fa5ce68ef8f71e350234b51cc9dceba9f8d8d950b458420ef5cd01a2e64` |
| `.broxy/wave6-ml/open-only-v2/runs/run_open_v2_globaltail/train_report.json` | `e20ebe0a7288795e040133a161671ef32b3cf96edcbb792a37acd9075909b7f4` |
| `.broxy/wave6-ml/open-only-v2/models/student_open_v2_v7c/model.onnx` | `86eeea4692dfe8d79e9816262d8f3a53fc5ec537266106a9653a6912038338fc` |
| `.broxy/wave6-ml/open-only-v2/models/student_open_v2_v7c/policy.json` | `1d4e42aad3bd7f035f75c982b98e09f4062774350133102b9310bcdd6fde9dda` |
| `.broxy/wave6-ml/open-only-v2/models/student_open_v2_v7c/tokenizer.json` | `a648622822a938fca174540ec4bf7753541cb4130aaf52b120b186d33fae6ee6` |
| `.broxy/wave6-ml/open-only-v2/models/student_open_v2_v7c/parity4.json` | `c24100b3cd07201eed74742de64088cdf01a21238afcc6b3bbdc0bcd3cd2b227` |
| `.broxy/wave6-ml/open-only-v2/eval/base_a0c0680c/comparison_report.json` | `f15ac283e046a7cf3ff78cf3b4234edb5a54a6b514e600d72c6400635bfb231d` |
| `.broxy/wave6-ml/open-only-v2/eval/base_a0c0680c/row_diffs.json` | `819fb0c446a43d9089aaaa7b2e6b9e36fcee54e713e94237590c9722b367f532` |
| `.broxy/wave6-ml/open-only-v2/eval/base_a0c0680c/COMPARISON.md` | `790a00a52664ae436ae3d87ca58bd149bb1a016765d5b393c44cf26c81e0e3e5` |
| `.broxy/wave6-ml/open-only-v2/eval_executed_code_pre_patch.sha256` | `3af7596c928323db45a6394d5f2601e95b6ae071d107bf32a8677d5dbe7ad623` |

- **Historical manifest (`.broxy/wave6-ml/SHA256SUMS`):** all `17` original files verified unchanged (`17/17 OK`).
- **Safe Rollback (preserves git history & local research artifacts):**
  - Live contour (`~/.local/share/broxy/current`), `.broxy/gate2-candidate/`, `crates/`, and `.broxy/ood-exam-v3/` are untouched; frozen `R4` remains active.
  - To undo Wave 6C code/docs commits safely without losing history or research artifacts, revert the Track 6C commits in reverse chronological order with `git revert --no-commit <head-sha> a5a4eb8c10ed7eaa67634c8d87980ec5a71b6ac1 3d9488b7a87ebcba1e2ea9e976bafc4ebba06d53 && git commit -m "revert(wave6c): roll back Track 6C lab toolkit"` (preserving `.broxy/wave6-ml/` local research artifacts intact for audit).
