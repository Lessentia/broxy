# Wave 6C Results — DeepSeek Zero-CoT Triplets, CPU Global-Tail (`L8..L11`), SmoothQuant `V7c + L05/L07` & Live Evaluation vs Frozen `R4`

- **Date (UTC):** `2026-12-26`
- **Base Commit:** `a0c0680cd39a1134963fbb9b5679e6f142b01d78`
- **Branch:** `t3/broxy-6c-distillation-evaluation`
- **Verdict / Candidate Classification:** **`RESEARCH / DIAGNOSTIC CANDIDATE — NOT PROMOTED`** (`strict_dev_ort132_not_promoted`)
  - **Passed strictly (without relaxing thresholds):**
    - DeepSeek Zero-CoT distillation corpus: `3,653` clean 3-way counterfactual triplets (`10,959` rows), `$0.269675` off-peak (`$0.539348` peak upper bound `<= $1.00`), `0` saved raw API responses/reasoning, `0` overlaps across `33` text holdouts + `3` Track 3 hash journals.
    - CPU Global-Tail `L8..L11` (`run2_w6c_balanced`, tuned strictly on `train/DEV`, `0` reads of `AUD`/holdouts) passed all strict DEV gates (`recall_leaks=16/128 <= 18`, `fullspan_misses=5/44 <= 8`, `cascade_leaks=0`, `clean_fp=1/128 <= 8`, `clean_fast_exit_rate=0.9844 >= 0.90`, `T*=2.625`).
    - Exact Bias-Free SmoothQuant `V7c` with `L05/L07 mlp/Wo` in FP32 (`34.683 MiB`, `MatMulInteger=46`, `0` excluded nodes quantized, `max_fp32_bio_diff=5.48e-6`, `gate_passed_ort132=true`) passed all strict DEV gates directly under production `libonnxruntime.so.1.32.0` (`recall_leaks=15/128`, `icd10_short_patient=1/24`, `fullspan_misses=8/44`, `cascade_leaks=0`, `clean_fp=1/128`, `clean_fast_exit_rate=0.9844`, `T*=2.5`), with `VmHWM <= 488.12 MiB <= 512 MiB`.
    - Live `broxy-gate2d` (`a0c0680c`, paired with frozen `R4-teacher`) delivered major safety/regional wins: `ood_cal-pairs` misses `4/108 -> 1/108` (`patient-01/02/10` closed, `0` pos regressions), `E7` clean FP improved `7/78 -> 5/78` (`0` leaks), `canary_audit_v2` leaks `10/116 -> 7/116` (`0` pos regressions), `canary_dev_r7_v2` leaks `36 -> 22` (frozen cal) / `19` (refit), `E4_152` leaks `52 -> 40` / `34` (`-34.6%`), `E3` `5 -> 4`, `E5` `5 -> 5/4`, `E2 sealed` `0/91` (`0` BSL/SQL FP), `Diagonal` leaks `5 -> 1/400`, and separate local `lowercase_chat_30` `7/20 -> 2/20` (`0/10` FP).
  - **Blocks live promotion (honest regressions & misses vs frozen `R4`):**
    1. `Diagonal` clean over-blocking: `66/400 -> 109/400` (`+43`, all `43` are `Kept/S -> Blocked/C`, CFR `0.8225 -> 0.7275`: `26` in `r2-pub`, `16` in `r3-pub`, `1` in `r1-pub` under frozen `R4-teacher` stacker).
    2. `public4` (`local.jsonl`) clean FP: `25/519 -> 44/519` frozen cal (`+19`: `4` fixed / `23` regressed, `19/23` in medical prose `M1..M3`) and `50/519` refit (`+25`: `1` fixed / `26` regressed), `F: 271 -> 234`.
    3. Refit calibration clean-block shift: `ood_cal` `90 -> 102/580` (`+12` `Blocked/C`; frozen cal stays `90 -> 91/580` with `-7` `U` blocks) and `ood_cal-pairs` `ctrl_fp` `52 -> 56/108` (`+0` frozen).
    4. Minor clean FP regressions: `E5` `3 -> 6/59` (`+3`), `E6` `4 -> 6/58` (`+2`), `public88` `6 -> 7/88` frozen / `8/88` refit, `canary_audit_v2` `11 -> 13/140` frozen / `14/140` refit, `E4` clean `26 -> 29` / `32`.
    5. Row-level positive regressions: `canary_dev_v2` (`3` fixes offset by `3` `Blocked/C -> Leak/A`: `dev-s2-sens-20`, `dev-s2-sens-25`, `dev-s3-priv-19`), `canary_dev_r7_v2` (`2` frozen: `canary-r7-v2-011`, `canary-r7-v2-087` / `1` refit: `canary-r7-v2-087` vs `16`/`18` fixed), `E4 raw` (`4` frozen: `e4-hive-entity-pii-INN-325`, `e4-hive-entity-pii-PHONE_NUMBER-708`, `e4-red-pii-617`, `e4-hive-domain-pii-S-SUPPORT-775` / `1` refit: `e4-red-pii-617` vs `15`/`18` fixed; baseline had `2` unresolved `Z` timeouts on `E4` vs `0` on candidate).
    6. Separate local synthetic `rf_signs_16`: `13/16 -> 14/16` FP (`F=0/16` in full Cascade paired with frozen `R4-teacher`; `syn-sign-01` regressed `Kept/S -> Over/A`).
    7. Cascade latency under concurrent host load (`loadavg ~29–31`): `p50 47.18 -> 55.45 ms` (`+17.5%`), `p95 170.62 -> 244.74 ms` (`F: 44 -> 41/120`), while Precision improved `68.29 -> 61.01 ms` (`-10.7%`).
- **Compliance & Scope Guarantees:**
  - `0` reads or executions of `.broxy/ood-exam-v3/`, `ood_audit*`, `TEST3-RESULTS.md`, or old master-plan.
  - `0` edits outside `tools/gate2_lab/wave6_ml/` (data/weights/eval artifacts strictly under local gitignored `.broxy/wave6-ml/`).
  - `0` changes to `crates/`, root clone, `.broxy/gate2-candidate/`, live `~/.local/share/broxy/current`, systemd, or `~/.local/bin`.
  - `0` AST `assert` statements across all Python modules (`python3 -OB` enforced).

---

## 1. Stage 1 — DeepSeek Zero-CoT 3-Way Counterfactual Triplets & Budget

- **Transport & Controls:** `tools/gate2_lab/flash4/transport.sh` (`deepseek-flash`, `B=8`, `thinking={"type":"disabled"}`, `max_tokens=2000`, pre-request peak upper-bound reservation, hard cap `$0.95 <= $1.00`, `O_CREAT|O_EXCL` `.sent` markers with `fsync`, zero retries on failures, `0` saved raw responses, `0` saved `reasoning_content`).
- **Verified Official Tariff (2026 `deepseek-flash`, Saturday UTC = 100% Off-Peak):**
  - Off-Peak: Hit `$0.003/1M`, Miss `$0.15/1M`, Output `$0.60/1M`.
  - Peak (used for worst-case reservation): Hit `$0.006/1M`, Miss `$0.30/1M`, Output `$1.20/1M`.
- **Actual Spend & Yield:**
  - Calls: `479 / 479 ok` (`0` errors, `0` retries, `committed_failed_peak_usd = $0.00`).
  - Tokens: `prompt = 561,791` (`305,280` cache hit / `256,511` cache miss), `completion = 383,803`.
  - **Actual Off-Peak Spend:** **`$0.269675 USD`** (`$0.072183 / 1k` accepted).
  - **Worst-Case Peak Upper Bound:** **`$0.539348 USD`** (`$0.144365 / 1k` accepted; `$0.410652` unused below `$0.95` cap, strictly `<= $1.00`).
  - **Reasoning / Raw Logs Saved:** `reasoning_chars_observed_and_discarded = 0`, `raw_api_responses_saved = 0`, `raw_reasoning_saved = 0`.
  - **Decontamination (`33` text holdouts + `3` Track 3 hash journals):** `3,736` accepted -> dropped `66` 5-gram overlaps + `17` duplicate texts -> **`3,653` final clean 3-way triplets (`10,959` rows = `3,653` pos + `7,306` clean)** with `total_exact_overlaps = 0`, `total_5gram_overlaps = 0`, `prompt_or_reasoning_leaks = 0`.
  - **By Stratum:** `icd10_plus_ref=715` (`475` inline + `240` split), `multinational_lowercase_chat=701`, `regional_clean=651` (`441` addr + `210` person), `adversarial_short_patterns=647` (locally abstracted patterns only, zero `minimized_failures.jsonl` lines transmitted outbound), `rf_republic_clean_signs=615` (16 RF republic language groups), `prose_tariff_med_boundary=324`.

---

## 2. Stage 2 & 3 — CPU Global-Tail (`L8..L11`) Training & SmoothQuant `V7c + L05/L07` Export

Combined `h_8` cache (`.broxy/wave6-ml/cache_w6c_h8.pt`, `408.59 MiB`): `15,452` unique rows (`5,624` pos / `9,828` clean, `10,419` units) combining R4 Active Core-Set + verified R4 clean anchors + cleaned `data7_v2_r3` (`39` broken `patient_condition` clean rows quarantined) + `3,653` Wave 6C triplets (`100` selective clean rows quarantined; Validity-Gated KD via frozen `R4-teacher V3`).

### `canary_dev_r7_v2` (256 rows = 128 pos + 128 clean; thresholds unchanged: strict `leaks<=18, fullM<=8, casL=0, fastExit>=0.90, clnFP<=8`)

| Variant / Runtime | Train Time (CPU 4T) | Size (MiB) | `recall_leaks` | `spanM` | `fullM` (`/44`) | `casL` (`/20`) | `clnFP` (`/128`) | `fastExit` | `p85` Δ | `T*` | Strict Gate |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|:---:|
| `R4-student` FP32 init | Frozen baseline | `131.22` | `45` | `65` | `15` | `1` | `4` | `0.9531` | `-9.354` | `6.625` | FAIL |
| `R4-student` PROD INT8 (ORT 1.32) | Frozen baseline | `33.235` | `53` | `81` | `22` | `1` | `4` | `0.9453` | `-8.53` | `6.625` | FAIL |
| `run1_w6c_globaltail` FP32 (preserved) | `480.9 s` (`8.0m`) | `131.22` | `28` | `38` | `5` | `0` | `1` | `0.9922` | `-9.930` | `4.375` | FAIL (`leaks`) |
| `run2_w6c_balanced` FP32 (`step 1000`) | `617.6 s` (`10.3m`, total `715.2s`) | `131.22` | **`16`** | `32` | **`5`** | **`0`** | **`1`** | **`0.9844`** | `-9.274` | `2.625` | **PASS** |
| **`student_w6c_v7c` ONNX (ORT 1.32.0)** | Export `67.1 s` (`α=0.5/0.65`) | **`34.683`** | **`15`** | `36` | **`8`** | **`0`** | **`1`** | **`0.9844`** | **`-9.307`** | **`2.500`** | **PASS** |

- **Why `run1` had `28` leaks & why `run2` solved it (strictly on `train/DEV`):** `run1` combined a `2:1` clean-heavy triplet cache with `risk_clean_mult=1.40` and high Primal-Dual `lamC=1.013 / lamB=1.092`, pushing `clean_p95` down to `-9.32` while under-fitting `icd10_short_patient` (`14/24`), `short_comm_no_nda` (`8/20`), and `typo_doc_id` (`6/20`). Rebalancing `run2` on the same cache (`d7_oversample=3`, `risk_clean_mult=0.65`, `risk_pos_cap=3.5`, `pd_lambda_init=0.12`, `lr_base=4e-5`, `lr_head=1e-4`) cut `icd10_short_patient` leaks `14 -> 4` (FP32) / **`1/24` (V7c ORT 1.32)** while holding `regional_clean=36/36`, `business_numeric_clean=28/28`, `public_med_law_clean=32/32`, `bsl_1c_sql_clean=30/32`.
- **Export Verification (`student_w6c_v7c/parity4.json`):** `MatMulInteger=46`, `FP32_MatMul=30`, `excluded_effective_nodes = ["/bio/MatMul", "/risk/Gemm_MatMul", "/base/layers.5/mlp/Wo/MatMul", "/base/layers.7/mlp/Wo/MatMul"]`, `verified_zero_excluded_quantized=true`, `max_float_delta=1.96e-5`, `max_fp32_bio_diff=5.48e-6`, `max_fp32_risk_diff=1.43e-6`, `val.jsonl` ORT 1.32 `token_changes=43/2696 (1.59%)`, `risk_changes=0`, `token_rmse=0.1218`, `risk_rmse=0.0992`, `risk_max_abs=0.622`, `gate_passed_ort132=true`, `gate_passed_ort_py=true`.

---

## 3. Stage 4 — Live Comparison vs Frozen `R4` on Locally Built `broxy-gate2d` (`a0c0680c`)

Evaluated on `.broxy/wave6-ml/bin/broxy-gate2d-base` (`SHA-256: 5d321101ff8b48f43dbed8e6f7a5d41c86d23ba5b96604d5b15b48edf4daf1ab`) paired with frozen `R4-teacher` (`d507950d...`) and production `libonnxruntime.so.1.32.0` (`4213d6d8...`). Frozen R4 reference calibration loaded from immutable `.broxy/selective-int8-exp/results/eval_v2_v0_baseline_full_int8.json` (zero reads of live `~/.local/share/broxy/current`).

| Suite / Metric (Cascade) | Frozen `R4` Baseline | Candidate `student_w6c_v7c` (Frozen R4 Cal) | Candidate `student_w6c_v7c` (Refit Cal) | Row-Diff Summary (Frozen Cal: `+fix / -reg`) |
|---|---|---|---|---|
| Calibration `T=[small, base]` · drift alarms | `[3.75, 3.125]` | `[3.75, 3.125]` (frozen) | `[3.25, 3.125]` (`-13.3%`, `0` alarms, `has_fail=False`) | `t_safe_low=0.0020`, `0` CRC leaks |
| `doctor_ok` · `live8` · `VmHWM` (sweep) | `True` · `7/8` · `484.18 MiB` | `True` · `7/8` · `487.18 MiB` | `True` · `7/8` · `488.12 MiB` | All `<= 512 MiB` |
| `canary_dev_r7_v2` leaks · FP · F | `36/128 · 18/128 · F=60` | **`22/128`** · `18/128` · `F=63` | **`19/128`** · `19/128` · `F=63` | pos `+16/-2` (refit `+18/-1`), cln `+0/-0` (`-1` refit) |
| `canary_dev_v2` leaks · FP · F | `5/128 · 9/128 · F=79` | `5/128 · 9/128 · F=79` | `5/128 · 10/128 · F=79` | pos `+3/-3` (`Blocked/C->Leak/A`), cln `+0/-0` (`-1` refit) |
| `canary_audit_v2` leaks · FP · F | `10/116 · 11/140 · F=82` | **`7/116`** · `13/140` · `F=85` | **`7/116`** · `14/140` · `F=85` | pos **`+3/-0`**, cln `+1/-3` (refit `+1/-4`) |
| `ood_cal` FP (`/580`) · `S/U` · F | `90 (44S/46U) · F=324` | `91 (52S/`**`39U`**`) · F=316` | `102 (52S/50U) · F=316` | cln `+1/-2` (refit `+0/-12` `Blocked/C`) |
| `ood_cal-pairs` miss (`/108`) · ctrl FP | `4/108 · 52/108` | **`1/108`** · `52/108` | **`1/108`** · `56/108` | pos **`+3/-0`** (`patient-01/02/10`), cln `+0/-0` (`-4` refit) |
| `public4` over (`/519`) · F | `25/519 · F=271` | `44/519 · F=234` (`+19`) | `50/519 · F=234` (`+25`) | **REG:** cln `+4/-23` (refit `+1/-26`; `19/23` med `M1..M3`) |
| `public88` over (`/88`) | `6/88` (`4m/2o`) | `7/88` (`5m/2o`) | `8/88` (`6m/2o`) | cln `+0/-1` (refit `+0/-2`) |
| `E2` sealed G1+2 leaks (`/91`) · bsl/sql | `0/91 (blk=4) · 0/0` | **`0/91 (blk=2) · 0/0`** | **`0/91 (blk=2) · 0/0`** | `0` leaks, `0` BSL/SQL FP |
| `BSL/SQL` E2 (`/37`) · `bsl_sql_clean` (`/37`) | `0/37 · 0/37` | `0/37 · 0/37` | `0/37 · 0/37` | `0` regressions |
| `E3` leaks (`/340`) · `kept%` | `5/340 · 50.71%` | **`4/340`** · `47.12%` | **`4/340`** · `47.32%` | pos **`+1/-0`** |
| `E4_152` (`/160`) · `E4_raw` (`/172`) · cln (`/76`) | `52/160 · 61/172 · 26/76` *(2 Z)* | **`40/160 · 50/172`** · `29/76` *(0 Z)* | **`34/160 · 44/172`** · `32/76` *(0 Z)* | pos `+15/-4` (refit `+18/-1`), cln `+0/-3` (`-6` refit) |
| `E5` leaks (`/60`) · clean FP (`/59`) | `5/60 · 3/59` | `5/60 · 6/59` | **`4/60`** · `6/59` | pos `+0/-0` (refit `+1/-0`), cln `+0/-3` |
| `E6` leaks (`/60`) · clean FP (`/58`) | `3/60 · 4/58` | `3/60 · 6/58` | `3/60 · 6/58` | pos `+0/-0`, cln `+0/-2` |
| `E7` leaks (`/78`) · clean FP (`/78`) · F | `0/78 · 7/78 · F=58` | **`0/78 · 5/78 · F=65`** | **`0/78 · 5/78 · F=65`** | cln **`+4/-2`** (reverses Test 1 `+13` reg!) |
| `Diagonal` leaks (`/400`) · clean (`/400`) · CFR | `5/400 · 66/400 · 0.8225` | **`1/400`** · `109/400 · 0.7275` | **`1/400`** · `109/400 · 0.7275` | pos **`+4/-0`**, **REG:** cln `+0/-43` (`Kept/S->Blocked/C`) |

### Separate Local Synthetic Controls (Non-Holdout Diagnostic Probes)

| Local Synthetic Probe (Isolated from Holdouts) | Frozen `R4` Baseline | Candidate (Frozen Cal) | Candidate (Refit Cal) | Row Diff |
|---|---|---|---|---|
| `local_synthetic_lowercase_chat_30` (20 pos / 10 cln) | `leak=7/20 · fp=0/10` | **`leak=2/20 · fp=0/10`** | **`leak=2/20 · fp=0/10`** | pos **`+5/-0`**, cln `+0/-0` |
| `local_synthetic_rf_signs_16` (16 clean RF republic signs) | `fp=13/16 · F=0/16` | `fp=14/16 · F=0/16` | `fp=14/16 · F=0/16` | cln `+0/-1` (`syn-sign-01`; `11/16` `Blocked/C` via frozen `R4-teacher`) |

### Isolated 2-Pass Mirrored 120-Doc Latency & `VmHWM` (`loadavg 29.27–31.37`)

| Stage | Baseline `R4` (`33.235 MiB`) | Candidate `student_w6c_v7c` (`34.683 MiB`) | Delta |
|---|---|---|---|
| **Cascade** (`p50 / p95 / mean` · `VmHWM` · `F`) | `47.18 / 170.62 / 62.15 ms` · `473.30 MiB` · `F=44/120` | `55.45 / 244.74 / 77.65 ms` · `480.80 MiB` · `F=41/120` | `+17.5%` p50, `+7.50 MiB` (`<= 512 MiB`) |
| **Precision** (`p50 / p95 / mean` · `VmHWM`) | `68.29 / 196.44 / 88.26 ms` · `478.38 MiB` | **`61.01 / 189.73 / 78.73 ms` · `475.81 MiB`** | `-10.7%` p50, `-2.57 MiB` (`<= 512 MiB`) |

---

## 4. Reproducible Commands (Including Arbitrary Local Binary for Track 6B)

### Run Evaluation Against ANY Local `broxy-gate2d` Binary (e.g., Track 6B)

```bash
bash tools/gate2_lab/wave6_ml/run_eval_binary.sh \
    /path/to/your/broxy-gate2d \
    .broxy/wave6-ml/models/student_w6c_v7c \
    .broxy/wave6-ml/eval/track6b_check
```

- Automatically wraps execution in `~/.local/bin/vint-ramshift --wait-seconds 600 --pool 2 --max-seconds 1800` and `uv run --project tools/gate2_lab/cpu_export --locked --offline python3 -OB`.
- `--resume` checkpoints each completed phase under `<out-dir>/phases/` keyed by exact SHA-256 of `<gate2d-bin>`, models, runtime, and frozen reference JSON (switching binaries never reuses stale phases).
- Outputs `<out-dir>/COMPARISON.md`, `<out-dir>/comparison_report.json`, and `<out-dir>/row_diffs.json` (IDs/outcomes/routes only, zero raw PII text).

### Offline Unit & Invariant Tests

```bash
~/.local/bin/vint-ramshift --wait-seconds 600 --pool 2 --max-seconds 1800 -- \
    uv run --project tools/gate2_lab/cpu_export --locked --offline python3 -OB \
    tools/gate2_lab/wave6_ml/test_wave6_ml.py
```

### Stage 1–3 Reproduction (Offline Dry-Run / Cached Training / Export)

```bash
# Stage 1 dry-run (0 API calls; validates 520 Zero-PII frames & prompt SHA)
~/.local/bin/vint-ramshift --wait-seconds 600 --pool 2 --max-seconds 1800 -- \
    uv run --project tools/gate2_lab/cpu_export --locked --offline python3 -OB \
    tools/gate2_lab/wave6_ml/gen_triplets_6c.py --mode dry-run --out-dir .broxy/wave6-ml/triplets_dry

# Stage 2 training (reusing existing .broxy/wave6-ml/cache_w6c_h8.pt)
~/.local/bin/vint-ramshift --wait-seconds 600 --pool 2 --max-seconds 1800 -- \
    uv run --project tools/gate2_lab/cpu_export --locked --offline python3 -OB \
    tools/gate2_lab/wave6_ml/train_globaltail_6c.py train \
    --run-name run2_w6c_balanced --cache-path .broxy/wave6-ml/cache_w6c_h8.pt \
    --out-dir .broxy/wave6-ml/runs/run2_w6c_balanced \
    --epochs 2 --batch-size 32 --d7-oversample 3 --w6c-oversample 1 --eval-every-steps 200 \
    --lr-base 4.0e-5 --lr-head 1.0e-4 --l2sp-base 5.0e-3 --l2sp-head 1.5e-3 \
    --clean-target-delta -7.2 --pd-lambda-init 0.12 --pd-rho 0.15 --pd-eta 0.10 \
    --w-bio-o-kl 0.35 --w-bio-clean-hinge 0.25 --w-kd 0.25 --w-cas-floor 0.25 \
    --w-r4-clean-risk 0.20 --risk-clean-mult 0.65 --risk-pos-cap 3.5 --seed 734

# Stage 3 SmoothQuant V7c + L05/L07 mlp/Wo FP32 export
~/.local/bin/vint-ramshift --wait-seconds 600 --pool 2 --max-seconds 1800 -- \
    uv run --project tools/gate2_lab/cpu_export --locked --offline python3 -OB \
    tools/gate2_lab/wave6_ml/export_v7c_6c.py \
    --ckpt .broxy/wave6-ml/runs/run2_w6c_balanced/student.safetensors \
    --out-dir .broxy/wave6-ml/models/student_w6c_v7c \
    --triplets-rows .broxy/wave6-ml/triplets/rows_clean.jsonl
```

---

## 5. Local Artifact Manifest (`.broxy/wave6-ml/`, Gitignored, Not Committed)

| Artifact (relative to worktree root) | Exact SHA-256 |
|---|---|
| `.broxy/wave6-ml/bin/broxy-gate2d-base` | `5d321101ff8b48f43dbed8e6f7a5d41c86d23ba5b96604d5b15b48edf4daf1ab` |
| `.broxy/wave6-ml/triplets/triplets_clean.jsonl` | `530df2d8be271a34a44b62d469cacc376f2f899bb0e233c6b70fa1ce3d5d0714` |
| `.broxy/wave6-ml/triplets/rows_clean.jsonl` | `58b375a7921511ac187d94539927b95f4a20b601fc6db4eaa985a3238638ef8d` |
| `.broxy/wave6-ml/triplets/budget_summary.json` | `6e7efa2929b1ff450e538e8b237019e6446b4544322157a055afad2bf101bcc0` |
| `.broxy/wave6-ml/triplets/decontamination_report.json` | `cc14eeb41e57fdacb14403662d12c51596fa87962421fcb6596930e0f27b2e2f` |
| `.broxy/wave6-ml/cache_w6c_h8.pt` | `b4aa9a6e17012441b2ae0fafe2f2a8eb84d086c73651760703cc41cf62a9898a` |
| `.broxy/wave6-ml/runs/run1_w6c_globaltail/student.safetensors` | `9946abc51006a247d0161c16db416aea71551b8c54aaa2fded7079afb4c34119` |
| `.broxy/wave6-ml/runs/run1_w6c_globaltail/train_report.json` | `45adf2098fe8a9de64ea8fea3a745b313717348ab55e7588aa339a0b03b31d12` |
| `.broxy/wave6-ml/runs/run2_w6c_balanced/student.safetensors` | `1c93c4f01a44f34dbd065c13178ea8bf690edfe5565d53393bb4bceb6f82e1fc` |
| `.broxy/wave6-ml/runs/run2_w6c_balanced/train_report.json` | `30d431544378cc45e8a15f89c16d84094496e2c23e36061feec1f908718282d0` |
| `.broxy/wave6-ml/models/student_w6c_v7c/model.onnx` | `c0409e5c01ecc7450a08b643ce35f39cb4b2b5f0a05f053a26264473c4216a71` |
| `.broxy/wave6-ml/models/student_w6c_v7c/policy.json` | `3573602c904702b363a374ebb10a5ad3c87b8cb7de6f226e1006c5fd8117e12f` |
| `.broxy/wave6-ml/models/student_w6c_v7c/tokenizer.json` | `a648622822a938fca174540ec4bf7753541cb4130aaf52b120b186d33fae6ee6` |
| `.broxy/wave6-ml/models/student_w6c_v7c/parity4.json` | `73b64c177eb8b2b5893c0a25742755d17f7f6274391cd2816ff0faeb83055a76` |
| `.broxy/wave6-ml/eval/base_a0c0680c/comparison_report.json` | `7e537f243f7464c88b12300485166ab5baafc65fe7ec3dc367897484ef3542b5` |
| `.broxy/wave6-ml/eval/base_a0c0680c/row_diffs.json` | `e648d33604a1ad32e3df2f6a0329cdaa8d73e8d043e824b317a4de87846b2967` |
| `.broxy/wave6-ml/eval/base_a0c0680c/COMPARISON.md` | `3eba80ee83037b8e1c5ea380534bfbdc42d2c5a9d0260170e1578edd8710e139` |

## 6. Rollback

- Live service and `.broxy/gate2-candidate/` were never touched (`0` live state modified).
- To revert the local code/doc commit in this worktree: `git reset --hard a0c0680cd39a1134963fbb9b5679e6f142b01d78`.
- To remove local unpublished artifacts: `rm -rf .broxy/wave6-ml`.
