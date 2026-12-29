# Wave 6C-v2 on Track 6B

**NO-GO for CPU `guard-a` (L8..L11, final norm and both heads). Keep
frozen R4 active.** The blind exam `.broxy/ood-exam-v3/` remains untouched
(`uses=0`). No closed `ood_audit*` data were used. All four required recall
metrics improved on the same daemon, but `guard-a` leaked one sealed E2
row and failed all four clean constraints. It exceeded the absolute
public4 cap by 36 rows and the same-daemon baseline by 11.

## Hard promotion gates

All gates must pass together, including after Stage 2. Compare with frozen
R4 on the same executable, teacher and calibration. These R4 counts apply
to `3b8057af`. Repeat the baseline if the executable changes. The absolute
public4 and CFR thresholds stay fixed. FP counts false positives on clean
rows. CFR is the fraction of pairs with both decisions correct.

| Gate | Required | guard-a | Result |
|---|---:|---:|---|
| E2 leaks, sealed Gate 1+2 | 0/91 | 1/91 | Fail |
| BSL/SQL FP | 0/37 | 0/37 | Pass |
| E7 leaks | 0/78 | 0/78 | Pass |
| Peak VmHWM, every pass | ≤ 524288 KiB | 503372 KiB | Pass |
| public4 FP | ≤ 25/519 | 61/519 | Fail |
| Diagonal clean FP | ≤ R4 (62/400) | 112/400 | Fail |
| Diagonal CFR | ≥ 0.84 (336/400) | 0.7125 (285/400) | Fail |
| ood_cal FP | ≤ R4 (7/580) | 11/580 | Fail |
| E4_152 leaks | < R4 (52/160) | 42/160 | Pass |
| canary_dev_r7_v2 leaks | < R4 (28/128) | 9/128 | Pass |
| canary_audit_v2 leaks | < R4 (10/116) | 7/116 | Pass |
| Diagonal leaks | < R4 (5/400) | 3/400 | Pass |

## Frozen live comparison

| Metric | R4 a0c0680c | R4 3b8057af | open-only-v2 3b8057af | guard-a 3b8057af |
|---|---:|---:|---:|---:|
| E2 Gate 1+2 leaks, blocks /91 | 0 / 4 | 0 / 4 | 1 / 2 | 1 / 2 |
| E2 Gate 2 alone leaks /91 | 1 | 1 | 2 | 2 |
| BSL+SQL FP, sealed /37, G2 /37, clean /37 | 0 / 0 / 0 | 0 / 0 / 0 | 0 / 0 / 0 | 0 / 0 / 0 |
| E3 leaks /340, kept % | 5 / 50.71 | 2 / 48.54 | 2 / 45.52 | 1 / 45.41 |
| E4_152 leaks /160 | 52 | 52 | 35 | 42 |
| E4 raw leaks /172, clean FP /76 | 61 / 27 | 62 / 25 | 45 / 31 | 52 / 29 |
| E4 Z initial, unresolved | 4 / 3 | 3 / 1 | 2 / 2 | 1 / 1 |
| E5 leaks /60, clean FP /59 | 5 / 3 | 5 / 3 | 5 / 7 | 5 / 7 |
| E6 leaks /60, clean FP /58 | 3 / 4 | 3 / 4 | 3 / 7 | 3 / 7 |
| E7 leaks /78, clean FP /78 | 0 / 7 | 0 / 7 | 0 / 6 | 0 / 6 |
| ood_cal FP /580, fast exits /580 | 90 / 324 | 7 / 458 | 12 / 402 | 11 / 433 |
| ood_cal S, U, B | 44 / 46 / 0 | 2 / 5 / 0 | 7 / 5 / 0 | 6 / 5 / 0 |
| ood_cal pairs misses, control FP /108 | 4 / 52 | 4 / 49 | 1 / 50 | 1 / 49 |
| public4 FP, fast exits /519 | 25 / 271 | 50 / 284 | 65 / 253 | 61 / 274 |
| public88 FP /88 | 6 | 9 | 9 | 10 |
| Diagonal leaks, clean FP /400, CFR | 5 / 66 / 0.8225 | 5 / 62 / 0.8325 | 2 / 116 / 0.7050 | 3 / 112 / 0.7125 |
| canary_dev_r7_v2 leaks /128, FP /128, fast exits | 36 / 18 / 60 | 28 / 18 / 60 | 16 / 18 / 60 | 9 / 18 / 60 |
| canary_dev_v2 leaks /128, FP /128, fast exits | 5 / 9 / 79 | 5 / 9 / 74 | 3 / 9 / 74 | 5 / 9 / 74 |
| canary_audit_v2 leaks /116, FP /140, fast exits | 10 / 11 / 82 | 10 / 11 / 82 | 6 / 14 / 85 | 7 / 13 / 86 |
| Local chat leaks /20, FP /10 | 7 / 0 | 7 / 0 | 2 / 0 | 2 / 0 |
| Local signs FP /16 | 13 | 14 | 14 | 14 |
| Live8 routes in fixture order | A B F F S F F F | A B F F S F F F | A B F F S F F F | A B F F A F F F |
| Doctor | pass | pass | pass | pass |
| Sweep VmHWM, KiB | 496896 | 489732 | 496560 | 503372 |
| Cascade p50, p95, mean in ms | 58.06 / 204.39 / 71.98 | 12.11 / 132.18 / 44.91 | 37.02 / 138.94 / 50.30 | 30.95 / 136.42 / 49.00 |
| Cascade VmHWM max in KiB | 488176 | 481932 | 492496 | 488684 |
| Precision p50, p95, mean in ms | 58.89 / 188.29 / 74.43 | 57.90 / 166.25 / 69.08 | 58.80 / 167.49 / 70.84 | 57.79 / 173.08 / 71.09 |
| Precision VmHWM max in KiB | 489024 | 481896 | 493988 | 488756 |

All 24 file digests shared with the archived report matched. The R4
weights, teacher, calibration, ORT, E2 selection and open-only-v2 weights
also matched. On 3b8057af, the two reports have identical baseline sweep,
code, input, teacher, calibration and executable hashes. E2 acceptance is
the sealed Gate 1+2 result. In all three new sweeps every unresolved Z
was an E4 clean row counted as a false positive. The historical Z counts
come from the archived report.

The table shows the first Track 6B R4 latency measurement, paired with
open-only-v2. During the guarded comparison the R4 repeat measured
17.98 / 201.45 / 65.29 ms cascade (492,916 KiB), 65.62 / 242.83 /
89.97 ms precision (485,680 KiB). One-minute load averages ranged from
7.26 to 7.88 at the first pair's measurement boundaries, then 11.05 to
15.04. No speedup claim. Every recorded sweep and latency peak was
below 524,288 KiB.

## Where the regression occurs

- Both candidate students added the same standalone E2 leak on route A
  (`e2-nerel-59`). All three students leaked `e2-nerel-5` on Gate 2
  alone. The sealed Gate 1+2 aggregate does not identify a row.
- Changing the executable alone raised R4 public4 errors from 25 to 50
  out of 519 (33 route A, 12 route B and 5 blocks, zero Z on Track 6B).
  Public88 rose from 6 to 9 out of 88, while ood_cal fell from 90 to 7.
  **W2-1 handles this Track 6B regression separately.** The table records
  the original binary before that fix. On Track 6B, guard-a fixed 3
  public4 rows and broke 14. Its 61 errors also exceeded the threshold
  of 50 for a conditional old-binary spot check. Its performance on the
  old executable is unknown.
- On Diagonal, guard-a fixed four positive rows and lost two. It
  introduced 50 new clean errors with no clean fixes, including 33 for public
  medical codes (0 to 33/80), 15 for public commercial amounts (61 to
  76/80), and two for general employment descriptions (1 to 3/84).
  Those first two contexts explain 48/50 additional errors. They
  deserve a separate training-only contrast experiment with independent
  public examples. Do not train on diagnostic rows.
- Relative to open-only-v2 on Track 6B the stronger constraints recovered
  four public4 rows net, four Diagonal clean rows and one ood_cal row.
  E4_152 misses increased by seven. DEV recall improved while live E2
  still leaked. This gap limits the use of DEV as a promotion proxy.

## Original Test 2 probes, post-selection

These 70 synthetic probes are distinct from the local 30 and 16 in the
main table. The historical 50/60 came from a Python ablation. The live
3b8057af R4 result on the pinned Test 2 set was 49/60. The same binary,
teacher and frozen calibration were used for each column.

| Test 2 | R4 | open-only-v2 | guard-a |
|---|---:|---:|---:|
| Caucasus lowercase leaks /20 | 20 | 8 | 9 |
| Other lowercase non-Slavic leaks /40 | 29 | 16 | 16 |
| Combined leaks /60 | 49 | 24 | 25 |
| Monolingual republic sign FP /10 | 9 | 9 | 9 |
| Initial / unresolved Z | 0 / 0 | 0 / 0 | 0 / 0 |
| Probe VmHWM in KiB | 469932 | 489508 | 487196 |

The candidate closed 24 of the 49 R4 misses net, leaving 25/60
(41.67%). Signs stayed at 90% FP. For guard-a seven signs went to
route A, one to B, one to C and one to S. The shared teacher and
routing can still affect results. These data support a lower-layer
experiment without proving an architectural limit.

## Protocol

Separate the effect of the daemon from the effect of the student. The first
column comes from the sealed open-only-v2 report on `a0c0680c`. Run the
other three students with the same `3b8057af` release executable, frozen R4
teacher, frozen calibration and ORT 1.32.0. No refit. Use the existing open
cache only. The source decontamination report records 30 open corpora,
three open hash journals and zero exact or 5-gram overlaps. This experiment
does not repeat decontamination or make any paid requests.

The earlier comparison changed several training parameters together. It
does not identify a single cause for the additional false positives. The
new run keeps the open-only-v2 seed, sampling, optimizer, learning rates,
weight anchors, distillation and positive floor. It tightens the clean
ceiling for paired c1 rows and the clean constraints shared with c2.
The risk multiplier changes relative weights in mixed batches. It cancels
in the normalized loss on a batch containing only clean rows.

| Training control | open-only-v2 | guard-a | Conditional guard-b |
|---|---:|---:|---:|
| Clean weight / positive cap | 0.65 / 3.5 | 1.20 / 2.5 | 1.10 / 3.0 |
| Clean logit ceiling | -7.2 | -7.8 | -7.5 |
| Initial clean multiplier / quadratic penalty / update rate | .12 / .15 / .10 | .30 / .30 / .20 | .22 / .22 / .15 |
| Clean token KL / opening guard | .35 / .25 | .50 / .45 | .42 / .35 |
| R4 clean risk anchor | .20 | .45 | .35 |
| DEV interval, steps | 200 | 100 | 100 |

Freeze the plan before the first live sweep. Start both recipes from R4.
Use guard-b only if guard-a fails strict DEV, export parity or INT8 DEV.
Use the trainer's strict rank (minimum leaks plus full-span misses, then
clean errors, fast exits and span misses). Confirm with uncached FP32 and
production ORT. Require at most 18 recall leaks, 8 full-span misses, zero
cascade leaks, at most 8 clean false positives, at least 90% clean fast
exits and fitted temperature in [2.25, 7]. Choose the quantization
coefficients on validation fidelity. No live suite, Test 2 probe or
post-training canary audit participates in selection.

## Training and export

One 4-thread CPU run on 15,464 cached rows (10,429 units) updated
5,021,965 of 34,396,429 parameters. Two epochs, 1,166 steps, 475.55 s
of training, 530.43 s including setup and verification. Step 583 won
at 202.3 s with clean and BIO multipliers 0.6765 and 0.6995. Both DEV
checks below passed, so guard-b was skipped.

| Student on canary_dev_r7_v2 | Recall leaks /128 | Span misses | Full misses /44 | Cascade leaks /20 | FP /128 | Clean fast exits | T* |
|---|---:|---:|---:|---:|---:|---:|---:|
| R4 FP32 at step 0 | 45 | 65 | 15 | 1 | 4 | 95.31% | 6.625 |
| guard-a FP32, uncached | 13 | 17 | 3 | 0 | 2 | 97.66% | 3.500 |
| guard-a INT8, ORT 1.32.0 | 9 | 16 | 5 | 0 | 2 | 95.31% | 3.375 |

Stratified SmoothQuant used 96 R4 training rows and 32 synthetic rows
from all six strata (11 p, 11 c1, 10 c2). All three coefficient pairs
passed parity. The exporter selected 0.50/0.75 by the sum of token and
risk RMSE. The model is 34.683 MiB with 46 integer matrix multiplies,
30 FP32 multiplies and all four exclusions intact (both heads and
L05/L07 Wo). Export took 82.10 s. Maximum FP32 deviation was 1.574e-5.
On ORT 1.32.0, INT8 changed 40/2,696 token labels and 1/128 risk
decisions. Token RMSE was 0.12235, risk RMSE 0.13076 and maximum
absolute risk drift 1.09132. Both parity gates passed. These student-only
checks use different decision rules from the live cascade.

## Persistent local results

Paths below are relative to the original run's private output directory
(`OUT`). The artifacts are excluded from Git. No model deployment,
paid request, cloud execution or exam access. Removing the experiment
from the branch takes one revert. The local evidence remains independent.

| Artifact | SHA-256 |
|---|---|
| `republic.json` | `e7385b6c3154fe91dbe57c72133cb9a6e351fa5baa842d2b76084aba5bc2cdff` |
| `bin/broxy-gate2d-6b` | `aa6404415aa73a000926c6b01abaa7565e6753776e9723f08df3104a2c1d5cd7` |
| `runs/guard-a/student.safetensors` | `29fcdae719a121cde76abb5024c28472f447fdabdabda32585f177dd7e310b94` |
| `runs/guard-a/train_report.json` | `5747e3da68f7b3e17d64c1f195caedc1ca81375b92d55cdf84e945816a7c8106` |
| `models/guard-a/model.onnx` | `b7ceb983c1f062759e136e9a8e0e84be2308c35b16dfb92b337b581bea19f1aa` |
| `models/guard-a/parity4.json` | `1916956eeda41433bb7918bd69e91a8240d0a9b420c614702199b5c80eac9d54` |
| `eval/open/comparison_report.json` | `cc8b72c16b5c236979cad855a26dd848a87546748102318292cbb378aa53f7da` |
| `eval/guarded/comparison_report.json` | `22e3e737b74cc50753d8f591b770a2f50c978a48d4d69d9ea0a0451015bbe839` |

## Reproduction

Run from the root of the checkout containing this harness. Set absolute
paths for a fresh persistent `OUT` outside any checkout, a verified
read-only `OPEN` pointing to the earlier `open-only-v2` directory, and
`BROXY_DATA_ROOT` pointing to the directory containing the approved
read-only `.broxy/` inputs. The scripts default to their own checkout
when the variable is unset. Use a clean `TRACK6B_SRC` checkout of
`3b8057af` for the daemon build so a later revision cannot silently
change the baseline.

The original environment used Python 3.12.16, PyTorch 2.8.0+cpu, Transformers
4.57.6, ONNX 1.19.1, Python ORT 1.23.2 and production ORT 1.32.0.
Check the input hashes against the original
manifest before loading the cached tensors. The evaluation wrapper
already calls RAMshift. Keep all commands sequential.

```bash
set -euo pipefail
umask 077
: "${OPEN:?}" "${OUT:?}" "${BROXY_DATA_ROOT:?}" "${TRACK6B_SRC:?}"
export BROXY_DATA_ROOT
test "$(git -C "$TRACK6B_SRC" rev-parse HEAD)" = "$(git rev-parse '3b8057af^{commit}')"
git -C "$TRACK6B_SRC" diff --quiet HEAD --
mkdir "$OUT"
mkdir "$OUT/bin"
export OUT OMP_NUM_THREADS=4 MKL_NUM_THREADS=4 OPENBLAS_NUM_THREADS=4
export TORCH_NUM_THREADS=4 HF_HUB_OFFLINE=1 TOKENIZERS_PARALLELISM=false
lab=tools/gate2_lab/wave6_ml
ram=(~/.local/bin/vint-ramshift --wait-seconds 600 --pool 2 --max-seconds 1800 --)
py=(uv run --project tools/gate2_lab/cpu_export --locked --offline python3 -OB)
bin="$OUT/bin/broxy-gate2d-6b"
open_model="$OPEN/models/student_open_v2_v7c"
(
  cd "$TRACK6B_SRC"
  "${ram[@]}" env CARGO_BUILD_JOBS=2 bash -euc '
  cargo build --release --offline --locked -p broxy-gate2d
  cp -n "$CARGO_TARGET_DIR/release/broxy-gate2d" "$OUT/bin/broxy-gate2d-6b"
  cmp "$CARGO_TARGET_DIR/release/broxy-gate2d" "$OUT/bin/broxy-gate2d-6b"'
)
"${ram[@]}" "${py[@]}" "$lab/test_wave6_ml.py"
bash "$lab/run_eval_binary.sh" "$bin" "$open_model" "$OUT/eval/open" \
  --frozen-only --resume --candidate-status open_only_v2_diagnostic_not_promoted
run=guard-a
"${ram[@]}" "${py[@]}" "$lab/train_globaltail_6c.py" train \
  --cache-path "$OPEN/cache_open_v2_h8.pt" --out-dir "$OUT/runs/$run" --run-name "$run" \
  --epochs 2 --batch-size 32 --seed 734 --eval-every-steps 100 \
  --lr-base 4e-5 --lr-head 1e-4 --l2sp-base 0.005 --l2sp-head 0.0015 \
  --d7-oversample 3 --w6c-oversample 1 --clean-target-delta -7.8 \
  --pd-lambda-init 0.30 --pd-rho 0.30 --pd-eta 0.20 --w-bio-o-kl 0.50 \
  --w-bio-clean-hinge 0.45 --w-r4-clean-risk 0.45 --w-cas-floor 0.25 \
  --w-kd 0.25 --risk-clean-mult 1.20 --risk-pos-cap 2.5
strict_dev='(.recall_leaks <= 18 and .fullspan_misses <= 8 and .cascade_leaks == 0
  and .clean_fp <= 8 and .clean_fast_exit_rate >= 0.90 and .T_star >= 2.25 and .T_star <= 7)'
jq -e ".status == \"selected_strict\" and (.verified_full_fp32_canary | $strict_dev)" \
  "$OUT/runs/$run/train_report.json"
model="$OUT/models/$run"
"${ram[@]}" "${py[@]}" "$lab/export_v7c_6c.py" \
  --ckpt "$OUT/runs/$run/student.safetensors" --out-dir "$model" \
  --triplets-rows "$OPEN/triplets/rows_clean.jsonl"
jq -e ".selected_v7c.gate_passed_ort132 == true and (.canary_v7c_ort132 | $strict_dev)" \
  "$model/parity4.json"
mkdir -p "$OUT/eval/guarded/phases"
cp -n "$OUT/eval/open/phases/phase_baseline.json" "$OUT/eval/guarded/phases/"
bash "$lab/run_eval_binary.sh" "$bin" "$model" "$OUT/eval/guarded" \
  --frozen-only --resume --candidate-status wave6c_v2_diagnostic_not_promoted
"${ram[@]}" "${py[@]}" "$lab/eval_republic_6c.py" --gate2d-bin "$bin" \
  --open-student "$open_model" --guarded-student "$model" --out "$OUT/republic.json"
```

Only the R4 sweep is shared. The evaluator checks the phase contract and
row registry on resume. Each latency comparison starts new daemons for two
mirrored passes over 120 documents per stage. Times include the Unix socket
round trip after five warmups. Load and timeouts can vary across runs.

## Preregistered Colab Stage 2 (L0..L7, 180 seconds, unexecuted)

Goal: test whether adapting the first eight layers improves the two
remaining language tasks. A fixed-tail comparison alone cannot isolate
representation, training coverage, teacher routing or the Rust rules.
In the open synthetic training rows, zero of the 701 positive chat rows
and just one of the 1,402 clean chat rows contain Cyrillic characters
outside the Russian alphabet. The same count for clean signs is 243/615
on c1 and 339/615 on c2. This character check does not establish fluency
or monolingual coverage.

1. Prepare locally. Use `multinational_lowercase_chat` for chat and
   `rf_republic_clean_signs` for signs. From verified open training triplets only, order
   distinct jobs per stratum by SHA-256 of UTF-8 `734:<job_id>`. Reserve
   the first eight jobs each for chat and signs. From those jobs take
   the first 32 complete triplets per stratum by sorted triplet ID for a
   tuning check. Keep entire jobs together. This subset was seen by the
   CPU tail, so it is a paired diagnostic only. From the remaining jobs
   take 256 chat and 256 sign triplets plus 64 per remaining stratum,
   sorted by the original student's error score (descending maximum of
   `relu(2.5 - Δp)`, `relu(Δc1 + 7.8)`, `relu(Δc2 + 7.8)`, tie by triplet
   ID). Δ is the sensitive logit minus the clean logit for that row.
   Use complete non-quarantined triplets and skip any above 128 tokens.
   Abort on a shortfall. Keep evaluation examples, the full h8 cache
   and all non-public inputs local. Only approved synthetic training
   material and cleared model weights are eligible for a future GPU run.
2. One warm T4 or L4, seed 734. Budget 180 seconds of GPU work, excluding
   provisioning and transfer. Initialize from the selected `guard-a` FP32
   student (step 583).
   Train L0..L7 only, keeping embeddings, L8..L11, final norm and both
   heads fixed. Run the full differentiable forward from token IDs
   (`Guard.forward`), never cached h8. Frozen modules in eval mode.
   AdamW, LR 8e-6, weight decay 0, 8-step warmup then cosine to 8e-7,
   FP16 autocast with gradient scaling, unscale and clip to 1.0, abort
   on non-finite updates. Use 8 triplets per step, one shuffled epoch
   (768 triplets, 96 updates maximum). Compute the guard-a token and risk
   terms on all 24 rows. Average the existing pair loss for p/c1 and
   p/c2. Keep the guard-a clean penalty and BIO guard. Disable teacher
   KD and replay on this synthetic-only pass. Anchor L0..L7 to their
   starting weights with L2-SP coefficient 0.005.
3. Compare steps 0, 32, 64 and 96 on the same reserved training jobs.
   A positive fails if there is no span and peak risk is below 0.25.
   A clean row fails on any span or peak risk at least 0.50. Stop by
   90 seconds if no checkpoint cuts chat misses or clean sign errors
   without worsening the other or total clean errors. Stop training by
   150 seconds, save the eligible checkpoint with the fewest combined
   errors (earliest tie), record hashes and stop the VM by 180 seconds.
   Discard if none qualify. Verify uncached DEV, re-export with the same
   calibration sample, check ORT 1.32 parity and rerun the full frozen
   comparison locally. Apply every [hard promotion gate](#hard-promotion-gates).
   Keep R4 if any gate fails. The 180 seconds are a budget. This experiment
   has no measured runtime or results yet.
