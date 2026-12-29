# Broxy Model Factory — Architecture & Step-Ladder Plan (`tools/model_factory/`, Rev 2 Post-Astra Review)

## 1. Goal & Exclusive Boundaries

Build a self-contained, restart-resilient model training, verification, distillation, and plain-Russian owner dashboard system for `broxy` following a 3-step ladder without rework:
- **Step 1 (this delivery):** Factory core architecture, prioritized multi-track model backlog, SQLite experiment registry, strict offline verification & multi-factor root-cause interpretation bench, safe Google Colab CLI (`--auth adc`) managed-session scheduler/runner with quota & detached lifecycle controls, plain-Russian explainer (`plain` style), and a Zero-Trace loopback (`127.0.0.1`) web dashboard pre-populated with verified Broxy experiment history.
- **Step 2 (next step, contracts modeled cleanly in Step 1):** End-to-end closed loop (`interpreter measured slice deficits -> cycle_spec Zero-CoT DeepSeek spec with per-call USD reservation -> Colab/CPU training -> auto-eval -> auto-updated dashboard cards & lessons`) + first live pilot cycle with exact CU & USD accounting.
- **Step 3 (strictly opt-in after owner sign-off on Steps 1–2):** Scheduled 24/7 systemd user timer with day/night CU & USD caps (disabled by default; never installed/enabled in Step 1).

### Hard Write & Privacy Boundaries
- **Exclusive write zone:** `tools/model_factory/` (tracked code) and `<worktree>/.broxy/model-factory/` (untracked SQLite DB, run workspaces, snapshots).
- **Read-only / Untouched:** `crates/`, `tools/gate2_lab/`, `tools/bench_v2/`, `docs/engineering/knowledge/MODEL-EXPERIMENTS-LEDGER.md`, `.broxy/wave6-ml/`, root clone `/srv/agents/agent-home/.t3-vint/projects/broxy`, live Vint contour (`~/.local/bin/broxy*`, `broxy-gate2d.service`, `broxy-proxy.service`), `.broxy/gate2-candidate/`.
- **Zero-Access Barrier (Filesystem-Level + Content-Level):** `privacy_guard.py` enforces `Path.resolve()` containment allowlists + explicit denylist BEFORE any `open()` call, blocking `.broxy/ood-exam-v3/`, `ood_audit*`, `~/.config/broxy`, `~/.config/Bitwarden`, `~/.config/gcloud`, `~/.ssh`, and private keys.
- **Zero-Trace Outbound & UI:** Zero real PII, secrets, proxy tokens, or `reasoning_content` may cross to Colab, DeepSeek, SQLite persistence, or HTTP responses. Dashboard binds strictly to literal `127.0.0.1`.
- **Runtime Hygiene:** Pure Python 3.13 stdlib (zero external pip/CDN dependencies; `colab-cli` invoked strictly as an external subprocess in its own venv), `0` Python AST `assert` statements (validated under `python3 -OB` and AST scan), all local runs via `vint-ramshift`, `0` leftover temp files in `/dev/shm` or `/tmp`.

---

## 2. Astra 6.3 High Plan Review — P0 & P1 Resolutions (Empirically Verified)

1. **P0-1 · Recoverable Managed Colab Allocation & Release:**
   - Never use `colab run` for jobs requiring downloadable artifacts (`run.py:458–508` tears down before downloads and suppresses unassign failures; `session.py:155–168` creates random UUIDs).
   - Always use managed sessions with a **pre-persisted durable `job_uuid`** (`fsync` file + parent dir) before allocation, a dedicated venv lease helper following `tools/gate2_lab/r7/lease.py` (supplying our durable UUID, atomically recording `endpoint.sha256`, verifying endpoint ownership on release), and fail-closed **`RELEASE_UNCONFIRMED`** state that hard-blocks all further launches until reconciled.
   - Remove `--allow-concurrent`; serialize preflight + reservation via exclusive `fcntl.flock` on `.broxy/model-factory/colab.lock`.
2. **P0-2 · True Zero-Trace CLI Isolation & Filesystem Containment:**
   - `colab_cli/common.py:240` and `history.py:23` expand `~` via `HOME` (`~/.config/colab-cli/colab.log` & `history/*.jsonl`).
   - Empirically verified on Vint: spawning `colab` with isolated per-run `HOME=<run_dir>/colab_home` (`0o700`, containing `settings.json` with `enable_update_check: false`) + explicit read-only `GOOGLE_APPLICATION_CREDENTIALS=<real_home>/.config/gcloud/application_default_credentials.json` isolates 100% of debug logs, history, and session proxy tokens inside `<run_dir>/colab_home/`, which is purged after verified release.
   - Upload bundles require an approved SHA-256 input manifest and filesystem-level containment check before opening any file.
3. **P0-3 · Deterministic 3-Stage Verification & Multi-Factor Diagnosis:**
   - Separate (a) **Role-Specific Checkpoint Feasibility** (`teacher`: `leaks<=14, fullspan<=1, cascade==0`; `student`: `leaks<=24, fullspan<=12, cascade==0, fast_exit>=0.85`), (b) **End-to-End Promotion Gate** (matched `baseline_id`, matched per-suite denominators, missing-metric rejection, frozen vs refit calibration comparison, `VmHWM <= 512.0 MiB`, `leak_overlaps == 0`, `blind_exam_touched == False`, full `SmoothQuant V7c` / `V7c+L05/L07` graph proof including both `/risk/Gemm` + `/risk/Gemm_MatMul`, `/bio/MatMul`, `L05/L07 mlp/Wo` -> `MatMulInteger == 46` or `48`, `per_channel=True`, `reduce_range=True`, `ORT 1.32.0` parity), and (c) **Multi-Factor Root-Cause Diagnosis** (`primary_cause` + `contributing_causes[]`, supporting `NONE` and `UNKNOWN`).
   - Never trigger `QUANTIZATION_WALL` on an arbitrary RMSE threshold alone; require causal FP32-vs-ONNX degradation or graph exclusion failure. Require measured `SliceDeficit` evidence before calling `cycle_spec.build_zerocot_spec_from_deficits(...)`.
4. **P1 Tightenings:**
   - `vintctl-rs inhibit --name <name> --class batch --ttl <ttl> -- <argv...>`; `systemd-run --user` includes `Slice=`, `MemoryHigh=`, `MemoryMax=`, `MemorySwapMax=0`, `CPUQuota=`, `TasksMax=`, `TimeoutStartSec=`, `TimeoutStopSec=720`, `KillMode=mixed`, `NoNewPrivileges=yes`, `Nice=19`, `IOSchedulingClass=idle`, plus a hard outer wall deadline independent of CLI `--timeout`.
   - Anchored regex parsing of `colab --auth adc usage` / `sessions` tolerant of update banners, capturing stderr separately, rejecting missing/conflicting fields.
   - Zero-CoT budgeting uses exact Test 3b measured `$0.1037 / 1,000 accepted triplets` (`87.5%` yield -> `2,000` accepted ≈ `$0.2074`, `~2,286` raw / `286` `B=8` calls) with per-call USD reservation and rejection accounting.
   - HTTP binds strictly to literal `127.0.0.1`, validates `Host == 127.0.0.1:<port>` on every request, rejects mismatched `Origin`, requires per-process CSRF token (`X-Factory-Token`) on every `POST`, and sanitizes default error pages/logging.
   - SQLite per-connection `WAL`, `synchronous=FULL`, `foreign_keys=ON`, `busy_timeout=5000`, `BEGIN IMMEDIATE` single-writer transactions, file + parent-directory `fsync` on external exports, crash/restore tests.
   - Strict single-file module ownership across parallel builders (`domain/cycle_spec.py` solely owns `ZeroCotDatasetSpec` & `NightlyBudgetPolicy`; missing external ledger/wave6 sources return explicit `unavailable` sync status).
