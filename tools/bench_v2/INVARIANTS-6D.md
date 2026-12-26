# Track 6D Offline Invariant Suite (`tools/bench_v2`)

Reproducible local offline checks for known Broxy Track 6A and 6B invariants,
built strictly inside `tools/bench_v2/` using public local interfaces, synthetic
data, and isolated `$TMPDIR` processes (no network, no live Vint services, no
daemon mocks, no PID-file signals).

## Exact Invocations (Vint / RAMshift)

### 1. Combined Regression Run (Coordinator Gate on Merged 6A+6B+6D)

Strict fail-closed regression mode. Exits `0` **only** when **100%** of all **24**
unique manifest check IDs (`EXPECTED_MANIFEST`) are present with matching
authoritative `(kind, expected_on_base)` metadata, zero missing/duplicate/unexpected
IDs, `failed == 0`, `errored == 0`, `skipped == 0`, and exact raw integer
`0 < engine_vm_hwm_kib <= 524288`. Exits `1` on any violation.

```bash
CARGO_BUILD_JOBS=1 ~/.local/bin/vint-ramshift --wait-seconds 600 --pool 2 --max-seconds 1800 -- \
  uv run --offline --no-project python3 -OB tools/bench_v2/invariants_6d.py run
```

Optional flags:
- `--out "$TMPDIR/invariants_6d.json"` — save full JSON report to `$TMPDIR`.
- `--summary` — print compact one-line-per-check summary to stdout.
- `--no-build --broxy-bin <path> --engine-bin <path>` — reuse prebuilt binaries.

### 2. Unpatched Base Reproduction Audit (`a0c0680`)

Explicitly separated from `run`. Omits `"passed"`, keeps `"regression_passed": false`
on unpatched base, and verifies against the authoritative `EXPECTED_MANIFEST` (never
trusting `kind` or `expected_on_base` from emitted records) that all **13** controls
pass (`expected_on_base = pass`) while all **11** base-failing invariants reproduce
their failures (`expected_on_base = fail`) with exact manifest uniqueness (`24/24`),
`metadata_mismatches == []`, `errored == 0`, `skipped == 0`, and
`0 < engine_vm_hwm_kib <= 524288`. Exits `0` only when base reproduction matches;
exits `2` otherwise.

```bash
CARGO_BUILD_JOBS=1 ~/.local/bin/vint-ramshift --wait-seconds 600 --pool 2 --max-seconds 1800 -- \
  uv run --offline --no-project python3 -OB tools/bench_v2/invariants_6d.py baseline-audit --summary
```

### 3. Automatic Invocation on Standard `bench_v2` Builds (`eval_v2`, `canary_v2`, `diag_v2`)

`tools/bench_v2/eval_v2.py:ensure_engine_binary` (the shared real-build entry point
used by `eval_v2.py`, `canary_v2.py`, and `diag_v2.py`) automatically enforces the
strict Track 6D regression gate whenever `no_build=False`:

1. Builds `bench-v2-engine` with `cargo build --release --offline --locked -j 1` in
   the managed `CARGO_TARGET_DIR`.
2. Builds the matching `broxy` CLI binary with
   `cargo build --release --offline --locked -j 1 -p broxy-cli --bin broxy` in the
   same managed `CARGO_TARGET_DIR`.
3. Runs `python3 -OB tools/bench_v2/invariants_6d.py run --no-build --engine-bin <engine> --broxy-bin <broxy> --summary`
   and propagates any non-zero exit status as a hard build failure (`RuntimeError`),
   with zero recursion (`invariants_6d.py` never invokes `eval_v2.py` or `cargo`
   under `--no-build`).

Explicit `--no-build`, `eval_v2.py self-test`, `canary_v2.py self-test`,
`diag_v2.py --self-test`, and standalone `invariants_6d.py baseline-audit` remain
unblocked. On unpatched base `a0c0680`, the strict build path is intentionally red
until 6A and 6B are merged.

### 4. Combined Single-Slot Verification Batch (Rust + Self-Tests + Audit + Strict Run)

To avoid repeated RAMshift slot acquisitions, related verification commands can run
sequentially inside one `--pool 2` slot:

```bash
CARGO_BUILD_JOBS=1 ~/.local/bin/vint-ramshift --wait-seconds 600 --pool 2 --max-seconds 1800 -- bash -euo pipefail -c '
CARGO_BUILD_JOBS=1 cargo test --offline --locked -j 1 --manifest-path tools/bench_v2/engine/Cargo.toml
CARGO_BUILD_JOBS=1 cargo clippy --offline --locked -j 1 --manifest-path tools/bench_v2/engine/Cargo.toml --all-targets -- -D warnings
CARGO_BUILD_JOBS=1 ~/.cargo/bin/fplint --limit 0 -- --manifest-path tools/bench_v2/engine/Cargo.toml --offline --locked -j 1
uv run --offline --no-project python3 -OB tools/bench_v2/invariants_6d.py self-test
uv run --offline --no-project python3 -OB tools/bench_v2/eval_v2.py self-test
uv run --offline --no-project python3 -OB tools/bench_v2/invariants_6d.py baseline-audit --summary --out "$TMPDIR/inv6d_base.json"
set +e
uv run --offline --no-project python3 -OB tools/bench_v2/invariants_6d.py run --summary --out "$TMPDIR/inv6d_reg.json"
reg_rc=$?
set -e
rm -f "$TMPDIR/inv6d_base.json" "$TMPDIR/inv6d_reg.json"
test "$reg_rc" -eq 1
'
```

## Check Matrix (24 Authoritative Manifest Entries: 13 Controls + 11 Invariants)

The manifest owns `ID -> (kind, expected_on_base)` in `tools/bench_v2/invariants_6d.py`
(`EXPECTED_MANIFEST`) and `tools/bench_v2/engine/src/cmd_invariants.rs`
(`EXPECTED_ENGINE_CHECK_IDS`, 15 Rust checks + 9 Python CLI/FS checks = **24** total).
Strict `run` passes **only** at `24/24` (`100%`).

| Check ID | Track | Kind | Expected on Base `a0c0680` | Expected After 6A+6B | Contract Verified |
|---|---|---|---|---|---|
| `rust.6a.utf8_boundary_monotonicity_scripts_nbsp_cf` | 6A | control | `pass` | `pass` | Monotonicity across NBSP/`Cf`/multi-script/`@P1` + intentional scalar widening of `NormalizedText::map_span` on `"а漢字🟢"` |
| `rust.6a.gate2_wire_rejects_invalid_utf8_and_oob` | 6A | control | `pass` | `pass` | `verify_gate2_v1_response` & `window::merge` fail-closed on mid-char (`0..1`, `1..2`, `2..4`, `5..7`, `8..10`, `9..12`), OOB, empty, inverted bounds of `"а漢字🟢"` (`'а'`=0..2, `'漢'`=2..5, `'字'`=5..8, `'🟢'`=8..12) |
| `rust.6a.scanner_proxy_scripts_comments_nbsp_spans` | 6A | control | `pass` | `pass` | Public `SessionDaemon` (`IpcRequest::Redact`) exact `(prefix, RefHandle, suffix)` span precision for NBSP, `Cf`/BOM, CJK, Cyrillic guillemets, emoji, and `//` comments |
| `rust.6a.proxy_ru_guard_nbsp_cf_scripts` | 6A | invariant | `fail` | `pass` | Public `RuGuardActor` (`redact_outbound_text` & `redact_contour_text`, `AllowAfterGate1Ack`) redacts NBSP/`Cf`/multi-script PII without requiring `broxy-ru-pii` changes |
| `rust.6a.unterminated_ref_armored_ranges` | 6A | invariant | `fail` | `pass` | Unterminated `{{ref:x` does not swallow trailing PII or subsequent valid `@P1` / `{{ref:...}}` in `armored_ranges` |
| `rust.6a.unterminated_ref_downstream_parsing` | 6A | invariant | `fail` | `pass` | `Priors::assess`, `has_unmasked_digit_sequence`, `verify_gate2_v1_response`, `orthography::normalize`, `window::project` preserve downstream parsing after `{{ref:x` |
| `rust.6a.unterminated_ref_vault_and_session_controls` | 6A | control | `pass` | `pass` | `extract_handles`, `iter_semantic_tokens`, `RuPiiSession` continue parsing after `{{ref:x` |
| `rust.6a.json_safe_preserved_modes_valid_controls` | 6A | control | `pass` | `pass` | Whitelisted `module_name:"Процедура"`, `СчетДт:"60.01"`, `СтавкаНДС:"20%"`, `ДатаДокумента:"2026-12-19"`, `Валюта:"RUB"` unchanged across all 6 modes; `НомерДокумента:"0000-000123"` unchanged in `StrictDrop` & `AllowAfterGate1Ack` on both surfaces; full-FIO controls never leak `"Иванов"` across all 6 modes |
| `rust.6a.json_safe_preserved_modes_no_premature_admit` | 6A | invariant | `fail` | `pass` | All 30 cells (`6 symmetric modes × 5 cases`, zero early return): `module_name` (`"7712345671"`, `"Иванов.Иван"`, `"ЗаметкаКлиента"`) and `НомерДокумента` (`"Иванов Иван"`, `"Пётр Сидоров"`) enforce drop/block/redaction in `StrictDrop`/`Gate2UnixSocket`/sensitive `AllowAfterGate1Ack`, and match same-guard Gate 1 plain-text output for free-text `AllowAfterGate1Ack` on both surfaces |
| `rust.6a.json_doc_number_gate2_fail_closed` | 6A | invariant | `fail` | `pass` | `НомерДокумента:"0000-000123"` routes via `handle_free_text` in 6A and fails closed identically (`BLOCKED_GATE2_MARKER`) on both `Contour` and `Outbound` when the Gate 2 socket is absent (bypasses Gate 2 on base `a0c0680`) |
| `rust.6a.ipc_and_guard_error_equivalence_controls` | 6A | control | `pass` | `pass` | `RefHandle::parse` (requiring `Err` on both inputs), `SessionDaemon` IPC errors, and `RuGuardActor` malformed JSON errors stay equivalent across synthetic value substitution with no content/len/offset echo |
| `rust.6b.gate2_public_named_toponyms_arbiter_safe` | 6B | invariant | `fail` | `pass` | Exact standalone strings `"пр. Салавата Юлаева"`, `"ул. Гагарина"`, `"Намский улус"` and public sentence contexts evaluate `Safe` in production arbitration order (`arbiter.rs:138–185`) under both empty hits and synthetic `Kind::Address` false-positive hit (`peaks: [0.85, 0.05]`) |
| `rust.6b.gate2_person_and_address_controls` | 6B | control | `pass` | `pass` | Paired negative controls (person name and/or house number with each toponym + ordinary person/address) never escape `FastSafe`, never decide `Safe`, and treat any `Err` from arbitration as failure |
| `rust.6b.gate2_refs_gt_zero_explicit_anchor` | 6B | control | `pass` | `pass` | `refs > 0` keeps explicit anchor, `Review::Continue`, `Escalate(AnchorPresent)`, non-`Safe` on elevated peak `[0.55, 0.05]`, `Block` on multi-clause single-model hit, and fails on any `Err` |
| `rust.6b.gate2_span_projection_interfaces` | 6B | control | `pass` | `pass` | Exact `Kind`/`RuEntityKind`, substrings, UTF-8 byte ranges, armored lock disjointness, and element-wise parity across `window::project`, `project_spans_with_prefer`, `regions_offsets`, `reverify::structured_local`, and `verify_gate2_v1_response` |
| `cli.6a.validate_invalid_equivalence_no_offset` | 6A | invariant | `fail` | `pass` | `broxy validate` (json/toml/yaml/sql syntax & bad UTF-8) equivalent outputs/classes, no offset/content/len leaks; allowed RCs `{1}` / `{1,2}` |
| `cli.6a.validate_valid_controls` | 6A | control | `pass` | `pass` | `broxy validate` valid json/toml/yaml/sql equivalent (`allowed_rcs={0}`) |
| `cli.6a.scan_and_run_invalid_utf8_no_offset` | 6A | invariant | `fail` | `pass` | `broxy scan`, `broxy run`, `broxy run --raw` invalid UTF-8 equivalent with no offset/content/len leaks (`allowed_rcs={1,2}`) |
| `cli.6a.scan_run_and_tools_equivalence_controls` | 6A | control | `pass` | `pass` | `broxy scan` (kv/json/malformed JSON/unterminated `{{ref:x`/`--project`/`--handoff`), `diff --summary`, `reconcile` output/exit equivalence |
| `fs.6a.verify_file_fifo_bounded` | 6A | invariant | `fail` | `pass` | `broxy verify-file` rejects direct FIFO and symlink-to-FIFO within 2.0s with exact CLI `rc=2`, empty stdout, and stderr `"broxy: unsupported directory entry: FIFO"`; only unbounded hang is expected base `fail`, while `MATCH`/`MISMATCH`, wrong rc, non-empty stdout, arbitrary errors, or signals produce `error` |
| `fs.6a.verify_file_regular_controls` | 6A | control | `pass` | `pass` | `broxy verify-file` regular file exact leading verdict token `MATCH` (`rc=0`, empty stderr) and `MISMATCH` (`rc=1`, empty stderr) |
| `fs.6a.snapshot_rollback_actual_fsync` | 6A | invariant | `fail` | `pass` | Kernel `ptrace` verifies file (`fsync|fdatasync`) and directory (strict `fsync`) durability for `broxy snapshot` and `broxy rollback` (restore & unlink) |
| `fs.6a.rollout_stage_and_atomic_write_controls` | 6A | control | `pass` | `pass` | Pure local `rollout.py stage` seal/dir sync + independent `ptrace` traces in separate parent dirs for `rollout.write`, `rollout.store`, and `rollout.switch` |
| `fs.6a.rollout_stage_payload_fsync` | 6A | invariant | `fail` | `pass` | Kernel `ptrace` verifies `rollout.py stage` syncs every staged payload file (`fsync|fdatasync`) and staged subdirectory (strict `fsync`) |

## Verification Algorithms & Fail-Closed Rules

1. **Symmetric 6-Mode Proxy Matrix (`json_and_errors.rs`, `error_equiv.rs`)**:
   - Surfaces: `Contour` (`redact_contour_json`), `Outbound` (`redact_outbound_json`).
   - Policies: `StrictDrop`, `AllowAfterGate1Ack`, `Gate2UnixSocket` (intentionally absent socket in `$TMPDIR` for deterministic fail-closed verification).
   - Independent single-field JSON objects (`{"<key>": "<value>"}`) prevent sibling fields from masking per-field policy behavior.
   - All 30 cells (`6 modes × 5 cases`) in `rust.6a.json_safe_preserved_modes_no_premature_admit` execute without early returns: for the 3 `free_text_only` cases under `AllowAfterGate1Ack`, the JSON output is compared against same-guard Gate 1 plain-text redaction (`redact_contour_text` / `redact_outbound_text`) on the same surface.
   - `НомерДокумента: "0000-000123"` contract is split explicitly: preserved under `StrictDrop` (valid structured atom via `is_strict_drop_safe_structured`) and `AllowAfterGate1Ack` on both surfaces, while under `Gate2UnixSocket` (missing socket) it must fail closed identically to `BLOCKED_GATE2_MARKER` on both surfaces (`rust.6a.json_doc_number_gate2_fail_closed`).
   - `RefHandle::parse` equivalence requires `Err` on both malformed synthetic inputs; any `Ok` explicitly fails the control.
2. **Gate 2 Public Toponyms & Controls (`gate2_public.rs`)**:
   - Evaluates `arbitrate_final` in production Precision/Cascade order (`crates/broxy-gate2d/src/shell/defense/arbiter.rs:138–185`) instead of asserting `Anchor::Absent`, `Review::Clear`, and `Decision::Safe` simultaneously across every stage.
   - Tests both empty hits (`peaks: [0.02, 0.02], kinds: [None, None], hits: []`) and a plausible synthetic single-model false-positive `Kind::Address` hit (`peaks: [0.85, 0.05], kinds: [Some(Kind::Address), None]`).
   - Negative controls and `refs > 0` require explicit `Ok(Redact | Block)` / `Ok(Block)` / `Ok(Review::Continue)`; any `Err(...)` fails the check so errors can never masquerade as a passing baseline.
3. **CLI Crash/Signal/Timeout & FIFO Separation (`invariants_6d.py`)**:
   - `evaluate_equivalence_pair` enforces explicit per-command `allowed_rcs` and `known_rcs={0, 1, 2}`.
   - Signal exits (`rc < 0`, e.g. `-9`/`-11`), unsupported exit codes (`101`, `127`, etc.), and unexpected timeouts always set `status = "error"` (never false `pass`, and never expected base `fail`).
   - `classify_fifo_outcome` passes **only** on exact `rc == 2`, empty stdout (`""`), exact stderr `"broxy: unsupported directory entry: FIFO"`, and elapsed time `<= 2.0s`. Only an unbounded hang (`timed_out`) is classified as expected base `fail`; `MATCH`/`MISMATCH`, wrong exit codes, non-empty stdout, arbitrary errors, or signals return `status = "error"` so unrelated errors can never masquerade as the base FIFO hang.
   - `classify_regular_verify_outcome` verifies the exact leading verdict token (`MATCH` vs `MISMATCH`), preventing substring false matches (`"MATCH" in "MISMATCH"`).
4. **Authoritative Manifest & Tamper Resistance (`invariants_6d.py`)**:
   - `aggregate_report` resolves `kind` and `expected_on_base` strictly from `EXPECTED_MANIFEST` and audits every emitted record against it.
   - Missing IDs, duplicate IDs, unexpected IDs, or record metadata tampering (such as changing a check simultaneously from `fail` to `pass` together with `expected_on_base`, or altering `kind`) set `manifest_ok = False`, causing both `regression` and `baseline_audit` to fail closed.
5. **Kernel `fsync`/`fdatasync` Tracing (`ptrace_fsync.py`, `invariants_6d.py`)**:
   - Traces only own direct/descendant child processes via Linux `x86_64` `PTRACE_TRACEME` + `PTRACE_SYSCALL` + `PTRACE_O_EXITKILL` (works under `ptrace_scope=1`, no root, fails closed as `error` on unsupported platforms).
   - Regular files accept successful `fsync(2)` or `fdatasync(2)` (`ret == 0`); directories require strictly successful `fsync(2)`.
   - `rollout.write`, `rollout.store`, and `rollout.switch` execute in independent `ptrace` runs with distinct parent directories (`atomic_write` vs `atomic_store` vs `base`) so one directory sync cannot cover another operation.

## Scope & Limitations

- **Memory (`engine_vm_hwm_kib`)**: Checks exact integer `/proc/self/status` `VmHWM <= 524288` KiB
  on `bench-v2-engine invariants-6d` **without ONNX runtime**. Live Gate 2 ONNX
  memory budget is measured separately in tracks 6B/6C.
- **Rollout isolation**: Track 6D restricts `rollout.py` verification to pure local
  `stage` and atomic-write (`write`/`store`/`switch`) kernel `fsync` tracing inside
  `$TMPDIR` without service/daemon mocks. Full isolated `apply`/`rollback` service
  drills remain in 6A's `deploy/vint-broxy-rollout-20261225/drill-isolated.sh`.
- **Socket path length**: `rollout.py stage` enforces `< 108` bytes for
  `$XDG_RUNTIME_DIR/broxy-gate2d/gate2.sock`. The runner allocates a short `0700`
  directory inside `$TMPDIR` (`$TMPDIR/r`, falling back only to `$TMPDIR` itself if
  already `0700`) and fails closed if `$TMPDIR` exceeds the 108-byte budget.

## Rollback

To revert Track 6D cleanly to the base commit (`a0c0680cd39a1134963fbb9b5679e6f142b01d78`):

```bash
git revert <final-6d-commit-sha> <initial-6d-commit-sha>
```
