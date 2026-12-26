# Track 6D Offline Invariant Suite (`tools/bench_v2`)

Reproducible local offline checks for known Broxy Track 6A and 6B invariants,
built strictly inside `tools/bench_v2/` using public local interfaces, synthetic
data, and isolated `$TMPDIR` processes (no network, no live Vint services, no
daemon mocks, no PID-file signals).

## Exact Invocations (Vint / RAMshift)

### 1. Combined Regression Run (Coordinator Gate on Merged 6A+6B+6D)

Strict fail-closed regression mode. Exits `0` **only** when all 22 unique
manifest check IDs are present with zero missing/duplicate/unexpected IDs,
`failed == 0`, `errored == 0`, `skipped == 0`, and raw integer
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
on unpatched base, and verifies that every control passes (`11/11`) while every
base-failing invariant reproduces its failure (`11/11`) with exact manifest
uniqueness (`22/22`), `errored == 0`, `skipped == 0`, and `engine_vm_hwm_kib <= 524288`.
Exits `0` only when the base reproduction matches; exits `2` otherwise.

```bash
CARGO_BUILD_JOBS=1 ~/.local/bin/vint-ramshift --wait-seconds 600 --pool 2 --max-seconds 1800 -- \
  uv run --offline --no-project python3 -OB tools/bench_v2/invariants_6d.py baseline-audit --summary
```

### 3. Harness Self-Tests & Rust Checks

```bash
CARGO_BUILD_JOBS=1 ~/.local/bin/vint-ramshift --wait-seconds 600 --pool 2 --max-seconds 1800 -- \
  uv run --offline --no-project python3 -OB tools/bench_v2/invariants_6d.py self-test

CARGO_BUILD_JOBS=1 ~/.local/bin/vint-ramshift --wait-seconds 600 --pool 2 --max-seconds 1800 -- \
  cargo test --offline --locked -j 1 --manifest-path tools/bench_v2/engine/Cargo.toml

CARGO_BUILD_JOBS=1 ~/.local/bin/vint-ramshift --wait-seconds 600 --pool 2 --max-seconds 1800 -- \
  cargo clippy --offline --locked -j 1 --manifest-path tools/bench_v2/engine/Cargo.toml --all-targets -- -D warnings

CARGO_BUILD_JOBS=1 ~/.local/bin/vint-ramshift --wait-seconds 600 --pool 2 --max-seconds 1800 -- \
  ~/.cargo/bin/fplint -- --manifest-path tools/bench_v2/engine/Cargo.toml --offline --locked -j 1
```

## Check Matrix (Before vs After 6A+6B Merge)

All 22 mandatory unique IDs (`EXPECTED_CHECK_IDS`):

| Check ID | Track | Kind | Base `a0c0680` | After 6A+6B |
|---|---|---|---|---|
| `rust.6a.utf8_boundary_monotonicity_scripts_nbsp_cf` | 6A | control | `pass` (passing now) | `pass` |
| `rust.6a.unterminated_ref_vault_and_session_controls` | 6A | control | `pass` (passing now) | `pass` |
| `rust.6a.json_safe_preserved_valid_controls` | 6A | control | `pass` (passing now) | `pass` |
| `rust.6a.ipc_and_guard_error_equivalence_controls` | 6A | control | `pass` (passing now) | `pass` |
| `rust.6b.gate2_person_and_address_controls` | 6B | control | `pass` (passing now) | `pass` |
| `rust.6b.gate2_refs_gt_zero_explicit_anchor` | 6B | control | `pass` (passing now) | `pass` |
| `rust.6b.gate2_span_projection_interfaces` | 6B | control | `pass` (passing now) | `pass` |
| `cli.6a.validate_valid_controls` | 6A | control | `pass` (passing now) | `pass` |
| `cli.6a.scan_run_and_tools_equivalence_controls` | 6A | control | `pass` (passing now) | `pass` |
| `fs.6a.verify_file_regular_controls` | 6A | control | `pass` (passing now) | `pass` |
| `fs.6a.rollout_stage_and_atomic_write_controls` | 6A | control | `pass` (passing now) | `pass` |
| `rust.6a.map_span_rejects_invalid_utf8_and_oob` | 6A | invariant | `fail` (awaiting 6A) | `pass` |
| `rust.6a.nbsp_cf_scripts_detection_monotonicity` | 6A | invariant | `fail` (awaiting 6A) | `pass` |
| `rust.6a.unterminated_ref_armored_ranges` | 6A | invariant | `fail` (awaiting 6A) | `pass` |
| `rust.6a.unterminated_ref_downstream_parsing` | 6A | invariant | `fail` (awaiting 6A) | `pass` |
| `rust.6b.gate2_public_eponyms_safe` | 6B | invariant | `fail` (awaiting 6B) | `pass` |
| `rust.6b.gate2_public_toponyms_safe` | 6B | invariant | `fail` (awaiting 6B) | `pass` |
| `cli.6a.validate_invalid_equivalence_no_offset` | 6A | invariant | `fail` (awaiting 6A) | `pass` |
| `cli.6a.scan_and_run_invalid_utf8_no_offset` | 6A | invariant | `fail` (awaiting 6A) | `pass` |
| `fs.6a.verify_file_fifo_bounded` | 6A | invariant | `fail` (awaiting 6A) | `pass` |
| `fs.6a.snapshot_rollback_actual_fsync` | 6A | invariant | `fail` (awaiting 6A) | `pass` |
| `fs.6a.rollout_stage_payload_fsync` | 6A | invariant | `fail` (awaiting 6A) | `pass` |

## Scope & Limitations

- **Memory (`engine_vm_hwm_kib`)**: Checks exact integer `/proc/self/status` `VmHWM <= 524288` KiB
  on `bench-v2-engine invariants-6d` **without ONNX runtime**. Live Gate 2 ONNX
  memory budget is measured separately in tracks 6B/6C.
- **Rollout isolation**: Track 6D restricts `rollout.py` verification to pure local
  `stage` and atomic-write (`write`/`store`/`switch`) kernel `fsync` tracing inside
  `$TMPDIR` without service/daemon mocks. Full isolated `apply`/`rollback` service
  drills remain in 6A's `deploy/vint-broxy-rollout-20261225/drill-isolated.sh`.
- **Kernel `fsync` tracing**: `ptrace_fsync.py` uses Linux `x86_64` `PTRACE_TRACEME` +
  `PTRACE_SYSCALL` + `PTRACE_O_EXITKILL` on own child processes (works under
  `ptrace_scope=1`, no root, fails closed as `error` on unsupported platforms).
- **Socket path length**: `rollout.py stage` enforces `< 108` bytes for
  `$XDG_RUNTIME_DIR/broxy-gate2d/gate2.sock`. The runner allocates a short `0700`
  directory inside `$TMPDIR` (`$TMPDIR/r`, falling back only to `$TMPDIR` itself if
  already `0700`) and fails closed if `$TMPDIR` exceeds the 108-byte budget.

## Rollback

To revert Track 6D cleanly to the base commit:

```bash
git revert <track-6d-commit-sha>
```
