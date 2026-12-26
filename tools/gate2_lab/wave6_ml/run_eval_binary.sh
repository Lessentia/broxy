#!/usr/bin/env bash
# Reproducible Wave 6C vs Frozen R4 evaluation runner accepting ANY local broxy-gate2d binary
# (for base a0c0680c verification OR subsequent Track 6B binary verification).
#
# Usage (always pass a FRESH output directory; never overwrite sealed manifests!):
#   # Track 6B / clean frozen-R4-calibration comparison (recommended for arbitrary binaries):
#   bash tools/gate2_lab/wave6_ml/run_eval_binary.sh \
#       /path/to/broxy-gate2d \
#       .broxy/wave6-ml/open-only-v2/models/student_open_v2_v7c \
#       .broxy/wave6-ml/repro-track6b-frozen --frozen-only
#
#   # Base a0c0680c full comparison (includes diagnostic refit using legacy Rust priors):
#   bash tools/gate2_lab/wave6_ml/run_eval_binary.sh \
#       /path/to/broxy-gate2d \
#       .broxy/wave6-ml/open-only-v2/models/student_open_v2_v7c \
#       .broxy/wave6-ml/repro-base-diagnostic --diagnostic-refit
set -euo pipefail
umask 077

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../../.." && pwd)"

GATE2D_BIN="$(realpath "${1:?usage: run_eval_binary.sh <gate2d-bin> <candidate-student-dir> <out-dir> [--frozen-only|--diagnostic-refit] [extra args...]}")"
CAND_DIR="$(realpath "${2:?usage: run_eval_binary.sh <gate2d-bin> <candidate-student-dir> <out-dir> [--frozen-only|--diagnostic-refit] [extra args...]}")"
OUT_DIR="$(realpath -m "${3:?usage: run_eval_binary.sh <gate2d-bin> <candidate-student-dir> <out-dir> [--frozen-only|--diagnostic-refit] [extra args...]}")"
shift 3

FIT_ARGS=()
EXTRA_ARGS=()
for arg in "$@"; do
    if [[ "$arg" == "--frozen-only" ]]; then
        FIT_ARGS=()
    elif [[ "$arg" == "--diagnostic-refit" ]]; then
        FIT_ARGS=(--fit-calibration)
    else
        EXTRA_ARGS+=("$arg")
    fi
done

test -x "$GATE2D_BIN"
test -f "$CAND_DIR/model.onnx"
test -f "$CAND_DIR/policy.json"
test -f "$CAND_DIR/tokenizer.json"

cd "$REPO_ROOT"
exec ~/.local/bin/vint-ramshift --wait-seconds 600 --pool 2 --max-seconds 1800 -- \
    uv run --project tools/gate2_lab/cpu_export --locked --offline python3 -OB \
    tools/gate2_lab/wave6_ml/eval_wave6c.py \
    --gate2d-bin "$GATE2D_BIN" \
    --candidate-student-dir "$CAND_DIR" \
    --out-dir "$OUT_DIR" \
    --run-latency-bench \
    "${FIT_ARGS[@]}" \
    "${EXTRA_ARGS[@]}"
