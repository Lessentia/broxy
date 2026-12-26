#!/usr/bin/env bash
# Reproducible Wave 6C vs Frozen R4 evaluation runner accepting ANY local broxy-gate2d binary
# (for base a0c0680c verification OR subsequent Track 6B binary verification).
# Usage:
#   bash tools/gate2_lab/wave6_ml/run_eval_binary.sh \
#       /path/to/broxy-gate2d \
#       .broxy/wave6-ml/models/student_w6c_v7c \
#       .broxy/wave6-ml/eval/out_dir [extra eval_wave6c.py args...]
set -euo pipefail
umask 077

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../../.." && pwd)"

GATE2D_BIN="$(realpath "${1:?usage: run_eval_binary.sh <gate2d-bin> <candidate-student-dir> <out-dir>}")"
CAND_DIR="$(realpath "${2:?usage: run_eval_binary.sh <gate2d-bin> <candidate-student-dir> <out-dir>}")"
OUT_DIR="$(realpath -m "${3:?usage: run_eval_binary.sh <gate2d-bin> <candidate-student-dir> <out-dir>}")"
shift 3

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
    --fit-calibration \
    --run-latency-bench \
    --resume \
    "$@"
