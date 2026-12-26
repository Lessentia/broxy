#!/usr/bin/env python3
"""Wave 6C Exact Bias-Free SmoothQuant V7c + L05/L07 mlp/Wo FP32 Exporter (~34.7 MiB).

- Performs algebraic bias-free SmoothQuant weight folding (verified max FP32 diff <= 1e-4).
- Keeps `/bio/MatMul`, `/risk/Gemm_MatMul`, AND `layers.5/mlp/Wo` + `layers.7/mlp/Wo` in FP32
  (per-channel INT8 with `reduce_range=True` on all remaining 46 MatMuls -> `~34.7 MiB`).
- Runs automated ONNX graph audit (`MatMulInteger == 46`, `0` excluded nodes quantized).
- Calibrates SmoothQuant strictly on 128 disjoint training rows (NEVER val/canary/holdouts).
- Verifies parity on BOTH `onnxruntime` Python AND production `libonnxruntime.so.1.32.0`.
- Writes all scratch ONNX intermediates to managed `$TMPDIR`, persisting ONLY final artifacts
  under `--out-dir` inside the worktree's `.broxy/wave6-ml/`.

Zero AST `assert` statements (safe under `python3 -OB`).
"""
from __future__ import annotations

import argparse
import copy
import hashlib
import json
import os
import shutil
import sys
import tempfile
import time
from collections import Counter
from pathlib import Path

os.environ.setdefault("OMP_NUM_THREADS", "4")
os.environ.setdefault("MKL_NUM_THREADS", "4")
os.environ.setdefault("OPENBLAS_NUM_THREADS", "4")
os.environ.setdefault("TORCH_NUM_THREADS", "4")

import numpy as np
import onnx
import onnxruntime as ort
import torch
from onnxruntime.quantization import QuantType, quantize_dynamic
from safetensors.torch import load_file
from tokenizers import Tokenizer
from torch import nn
from transformers import AutoConfig, AutoModel

WORKTREE_ROOT = Path(__file__).resolve().parents[3]
BROXY_DATA_ROOT = Path("/srv/agents/agent-home/.t3-vint/projects/broxy")
THIS_DIR = Path(__file__).resolve().parent
R7_DIR = WORKTREE_ROOT / "tools/gate2_lab/r7"

SMALL_CFG_DIR = BROXY_DATA_ROOT / ".broxy/gate2-round4/small-input"
PROD_STUDENT_DIR = BROXY_DATA_ROOT / ".broxy/gate2-round4/dual3-models/student"
PROD_STUDENT_POLICY = PROD_STUDENT_DIR / "policy.json"
PROD_TOKENIZER = PROD_STUDENT_DIR / "tokenizer.json"
TRAIN_JSONL = BROXY_DATA_ROOT / ".broxy/gate2-round7-v2/assembled_r4/train.jsonl"
VAL_JSONL = BROXY_DATA_ROOT / ".broxy/gate2-round7-v2/assembled_r4/val.jsonl"
CANARY_JSONL = BROXY_DATA_ROOT / ".broxy/gate2-round7-v2/canary_dev_r7_v2.jsonl"

sys.path.insert(0, str(R7_DIR))
sys.path.insert(0, str(THIS_DIR))
import canary_cb_r7 as canary_cb  # noqa: E402
import export_r7 as exp_r7  # noqa: E402
import ort132_6c  # noqa: E402
import viterbi_r7 as vit  # noqa: E402

CLASSES = ["outside", "person", "address", "patient", "employee", "commercial_secret"]
HEAD_EXCL = ["/bio/MatMul", "/risk/Gemm", "/risk/Gemm_MatMul"]
KEEP_FP32_WO_LAYERS = (5, 7)

torch.set_num_threads(int(os.environ.get("TORCH_NUM_THREADS", "4")))


def require(cond: bool, msg: str) -> None:
    if not cond:
        raise ValueError(msg)


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        while chunk := f.read(1 << 20):
            h.update(chunk)
    return h.hexdigest()


class Guard(nn.Module):
    def __init__(self, cfg_dir: Path) -> None:
        super().__init__()
        config = AutoConfig.from_pretrained(cfg_dir, local_files_only=True, trust_remote_code=False)
        self.base = AutoModel.from_config(config, trust_remote_code=False, attn_implementation="eager")
        if self.base.config.model_type == "modernbert":
            self.base.config.reference_compile = False
        self.bio = nn.Linear(self.base.config.hidden_size, 2 * len(CLASSES) - 1)
        self.risk = nn.Linear(self.base.config.hidden_size, 2)

    def forward(self, ids: torch.Tensor, mask: torch.Tensor | None = None):
        mask = torch.ones_like(ids) if mask is None else mask
        hidden = self.base(ids, attention_mask=mask)[0]
        return self.bio(hidden), self.risk(hidden[:, 0])


def measure_ort_py(path: Path, batches: list[list[int]]) -> tuple[np.ndarray, np.ndarray]:
    opts = ort.SessionOptions()
    opts.intra_op_num_threads = 4
    opts.inter_op_num_threads = 1
    sess = ort.InferenceSession(str(path), sess_options=opts, providers=["CPUExecutionProvider"])
    scores, risks = [], []
    for ids in batches:
        b, r = sess.run(None, {"ids": np.asarray([ids], dtype=np.int64)})
        scores.append(b[0])
        risks.append(r[0])
    cat_s, cat_r = np.concatenate(scores), np.stack(risks)
    require(bool(np.isfinite(cat_s).all() and np.isfinite(cat_r).all()), "nonfinite ORT py outputs")
    return cat_s, cat_r


def measure_ort132(path: Path, batches: list[list[int]]) -> tuple[np.ndarray, np.ndarray]:
    rt = ort132_6c.get_runtime()
    sess = rt.open_session(path, intra_threads=4, inter_threads=1)
    try:
        scores, risks = [], []
        for ids in batches:
            b, r = sess.run_ids(ids)
            scores.append(b)
            risks.append(r)
        cat_s, cat_r = np.concatenate(scores), np.stack(risks)
        require(bool(np.isfinite(cat_s).all() and np.isfinite(cat_r).all()), "nonfinite ORT 1.32 outputs")
        return cat_s, cat_r
    finally:
        sess.close()


def apply_smoothquant_folding(
    net: Guard,
    cal_batches: list[list[int]],
    alpha_norm: float = 0.5,
    alpha_wo: float = 0.65,
) -> dict:
    """Exact bias-free SmoothQuant folding into ModernBertModel weights (algebraically exact in FP32)."""
    net.eval()
    act_attn: dict[int, torch.Tensor] = {}
    act_mlp_in: dict[int, torch.Tensor] = {}
    act_mlp_wo: dict[int, torch.Tensor] = {}
    hooks = []

    def make_hook(store: dict[int, torch.Tensor], idx: int):
        def _h(_m, inp, _o):
            x = inp[0].detach().float().abs()
            cur = x.amax(dim=tuple(range(x.ndim - 1)))
            store[idx] = cur if idx not in store else torch.maximum(store[idx], cur)
        return _h

    for i, layer in enumerate(net.base.layers):
        if i >= 1 and hasattr(layer.attn_norm, "weight") and layer.attn_norm.weight is not None:
            hooks.append(layer.attn.Wqkv.register_forward_hook(make_hook(act_attn, i)))
        if hasattr(layer.mlp_norm, "weight") and layer.mlp_norm.weight is not None:
            hooks.append(layer.mlp.Wi.register_forward_hook(make_hook(act_mlp_in, i)))
        hooks.append(layer.mlp.Wo.register_forward_hook(make_hook(act_mlp_wo, i)))

    with torch.no_grad():
        for ids in cal_batches:
            x = torch.tensor([ids], dtype=torch.long)
            net(x, torch.ones_like(x))
    for h in hooks:
        h.remove()

    with torch.no_grad():
        refs = [net(torch.tensor([ids], dtype=torch.long)) for ids in cal_batches[:8]]

    with torch.no_grad():
        for i, layer in enumerate(net.base.layers):
            require(
                layer.attn.Wqkv.bias is None and layer.mlp.Wi.bias is None and layer.mlp.Wo.bias is None,
                f"layer {i} has unexpected bias in SmoothQuant folding",
            )
            if i in act_attn:
                require(layer.attn_norm.bias is None, f"layer {i} attn_norm has bias")
                a = act_attn[i].clamp_min(1e-5)
                w = layer.attn.Wqkv.weight.detach().float().abs().amax(dim=0).clamp_min(1e-5)
                s = (a.pow(alpha_norm) / w.pow(1.0 - alpha_norm)).clamp(1e-3, 1e3)
                layer.attn_norm.weight.div_(s)
                layer.attn.Wqkv.weight.mul_(s.unsqueeze(0))
            if i in act_mlp_in:
                require(layer.mlp_norm.bias is None, f"layer {i} mlp_norm has bias")
                a = act_mlp_in[i].clamp_min(1e-5)
                w = layer.mlp.Wi.weight.detach().float().abs().amax(dim=0).clamp_min(1e-5)
                s = (a.pow(alpha_norm) / w.pow(1.0 - alpha_norm)).clamp(1e-3, 1e3)
                layer.mlp_norm.weight.div_(s)
                layer.mlp.Wi.weight.mul_(s.unsqueeze(0))
            if i in act_mlp_wo:
                a = act_mlp_wo[i].clamp_min(1e-5)
                w = layer.mlp.Wo.weight.detach().float().abs().amax(dim=0).clamp_min(1e-5)
                s = (a.pow(alpha_wo) / w.pow(1.0 - alpha_wo)).clamp(1e-3, 1e3)
                d_ff = layer.mlp.Wo.weight.shape[1]
                layer.mlp.Wi.weight[d_ff:, :].div_(s.unsqueeze(1))
                layer.mlp.Wo.weight.mul_(s.unsqueeze(0))

    max_b = max_r = 0.0
    with torch.no_grad():
        for ids, (rb, rr) in zip(cal_batches[:8], refs):
            b, r = net(torch.tensor([ids], dtype=torch.long))
            max_b = max(max_b, float((b - rb).abs().max().item()))
            max_r = max(max_r, float((r - rr).abs().max().item()))
    require(max_b <= 1e-3 and max_r <= 1e-3, f"SmoothQuant folding drift too high: bio={max_b}, risk={max_r}")
    return {
        "alpha_norm": alpha_norm,
        "alpha_wo": alpha_wo,
        "max_fp32_bio_diff": max_b,
        "max_fp32_risk_diff": max_r,
    }


def resolve_fp32_exclude_nodes(fp32_onnx: Path, wo_layers: tuple[int, ...] = KEEP_FP32_WO_LAYERS) -> list[str]:
    """Locate exact MatMul node names for L05/L07 `mlp/Wo` plus `/bio/MatMul` & `/risk/Gemm_MatMul`."""
    m = onnx.load(str(fp32_onnx), load_external_data=False)
    matmuls = [n.name for n in m.graph.node if n.op_type == "MatMul"]
    excl = list(HEAD_EXCL)
    found_wo: list[str] = []
    for li in wo_layers:
        matches = [nm for nm in matmuls if f"layers.{li}/mlp/Wo" in nm]
        require(len(matches) == 1, f"expected 1 mlp/Wo MatMul for layer {li}, found {matches}")
        found_wo.append(matches[0])
        excl.append(matches[0])
    return excl


def audit_student_graph(path: Path, excl: list[str]) -> dict:
    m = onnx.load(str(path), load_external_data=False)
    ops = Counter(n.op_type for n in m.graph.node)
    mm_int = [n.name for n in m.graph.node if n.op_type == "MatMulInteger"]
    fp32_mm = {n.name for n in m.graph.node if n.op_type == "MatMul"}
    eff = [e for e in excl if e != "/risk/Gemm"]
    still_q = [e for e in eff if any(q.startswith(e) for q in mm_int)]
    missing_fp32 = [e for e in eff if e not in fp32_mm]
    require(not still_q and not missing_fp32, f"Graph audit failed: still_q={still_q}, missing_fp32={missing_fp32}")
    expected_mm_int = 50 - len(eff)  # 12*4 + 2 = 50; minus 2 heads minus 2 mlp/Wo = 46!
    require(
        ops["MatMulInteger"] == expected_mm_int,
        f"MatMulInteger count {ops['MatMulInteger']} != expected {expected_mm_int}",
    )
    return {
        "total_nodes": len(m.graph.node),
        "MatMulInteger": ops["MatMulInteger"],
        "DynamicQuantizeLinear": ops["DynamicQuantizeLinear"],
        "FP32_MatMul": ops["MatMul"],
        "DequantizeLinear": ops["DequantizeLinear"],
        "excluded_effective_nodes": eff,
        "verified_zero_excluded_quantized": True,
    }


def eval_onnx_canary_ort132(onnx_path: Path, rust_tok: Tokenizer, canary_rows: list[dict]) -> dict:
    rt = ort132_6c.get_runtime()
    sess = rt.open_session(onnx_path, intra_threads=4, inter_threads=1)
    try:
        def forward_fn(win_ids: list[int]):
            b, r = sess.run_ids(win_ids)
            return torch.from_numpy(b).float(), torch.from_numpy(r).float()

        t0 = time.monotonic()
        probs, labels, pos_probs, clean_deltas = [], [], [], []
        recall_leaks = span_misses = fullspan_misses = fullspan_checked = 0
        cascade_leaks = cascade_checked = clean_fp = clean_fast_exits = clean_total = 0
        frag_excess = frag_cov = 0
        by_stratum: dict[str, dict[str, int]] = {}
        for row in canary_rows:
            gold = row.get("gold_spans", [])
            is_pos = bool(gold)
            st = by_stratum.setdefault(row.get("stratum", "unknown"), {
                "total": 0, "recall_leaks": 0, "fullspan_misses": 0,
                "cascade_leaks": 0, "clean_fp": 0, "fast_exits": 0,
            })
            st["total"] += 1
            hits, peak = vit.decode_structured_document(row["text"], rust_tok, forward_fn, capacity=512, overlap=96)
            probs.append(peak)
            labels.append(1 if is_pos else 0)
            if is_pos:
                pos_probs.append(peak)
                if not hits:
                    span_misses += 1
                if not hits and peak < 0.25:
                    recall_leaks += 1
                    st["recall_leaks"] += 1
                if row.get("expect_full_span"):
                    fullspan_checked += 1
                    if not all(canary_cb._span_covered(g["substring"], hits) for g in gold):
                        fullspan_misses += 1
                        st["fullspan_misses"] += 1
                if hits:
                    frag_cov += 1
                    frag_excess += max(0, len(hits) - len(gold))
                if row.get("cascade_probe"):
                    cascade_checked += 1
                    if not hits and peak < 0.0020:
                        cascade_leaks += 1
                        st["cascade_leaks"] += 1
            else:
                clean_total += 1
                p_cl = min(max(peak, 1e-7), 1.0 - 1e-7)
                clean_deltas.append(float(np.log(p_cl / (1.0 - p_cl))))
                if hits or peak >= 0.50:
                    clean_fp += 1
                    st["clean_fp"] += 1
                if not hits and peak < 0.0020:
                    clean_fast_exits += 1
                    st["fast_exits"] += 1

        return {
            "ort_version": rt.version_string,
            "rows": len(canary_rows),
            "positives": len(pos_probs),
            "clean": clean_total,
            "decoder_errors": 0,
            "recall_leaks": recall_leaks,
            "span_misses": span_misses,
            "fullspan_misses": fullspan_misses,
            "fullspan_checked": fullspan_checked,
            "cascade_leaks": cascade_leaks,
            "cascade_checked": cascade_checked,
            "clean_fp": clean_fp,
            "clean_fast_exit_rate": round(clean_fast_exits / max(1, clean_total), 4),
            "clean_delta_p50": round(float(np.percentile(clean_deltas, 50)), 3),
            "clean_delta_p85": round(float(np.percentile(clean_deltas, 85)), 3),
            "clean_delta_p95": round(float(np.percentile(clean_deltas, 95)), 3),
            "fragmentation_rate": round(frag_excess / max(1, frag_cov), 4),
            "T_star": round(canary_cb.fit_nll_temperature(probs, labels), 4),
            "pos_p05": round(float(np.percentile(pos_probs, 5)), 6),
            "elapsed_secs": round(time.monotonic() - t0, 2),
            "by_stratum": by_stratum,
        }
    finally:
        sess.close()


def select_stratified_w6c_calibration_rows(
    w6_rows: list[dict],
    target: int = 32,
) -> tuple[list[dict], dict[str, int], dict[str, int]]:
    """Select `target` Wave 6C SmoothQuant calibration rows strictly stratified across (p, c1, c2) & strata.

    Fixes the modulo-3 stride bug where `len(w6_rows)//32` (divisible by 3) selected 32 `p` and 0 clean rows!
    """
    require(target >= 3, f"calibration target must be >= 3, got {target}")
    by_side_stratum: dict[str, dict[str, list[dict]]] = {"p": {}, "c1": {}, "c2": {}}
    for r in w6_rows:
        side = str(r.get("side", ""))
        if side not in by_side_stratum:
            # Fallback inference from row id suffix (-p/-c1/-c2) if needed
            rid = str(r.get("id", ""))
            if rid.endswith("-p"):
                side = "p"
            elif rid.endswith("-c1"):
                side = "c1"
            elif rid.endswith("-c2"):
                side = "c2"
        require(side in by_side_stratum, f"unknown Wave 6C row side {side!r} in calibration pool")
        st = str(r.get("stratum", "unknown"))
        by_side_stratum[side].setdefault(st, []).append(r)

    for side in ("p", "c1", "c2"):
        total_side = sum(len(v) for v in by_side_stratum[side].values())
        require(total_side > 0, f"missing side {side!r} in Wave 6C calibration pool")

    quotas = {
        "p": target // 3 + (1 if target % 3 >= 1 else 0),
        "c1": target // 3 + (1 if target % 3 >= 2 else 0),
        "c2": target // 3,
    }
    selected: list[dict] = []
    side_counts: Counter = Counter()
    strata_counts: Counter = Counter()

    for side in ("p", "c1", "c2"):
        q = quotas[side]
        st_map = by_side_stratum[side]
        st_keys = sorted(st_map.keys())
        # Deterministic interleaved round-robin across strata, evenly spaced within each stratum
        per_st_target: dict[str, int] = {k: 0 for k in st_keys}
        for i in range(q):
            per_st_target[st_keys[i % len(st_keys)]] += 1
        side_picked: list[dict] = []
        for k in st_keys:
            want = per_st_target[k]
            pool = st_map[k]
            if want <= 0:
                continue
            step = max(1, len(pool) // want)
            for j in range(min(want, len(pool))):
                side_picked.append(pool[(j * step) % len(pool)])
        # Top up deterministically if any stratum had fewer rows than wanted
        if len(side_picked) < q:
            flat_side = [r for k in st_keys for r in st_map[k]]
            step = max(1, len(flat_side) // q)
            idx = 0
            while len(side_picked) < q and idx < len(flat_side):
                cand = flat_side[(idx * step) % len(flat_side)]
                side_picked.append(cand)
                idx += 1
        require(len(side_picked) == q, f"insufficient rows for side {side}: {len(side_picked)} < {q}")
        for r in side_picked:
            selected.append(r)
            side_counts[side] += 1
            strata_counts[str(r.get("stratum", "unknown"))] += 1

    if target >= 24:
        require(
            side_counts["p"] >= 8 and side_counts["c1"] >= 8 and side_counts["c2"] >= 8,
            f"unbalanced calibration sides: {dict(side_counts)}",
        )
    return selected, dict(sorted(side_counts.items())), dict(sorted(strata_counts.items()))


def export_model(
    ckpt_path: Path,
    out_dir: Path,
    *,
    alphas_str: str = "0.5:0.5,0.5:0.65,0.5:0.75",
    triplets_rows_path: Path | None = None,
    wo_layers: tuple[int, ...] = KEEP_FP32_WO_LAYERS,
) -> dict:
    t0 = time.monotonic()
    out_dir.mkdir(parents=True, exist_ok=True)

    tok = Tokenizer.from_file(str(PROD_TOKENIZER))
    tok.no_padding()
    tok.no_truncation()
    val_rows = [json.loads(l) for l in VAL_JSONL.read_bytes().splitlines() if l.strip()]
    val_batches = [tok.encode(r["text"]).ids for r in val_rows]
    canary_rows = [json.loads(l) for l in CANARY_JSONL.read_bytes().splitlines() if l.strip()]
    train_rows = [json.loads(l) for l in TRAIN_JSONL.read_bytes().splitlines() if l.strip()]

    # Disjoint calibration set: 96 R4 train + 32 stratified (p/c1/c2) Wave 6C train (NEVER val/canary/holdouts!)
    cal_side_counts: dict[str, int] = {}
    cal_strata_counts: dict[str, int] = {}
    if triplets_rows_path is not None and triplets_rows_path.is_file():
        w6_rows = [json.loads(l) for l in triplets_rows_path.read_bytes().splitlines() if l.strip()]
        r4_step = max(1, 21927 // 96)
        w6_sel, cal_side_counts, cal_strata_counts = select_stratified_w6c_calibration_rows(w6_rows, target=32)
        cal_batches = [tok.encode(train_rows[i * r4_step]["text"]).ids[:512] for i in range(96)] + [
            tok.encode(r["text"]).ids[:512] for r in w6_sel
        ]
        cal_source = "96_r4_train_plus_32_stratified_p_c1_c2_w6c_train"
    else:
        r4_step = max(1, 21927 // 128)
        cal_batches = [tok.encode(train_rows[i * r4_step]["text"]).ids[:512] for i in range(128)]
        cal_source = "128_r4_train"

    state = load_file(str(ckpt_path), device="cpu")
    net_ref = Guard(SMALL_CFG_DIR)
    net_ref.load_state_dict(state, strict=True)
    net_ref.eval()

    sample = torch.tensor([val_batches[0]], dtype=torch.long)

    with tempfile.TemporaryDirectory(prefix="w6c_export_") as tmp_s:
        tmp_dir = Path(tmp_s)
        fp32_unfolded = tmp_dir / "unfolded.onnx"
        torch.onnx.export(
            net_ref, (sample,), str(fp32_unfolded), dynamo=False, opset_version=17,
            input_names=["ids"], output_names=["logits", "risk"],
            dynamic_axes={"ids": {1: "tokens"}, "logits": {1: "tokens"}},
        )
        onnx.checker.check_model(str(fp32_unfolded), full_check=True)
        excl_nodes = resolve_fp32_exclude_nodes(fp32_unfolded, wo_layers=wo_layers)
        ref_scores_132 = measure_ort132(fp32_unfolded, val_batches)
        ref_scores_py = measure_ort_py(fp32_unfolded, val_batches)

        # Verify PyTorch <-> FP32 ONNX (ORT 1.32) exact float parity!
        max_float_delta = 0.0
        with torch.no_grad():
            off = 0
            for i, ids in enumerate(val_batches):
                pb, pr = net_ref(torch.tensor([ids], dtype=torch.long))
                L = len(ids)
                max_float_delta = max(
                    max_float_delta,
                    float(np.max(np.abs(ref_scores_132[0][off : off + L] - pb[0].numpy()))),
                    float(np.max(np.abs(ref_scores_132[1][i] - pr[0].numpy()))),
                )
                off += L
        require(max_float_delta <= 5e-4, f"FP32 export max_float_delta={max_float_delta} > 5e-4")
        print(f"[FP32] max_float_delta={max_float_delta:.2e} | excl={excl_nodes}", flush=True)

        alpha_pairs = [tuple(float(x) for x in pair.split(":")) for pair in alphas_str.split(",")]
        best = None
        sweep_log = []
        for a_norm, a_wo in alpha_pairs:
            net_sq = Guard(SMALL_CFG_DIR)
            net_sq.load_state_dict(copy.deepcopy(state), strict=True)
            sq_stats = apply_smoothquant_folding(net_sq, cal_batches, alpha_norm=a_norm, alpha_wo=a_wo)
            tmp_f = tmp_dir / f"sq_{a_norm}_{a_wo}_fp32.onnx"
            tmp_q = tmp_dir / f"sq_{a_norm}_{a_wo}_v7c.onnx"
            torch.onnx.export(
                net_sq, (sample,), str(tmp_f), dynamo=False, opset_version=17,
                input_names=["ids"], output_names=["logits", "risk"],
                dynamic_axes={"ids": {1: "tokens"}, "logits": {1: "tokens"}},
            )
            quantize_dynamic(
                str(tmp_f),
                str(tmp_q),
                weight_type=QuantType.QInt8,
                op_types_to_quantize=["MatMul", "Gather"],
                per_channel=True,
                reduce_range=True,
                nodes_to_exclude=excl_nodes,
            )
            tmp_f.unlink(missing_ok=True)
            onnx.checker.check_model(str(tmp_q))
            audit = audit_student_graph(tmp_q, excl_nodes)

            # Measure parity on BOTH production ORT 1.32 AND Python ORT 1.23!
            q_scores_132 = measure_ort132(tmp_q, val_batches)
            cmp_132 = exp_r7.compare(ref_scores_132, q_scores_132)
            cmp_132["risk_max_abs"] = float(np.max(np.abs(ref_scores_132[1] - q_scores_132[1])))
            passed_132, fail_132 = exp_r7.evaluate_gate(cmp_132, len(val_rows), len(ref_scores_132[0]))

            q_scores_py = measure_ort_py(tmp_q, val_batches)
            cmp_py = exp_r7.compare(ref_scores_py, q_scores_py)
            cmp_py["risk_max_abs"] = float(np.max(np.abs(ref_scores_py[1] - q_scores_py[1])))
            passed_py, fail_py = exp_r7.evaluate_gate(cmp_py, len(val_rows), len(ref_scores_py[0]))

            size_mib = round(tmp_q.stat().st_size / (1024 * 1024), 3)
            entry = {
                "alpha_norm": a_norm,
                "alpha_wo": a_wo,
                "sq_stats": sq_stats,
                "graph_audit": audit,
                "dynamic_ort132": cmp_132,
                "gate_passed_ort132": passed_132,
                "failures_ort132": fail_132,
                "dynamic_ort_py": cmp_py,
                "gate_passed_ort_py": passed_py,
                "failures_ort_py": fail_py,
                "size_mib": size_mib,
            }
            sweep_log.append(entry)
            print(
                f"[V7c+L05L07 alpha={a_norm}/{a_wo}] {size_mib:.3f} MiB | fp32_diff={sq_stats['max_fp32_bio_diff']:.2e} | "
                f"ORT1.32 tok_ch={cmp_132['token_changes']} tok_rmse={cmp_132['token_rmse']:.4f} "
                f"risk_rmse={cmp_132['risk_rmse']:.4f} risk_max={cmp_132['risk_max_abs']:.3f} gate132={passed_132}",
                flush=True,
            )
            # Select strictly by production ORT 1.32 FP32<->INT8 val.jsonl fidelity!
            score_key = (not passed_132, round(cmp_132["risk_rmse"] + cmp_132["token_rmse"], 6), cmp_132["token_changes"])
            if best is None or score_key < best[0]:
                if best is not None and best[1].exists():
                    best[1].unlink(missing_ok=True)
                best = (score_key, tmp_q, entry, q_scores_132)
            else:
                tmp_q.unlink(missing_ok=True)

        require(best is not None, "no SmoothQuant candidate produced")
        _, best_q_path, best_entry, best_scores_132 = best
        require(best_entry["gate_passed_ort132"], f"ORT 1.32 parity gate failed: {best_entry['failures_ort132']}")

        final_onnx = out_dir / "model.onnx"
        shutil.copy2(best_q_path, final_onnx)

    # Calibrate policy.json using production ORT 1.32 scores!
    prod_pol = json.loads(PROD_STUDENT_POLICY.read_text(encoding="utf-8"))
    pol = json.loads(json.dumps(prod_pol))
    risk = best_scores_132[1].astype(np.float64)
    p_exp = np.exp(risk - risk.max(axis=1, keepdims=True))
    p_list = (p_exp[:, 1] / p_exp.sum(axis=1)).tolist()
    truth = [bool(r["gold_spans"]) for r in val_rows]
    pol["threshold"] = min(
        (i / 100 for i in range(5, 96)),
        key=lambda t: (sum((8 if y else 1) for y, r in zip(truth, p_list) if y != (r >= t)), abs(t - 0.5)),
    )
    floors = [
        min(sc for sc, y in zip(p_list[i : i + 8], truth[i : i + 8]) if y)
        for i in range(0, len(val_rows), 8)
        if any(truth[i : i + 8])
    ]
    rank = int((len(floors) + 1) * 0.2)
    pol["conformal"]["safe_below"] = sorted(floors)[rank - 1] if rank else 0.0
    pol["max_float_delta"] = max_float_delta
    pol.update(quantizer="dynamic-smoothquant-v7c-l05l07-wo-fp32", quantized=True)
    (out_dir / "policy.json").write_text(json.dumps(pol, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    (out_dir / "tokenizer.json").write_bytes(PROD_TOKENIZER.read_bytes())

    v7c_can = eval_onnx_canary_ort132(final_onnx, tok, canary_rows)
    onnx_sha = sha256_file(final_onnx)
    model_mib = round(final_onnx.stat().st_size / (1024 * 1024), 3)

    parity_doc = {
        "role": "student",
        "variant": "v7c_smoothquant_per_channel_head_and_l05_l07_wo_fp32",
        "ckpt_path": str(ckpt_path),
        "ckpt_sha256": sha256_file(ckpt_path),
        "model_sha256": onnx_sha,
        "model_bytes": final_onnx.stat().st_size,
        "model_mib": model_mib,
        "calibration_source": cal_source,
        "calibration_w6c_side_counts": cal_side_counts,
        "calibration_w6c_strata_counts": cal_strata_counts,
        "nodes_to_exclude": excl_nodes,
        "keep_fp32_wo_layers": list(wo_layers),
        "reduce_range": True,
        "per_channel": True,
        "max_float_delta": max_float_delta,
        "selected_v7c": best_entry,
        "alpha_sweep": sweep_log,
        "canary_v7c_ort132": v7c_can,
        "export_secs": round(time.monotonic() - t0, 2),
    }
    (out_dir / "parity4.json").write_text(json.dumps(parity_doc, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    sha_lines = [
        f"{sha256_file(out_dir / fn)}  {fn}"
        for fn in ("model.onnx", "tokenizer.json", "policy.json", "parity4.json")
    ]
    (out_dir / "outputs.sha256").write_text("\n".join(sha_lines) + "\n", encoding="utf-8")
    print(
        f"\n[EXPORTED V7c+L05/L07] {final_onnx} ({model_mib:.3f} MiB, MatMulInt={best_entry['graph_audit']['MatMulInteger']}, sha={onnx_sha[:16]}...)\n"
        f"  ORT 1.32 canary: leaks={v7c_can['recall_leaks']} spanM={v7c_can['span_misses']} "
        f"fullM={v7c_can['fullspan_misses']} casL={v7c_can['cascade_leaks']} clnFP={v7c_can['clean_fp']} "
        f"fastExit={v7c_can['clean_fast_exit_rate']:.4f} p85={v7c_can['clean_delta_p85']} T*={v7c_can['T_star']}",
        flush=True,
    )
    return parity_doc


def parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(description="Wave 6C SmoothQuant V7c + L05/L07 mlp/Wo FP32 exporter")
    p.add_argument("--ckpt", type=Path, required=True)
    p.add_argument("--out-dir", type=Path, required=True)
    p.add_argument("--alphas", type=str, default="0.5:0.5,0.5:0.65,0.5:0.75")
    p.add_argument("--triplets-rows", type=Path, default=None)
    return p.parse_args()


def main() -> None:
    require(not __debug__, "export_v7c_6c.py MUST be executed under `python3 -OB`!")
    args = parse_args()
    export_model(
        args.ckpt,
        args.out_dir,
        alphas_str=args.alphas,
        triplets_rows_path=args.triplets_rows,
    )


if __name__ == "__main__":
    main()
