#!/usr/bin/env python3
"""Wave 6C CPU Global-Tail (L8..L11 + final_norm + bio + risk) Cache Builder & Trainer.

Combines:
1. Active Core-Set from decontaminated R4 replay + diverse verified R4 clean anchors + cleaned data7_v2_r3
2. Wave 6C synthetic 3-way counterfactual triplets (`triplets_clean.jsonl`):
   - `(p, c1)` paired counterfactuals -> positive-floor + clean-ceiling contrastive loss
   - `c2` clean boundary anchors -> Primal-Dual `Delta_clean <= -7.8` + `r4_clean_bio_O_kl` + clean BIO guard
3. Validity-Gated KD from frozen `R4-teacher V3` ONNX (`|Delta_T| >= 4.0`, `bio_ok`, clean `Delta_T < -6.2126`).
4. Cached FP16 `h_8` from sealed FP32 `R4-student` (`init_student.safetensors`, `L0..L7` frozen in eval mode).
5. Fast cached-`h_8` `canary_dev_r7_v2` callback every 0.5 epoch + full uncached FP32 verification!

Zero AST `assert` statements (safe under `python3 -OB`). Capped at 4 CPU threads.
Supply explicit paths for the cache and training output directory.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import random
import re
import sys
import time
from collections import Counter, defaultdict
from pathlib import Path

os.environ.setdefault("OMP_NUM_THREADS", "4")
os.environ.setdefault("MKL_NUM_THREADS", "4")
os.environ.setdefault("OPENBLAS_NUM_THREADS", "4")
os.environ.setdefault("TORCH_NUM_THREADS", "4")

import numpy as np
import onnxruntime as ort
import torch
from safetensors.torch import load_file, save_model
from tokenizers import Tokenizer
from torch import nn
from torch.nn import functional as F
from transformers import AutoConfig, AutoModel, AutoTokenizer

if __package__:
    from .paths_6c import BROXY_DATA_ROOT, WORKTREE_ROOT
else:
    from paths_6c import BROXY_DATA_ROOT, WORKTREE_ROOT

THIS_DIR = Path(__file__).resolve().parent
R7_DIR = WORKTREE_ROOT / "tools/gate2_lab/r7"

SMALL_CFG_DIR = BROXY_DATA_ROOT / ".broxy/gate2-round4/small-input"
INIT_STUDENT = BROXY_DATA_ROOT / ".broxy/gate2-round7-v2/ft7_v2_r6_r3/init_student.safetensors"
PROD_STUDENT_ONNX = BROXY_DATA_ROOT / ".broxy/gate2-round4/dual3-models/student/model.onnx"
PROD_TOKENIZER = BROXY_DATA_ROOT / ".broxy/gate2-round4/dual3-models/student/tokenizer.json"
V3_TEACHER_ONNX = (
    BROXY_DATA_ROOT
    / ".broxy/selective-int8-exp/models/v3_geglu_top8_plus_head_fp32/model.onnx"
)
TRAIN_R4_JSONL = BROXY_DATA_ROOT / ".broxy/gate2-round7-v2/assembled_r4/train.jsonl"
CANARY_JSONL = BROXY_DATA_ROOT / ".broxy/gate2-round7-v2/canary_dev_r7_v2.jsonl"

sys.path.insert(0, str(R7_DIR))
import canary_cb_r7 as canary_cb  # noqa: E402
import train4_r7 as t4  # noqa: E402
import train_r7 as tr7  # noqa: E402
import viterbi_r7 as vit  # noqa: E402

CLASSES = ["outside", "person", "address", "patient", "employee", "commercial_secret"]
CLASS_WEIGHTS = [1.0, 5.5, 6.5, 7.5, 7.0, 6.5]
B_TAG_BOOST = 1.35
HARD_BUCKETS = tr7.HARD_BUCKETS | frozenset({
    "icd10_plus_ref",
    "multinational_lowercase_chat",
    "adversarial_short_patterns",
})

REPLAY_COUNT = 21927
LEGACY_PAIRED_FROM = 11455
MAX_LEN = 512
OVERLAP = 96

DISCLAIMER_RE = re.compile(
    r"вымышлен|совпадени\w*\s+случайн|не\s+явля\w*\s+реальн|фиктивн|"
    r"учебн\w*\s+лист|учебн\w*\s+выписк|учебн\w*\s+пример|из\s+пособи",
    re.I,
)
BARE_NUM_RE = re.compile(r"^\d{1,3}$")
REF_RE = re.compile(r"\{\{ref:[^}]+\}\}")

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

    @torch.no_grad()
    def forward_with_h8(self, ids: torch.Tensor, mask: torch.Tensor):
        seq_len = ids.shape[1]
        pos = torch.arange(seq_len, device=ids.device).unsqueeze(0)
        attn_mask_4d, sw_mask = self.base._update_attention_mask(mask, output_attentions=False)
        h = self.base.embeddings(input_ids=ids)
        for i in range(8):
            h = self.base.layers[i](
                h, attention_mask=attn_mask_4d, sliding_window_mask=sw_mask, position_ids=pos
            )[0]
        h8 = h
        for i in range(8, 12):
            h = self.base.layers[i](
                h, attention_mask=attn_mask_4d, sliding_window_mask=sw_mask, position_ids=pos
            )[0]
        h = self.base.final_norm(h)
        return h8, self.bio(h), self.risk(h[:, 0])

    @torch.no_grad()
    def extract_h8(self, ids: torch.Tensor, mask: torch.Tensor) -> torch.Tensor:
        seq_len = ids.shape[1]
        pos = torch.arange(seq_len, device=ids.device).unsqueeze(0)
        attn_mask_4d, sw_mask = self.base._update_attention_mask(mask, output_attentions=False)
        h = self.base.embeddings(input_ids=ids)
        for i in range(8):
            h = self.base.layers[i](
                h, attention_mask=attn_mask_4d, sliding_window_mask=sw_mask, position_ids=pos
            )[0]
        return h

    def forward_tail(self, h8: torch.Tensor, mask: torch.Tensor):
        seq_len = h8.shape[1]
        pos = torch.arange(seq_len, device=h8.device).unsqueeze(0)
        attn_mask_4d, sw_mask = self.base._update_attention_mask(mask, output_attentions=False)
        h = h8
        for i in range(8, 12):
            h = self.base.layers[i](
                h, attention_mask=attn_mask_4d, sliding_window_mask=sw_mask, position_ids=pos
            )[0]
        h = self.base.final_norm(h)
        return self.bio(h), self.risk(h[:, 0])


def template_skeleton(text: str) -> str:
    s = re.sub(r"\d+", "0", text)
    s = re.sub(r"[А-ЯЁA-Z][а-яёa-z]{2,}", "X", s)
    s = re.sub(r"\s+", " ", s).strip()
    return s[:64]


def is_r4_noisy(row: dict) -> str | None:
    gold = row.get("gold_spans", [])
    text = row["text"]
    if not gold and DISCLAIMER_RE.search(text):
        return "disclaimer_clean"
    if any(s["kind"] == "patient" and BARE_NUM_RE.fullmatch(s["substring"].strip()) for s in gold):
        return "bare_num_patient"
    return None


def build_wave6c_cache(
    triplets_clean_path: Path,
    cache_out_path: Path,
    *,
    seed: int = 734,
    r4_clean_anchor_target: int = 1050,
    w6c_quarantine_non_sign_thresh: float = 2.0,
) -> dict:
    """Build combined h_8 + R4-student + V3-teacher cache from R4 Core-Set + data7_v2_r3 + Wave 6C triplets."""
    t0 = time.monotonic()
    rng = random.Random(seed)
    tok_hf = AutoTokenizer.from_pretrained(SMALL_CFG_DIR, local_files_only=True, use_fast=True, trust_remote_code=False)
    pad_id = int(tok_hf.pad_token_id)
    edges = tok_hf("", add_special_tokens=True).input_ids
    require(len(edges) == 2, "unexpected tokenizer special edges")

    raw_rows = [json.loads(l) for l in TRAIN_R4_JSONL.read_bytes().splitlines() if l.strip()]
    require(len(raw_rows) == 25809, f"expected 25809 assembled_r4 rows, got {len(raw_rows)}")
    r4_rows = raw_rows[:REPLAY_COUNT]
    d7_unique = [r for r in raw_rows[REPLAY_COUNT:] if r.get("oversample_copy", 0) == 0]
    require(len(d7_unique) == 1294, f"expected 1294 data7 rows, got {len(d7_unique)}")

    require(triplets_clean_path.is_file() and triplets_clean_path.stat().st_size > 0, f"missing {triplets_clean_path}")
    w6c_triplets = [json.loads(l) for l in triplets_clean_path.read_bytes().splitlines() if l.strip()]
    print(f"[CACHE-1] Loaded R4={len(r4_rows)}, data7={len(d7_unique)}, Wave6C triplets={len(w6c_triplets)}", flush=True)

    # 1. Encode & pre-dedup R4 replay
    r4_units_all: list[dict] = []
    r4_quarantined: Counter = Counter()
    for idx in range(LEGACY_PAIRED_FROM):
        row = r4_rows[idx]
        noise = is_r4_noisy(row)
        if noise:
            r4_quarantined[noise] += 1
            continue
        wins = tr7.encode_row(row, tok_hf, edges, MAX_LEN, OVERLAP)
        for w_idx, (ids, labels, truth) in enumerate(wins):
            r4_units_all.append({
                "unit_kind": "r4_single",
                "is_replay": True,
                "is_legacy_unpaired": True,
                "items": [{
                    "row_id": f"{row['id']}#w{w_idx}",
                    "ids": ids,
                    "labels": labels,
                    "truth": truth,
                    "has_ref": bool(REF_RE.search(row["text"])),
                    "skel": template_skeleton(row["text"]),
                    "stratum": "r4_single",
                    "sub_tag": "r4_single",
                    "risk_mult": 1.0,
                    "kinds": sorted({s["kind"] for s in row["gold_spans"]}),
                }],
            })

    for idx in range(LEGACY_PAIRED_FROM, REPLAY_COUNT, 2):
        r_pos, r_cln = r4_rows[idx], r4_rows[idx + 1]
        n_pos = is_r4_noisy(r_pos)
        n_cln = is_r4_noisy(r_cln)
        if n_pos:
            r4_quarantined[n_pos] += 1
        if n_cln:
            r4_quarantined[n_cln] += 1
        if n_pos and n_cln:
            continue
        w_pos = tr7.encode_row(r_pos, tok_hf, edges, MAX_LEN, OVERLAP)
        w_cln = tr7.encode_row(r_cln, tok_hf, edges, MAX_LEN, OVERLAP)
        if (not n_pos) and (not n_cln) and len(w_pos) == 1 and len(w_cln) == 1 and w_pos[0][2] == 1 and w_cln[0][2] == 0:
            r4_units_all.append({
                "unit_kind": "r4_pair",
                "is_replay": True,
                "is_legacy_unpaired": False,
                "items": [
                    {
                        "row_id": r_pos["id"], "ids": w_pos[0][0], "labels": w_pos[0][1], "truth": 1,
                        "has_ref": bool(REF_RE.search(r_pos["text"])), "skel": template_skeleton(r_pos["text"]),
                        "stratum": "r4_pair", "sub_tag": "r4_pair", "risk_mult": 1.0,
                        "kinds": sorted({s["kind"] for s in r_pos["gold_spans"]}),
                    },
                    {
                        "row_id": r_cln["id"], "ids": w_cln[0][0], "labels": w_cln[0][1], "truth": 0,
                        "has_ref": bool(REF_RE.search(r_cln["text"])), "skel": template_skeleton(r_cln["text"]),
                        "stratum": "r4_pair", "sub_tag": "r4_pair", "risk_mult": 1.0, "kinds": [],
                    },
                ],
            })
        elif not n_pos:
            for w_idx, (ids, labels, truth) in enumerate(w_pos):
                r4_units_all.append({
                    "unit_kind": "r4_single", "is_replay": True, "is_legacy_unpaired": False,
                    "items": [{
                        "row_id": f"{r_pos['id']}#w{w_idx}", "ids": ids, "labels": labels, "truth": truth,
                        "has_ref": bool(REF_RE.search(r_pos["text"])), "skel": template_skeleton(r_pos["text"]),
                        "stratum": "r4_pair_orphan_pos", "sub_tag": "r4_pair_orphan_pos", "risk_mult": 1.0,
                        "kinds": sorted({s["kind"] for s in r_pos["gold_spans"]}),
                    }],
                })

    rng.shuffle(r4_units_all)
    pre_skel: Counter[str] = Counter()
    r4_pool: list[dict] = []
    for u in r4_units_all:
        if any(len(it["ids"]) > 224 for it in u["items"]):
            continue
        sk = u["items"][0]["skel"]
        cap_sk = 6 if any(it["has_ref"] for it in u["items"]) else 3
        if pre_skel[sk] >= cap_sk:
            continue
        pre_skel[sk] += 1
        r4_pool.append(u)
    if len(r4_pool) > 5500:
        r4_pool = r4_pool[:5500]
    n_pool_rows = sum(len(u["items"]) for u in r4_pool)

    # 2. Mine hard/borderline R4 units using frozen PROD R4-student ONNX
    print(f"[CACHE-2] Mining {len(r4_pool)} R4 units ({n_pool_rows} rows) with R4-student ONNX...", flush=True)
    t_s = time.monotonic()
    opts = ort.SessionOptions()
    opts.intra_op_num_threads = 4
    opts.inter_op_num_threads = 1
    s_sess = ort.InferenceSession(str(PROD_STUDENT_ONNX), sess_options=opts, providers=["CPUExecutionProvider"])
    for u in r4_pool:
        for it in u["items"]:
            bio, risk = s_sess.run(None, {"ids": np.asarray([it["ids"]], dtype=np.int64)})
            bio0, risk0 = bio[0], risk[0]
            delta = float(risk0[1] - risk0[0])
            labs = np.asarray(it["labels"], dtype=np.int64)
            valid = labs >= 0
            preds = bio0.argmax(axis=-1)
            berr = int((preds[valid] != labs[valid]).sum()) if valid.any() else 0
            mpos = float((bio0[valid, 1:].max(axis=-1) - bio0[valid, 0]).max()) if valid.any() else -10.0
            it["s_delta"] = delta
            it["s_bio_err"] = berr
            it["s_max_pos_margin"] = mpos
    del s_sess
    print(f"   Mined R4 pool in {time.monotonic() - t_s:.1f}s", flush=True)

    hard_units: list[tuple[float, int]] = []
    easy_units: list[int] = []
    for u_idx, u in enumerate(r4_pool):
        is_hard = False
        prio = 0.0
        for it in u["items"]:
            d, t, berr, mpos = it["s_delta"], it["truth"], it["s_bio_err"], it["s_max_pos_margin"]
            wrong_risk = (d > 0.0) != (t == 1)
            if t == 0 and (d > -8.5 or mpos > -0.5 or berr > 0):
                is_hard = True
                prio = max(prio, 100.0 + d + 5.0 * berr)
            if wrong_risk or berr > 0 or abs(d) < 5.0:
                is_hard = True
                prio = max(prio, (50.0 if wrong_risk else 0.0) + 10.0 * min(berr, 5) + max(0.0, 6.0 - abs(d)))
        if is_hard:
            hard_units.append((prio, u_idx))
        else:
            easy_units.append(u_idx)

    hard_units.sort(key=lambda x: x[0], reverse=True)
    sel_hard: list[int] = []
    hard_rows = 0
    for _, u_idx in hard_units:
        n_it = len(r4_pool[u_idx]["items"])
        if hard_rows + n_it > 1350:
            continue
        sel_hard.append(u_idx)
        hard_rows += n_it

    skel_cnt: Counter[str] = Counter()
    for u_idx in sel_hard:
        for it in r4_pool[u_idx]["items"]:
            skel_cnt[it["skel"]] += 1

    rng.shuffle(easy_units)
    buckets: dict[str, list[int]] = defaultdict(list)
    for u_idx in easy_units:
        u = r4_pool[u_idx]
        if len(u["items"]) == 2:
            if any(it["has_ref"] for it in u["items"]):
                buckets["ref_pair"].append(u_idx)
            else:
                k = u["items"][0]["kinds"][0] if u["items"][0]["kinds"] else "other"
                buckets[f"pair_{k}"].append(u_idx)
        else:
            it = u["items"][0]
            if it["truth"] == 0:
                buckets["ref_clean" if it["has_ref"] else "single_clean"].append(u_idx)
            else:
                k = it["kinds"][0] if it["kinds"] else "other"
                buckets[f"pos_{k}"].append(u_idx)

    sel_anchor: list[int] = []
    anchor_rows = 0
    bnames = sorted(buckets.keys())
    ptrs = {b: 0 for b in bnames}
    while anchor_rows < 950:
        prog = False
        for b in bnames:
            lst = buckets[b]
            while ptrs[b] < len(lst):
                u_idx = lst[ptrs[b]]
                ptrs[b] += 1
                u = r4_pool[u_idx]
                if any(skel_cnt[it["skel"]] >= 2 for it in u["items"]):
                    continue
                n_it = len(u["items"])
                if anchor_rows + n_it > 950:
                    break
                sel_anchor.append(u_idx)
                for it in u["items"]:
                    skel_cnt[it["skel"]] += 1
                anchor_rows += n_it
                prog = True
                break
        if not prog:
            break

    # 3. Encode unique data7_v2_r3 pairs
    d7_pairs: list[tuple[dict, dict]] = []
    for idx in range(0, len(d7_unique), 2):
        r_pos, r_cln = d7_unique[idx], d7_unique[idx + 1]
        w_pos = tr7.encode_row(r_pos, tok_hf, edges, MAX_LEN, OVERLAP)
        w_cln = tr7.encode_row(r_cln, tok_hf, edges, MAX_LEN, OVERLAP)
        require(len(w_pos) == 1 and len(w_cln) == 1 and w_pos[0][2] == 1 and w_cln[0][2] == 0, "bad data7 pair")
        stratum = r_pos.get("stratum") or r_pos.get("bucket") or ""
        sub_tag = r_pos.get("sub_tag") or ""
        rmult_pos = 3.5 if stratum in HARD_BUCKETS else 2.5
        d7_pairs.append((
            {
                "row_id": r_pos["id"], "ids": w_pos[0][0], "labels": w_pos[0][1], "truth": 1,
                "is_replay": False, "is_legacy_unpaired": False, "stratum": stratum, "sub_tag": sub_tag,
                "risk_mult": rmult_pos,
            },
            {
                "row_id": r_cln["id"], "ids": w_cln[0][0], "labels": w_cln[0][1], "truth": 0,
                "is_replay": False, "is_legacy_unpaired": False, "stratum": stratum, "sub_tag": sub_tag,
                "risk_mult": 1.0,
            },
        ))

    # 4. Encode Wave 6C 3-way counterfactual triplets!
    w6c_encoded: list[tuple[dict, dict, dict]] = []
    for tr in w6c_triplets:
        rp, rc1, rc2 = tr["p"], tr["c1"], tr["c2"]
        wp = tr7.encode_row(rp, tok_hf, edges, MAX_LEN, OVERLAP)
        wc1 = tr7.encode_row(rc1, tok_hf, edges, MAX_LEN, OVERLAP)
        wc2 = tr7.encode_row(rc2, tok_hf, edges, MAX_LEN, OVERLAP)
        require(len(wp) == 1 and len(wc1) == 1 and len(wc2) == 1, f"multi-window w6c triplet {tr['triplet_id']}")
        st = tr["stratum"]
        sf = tr["sub_family"]
        rmult_p = 3.0 if st in HARD_BUCKETS else 2.0
        w6c_encoded.append((
            {
                "row_id": rp["id"], "ids": wp[0][0], "labels": wp[0][1], "truth": 1,
                "is_replay": False, "is_legacy_unpaired": False, "stratum": st, "sub_tag": sf,
                "risk_mult": rmult_p, "raw_text": rp["text"],
            },
            {
                "row_id": rc1["id"], "ids": wc1[0][0], "labels": wc1[0][1], "truth": 0,
                "is_replay": False, "is_legacy_unpaired": False, "stratum": st, "sub_tag": sf,
                "risk_mult": 1.0, "raw_text": rc1["text"],
            },
            {
                "row_id": rc2["id"], "ids": wc2[0][0], "labels": wc2[0][1], "truth": 0,
                "is_replay": False, "is_legacy_unpaired": False, "stratum": st, "sub_tag": sf,
                "risk_mult": 1.0, "raw_text": rc2["text"],
            },
        ))

    # 5. Run frozen R4-teacher V3 ONNX for Validity-Gated KD & clean-FP quarantine
    print("[CACHE-3] Running frozen R4-teacher V3 ONNX for Validity-Gated KD...", flush=True)
    t_v3 = time.monotonic()
    v3_sess = ort.InferenceSession(str(V3_TEACHER_ONNX), sess_options=opts, providers=["CPUExecutionProvider"])
    v3_calls = 0

    def eval_v3(ids: list[int], labels: list[int], truth: int):
        nonlocal v3_calls
        bio, risk = v3_sess.run(None, {"ids": np.asarray([ids], dtype=np.int64)})
        v3_calls += 1
        if v3_calls % 2000 == 0:
            print(f"   V3 scored {v3_calls} rows ({time.monotonic() - t_v3:.1f}s)", flush=True)
        bio0 = bio[0].astype(np.float32)
        risk0 = risk[0].astype(np.float32)
        delta = float(risk0[1] - risk0[0])
        labs = np.asarray(labels, dtype=np.int64)
        valid = labs >= 0
        preds = bio0.argmax(axis=-1)
        if truth == 0:
            bio_ok = bool((preds[valid] == 0).all()) if valid.any() else True
            valid_t = bool((delta < -6.2126) and bio_ok)
        else:
            pos_mask = labs > 0
            bio_ok = bool(float((preds[pos_mask] > 0).mean()) >= 0.50) if pos_mask.any() else True
            valid_t = bool((delta >= 4.0) and bio_ok)
        return bio0, risk0, delta, bio_ok, valid_t

    d7_units: list[dict] = []
    d7_quarantined: Counter = Counter()
    for p_it, c_it in d7_pairs:
        tb_p, tr_p, d_p, _bp, vt_p = eval_v3(p_it["ids"], p_it["labels"], 1)
        tb_c, tr_c, d_c, _bc, vt_c = eval_v3(c_it["ids"], c_it["labels"], 0)
        p_it.update(t_bio=tb_p, t_risk=tr_p, t_delta=d_p, valid_t=vt_p)
        c_it.update(t_bio=tb_c, t_risk=tr_c, t_delta=d_c, valid_t=vt_c)
        if c_it["sub_tag"] == "patient_condition" and d_c >= 0.0:
            d7_quarantined["patient_condition_v3_fp"] += 1
            d7_units.append({"unit_kind": "d7_single_pos", "is_replay": False, "is_legacy_unpaired": False, "items": [p_it]})
        else:
            d7_units.append({"unit_kind": "d7_pair", "is_replay": False, "is_legacy_unpaired": False, "items": [p_it, c_it]})

    w6c_units: list[dict] = []
    w6c_quarantined: Counter = Counter()
    w6c_vt_stats: Counter = Counter()
    for p_it, c1_it, c2_it in w6c_encoded:
        tb_p, tr_p, d_p, _bp, vt_p = eval_v3(p_it["ids"], p_it["labels"], 1)
        tb_1, tr_1, d_1, _b1, vt_1 = eval_v3(c1_it["ids"], c1_it["labels"], 0)
        tb_2, tr_2, d_2, _b2, vt_2 = eval_v3(c2_it["ids"], c2_it["labels"], 0)
        p_it.update(t_bio=tb_p, t_risk=tr_p, t_delta=d_p, valid_t=vt_p)
        c1_it.update(t_bio=tb_1, t_risk=tr_1, t_delta=d_1, valid_t=vt_1)
        c2_it.update(t_bio=tb_2, t_risk=tr_2, t_delta=d_2, valid_t=vt_2)
        w6c_vt_stats[("pos", vt_p)] += 1
        w6c_vt_stats[("c1", vt_1)] += 1
        w6c_vt_stats[("c2", vt_2)] += 1

        # Selective clean quarantine based on empirical V3 clean-FP audit:
        # - Keep rf_republic_clean_signs, multinational_lowercase_chat, icd10_plus_ref c2, and
        #   adversarial_short_patterns (where R4-teacher V3 itself FPs; Validity-Gated KD sets valid_t=False).
        # - Quarantine icd10_plus_ref c1 (d >= 2.0), prose_tariff_med_boundary c1/c2 (d >= 2.0), and
        #   regional_clean c1/c2 with accidental concrete street+house or very high V3 delta (>= 5.0).
        st_name = p_it["stratum"]
        street_re = re.compile(r"(?i)\b(?:ул\.|улица|пр-т|проспект|пер\.|переулок)\s+\S.{0,35}\b(?:д\.|дом)\s*\d+")

        def should_quar_clean(side_lbl: str, text_s: str, delta_v3: float) -> bool:
            if st_name == "icd10_plus_ref" and side_lbl == "c1":
                return delta_v3 >= w6c_quarantine_non_sign_thresh
            if st_name == "prose_tariff_med_boundary":
                return delta_v3 >= w6c_quarantine_non_sign_thresh
            if st_name == "regional_clean":
                return bool(street_re.search(text_s)) or (delta_v3 >= 5.0)
            return False

        drop_c1 = should_quar_clean("c1", c1_it["raw_text"], d_1)
        drop_c2 = should_quar_clean("c2", c2_it["raw_text"], d_2)
        if drop_c1:
            w6c_quarantined[f"{st_name}_c1_quar"] += 1
            w6c_units.append({"unit_kind": "w6c_single_pos", "is_replay": False, "is_legacy_unpaired": False, "items": [p_it]})
        else:
            w6c_units.append({"unit_kind": "w6c_pair", "is_replay": False, "is_legacy_unpaired": False, "items": [p_it, c1_it]})
        if drop_c2:
            w6c_quarantined[f"{st_name}_c2_quar"] += 1
        else:
            w6c_units.append({"unit_kind": "w6c_clean", "is_replay": False, "is_legacy_unpaired": False, "items": [c2_it]})

    final_r4_units: list[dict] = []
    r4_v3_quarantined: Counter = Counter()
    for is_hard_grp, idx_list in [(True, sel_hard), (False, sel_anchor)]:
        for u_idx in idx_list:
            u = r4_pool[u_idx]
            scored_items = []
            drop_clean = False
            for it in u["items"]:
                it_copy = dict(it)
                it_copy.update(is_replay=u["is_replay"], is_legacy_unpaired=u["is_legacy_unpaired"])
                if is_hard_grp or it["truth"] == 0:
                    tb, tr, dt, _bok, vt = eval_v3(it["ids"], it["labels"], it["truth"])
                    it_copy.update(t_bio=tb, t_risk=tr, t_delta=dt, valid_t=vt)
                    if it["truth"] == 0 and dt >= 0.0:
                        drop_clean = True
                        r4_v3_quarantined["r4_clean_v3_fp"] += 1
                        continue
                else:
                    L = len(it["ids"])
                    it_copy.update(
                        t_bio=np.zeros((L, 11), dtype=np.float32),
                        t_risk=np.zeros(2, dtype=np.float32),
                        t_delta=0.0,
                        valid_t=False,
                    )
                scored_items.append(it_copy)
            if len(scored_items) == 2 and not drop_clean:
                final_r4_units.append({"unit_kind": "r4_pair", "is_replay": True, "is_legacy_unpaired": False, "items": scored_items})
            elif len(scored_items) == 1:
                final_r4_units.append({"unit_kind": "r4_single", "is_replay": True, "is_legacy_unpaired": u["is_legacy_unpaired"], "items": scored_items})
    del v3_sess
    print(
        f"   V3 scored {v3_calls} rows in {time.monotonic() - t_v3:.1f}s | "
        f"d7_quar={dict(d7_quarantined)} w6c_quar={dict(w6c_quarantined)} r4_v3_quar={dict(r4_v3_quarantined)}",
        flush=True,
    )

    # 6. Collect +1,050 diverse verified R4 clean anchors (preserving R4 clean calibration!)
    existing_r4_ids = {it["row_id"].split("#")[0] for u in final_r4_units for it in u["items"]}
    r4_clean_cands = [
        r for r in r4_rows
        if (not r.get("gold_spans"))
        and (r["id"] not in existing_r4_ids)
        and (not DISCLAIMER_RE.search(r["text"]))
        and len(r["text"]) <= 600
    ]
    rng.shuffle(r4_clean_cands)
    aug_skel: Counter[str] = Counter()
    aug_items: list[dict] = []
    for r in r4_clean_cands:
        sk = template_skeleton(r["text"])
        if aug_skel[sk] >= 2:
            continue
        wins = tr7.encode_row(r, tok_hf, edges, MAX_LEN, OVERLAP)
        if len(wins) != 1 or len(wins[0][0]) > 140:
            continue
        aug_skel[sk] += 1
        L = len(wins[0][0])
        aug_items.append({
            "row_id": r["id"], "ids": wins[0][0], "labels": wins[0][1], "truth": 0,
            "is_replay": True, "is_legacy_unpaired": False,
            "stratum": "r4_clean_anchor_aug", "sub_tag": "r4_clean_anchor_aug",
            "risk_mult": 1.0, "valid_t": False, "t_delta": 0.0,
            "t_bio": np.zeros((L, 11), dtype=np.float32),
            "t_risk": np.zeros(2, dtype=np.float32),
        })
        if len(aug_items) >= r4_clean_anchor_target:
            break

    all_units = final_r4_units + d7_units + w6c_units + [
        {"unit_kind": "r4_clean_aug", "is_replay": True, "is_legacy_unpaired": False, "items": [it]}
        for it in aug_items
    ]
    all_items: list[dict] = []
    unit_index_lists: list[dict] = []
    for u in all_units:
        idxs = []
        for it in u["items"]:
            idxs.append(len(all_items))
            all_items.append(it)
        unit_index_lists.append({
            "unit_kind": u["unit_kind"],
            "is_replay": u["is_replay"],
            "is_legacy_unpaired": u["is_legacy_unpaired"],
            "item_idxs": idxs,
        })

    # 7. Extract h_8 (FP16) + R4-student FP32 ref logits in L3-friendly token-budget batches!
    print(f"[CACHE-4] Extracting h_8 (FP16) + R4-student FP32 ref logits for {len(all_items)} rows...", flush=True)
    t_h8 = time.monotonic()
    net = Guard(SMALL_CFG_DIR)
    net.load_state_dict(load_file(str(INIT_STUDENT), device="cpu"), strict=True)
    net.eval()

    h8_list: list[torch.Tensor | None] = [None] * len(all_items)
    r4_bio_list: list[torch.Tensor | None] = [None] * len(all_items)
    r4_risk_list: list[torch.Tensor | None] = [None] * len(all_items)

    idx_order = sorted(range(len(all_items)), key=lambda k: len(all_items[k]["ids"]))
    pos_ptr = 0
    done_h8 = 0
    with torch.no_grad():
        while pos_ptr < len(idx_order):
            batch_k = []
            max_l = 0
            while pos_ptr < len(idx_order):
                cand = idx_order[pos_ptr]
                cl = len(all_items[cand]["ids"])
                new_max = max(max_l, cl)
                if batch_k and (len(batch_k) >= 32 or new_max * (len(batch_k) + 1) > 2048):
                    break
                batch_k.append(cand)
                max_l = new_max
                pos_ptr += 1

            inp = torch.full((len(batch_k), max_l), pad_id, dtype=torch.long)
            msk = torch.zeros((len(batch_k), max_l), dtype=torch.long)
            for b, k in enumerate(batch_k):
                ids = all_items[k]["ids"]
                inp[b, : len(ids)] = torch.tensor(ids, dtype=torch.long)
                msk[b, : len(ids)] = 1
            h8, r4_b, r4_r = net.forward_with_h8(inp, msk)
            for b, k in enumerate(batch_k):
                L = len(all_items[k]["ids"])
                h8_list[k] = h8[b, :L].to(torch.float16).contiguous()
                r4_bio_list[k] = r4_b[b, :L].to(torch.float16).contiguous()
                r4_risk_list[k] = r4_r[b].to(torch.float32).contiguous()
            done_h8 += len(batch_k)
            if done_h8 % 2500 < len(batch_k) or done_h8 == len(all_items):
                print(f"   h_8 extracted {done_h8}/{len(all_items)} ({time.monotonic() - t_h8:.1f}s)", flush=True)

    # Filter out any r4_clean_anchor_aug rows where R4-student itself had delta >= -6.2126 or BIO hit!
    keep_item_mask = [True] * len(all_items)
    aug_skipped_fp = 0
    for k, it in enumerate(all_items):
        if it["stratum"] != "r4_clean_anchor_aug":
            continue
        r4_r = r4_risk_list[k]
        r4_b = r4_bio_list[k]
        require(r4_r is not None and r4_b is not None, "missing r4 ref logits")
        d_r4 = float((r4_r[1] - r4_r[0]).item())
        labs = np.asarray(it["labels"], dtype=np.int64)
        valid = labs >= 0
        preds = r4_b.float().argmax(dim=-1).numpy()
        bio_ok = bool((preds[valid] == 0).all()) if valid.any() else True
        if d_r4 >= -6.2126 or not bio_ok:
            keep_item_mask[k] = False
            aug_skipped_fp += 1

    # Compact items and remap unit indices
    old_to_new: dict[int, int] = {}
    packed_items: list[dict] = []
    for k, it in enumerate(all_items):
        if not keep_item_mask[k]:
            continue
        old_to_new[k] = len(packed_items)
        packed_items.append({
            "row_id": it["row_id"],
            "ids": it["ids"],
            "labels": it["labels"],
            "truth": int(it["truth"]),
            "is_replay": bool(it["is_replay"]),
            "is_legacy_unpaired": bool(it["is_legacy_unpaired"]),
            "stratum": it["stratum"],
            "sub_tag": it["sub_tag"],
            "risk_mult": float(it["risk_mult"]),
            "valid_t": bool(it["valid_t"]),
            "t_delta": float(it["t_delta"]),
            "h8": h8_list[k],
            "r4_bio": r4_bio_list[k],
            "r4_risk": r4_risk_list[k],
            "t_bio": torch.from_numpy(it["t_bio"]).to(torch.float16).contiguous(),
            "t_risk": torch.from_numpy(it["t_risk"]).to(torch.float32).contiguous(),
        })

    packed_units: list[dict] = []
    for u in unit_index_lists:
        new_idxs = [old_to_new[k] for k in u["item_idxs"] if k in old_to_new]
        if new_idxs:
            packed_units.append({
                "unit_kind": u["unit_kind"],
                "is_replay": u["is_replay"],
                "is_legacy_unpaired": u["is_legacy_unpaired"],
                "item_idxs": new_idxs,
            })

    cache_out_path.parent.mkdir(parents=True, exist_ok=True)
    summary = {
        "total_unique_rows": len(packed_items),
        "total_units": len(packed_units),
        "pos_rows": sum(1 for x in packed_items if x["truth"] == 1),
        "clean_rows": sum(1 for x in packed_items if x["truth"] == 0),
        "valid_t_pos": sum(1 for x in packed_items if x["truth"] == 1 and x["valid_t"]),
        "valid_t_clean": sum(1 for x in packed_items if x["truth"] == 0 and x["valid_t"]),
        "unit_kinds": dict(Counter(u["unit_kind"] for u in packed_units)),
        "by_stratum": dict(Counter(x["stratum"] for x in packed_items)),
        "r4_quarantined_pre": dict(r4_quarantined),
        "r4_v3_quarantined": dict(r4_v3_quarantined),
        "d7_quarantined_clean": dict(d7_quarantined),
        "w6c_quarantined_clean": dict(w6c_quarantined),
        "w6c_valid_t_stats": {f"{k[0]}_{k[1]}": v for k, v in w6c_vt_stats.items()},
        "aug_skipped_fp": aug_skipped_fp,
        "mean_tok_len": round(float(np.mean([len(x["ids"]) for x in packed_items])), 2),
        "p95_tok_len": round(float(np.percentile([len(x["ids"]) for x in packed_items], 95)), 1),
        "build_secs": round(time.monotonic() - t0, 2),
    }
    torch.save({"items": packed_items, "units": packed_units, "summary": summary}, cache_out_path)
    summary["cache_mib"] = round(cache_out_path.stat().st_size / (1024 * 1024), 2)
    summary["cache_sha256"] = sha256_file(cache_out_path)
    cache_out_path.with_suffix(".summary.json").write_text(
        json.dumps(summary, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )
    print(f"[CACHE-DONE] {cache_out_path} ({summary['cache_mib']} MiB) in {summary['build_secs']}s", flush=True)
    return summary


def build_bio_weights() -> torch.Tensor:
    out = [float(CLASS_WEIGHTS[0])]
    for w in CLASS_WEIGHTS[1:]:
        out.append(round(float(w) * B_TAG_BOOST, 6))
        out.append(float(w))
    return torch.tensor(out, dtype=torch.float32)


def make_cosine_lr_lambda(total_steps: int, warmup_frac: float = 0.10, min_lr_frac: float = 0.10):
    warmup_steps = max(1, int(round(total_steps * warmup_frac)))

    def lr_lambda(step: int) -> float:
        if step < warmup_steps:
            return float(step + 1) / float(warmup_steps)
        denom = max(1, total_steps - warmup_steps)
        progress = min(1.0, float(step - warmup_steps) / float(denom))
        return min_lr_frac + (1.0 - min_lr_frac) * 0.5 * (1.0 + math.cos(math.pi * progress))

    return lr_lambda


def build_epoch_batches(
    units: list[dict],
    items: list[dict],
    batch_size: int,
    d7_oversample: int,
    w6c_oversample: int,
    rng: random.Random,
) -> list[tuple[bool, list[int]]]:
    expanded: list[dict] = []
    for u in units:
        uk = u["unit_kind"]
        if uk.startswith("d7_"):
            reps = d7_oversample
        elif uk.startswith("w6c_"):
            reps = w6c_oversample
        else:
            reps = 1
        for _ in range(reps):
            expanded.append(u)

    buckets: dict[tuple[int, int], list[list[int]]] = {}
    for u in expanded:
        idxs = u["item_idxs"]
        width = max(len(items[k]["ids"]) for k in idxs)
        bkey = (len(idxs), (width + 31) // 32)
        buckets.setdefault(bkey, []).append(idxs)

    batches: list[tuple[bool, list[int]]] = []
    for (usize, lb), groups in buckets.items():
        rng.shuffle(groups)
        max_len_b = lb * 32
        eff_bs = max(usize, min(batch_size, max(usize, 2048 // max(32, max_len_b))))
        stride = max(1, eff_bs // usize)
        for i in range(0, len(groups), stride):
            flat = [k for g in groups[i : i + stride] for k in g]
            batches.append((usize == 2, flat))
    rng.shuffle(batches)
    return batches


def collate_cached(idxs: list[int], items: list[dict]):
    max_l = max(len(items[k]["ids"]) for k in idxs)
    bs = len(idxs)
    h8 = torch.zeros((bs, max_l, 384), dtype=torch.float32)
    mask = torch.zeros((bs, max_l), dtype=torch.long)
    labels = torch.full((bs, max_l), -100, dtype=torch.long)
    r4_bio = torch.zeros((bs, max_l, 11), dtype=torch.float32)
    t_bio = torch.zeros((bs, max_l, 11), dtype=torch.float32)
    r4_risk = torch.zeros((bs, 2), dtype=torch.float32)
    t_risk = torch.zeros((bs, 2), dtype=torch.float32)
    truth = torch.zeros(bs, dtype=torch.long)
    is_replay = torch.zeros(bs, dtype=torch.bool)
    is_legacy_unp = torch.zeros(bs, dtype=torch.bool)
    valid_t = torch.zeros(bs, dtype=torch.bool)
    risk_mult = torch.ones(bs, dtype=torch.float32)

    for b, k in enumerate(idxs):
        it = items[k]
        L = len(it["ids"])
        h8[b, :L] = it["h8"].float()
        mask[b, :L] = 1
        labels[b, :L] = torch.tensor(it["labels"], dtype=torch.long)
        r4_bio[b, :L] = it["r4_bio"].float()
        t_bio[b, :L] = it["t_bio"].float()
        r4_risk[b] = it["r4_risk"].float()
        t_risk[b] = it["t_risk"].float()
        truth[b] = it["truth"]
        is_replay[b] = it["is_replay"]
        is_legacy_unp[b] = it["is_legacy_unpaired"]
        valid_t[b] = it["valid_t"]
        risk_mult[b] = it["risk_mult"]

    return h8, mask, labels, truth, is_replay, is_legacy_unp, valid_t, risk_mult, r4_bio, r4_risk, t_bio, t_risk


class FastCanaryEvaluator:
    """Pre-caches frozen h_8 for canary_dev_r7_v2 windows for <2s 0.5-epoch eval."""

    def __init__(self, net: Guard, rust_tok: Tokenizer, canary_rows: list[dict]):
        self.rust_tok = rust_tok
        self.canary_rows = canary_rows
        self.win_cache: dict[tuple[int, ...], torch.Tensor] = {}
        net.eval()

        unique_wins: list[tuple[int, ...]] = []
        seen: set[tuple[int, ...]] = set()

        def collector_fn(win_ids: list[int]):
            key = tuple(win_ids)
            if key not in seen:
                seen.add(key)
                unique_wins.append(key)
            return torch.zeros((len(win_ids), 11), dtype=torch.float32), torch.zeros(2, dtype=torch.float32)

        for row in canary_rows:
            vit.decode_structured_document(row["text"], rust_tok, collector_fn, capacity=512, overlap=96)

        with torch.no_grad():
            for key in unique_wins:
                x = torch.tensor([list(key)], dtype=torch.long)
                self.win_cache[key] = net.extract_h8(x, torch.ones_like(x)).contiguous()

    @torch.no_grad()
    def evaluate(self, net: Guard) -> dict:
        was_training = net.training
        net.eval()
        t0 = time.monotonic()
        try:
            keys = sorted(self.win_cache.keys(), key=len)
            outputs: dict[tuple[int, ...], tuple[torch.Tensor, torch.Tensor]] = {}
            for s in range(0, len(keys), 32):
                batch_k = keys[s : s + 32]
                max_l = max(len(k) for k in batch_k)
                h8 = torch.zeros((len(batch_k), max_l, 384), dtype=torch.float32)
                msk = torch.zeros((len(batch_k), max_l), dtype=torch.long)
                for b, k in enumerate(batch_k):
                    h = self.win_cache[k]
                    L = h.shape[1]
                    h8[b, :L] = h[0]
                    msk[b, :L] = 1
                bio_b, risk_b = net.forward_tail(h8, msk)
                for b, k in enumerate(batch_k):
                    outputs[k] = (bio_b[b, : len(k)].clone(), risk_b[b].clone())

            def forward_fn(win_ids: list[int]):
                return outputs[tuple(win_ids)]

            probs, labels, pos_probs, clean_deltas = [], [], [], []
            recall_leaks = span_misses = fullspan_misses = fullspan_checked = 0
            cascade_leaks = cascade_checked = clean_fp = clean_fast_exits = clean_total = 0
            frag_excess = frag_cov = 0
            by_stratum: dict[str, dict[str, int]] = {}

            for row in self.canary_rows:
                text = row["text"]
                gold = row.get("gold_spans", [])
                is_pos = bool(gold)
                st = by_stratum.setdefault(row.get("stratum", "unknown"), {
                    "total": 0, "recall_leaks": 0, "fullspan_misses": 0,
                    "cascade_leaks": 0, "clean_fp": 0, "fast_exits": 0,
                })
                st["total"] += 1
                hits, peak = vit.decode_structured_document(text, self.rust_tok, forward_fn, capacity=512, overlap=96)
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

            t_star = canary_cb.fit_nll_temperature(probs, labels)
            return {
                "rows": len(self.canary_rows),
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
                "T_star": round(t_star, 4),
                "pos_p05": round(float(np.percentile(pos_probs, 5)), 6),
                "elapsed_secs": round(time.monotonic() - t0, 2),
                "by_stratum": by_stratum,
            }
        finally:
            net.train(was_training)
            net.base.embeddings.eval()
            for i in range(8):
                net.base.layers[i].eval()


def train_globaltail(args: argparse.Namespace) -> dict:
    t0 = time.monotonic()
    rng = random.Random(args.seed)
    torch.manual_seed(args.seed)
    np.random.seed(args.seed)

    out_dir = args.out_dir
    out_dir.mkdir(parents=True, exist_ok=True)

    cache = torch.load(args.cache_path, weights_only=False)
    items = cache["items"]
    units = cache["units"]
    print(
        f"[TRAIN-INIT] Loaded cache: {len(items)} rows, {len(units)} units | "
        f"epochs={args.epochs} d7_os={args.d7_oversample} w6c_os={args.w6c_oversample}",
        flush=True,
    )

    rust_tok = Tokenizer.from_file(str(PROD_TOKENIZER))
    rust_tok.no_padding()
    rust_tok.no_truncation()
    canary_rows = [json.loads(l) for l in CANARY_JSONL.read_bytes().splitlines() if l.strip()]

    net = Guard(SMALL_CFG_DIR)
    init_state = load_file(str(INIT_STUDENT), device="cpu")
    net.load_state_dict(init_state, strict=True)
    max_init_delta = max(
        float((p.detach().float() - init_state[k]).abs().max().item()) for k, p in net.named_parameters()
    )
    require(max_init_delta == 0.0, f"FP32 init delta mismatch: {max_init_delta}")

    trainable_base_params = []
    trainable_head_params = []
    ref_trainable: dict[str, torch.Tensor] = {}

    for name, p in net.named_parameters():
        is_tail = (
            name.startswith(("base.layers.8.", "base.layers.9.", "base.layers.10.", "base.layers.11.", "base.final_norm."))
            or name.startswith(("bio.", "risk."))
        )
        if is_tail:
            p.requires_grad_(True)
            ref_trainable[name] = p.detach().clone().float()
            if name.startswith(("bio.", "risk.")):
                trainable_head_params.append(p)
            else:
                trainable_base_params.append(p)
        else:
            p.requires_grad_(False)

    if args.init_ckpt is not None:
        cont_state = load_file(str(args.init_ckpt), device="cpu")
        net.load_state_dict(cont_state, strict=True)
        print(f"[CONT] Warm-continued from {args.init_ckpt} (L2-SP still anchored to R4 init_student)", flush=True)

    n_train_params = sum(p.numel() for p in trainable_base_params + trainable_head_params)
    n_total_params = sum(p.numel() for p in net.parameters())
    print(f"[ARCH] Global-Tail L8..L11 trainable: {n_train_params:,} / {n_total_params:,}", flush=True)

    fast_canary = FastCanaryEvaluator(net, rust_tok, canary_rows)
    cm0 = fast_canary.evaluate(net)
    print(
        f"[CANARY-0] leaks={cm0['recall_leaks']} spanM={cm0['span_misses']} fullM={cm0['fullspan_misses']} "
        f"casL={cm0['cascade_leaks']} clnFP={cm0['clean_fp']} fastExit={cm0['clean_fast_exit_rate']:.4f} "
        f"p85={cm0['clean_delta_p85']} T*={cm0['T_star']}",
        flush=True,
    )

    optim = torch.optim.AdamW(
        [
            {"params": trainable_base_params, "lr": args.lr_base},
            {"params": trainable_head_params, "lr": args.lr_head},
        ],
        weight_decay=0.0,
    )
    probe_batches = build_epoch_batches(
        units, items, args.batch_size, args.d7_oversample, args.w6c_oversample, random.Random(args.seed)
    )
    steps_per_epoch = len(probe_batches)
    total_steps = steps_per_epoch * args.epochs
    scheduler = torch.optim.lr_scheduler.LambdaLR(optim, make_cosine_lr_lambda(total_steps))
    bio_weights = build_bio_weights()
    noisy = t4.MissingLabel("cpu")

    lam_clean = float(args.pd_lambda_init)
    lam_bio_clean = float(args.w_bio_clean_hinge)
    ema_clean_viol = 0.0
    ema_bio_viol = 0.0
    clean_target = float(args.clean_target_delta)
    temp_kl = 2.0

    best_strict_key = None
    best_strict_state = None
    best_strict_meta = None
    best_r7_key = None
    best_r7_state = None
    best_r7_meta = None
    best_any_key = None
    best_any_state = None
    best_any_meta = None

    trace = []
    step = 0
    half_epoch_idx = 0
    train_start = time.monotonic()

    def eval_and_track(ep: int) -> None:
        nonlocal half_epoch_idx, best_strict_key, best_strict_state, best_strict_meta
        nonlocal best_r7_key, best_r7_state, best_r7_meta
        nonlocal best_any_key, best_any_state, best_any_meta
        half_epoch_idx += 1
        cm = fast_canary.evaluate(net)
        strict_ok = (
            cm["recall_leaks"] <= 18
            and cm["fullspan_misses"] <= 8
            and cm["cascade_leaks"] == 0
            and cm["clean_fast_exit_rate"] >= 0.90
            and cm["clean_fp"] <= 8
            and 2.25 <= cm["T_star"] <= 7.0
        )
        r7_ok = (
            cm["recall_leaks"] <= 24
            and cm["fullspan_misses"] <= 12
            and cm["cascade_leaks"] == 0
            and cm["clean_fast_exit_rate"] >= 0.85
            and 2.25 <= cm["T_star"] <= 7.0
        )
        rank_key = (
            cm["recall_leaks"] + cm["fullspan_misses"],
            cm["clean_fp"],
            -cm["clean_fast_exit_rate"],
            cm["span_misses"],
        )
        saved = None
        if strict_ok and (best_strict_key is None or rank_key < best_strict_key):
            best_strict_key = rank_key
            best_strict_state = {k: v.detach().cpu().clone() for k, v in net.state_dict().items()}
            best_strict_meta = {
                "half_epoch": half_epoch_idx, "epoch": ep, "step": step,
                "elapsed_train_secs": round(time.monotonic() - train_start, 2),
                "lam_clean": round(lam_clean, 4), "lam_bio_clean": round(lam_bio_clean, 4),
                "strict_ok": True, "r7_ok": True, "canary": cm,
            }
            saved = "STRICT_BEST"
        if r7_ok and (best_r7_key is None or rank_key < best_r7_key):
            best_r7_key = rank_key
            best_r7_state = {k: v.detach().cpu().clone() for k, v in net.state_dict().items()}
            best_r7_meta = {
                "half_epoch": half_epoch_idx, "epoch": ep, "step": step,
                "elapsed_train_secs": round(time.monotonic() - train_start, 2),
                "lam_clean": round(lam_clean, 4), "lam_bio_clean": round(lam_bio_clean, 4),
                "strict_ok": strict_ok, "r7_ok": True, "canary": cm,
            }
            if saved is None:
                saved = "R7_BEST"

        any_dist = (
            cm["cascade_leaks"] * 100.0
            + max(0.0, 0.90 - cm["clean_fast_exit_rate"]) * 200.0
            + max(0, cm["recall_leaks"] - 18) * 3.0
            + max(0, cm["fullspan_misses"] - 8) * 3.0
            + cm["recall_leaks"] * 0.1
            + cm["clean_fp"] * 0.5
        )
        if best_any_key is None or any_dist < best_any_key:
            best_any_key = any_dist
            best_any_state = {k: v.detach().cpu().clone() for k, v in net.state_dict().items()}
            best_any_meta = {
                "half_epoch": half_epoch_idx, "epoch": ep, "step": step,
                "elapsed_train_secs": round(time.monotonic() - train_start, 2),
                "lam_clean": round(lam_clean, 4), "lam_bio_clean": round(lam_bio_clean, 4),
                "strict_ok": strict_ok, "r7_ok": r7_ok, "any_dist": round(any_dist, 3), "canary": cm,
            }

        rec = {
            "half_epoch": half_epoch_idx, "epoch": ep, "step": step,
            "elapsed_train_secs": round(time.monotonic() - train_start, 2),
            "lam_clean": round(lam_clean, 4), "lam_bio_clean": round(lam_bio_clean, 4),
            "strict_ok": strict_ok, "r7_ok": r7_ok, "saved": saved,
            "canary": {k: v for k, v in cm.items() if k != "by_stratum"},
        }
        trace.append(rec)
        print(
            f"[HE {half_epoch_idx:02d} step={step:04d} t={rec['elapsed_train_secs']:5.1f}s] "
            f"leaks={cm['recall_leaks']:2d} spanM={cm['span_misses']:2d} fullM={cm['fullspan_misses']:2d} "
            f"casL={cm['cascade_leaks']} clnFP={cm['clean_fp']:2d} fastExit={cm['clean_fast_exit_rate']:.4f} "
            f"p85={cm['clean_delta_p85']:+6.2f} T*={cm['T_star']:.3f} lamC={lam_clean:.3f} lamB={lam_bio_clean:.3f} "
            f"{'***' + saved + '***' if saved else ''}",
            flush=True,
        )

    for ep in range(args.epochs):
        net.train()
        net.base.embeddings.eval()
        for i in range(8):
            net.base.layers[i].eval()

        batches = build_epoch_batches(
            units, items, args.batch_size, args.d7_oversample, args.w6c_oversample, rng
        )
        half_pt = max(1, len(batches) // 2)
        did_half = False

        for b_idx, (paired, idxs) in enumerate(batches):
            h8, mask, y, truth, is_replay, is_legacy_unp, valid_t, risk_mult, r4_bio, r4_risk, t_bio, t_risk = collate_cached(idxs, items)
            bs = len(idxs)

            optim.zero_grad(set_to_none=True)
            bio_logits, seq_logits = net.forward_tail(h8, mask)
            delta_s = seq_logits[:, 1].float() - seq_logits[:, 0].float()

            # 1. Viterbi-compensated 1.35x B-* Focal BIO loss
            y_flat = y.flatten()
            per_tok = F.cross_entropy(bio_logits.flatten(0, 1), y_flat, reduction="none")
            valid = y_flat != -100
            gamma = torch.where(y_flat > 0, 1.5, 2.0)
            per_tok = per_tok * (1.0 - torch.exp(-per_tok)).clamp_min(0.0).pow(gamma)
            tok_w = bio_weights[y_flat.clamp_min(0)] * valid.float()
            tok_w = tok_w * noisy.weights(bio_logits, y, truth, is_legacy_unp).flatten().float()
            denom = float(tok_w.sum().item())
            loss = (per_tok * tok_w).sum() / max(denom, 1.0)

            # 2. Asymmetric Risk CE
            per_row_risk = F.cross_entropy(seq_logits, truth, reduction="none")
            eff_rmult = torch.where(
                truth.eq(0),
                torch.full_like(risk_mult, float(args.risk_clean_mult)),
                risk_mult.clamp_max(float(args.risk_pos_cap)),
            )
            loss = loss + 0.45 * (per_row_risk * eff_rmult).sum() / float(eff_rmult.sum().item())

            # 3. Positive-Floor + Clean-Ceiling Contrastive Pair Loss
            if paired and bs >= 2:
                loss = loss + t4.positive_floor_contrastive_loss(
                    seq_logits, bs // 2,
                    margin_pair=2.0, floor_priv=2.5, ceil_pub=clean_target,
                    w_margin=0.12, w_floor=0.20, w_ceil=0.15,
                )

            # 4. Positive-Side ONLY Logit-Norm Regularizer
            loss = loss + t4.logit_norm_regularizer(seq_logits, "student", bs, m_cap=5.5, beta_cal=0.01)

            # 5. R4-student Replay Positive Floor + Clean Margin Anchor
            rpos = is_replay & truth.eq(1)
            if rpos.any().item():
                d_r4 = r4_risk[rpos, 1] - r4_risk[rpos, 0]
                loss = loss + args.w_cas_floor * F.relu(d_r4.clamp_max(4.5) - delta_s[rpos]).pow(2).mean()
            rcln = is_replay & truth.eq(0)
            if args.w_r4_clean_risk > 0.0 and rcln.any().item():
                d_r4_cln = r4_risk[rcln, 1] - r4_risk[rcln, 0]
                loss = loss + args.w_r4_clean_risk * F.relu(delta_s[rcln] - d_r4_cln.clamp_min(-11.5)).pow(2).mean()

            # 6. Primal-Dual Clean Fast-Exit Constraint + r4_clean_bio_O_kl + Clean BIO Opening Guard
            cln_mask = truth.eq(0)
            if cln_mask.any().item():
                d_cln = delta_s[cln_mask]
                excess_r = F.relu(d_cln - clean_target)
                loss = loss + lam_clean * excess_r.mean() + 0.5 * args.pd_rho * excess_r.pow(2).mean()

                cln_bio = bio_logits[cln_mask]
                cln_r4_bio = r4_bio[cln_mask]
                cln_y = y[cln_mask]
                cln_valid = cln_y.eq(0)
                if cln_valid.any().item():
                    r4_is_o = cln_valid & cln_r4_bio.argmax(dim=-1).eq(0)
                    if r4_is_o.any().item():
                        bio_o_kl = t4.softened_kl(cln_bio[r4_is_o], cln_r4_bio[r4_is_o], temp_kl)
                        loss = loss + args.w_bio_o_kl * bio_o_kl.mean()
                    pos_margin = cln_bio[..., 1:].max(dim=-1).values - cln_bio[..., 0]
                    bio_excess = F.relu(pos_margin - (-1.0)) * cln_valid.float()
                    loss = loss + lam_bio_clean * (bio_excess.pow(2).sum() / float(cln_valid.sum().item()))

                    with torch.no_grad():
                        viol_r = float((d_cln > clean_target).float().mean().item())
                        row_bio_viol = ((pos_margin > -0.5) & cln_valid).any(dim=-1).float().mean().item()
                        ema_clean_viol = 0.85 * ema_clean_viol + 0.15 * viol_r
                        ema_bio_viol = 0.85 * ema_bio_viol + 0.15 * float(row_bio_viol)

            # 7. Validity-Gated KD from Frozen R4-teacher V3
            if args.w_kd > 0.0 and valid_t.any().item():
                vt_bio = bio_logits[valid_t]
                vt_tbio = t_bio[valid_t]
                vt_y = y[valid_t]
                vt_valid = vt_y.ne(-100)
                kd_loss = torch.zeros((), dtype=torch.float32)
                if vt_valid.any().item():
                    tok_kl = t4.softened_kl(vt_bio[vt_valid], vt_tbio[vt_valid], temp_kl)
                    kd_loss = kd_loss + tok_kl.mean()
                risk_kl = t4.softened_kl(seq_logits[valid_t], t_risk[valid_t], temp_kl)
                kd_loss = kd_loss + 0.35 * risk_kl.mean()
                loss = loss + args.w_kd * kd_loss

            # 8. Two-tier FP32 L2-SP on trainable Global-Tail params
            base_sq = torch.zeros((), dtype=torch.float32)
            head_sq = torch.zeros((), dtype=torch.float32)
            for name, p in net.named_parameters():
                if not p.requires_grad:
                    continue
                d2 = (p.float() - ref_trainable[name]).pow(2).sum()
                if name.startswith(("bio.", "risk.")):
                    head_sq = head_sq + d2
                else:
                    base_sq = base_sq + d2
            loss = loss + 0.5 * args.l2sp_base * base_sq + 0.5 * args.l2sp_head * head_sq

            loss.backward()
            gnorm = nn.utils.clip_grad_norm_(trainable_base_params + trainable_head_params, 1.0)
            require(bool(torch.isfinite(gnorm).item()), "nonfinite grad norm")
            optim.step()
            scheduler.step()
            step += 1

            if step % 20 == 0:
                lam_clean = float(np.clip(lam_clean + args.pd_eta * (ema_clean_viol - 0.03), 0.05, 3.0))
                lam_bio_clean = float(np.clip(lam_bio_clean + args.pd_eta * (ema_bio_viol - 0.015), 0.15, 4.0))

            if args.eval_every_steps > 0 and step % args.eval_every_steps == 0:
                eval_and_track(ep)
            elif args.eval_every_steps == 0 and (not did_half) and (b_idx + 1) >= half_pt and (b_idx + 1) < len(batches):
                did_half = True
                eval_and_track(ep)

        noisy.finish()
        eval_and_track(ep)

    train_wall_secs = round(time.monotonic() - train_start, 2)
    selected_state = (
        best_strict_state if best_strict_state is not None
        else (best_r7_state if best_r7_state is not None else best_any_state)
    )
    selected_meta = (
        best_strict_meta if best_strict_state is not None
        else (best_r7_meta if best_r7_state is not None else best_any_meta)
    )
    status = (
        "selected_strict" if best_strict_state is not None
        else ("selected_r7" if best_r7_state is not None else "no_feasible_best_pareto")
    )

    if selected_state is not None:
        net.load_state_dict(selected_state, strict=True)

    ckpt_path = out_dir / "student.safetensors"
    save_model(net, str(ckpt_path))
    full_cm = canary_cb.evaluate_canary(net, rust_tok, canary_rows, "cpu", torch.float32, use_autocast=False)
    ckpt_sha = sha256_file(ckpt_path)

    report = {
        "run_name": args.run_name,
        "status": status,
        "args": {k: (str(v) if isinstance(v, Path) else v) for k, v in vars(args).items()},
        "trainable_params": n_train_params,
        "total_params": n_total_params,
        "steps_per_epoch": steps_per_epoch,
        "total_steps": step,
        "train_wall_secs": train_wall_secs,
        "total_wall_secs": round(time.monotonic() - t0, 2),
        "ckpt_path": str(ckpt_path),
        "ckpt_sha256": ckpt_sha,
        "baseline_step0_canary": {k: v for k, v in cm0.items() if k != "by_stratum"},
        "selected_meta": selected_meta,
        "verified_full_fp32_canary": full_cm,
        "trace": trace,
    }
    (out_dir / "train_report.json").write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(
        f"\n[FINISHED {args.run_name}] status={status} train_wall={train_wall_secs}s ckpt_sha={ckpt_sha[:16]}...\n"
        f"  FULL FP32 canary: leaks={full_cm['recall_leaks']} spanM={full_cm['span_misses']} "
        f"fullM={full_cm['fullspan_misses']} casL={full_cm['cascade_leaks']} clnFP={full_cm['clean_fp']} "
        f"fastExit={full_cm['clean_fast_exit_rate']:.4f} T*={full_cm['T_star']}",
        flush=True,
    )
    return report


def parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(description="Wave 6C CPU Global-Tail (L8..L11) Cache Builder & Trainer")
    sub = p.add_subparsers(dest="cmd", required=True)

    pc = sub.add_parser("build-cache")
    pc.add_argument("--triplets-clean", type=Path, required=True)
    pc.add_argument("--cache-out", type=Path, required=True)
    pc.add_argument("--seed", type=int, default=734)
    pc.add_argument("--r4-clean-anchors", type=int, default=1050)
    pc.add_argument("--w6c-v3-quar-thresh", type=float, default=2.0)

    pt = sub.add_parser("train")
    pt.add_argument("--run-name", required=True)
    pt.add_argument("--cache-path", type=Path, required=True)
    pt.add_argument("--out-dir", type=Path, required=True)
    pt.add_argument("--init-ckpt", type=Path, default=None)
    pt.add_argument("--eval-every-steps", type=int, default=0)
    pt.add_argument("--epochs", type=int, default=2)
    pt.add_argument("--batch-size", type=int, default=32)
    pt.add_argument("--d7-oversample", type=int, default=2)
    pt.add_argument("--w6c-oversample", type=int, default=1)
    pt.add_argument("--lr-base", type=float, default=2.5e-5)
    pt.add_argument("--lr-head", type=float, default=6.0e-5)
    pt.add_argument("--l2sp-base", type=float, default=1.0e-2)
    pt.add_argument("--l2sp-head", type=float, default=3.0e-3)
    pt.add_argument("--clean-target-delta", type=float, default=-7.8)
    pt.add_argument("--pd-lambda-init", type=float, default=0.45)
    pt.add_argument("--pd-rho", type=float, default=0.45)
    pt.add_argument("--pd-eta", type=float, default=0.30)
    pt.add_argument("--w-bio-o-kl", type=float, default=0.55)
    pt.add_argument("--w-bio-clean-hinge", type=float, default=0.60)
    pt.add_argument("--w-kd", type=float, default=0.25)
    pt.add_argument("--w-cas-floor", type=float, default=0.25)
    pt.add_argument("--w-r4-clean-risk", type=float, default=0.30)
    pt.add_argument("--risk-clean-mult", type=float, default=1.40)
    pt.add_argument("--risk-pos-cap", type=float, default=2.5)
    pt.add_argument("--seed", type=int, default=734)
    return p.parse_args()


def main() -> None:
    require(not __debug__, "train_globaltail_6c.py MUST be executed under `python3 -OB`!")
    args = parse_args()
    if args.cmd == "build-cache":
        build_wave6c_cache(
            args.triplets_clean,
            args.cache_out,
            seed=args.seed,
            r4_clean_anchor_target=args.r4_clean_anchors,
            w6c_quarantine_non_sign_thresh=args.w6c_v3_quar_thresh,
        )
    else:
        train_globaltail(args)


if __name__ == "__main__":
    main()
