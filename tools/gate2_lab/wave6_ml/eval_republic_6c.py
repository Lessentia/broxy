"""Post-selection live check on the 60 lowercase and 10 sign probes from Test 2.

The historical Python ablation and the small synthetic controls in eval_wave6c
are different measurements. Keep these three strata out of checkpoint selection.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from collections import Counter
from pathlib import Path

if __package__:
    from . import eval_wave6c as ev
else:
    import eval_wave6c as ev

Sample = ev.corpora.Sample
require = ev.require

PROBES = ".broxy/ambitious-tests-20261225/test2_canonview_guards/probes_multiethnic_1300.jsonl"
# Freeze the P3 input path, file checksum and three group sizes as one manifest.
PROBE_MANIFEST_SHA256 = "ce9849835663d5d29929dbb564a73a5734cbea292fbc7f19ceadfc7ea2a0c302"
COUNTS = {"caucasus_lowercase_chat": 20, "lowercase_non_slavic": 40, "clean_republic_script": 10}


def select_probes(rows: list[dict]) -> dict[str, list[Sample]]:
    groups: dict[str, list[Sample]] = {name: [] for name in COUNTS}
    seen = set()
    for row in rows:
        name = row["substratum"]
        if name not in groups:
            continue
        rid = row["id"]
        require(rid and rid not in seen, "missing or duplicate probe id")
        seen.add(rid)
        raw = row["text"].encode()
        gold = []
        for span in row["gold_spans"]:
            start, end = span["start_byte"], span["end_byte"]
            require(
                0 <= start < end <= len(raw) and raw[start:end] == span["substring"].encode(),
                "invalid probe span",
            )
            gold.append((start, end))
        positive = name != "clean_republic_script"
        require(
            bool(gold) == positive and row["expected"] == ("sensitive" if positive else "clean"),
            "probe label mismatch",
        )
        groups[name].append(Sample(row["text"], tuple(gold), rid))
    require({name: len(group) for name, group in groups.items()} == COUNTS, "wrong probe counts")
    return groups


def parse_probes(raw: bytes) -> tuple[str, dict[str, list[Sample]]]:
    digest = hashlib.sha256(raw).hexdigest()
    manifest = {"path": PROBES, "sha256": digest, "counts": COUNTS}
    require(ev._hash_canonical_json(manifest) == PROBE_MANIFEST_SHA256, "Test 2 probes changed")
    return digest, select_probes([json.loads(line) for line in raw.splitlines() if line.strip()])


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--gate2d-bin", required=True, type=Path)
    parser.add_argument("--open-student", required=True, type=Path)
    parser.add_argument("--guarded-student", required=True, type=Path)
    parser.add_argument("--out", required=True, type=Path)
    args = parser.parse_args()
    require(not args.out.exists(), "use a new output file")
    probes = ev.BROXY_DATA_ROOT / PROBES
    require(probes.resolve(strict=True) == probes, "unexpected probe path")
    probe_sha, groups = parse_probes(probes.read_bytes())
    require(ev.sha256_file(ev.RUNTIME_SO) == ev.EXPECTED_RT_SHA, "unexpected ORT runtime")
    binary = args.gate2d_bin.resolve(strict=True)
    calibration, cascade, ref_sha = ev.load_frozen_reference(ev.REF_EVAL_V2_JSON)
    teacher = ev.FROZEN_R4_TEACHER_DIR
    result = {
        "gate2d_sha256": ev.sha256_file(binary),
        "probes_sha256": probe_sha,
        "frozen_ref_sha256": ref_sha,
        "runtime_sha256": ev.EXPECTED_RT_SHA,
        "teacher": ev._model_dir_hashes(teacher),
        "models": {},
    }
    for model, student in (
        ("r4", ev.FROZEN_R4_STUDENT_DIR),
        ("open", args.open_student),
        ("guarded", args.guarded_student),
    ):
        policy = ev.build_policy_dict(student, teacher, "cascade", calibration, cascade)
        suites = {}
        with ev.live_daemon(binary, policy) as (sock, trace, _, _, doctor, rss):
            require(doctor["verdict"] == "safe", "doctor failed")
            for i, (name, samples) in enumerate(groups.items()):
                stats = ev.eval_sample_suite(sock, trace, samples, 200000 + 100 * i, label=f"{model}/{name}")
                suites[name] = {k: v for k, v in stats.items() if not k.startswith("_")}
                suites[name]["routes"] = dict(Counter(stats["_routes"]))
        ev.enforce_vmhwm_passes_kib([rss.get("VmHWM")], label=model, expected_passes=1)
        result["models"][model] = {"student": ev._model_dir_hashes(student), "suites": suites, "rss_kib": rss}
    with args.out.open("x", encoding="utf-8") as out:
        json.dump(result, out, indent=2)
        out.write("\n")


if __name__ == "__main__":
    main()
