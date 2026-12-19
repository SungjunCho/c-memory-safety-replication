# -*- coding: utf-8 -*-
"""Bench2: frozen baselines (MVAM v1.164, cppcheck, flawfinder, semgrep) on a Bench2 split.

Sealing was lifted in BENCH2_PROTOCOL_v0.4.md; all splits run without restriction and the split-file hash is recorded.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
from collections import Counter
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
import run_paper1_v078_review_experiments as V  # noqa: E402

V.SAST_RESTORED_DEFAULT = False
ROOT = HERE.parents[2]
SPLITS = HERE.parent / "datasets" / "bench2"
SEALED = {"test_T": "ce22fa984f4675e287e039e0a69835a994520cf4522e168a11fe6cef07687220"}
OUT_DIR = HERE.parent / "results"


def to_realcve(split: str) -> tuple[Path, list[dict]]:
    rows = [json.loads(l) for l in (SPLITS / f"{split}.jsonl").open(encoding="utf-8")]
    recs = [{"cve": r["cve"], "cwe": next((c for c in r["cwes"] if c in V.RC.MEMORY_CWES), r["cwes"][0]),
             "method": r["method"], "func_before": r["func_before"], "func_after": r["func_after"]} for r in rows]
    p = ROOT / "tmp" / "bench2" / f"{split}_realcve.json"
    p.write_text(json.dumps(recs, ensure_ascii=False), encoding="utf-8")
    return p, rows


def cluster_ci(cls: dict, n_boot=2000, seed=V.SEED):
    import random
    by = {}
    for p, c in cls.items():
        by.setdefault(V._cve_of(p), []).append(c == "P_C")
    g = list(by.values())
    rng = random.Random(seed)
    bs = []
    for _ in range(n_boot):
        pick = [g[rng.randrange(len(g))] for _ in g]
        bs.append(sum(sum(x) for x in pick) / sum(len(x) for x in pick))
    bs.sort()
    return [round(bs[int(0.025 * n_boot)], 4), round(bs[int(0.975 * n_boot) - 1], 4)]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--split", default="val", choices=["dev", "val", "test_T"])
    ap.add_argument("--final", action="store_true")
    a = ap.parse_args()
    h = hashlib.sha256((SPLITS / f"{a.split}.jsonl").read_bytes()).hexdigest()
    if a.split in SEALED and h != SEALED[a.split]:
        V.log(f"warning: {a.split} hash {h} differs from the v0.2 record")
    V.ST.preflight(ROOT / "tmp" / "bench2") if hasattr(V, "ST") else None
    path, rows = to_realcve(a.split)
    samples = V.RC.load_realcve(str(path))
    kept = V.RC.filter_memory(samples)
    V.log(f"{a.split}: {len(rows)} pairs, {len(samples)} functions loaded, {len(kept)} after filter_memory")
    cache = V.build_cache(kept, f"bench2_{a.split}")
    systems = {
        "mvam_v1164": dict(tools=("cppcheck", "patterns"), guard=True),
        "cppcheck": dict(tools=("cppcheck",), guard=False, sast_restored=True),
        "flawfinder": dict(tools=("flawfinder",), guard=False, sast_restored=True),
        "semgrep": dict(tools=("semgrep",), guard=False, sast_restored=True),
    }
    out = {"split": a.split, "split_sha256": h, "pairs_in_file": len(rows), "functions_scored": len(kept), "systems": {}}
    per_pair = {}
    for name, kw in systems.items():
        guard = kw.pop("guard")
        r = V.score(kept, V.build_fm(kept, cache, **kw), use_guard=guard)
        cls = r["_cls"]
        c = Counter(cls.values())
        out["systems"][name] = {**V.strip(r), "patched_flag_rate": round((c["P_V"] + c["P_R"]) / len(cls), 4),
                                "cve_cluster_ci95": cluster_ci(cls)}
        V.log(f"  {name}: {json.dumps(out['systems'][name])}")
        per_pair[name] = cls
    (OUT_DIR / f"bench2_baselines_{a.split}.json").write_text(json.dumps(out, indent=1), encoding="utf-8")
    ids = [r["id"] for r in rows]
    pair_key = {f"{r['cve']}_{i}": r["id"] for i, r in enumerate(rows)}
    (OUT_DIR / f"bench2_pairs_{a.split}.json").write_text(json.dumps(
        {"pair_key_to_id": pair_key, "ids": ids, "systems": per_pair}), encoding="utf-8")
    V.log(f"wrote bench2_baselines_{a.split}.json")


if __name__ == "__main__":
    main()
