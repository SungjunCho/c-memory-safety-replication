# -*- coding: utf-8 -*-
"""Bench2 rule-source ablation on dev/val (BENCH2_PROTOCOL_v0.3, amendment A2).

Configurations (cppcheck + patterns, guard on, as MVAM v1.164):
  full                   Track A on, all semantic rules
  full_noTrackA          Track A off
  generic                Track A on, only the 70 generic semantic rules (+ cppcheck)
  generic_noTrackA       Track A off, generic only
  specialised            Track A on, only specialised semantic rules (+ cppcheck)
Also tracks the pairs that are P_C under `full` while the vulnerable-side flag is spatially unmatched to the fix.
"""
from __future__ import annotations

import argparse
import json
import pickle
import sys
from collections import Counter
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
sys.path.insert(0, str(HERE))
import run_paper1_v078_review_experiments as V  # noqa: E402
import operation_audit as OA  # noqa: E402

V.SAST_RESTORED_DEFAULT = False
ROOT = HERE.parents[2]
RES = HERE.parent / "results"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--split", default="val", choices=["dev", "val", "test_T"])
    a = ap.parse_args()
    rows = [json.loads(l) for l in (OA.SPLITS / f"{a.split}.jsonl").open(encoding="utf-8")]
    samples = V.RC.filter_memory(V.RC.load_realcve(str(ROOT / "tmp" / "bench2" / f"{a.split}_realcve.json")))
    cache = pickle.loads((V.CACHE / f"bench2_{a.split}.pkl").read_bytes())
    all_rules = set(OA.rule_inventory())
    specialised = all_rules - OA.GENERIC_RULES
    tools = ("cppcheck", "patterns")
    cfgs = {
        "full": dict(pat="patA"),
        "full_noTrackA": dict(pat="patNoA"),
        "generic": dict(pat="patA", drop=specialised),
        "generic_noTrackA": dict(pat="patNoA", drop=specialised),
        "specialised": dict(pat="patA", drop=OA.GENERIC_RULES),
    }
    cls, fms = {}, {}
    for name, kw in cfgs.items():
        fms[name] = V.build_fm(samples, cache, tools, **kw)
        cls[name] = V.score(samples, fms[name], use_guard=True)["_cls"]
    side = {(s.pair, s.label): s for s in samples}

    tracked = []
    for i, r in enumerate(rows):
        key = f"{r['cve']}_{i}"
        if cls["full"].get(key) != "P_C":
            continue
        sv, sb = side[(key, "vulnerable")], side[(key, "benign")]
        al = Path(sv.path).read_text(encoding="utf-8", errors="replace").splitlines()
        bl = Path(sb.path).read_text(encoding="utf-8", errors="replace").splitlines()
        cv, _ = OA.changed_lines(al, bl)
        if not any(OA.near(int(f.line), cv) for f in fms["full"][sv.id]):
            tracked.append(key)

    out = {"split": a.split, "configs": {}, "tracked_spatially_unmatched_P_C": {"pairs": len(tracked)}}
    for name in cfgs:
        c = Counter(cls[name].values())
        n = sum(c.values())
        out["configs"][name] = {"Acc.B": round(c["P_C"] / n, 4), **{k: c[k] for k in ("P_C", "P_V", "P_B", "P_R")}}
        out["tracked_spatially_unmatched_P_C"][name] = dict(Counter(cls[name][k] for k in tracked))
    trans = Counter((cls["full"][k], cls["full_noTrackA"][k]) for k in cls["full"])
    out["transitions_full_to_noTrackA"] = {f"{x}->{y}": v for (x, y), v in sorted(trans.items()) if x != y}
    (RES / f"bench2_rule_ablation_{a.split}.json").write_text(json.dumps(out, indent=1), encoding="utf-8")
    print(json.dumps(out, indent=1))


if __name__ == "__main__":
    main()
