# -*- coding: utf-8 -*-
"""Bench2 warning-patch spatial alignment with CVE-cluster bootstrap CIs (exploratory, protocol v0.4).

Location-reporting systems only (MVAM v1.164, cppcheck, flawfinder, semgrep); the LLM gives a function verdict
and is excluded. Per cohort (dev, val, test_T) and the nested test_TP subset, which is reported as a subset of
test_T and never pooled with it.

Vulnerable side: warning-level match rate (findings within +-1 line of a changed line), function-level rates,
and a line-uniform null: the expected match rate if each finding fell on a uniformly random line of the same
function, which accounts for function length and the number of changed lines. Patched side: unmatched rate.
CIs: CVE-cluster bootstrap within the cohort (all pairs of a CVE resampled together), 2,000 resamples, seed 42.
Same definitions as tool_alignment.py (OA.changed_lines, OA.near, d=1).
"""
from __future__ import annotations

import json
import pickle
import random
import sys
from collections import defaultdict
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
sys.path.insert(0, str(HERE))
import run_paper1_v078_review_experiments as V  # noqa: E402
import operation_audit as OA  # noqa: E402

V.SAST_RESTORED_DEFAULT = False
ROOT = HERE.parents[2]
RES = HERE.parent / "results"
SYSTEMS = {
    "mvam_v1164": dict(tools=("cppcheck", "patterns"), guard=True),
    "cppcheck": dict(tools=("cppcheck",), guard=False, sast_restored=True),
    "flawfinder": dict(tools=("flawfinder",), guard=False, sast_restored=True),
    "semgrep": dict(tools=("semgrep",), guard=False, sast_restored=True),
}
B, SEED = 2000, 42


def pair_meta(split: str):
    rows = [json.loads(l) for l in (OA.SPLITS / f"{split}.jsonl").open(encoding="utf-8")]
    samples = V.RC.filter_memory(V.RC.load_realcve(str(ROOT / "tmp" / "bench2" / f"{split}_realcve.json")))
    cache = pickle.loads((V.CACHE / f"bench2_{split}.pkl").read_bytes())
    side = {(s.pair, s.label): s for s in samples}
    meta = {}
    for i, r in enumerate(rows):
        key = f"{r['cve']}_{i}"
        if (key, "vulnerable") not in side:
            continue
        sv, sb = side[(key, "vulnerable")], side[(key, "benign")]
        al = Path(sv.path).read_text(encoding="utf-8", errors="replace").splitlines()
        bl = Path(sb.path).read_text(encoding="utf-8", errors="replace").splitlines()
        cv, cb = OA.changed_lines(al, bl)
        n = max(len(al), 1)
        p_null = sum(1 for ln in range(1, n + 1) if OA.near(ln, cv)) / n
        meta[key] = {"cve": r["cve"], "sv": sv, "sb": sb, "cv": cv, "cb": cb, "p_null": p_null,
                     "tp": bool(r.get("test_TP"))}
    return samples, cache, meta


def stats(units):
    nV = sum(u["nV"] for u in units)
    mV = sum(u["mV"] for u in units)
    eV = sum(u["eV"] for u in units)
    nB = sum(u["nB"] for u in units)
    uB = sum(u["uB"] for u in units)
    warned = [u for u in units if u["nV"]]
    return {
        "warning_match_rate": mV / nV if nV else None,
        "null_match_rate": eV / nV if nV else None,
        "excess_over_null": (mV - eV) / nV if nV else None,
        "fn_match_rate_among_warned": sum(1 for u in warned if u["mV"]) / len(warned) if warned else None,
        "fn_match_rate_all": sum(1 for u in units if u["mV"]) / len(units) if units else None,
        "B_unmatch_rate": uB / nB if nB else None,
    }


def boot(units):
    by = defaultdict(list)
    for u in units:
        by[u["cve"]].append(u)
    cves = sorted(by)
    rng = random.Random(SEED)
    reps = defaultdict(list)
    for _ in range(B):
        sample = [u for c in (rng.choice(cves) for _ in cves) for u in by[c]]
        for k, v in stats(sample).items():
            if v is not None:
                reps[k].append(v)
    ci = {}
    for k, vals in reps.items():
        vals.sort()
        ci[k] = [round(vals[int(0.025 * len(vals))], 4), round(vals[min(len(vals) - 1, int(0.975 * len(vals)))], 4)]
    return ci


def analyse(split: str) -> dict:
    samples, cache, meta = pair_meta(split)
    out = {}
    for name, kw in SYSTEMS.items():
        kw = dict(kw)
        kw.pop("guard")
        fm = V.build_fm(samples, cache, **kw)
        units = []
        for key, m in meta.items():
            fv, fb = fm[m["sv"].id], fm[m["sb"].id]
            mv = sum(1 for f in fv if OA.near(int(f.line), m["cv"]))
            mb = sum(1 for f in fb if OA.near(int(f.line), m["cb"]))
            units.append({"cve": m["cve"], "tp": m["tp"], "nV": len(fv), "mV": mv, "eV": len(fv) * m["p_null"],
                          "nB": len(fb), "uB": len(fb) - mb, "pure_insertion": not m["cv"]})
        res = {}
        subsets = [("all", lambda u: True)] + ([("test_TP_subset", lambda u: u["tp"])] if split == "test_T" else [])
        for sname, pred in subsets:
            us = [u for u in units if pred(u)]
            point = stats(us)
            res[sname] = {
                "pairs": len(us), "cves": len({u["cve"] for u in us}),
                "V_findings": sum(u["nV"] for u in us), "V_matched": sum(u["mV"] for u in us),
                "V_functions_without_findings": sum(1 for u in us if not u["nV"]),
                "V_functions_with_findings": sum(1 for u in us if u["nV"]),
                "V_functions_with_matched_finding": sum(1 for u in us if u["mV"]),
                "pure_insertion_pairs": sum(1 for u in us if u["pure_insertion"]),
                "B_findings": sum(u["nB"] for u in us), "B_unmatched": sum(u["uB"] for u in us),
                "point": {k: (round(v, 4) if v is not None else None) for k, v in point.items()},
                "ci95_cve_cluster": boot(us),
            }
        out[name] = res
    return out


def main():
    allres = {"meta": {"bootstrap": f"CVE-cluster within cohort, B={B}, seed={SEED}", "window": "+-1 line",
                       "null": "line-uniform within the same vulnerable function",
                       "status": "exploratory / post hoc (BENCH2_PROTOCOL_v0.4)",
                       "note": "test_TP_subset is nested in test_T; do not pool"}}
    for s in ("dev", "val", "test_T"):
        allres[s] = analyse(s)
    (RES / "bench2_alignment_ci.json").write_text(json.dumps(allres, indent=1), encoding="utf-8")
    for s in ("dev", "val", "test_T"):
        for name, res in allres[s].items():
            for sub, r in res.items():
                p, c = r["point"], r["ci95_cve_cluster"]
                print(f"{s:6s} {sub:14s} {name:11s} n={r['pairs']:4d} fV={r['V_findings']:5d} "
                      f"match={p['warning_match_rate']} {c.get('warning_match_rate')} "
                      f"null={p['null_match_rate']} excess={p['excess_over_null']} {c.get('excess_over_null')} "
                      f"fn|warned={p['fn_match_rate_among_warned']} {c.get('fn_match_rate_among_warned')}")


if __name__ == "__main__":
    main()
