# -*- coding: utf-8 -*-
"""Bench2 RQ3 sensitivity analyses for warning-patch spatial alignment (exploratory, protocol v0.4).

1. Operation-line null: as alignment_ci.py, but each finding is assumed to fall on a uniformly random *operation
   line* of the same vulnerable function (a line with at least one OA.line_ops operation after comment stripping),
   instead of any line. Functions without operation lines fall back to the line-uniform null. Also reports the
   share of findings that sit on an operation line, which shows how well this null fits each tool.
2. Between-cohort effect sizes: differences (dev - val, dev - test_T, val - test_T, dev - test_TP) and relative
   reductions (1 - later/dev) of excess alignment, warning match rate, and function-level any-match rate.
   The cohorts are CVE-disjoint, so each is resampled independently (CVE-cluster, 2,000 resamples, seeds 42+i);
   test_TP is nested in test_T and is only contrasted with dev.
The null is a chance-placement reference, not ground truth for CVE relevance.
"""
from __future__ import annotations

import json
import random
import sys
from collections import defaultdict
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
sys.path.insert(0, str(HERE))
import run_paper1_v078_review_experiments as V  # noqa: E402
import operation_audit as OA  # noqa: E402
import alignment_ci as AC  # noqa: E402

RES = HERE.parent / "results"
B, SEED = 2000, 42
COHORTS = ("dev", "val", "test_T", "test_TP")
CONTRASTS = (("dev", "val"), ("dev", "test_T"), ("val", "test_T"), ("dev", "test_TP"))


def op_lines(path: str) -> set:
    code = OA.strip_comments(Path(path).read_text(encoding="utf-8", errors="replace"))
    return {i for i, l in enumerate(code.splitlines(), 1) if OA.line_ops(l)}


def stats(units):
    nV = sum(u["nV"] for u in units)
    if not nV:
        return {}
    mV = sum(u["mV"] for u in units)
    return {"warning_match_rate": mV / nV,
            "null_line_rate": sum(u["eV"] for u in units) / nV,
            "null_op_rate": sum(u["eO"] for u in units) / nV,
            "excess_over_line_null": (mV - sum(u["eV"] for u in units)) / nV,
            "excess_over_op_null": (mV - sum(u["eO"] for u in units)) / nV,
            "findings_on_op_lines": sum(u["onop"] for u in units) / nV,
            "fn_match_rate_all": sum(1 for u in units if u["mV"]) / len(units),
            "fn_coverage": sum(1 for u in units if u["nV"]) / len(units)}


def replicates(units, seed):
    by = defaultdict(list)
    for u in units:
        by[u["cve"]].append(u)
    cves = sorted(by)
    rng = random.Random(seed)
    return [stats([u for c in (rng.choice(cves) for _ in cves) for u in by[c]]) for _ in range(B)]


def pct(vals):
    vals = sorted(v for v in vals if v is not None)
    if not vals:
        return None
    return [round(vals[int(0.025 * len(vals))], 4), round(vals[min(len(vals) - 1, int(0.975 * len(vals)))], 4)]


def cohort_units():
    units = {c: defaultdict(list) for c in COHORTS}
    for split in ("dev", "val", "test_T"):
        samples, cache, meta = AC.pair_meta(split)
        ops = {k: op_lines(m["sv"].path) for k, m in meta.items()}
        for name, kw in AC.SYSTEMS.items():
            kw = dict(kw)
            kw.pop("guard")
            fm = V.build_fm(samples, cache, **kw)
            for key, m in meta.items():
                fv = fm[m["sv"].id]
                o = ops[key]
                p_op = (sum(1 for ln in o if OA.near(ln, m["cv"])) / len(o)) if o else m["p_null"]
                u = {"cve": m["cve"], "nV": len(fv), "mV": sum(1 for f in fv if OA.near(int(f.line), m["cv"])),
                     "eV": len(fv) * m["p_null"], "eO": len(fv) * p_op,
                     "onop": sum(1 for f in fv if int(f.line) in o)}
                units[split][name].append(u)
                if split == "test_T" and m["tp"]:
                    units["test_TP"][name].append(u)
    return units


def main():
    units = cohort_units()
    out = {"meta": {"bootstrap": f"CVE-cluster, B={B}, independent per cohort (seed {SEED}+cohort index)",
                    "window": "+-1 line", "status": "exploratory / post hoc (BENCH2_PROTOCOL_v0.4)",
                    "null_op": "uniform over operation lines (OA.line_ops) of the same vulnerable function; "
                               "line-uniform fallback when a function has none",
                    "note": "test_TP is nested in test_T: contrasted with dev only; the null is a chance reference"},
           "cohorts": {}, "contrasts": {}}
    reps = {}
    for name in AC.SYSTEMS:
        for i, c in enumerate(COHORTS):
            us = units[c][name]
            reps[(c, name)] = replicates(us, SEED + i)
            point = stats(us)
            out["cohorts"].setdefault(c, {})[name] = {
                "pairs": len(us), "V_findings": sum(u["nV"] for u in us),
                "functions_without_findings_rate": round(sum(1 for u in us if not u["nV"]) / len(us), 4),
                "point": {k: round(v, 4) for k, v in point.items()},
                "ci95": {k: pct([r.get(k) for r in reps[(c, name)]]) for k in point}}
        for a, b in CONTRASTS:
            pa, pb = out["cohorts"][a][name]["point"], out["cohorts"][b][name]["point"]
            ra, rb = reps[(a, name)], reps[(b, name)]
            res = {}
            for k in ("excess_over_line_null", "excess_over_op_null", "warning_match_rate", "fn_match_rate_all"):
                if k not in pa or k not in pb:
                    continue
                diffs = [x[k] - y[k] for x, y in zip(ra, rb) if k in x and k in y]
                rel = [1 - y[k] / x[k] for x, y in zip(ra, rb) if k in x and k in y and x[k] > 0]
                res[k] = {"diff_point": round(pa[k] - pb[k], 4), "diff_ci95": pct(diffs),
                          "relative_reduction_point": round(1 - pb[k] / pa[k], 4) if pa[k] > 0 else None,
                          "relative_reduction_ci95": pct(rel)}
            out["contrasts"].setdefault(f"{a}-{b}", {})[name] = res
    (RES / "bench2_alignment_sensitivity.json").write_text(json.dumps(out, indent=1), encoding="utf-8")
    for c in COHORTS:
        for name, r in out["cohorts"][c].items():
            p, ci = r["point"], r["ci95"]
            print(f"{c:7s} {name:11s} fV={r['V_findings']:5d} onop={p.get('findings_on_op_lines')} "
                  f"null_line={p.get('null_line_rate')} null_op={p.get('null_op_rate')} "
                  f"exc_line={p.get('excess_over_line_null')} {ci.get('excess_over_line_null')} "
                  f"exc_op={p.get('excess_over_op_null')} {ci.get('excess_over_op_null')}")
    for k, d in out["contrasts"].items():
        for name, r in d.items():
            print(f"{k:12s} {name:11s} " + "; ".join(
                f"{m}: {v['diff_point']} {v['diff_ci95']} rel {v['relative_reduction_point']}" for m, v in r.items()))


if __name__ == "__main__":
    main()
