# -*- coding: utf-8 -*-
"""Paper B replication: recompute the reported RQ1-RQ3 point estimates from the public package only.

Needs no analyser, no function code and no third-party package. Inputs (package layout):
  decisions/bench2_pairs_<cohort>.json        per-pair classes of MVAM, cppcheck, flawfinder, semgrep (RQ1)
  decisions/ablation_classes_<cohort>.json    per-pair classes under the five MVAM configurations (RQ2)
  logs/warning_log_<cohort>.json.gz           findings [tool, rule, cwe, line] and line metadata (RQ3)
  results/bench2_final_tables_rq12.json, results/bench2_alignment_sensitivity.json   published values
Usage: python recompute_from_logs.py <package_dir>
Prints every recomputed value next to the published one and exits non-zero on any mismatch > 0.0001.
"""
from __future__ import annotations

import gzip
import json
import sys
from collections import Counter
from pathlib import Path

COHORTS = ("dev", "val", "test_T")
SYSTEMS = ("mvam_v1164", "cppcheck", "flawfinder", "semgrep")
CFGS = ("full", "full_noTrackA", "generic", "generic_noTrackA", "specialised")
TOL = 1e-4


def near(line: int, changed: set) -> bool:
    return any(abs(line - c) <= 1 for c in changed)


def acc_b(cls: dict, keys) -> float:
    keys = list(keys)
    return sum(cls[k] == "P_C" for k in keys) / len(keys)


def factorial(a: dict) -> dict:
    s1a1, s1a0, s0a1, s0a0 = a["full"], a["full_noTrackA"], a["generic"], a["generic_noTrackA"]
    return {"main_effect_specialised": ((s1a1 - s0a1) + (s1a0 - s0a0)) / 2,
            "main_effect_trackA": ((s1a1 - s1a0) + (s0a1 - s0a0)) / 2,
            "interaction": (s1a1 - s0a1) - (s1a0 - s0a0)}


def alignment(pairs: dict, system: str) -> dict:
    nV = mV = eL = eO = onop = cov = anym = 0
    for p in pairs.values():
        cv, ops, n = set(p["changed_V"]), set(p["op_lines_V"]), p["n_lines_V"]
        p_line = sum(1 for ln in range(1, n + 1) if near(ln, cv)) / n
        p_op = sum(1 for ln in ops if near(ln, cv)) / len(ops) if ops else p_line
        lines = [f[3] for f in p["findings"][system]["V"]]
        m = sum(1 for ln in lines if near(ln, cv))
        nV, mV, eL, eO = nV + len(lines), mV + m, eL + len(lines) * p_line, eO + len(lines) * p_op
        onop += sum(1 for ln in lines if ln in ops)
        cov += bool(lines)
        anym += bool(m)
    n = len(pairs)
    return {"warning_match_rate": mV / nV, "excess_over_line_null": (mV - eL) / nV,
            "excess_over_op_null": (mV - eO) / nV, "findings_on_op_lines": onop / nV,
            "fn_coverage": cov / n, "fn_match_rate_all": anym / n}


def main(pkg: Path) -> int:
    pub12 = json.loads((pkg / "results" / "bench2_final_tables_rq12.json").read_text(encoding="utf-8"))
    pubal = json.loads((pkg / "results" / "bench2_alignment_sensitivity.json").read_text(encoding="utf-8"))["cohorts"]
    bad = 0

    def check(label, mine, published):
        nonlocal bad
        ok = published is not None and abs(mine - published) <= TOL
        bad += not ok
        print(f"{'OK ' if ok else 'BAD'} {label:60s} {mine:.4f}  published {published}")

    for c in COHORTS:
        pp = json.loads((pkg / "decisions" / f"bench2_pairs_{c}.json").read_text(encoding="utf-8"))
        ab = json.loads((pkg / "decisions" / f"ablation_classes_{c}.json").read_text(encoding="utf-8"))["classes"]
        log = json.loads(gzip.open(pkg / "logs" / f"warning_log_{c}.json.gz", "rt", encoding="utf-8").read())["pairs"]
        subsets = [("all", c, lambda k: True)]
        if c == "test_T":
            subsets.append(("test_TP_subset", "test_TP", lambda k: log[k]["test_TP"]))
        for sub, al_key, pred in subsets:
            for s in SYSTEMS:
                cls = pp["systems"][s]
                keys = [k for k in cls if k in log and pred(k)]
                check(f"RQ1 {c}/{sub} {s} Acc.B", acc_b(cls, keys), pub12["RQ1"][c][s][sub]["point"]["Acc.B"])
            keys = [k for k in ab["full"] if k in log and pred(k)]
            a = {cfg: acc_b(ab[cfg], keys) for cfg in CFGS}
            pub = pub12["RQ2"][c][sub]
            for cfg in CFGS:
                check(f"RQ2 {c}/{sub} {cfg} Acc.B", a[cfg], pub["configs"][cfg]["Acc.B"])
            for eff, v in factorial(a).items():
                check(f"RQ2 {c}/{sub} {eff}", v, pub["factorial_2x2"][eff]["point"])
            units = {k: v for k, v in log.items() if pred(k)}
            for s in SYSTEMS:
                mine = alignment(units, s if s != "mvam_v1164" else "mvam_v1164:full")
                for m, v in mine.items():
                    check(f"RQ3 {al_key} {s} {m}", v, pubal[al_key][s]["point"].get(m))
    print("mismatches:", bad)
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(Path(sys.argv[1] if len(sys.argv) > 1 else ".")))
