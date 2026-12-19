# -*- coding: utf-8 -*-
"""Same-period project-shift comparison: later-period cohort, project-overlapping (test_T nonTP) vs
project-disjoint subset (test_TP), plus a strict test_TP sensitivity subset that also drops repositories
whose GitHub owner appears in dev/val. Acc.B, pair classes, CVE-cluster bootstrap CIs (2,000, seed 42) for
each group and for the difference TP - nonTP. Post-hoc analysis (protocol v0.4); writes
results/bench2_project_shift.json.
"""
from __future__ import annotations

import json
import random
from collections import Counter, defaultdict

from build_splits import OUT_DIR
from verify_splits import RES, owner

CLASSES = ("P_C", "P_V", "P_B", "P_R")


def boot(groups: dict, n: int = 2000, seed: int = 42):
    """groups: name -> list of per-CVE (pc, pairs); returns point and CI per group and for TP-nonTP."""
    rng = random.Random(seed)
    def acc(rows):
        d = sum(p for _, p in rows)
        return sum(c for c, _ in rows) / d if d else 0.0
    point = {g: acc(r) for g, r in groups.items()}
    bs = defaultdict(list)
    for _ in range(n):
        s = {g: [r[rng.randrange(len(r))] for _ in r] for g, r in groups.items()}
        for g in groups:
            bs[g].append(acc(s[g]))
        bs["TP-nonTP"].append(acc(s["test_TP"]) - acc(s["test_T_nonTP"]))
    point["TP-nonTP"] = point["test_TP"] - point["test_T_nonTP"]
    ci = {g: [sorted(v)[int(0.025 * n)], sorted(v)[int(0.975 * n) - 1]] for g, v in bs.items()}
    return point, ci


def main():
    rows = [json.loads(l) for l in (OUT_DIR / "test_T.jsonl").open(encoding="utf-8")]
    known = [json.loads(l) for s in ("dev", "val") for l in (OUT_DIR / f"{s}.jsonl").open(encoding="utf-8")]
    known_owner = {owner(r["repo"]) for r in known if owner(r["repo"]).startswith("github.com/")}
    pj = json.loads((RES / "bench2_pairs_test_T.json").read_text(encoding="utf-8"))
    id2key = {v: k for k, v in pj["pair_key_to_id"].items()}
    grp = {}
    for r in rows:
        g = "test_TP" if r["test_TP"] else "test_T_nonTP"
        grp[r["id"]] = (g, r["cve"], r["test_TP"] and owner(r["repo"]) not in known_owner)
    out = {}
    for sysname, cls in pj["systems"].items():
        counts = {g: Counter() for g in ("test_T_nonTP", "test_TP", "test_TP_strict")}
        per = {g: defaultdict(lambda: [0, 0]) for g in counts}
        for pid, (g, cve, strict) in grp.items():
            c = cls.get(id2key.get(pid))
            if c is None:
                continue
            targets = [g] + (["test_TP_strict"] if strict else [])
            for t in targets:
                counts[t][c] += 1
                per[t][cve][0] += c == "P_C"
                per[t][cve][1] += 1
        point, ci = boot({g: [tuple(v) for v in per[g].values()] for g in per})
        out[sysname] = {g: {"pairs": sum(counts[g].values()), "cves": len(per[g]),
                            "classes": {k: counts[g][k] for k in CLASSES},
                            "acc_b": round(point[g], 4), "ci95": [round(x, 4) for x in ci[g]]} for g in counts}
        out[sysname]["TP_minus_nonTP"] = {"acc_b": round(point["TP-nonTP"], 4), "ci95": [round(x, 4) for x in ci["TP-nonTP"]]}
    (RES / "bench2_project_shift.json").write_text(json.dumps(out, indent=1), encoding="utf-8")
    for s, d in out.items():
        print(s, {g: (v["pairs"], v["acc_b"], v["ci95"]) if "pairs" in v else (v["acc_b"], v["ci95"]) for g, v in d.items()})


if __name__ == "__main__":
    main()
