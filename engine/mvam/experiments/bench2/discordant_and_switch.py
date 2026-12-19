# -*- coding: utf-8 -*-
"""Bench2 RQ1 discordant-pair summary and RQ2 per-pair class switches (exploratory, protocol v0.4).

RQ1: per system and cohort, the discordant share (P_C+P_R)/N and the net discrimination (P_C-P_R)/N with
CVE-cluster bootstrap CIs (B=2000, seed 42, percentile), from the per-pair classes in bench2_pairs_<split>.json.
The exact binomial p-value on P_C vs P_R is kept for reference only; it treats pairs as independent.
RQ2: per cohort, the number of pairs whose class differs between the full configuration and each ablated
configuration, and the number of pairs that leave or enter P_C (net Acc.B change = entered - left).
"""
from __future__ import annotations

import json
import math
from collections import Counter
from pathlib import Path

import final_tables_rq12 as FT

RES = Path(__file__).resolve().parent.parent / "results"


def binom_two_sided(k, n):
    if n == 0:
        return 1.0
    pk = [math.comb(n, i) * 0.5 ** n for i in range(n + 1)]
    return min(1.0, sum(p for p in pk if p <= pk[k] * (1 + 1e-12)))


def discordant(cls, keys):
    def stat(ks):
        c = Counter(cls[k] for k in ks)
        n = len(ks)
        return (c["P_C"] + c["P_R"]) / n, (c["P_C"] - c["P_R"]) / n
    c = Counter(cls[k] for k in keys)
    d_share, net = stat(keys)
    reps = [stat(draw) for draw in FT.cluster_draws(keys)]
    return {"pairs": len(keys), "P_C": c["P_C"], "P_R": c["P_R"],
            "discordant_share": round(d_share, 4), "discordant_share_ci95": FT.pct([r[0] for r in reps]),
            "net_discrimination": round(net, 4), "net_discrimination_ci95": FT.pct([r[1] for r in reps]),
            "binomial_p_reference_only": round(binom_two_sided(c["P_C"], c["P_C"] + c["P_R"]), 4)}


def switches(cls, keys):
    out = {}
    for name in FT.CFGS[1:]:
        changed = [k for k in keys if cls[name][k] != cls["full"][k]]
        left = sum(1 for k in keys if cls["full"][k] == "P_C" and cls[name][k] != "P_C")
        entered = sum(1 for k in keys if cls["full"][k] != "P_C" and cls[name][k] == "P_C")
        out[name] = {"pairs_class_changed": len(changed), "left_P_C": left, "entered_P_C": entered,
                     "transitions": dict(Counter(f"{cls['full'][k]}->{cls[name][k]}" for k in changed))}
    return out


def main():
    res = {"meta": {"bootstrap": f"CVE-cluster within cohort, B={FT.B}, seed={FT.SEED}, percentile",
                    "status": "exploratory / post hoc (BENCH2_PROTOCOL_v0.4)",
                    "note": "binomial p treats pairs as independent; reference only"},
           "RQ1_discordant": {}, "RQ2_switches": {}}
    for split in ("dev", "val", "test_T"):
        tp = FT.split_rows(split)
        pp = json.loads((RES / f"bench2_pairs_{split}.json").read_text(encoding="utf-8"))
        res["RQ1_discordant"][split] = {}
        for name, cls in pp["systems"].items():
            keys = sorted(cls)
            res["RQ1_discordant"][split][name] = {"all": discordant(cls, keys)}
            if split == "test_T":
                res["RQ1_discordant"][split][name]["test_TP_subset"] = discordant(cls, [k for k in keys if tp.get(k)])
        acls = FT.ablation_classes(split)
        keys = sorted(acls["full"])
        res["RQ2_switches"][split] = {"all": switches(acls, keys)}
        if split == "test_T":
            res["RQ2_switches"][split]["test_TP_subset"] = switches(acls, [k for k in keys if tp.get(k)])
    (RES / "bench2_discordant_and_switch.json").write_text(json.dumps(res, indent=1), encoding="utf-8")
    for split, d in res["RQ1_discordant"].items():
        for name, s in d.items():
            for sub, r in s.items():
                print(f"RQ1 {split:6s} {sub:14s} {name:11s} PC/PR={r['P_C']}/{r['P_R']} "
                      f"disc={r['discordant_share']} {r['discordant_share_ci95']} "
                      f"net={r['net_discrimination']} {r['net_discrimination_ci95']} p={r['binomial_p_reference_only']}")
    for split, d in res["RQ2_switches"].items():
        for sub, s in d.items():
            for name, r in s.items():
                print(f"RQ2 {split:6s} {sub:14s} {name:17s} changed={r['pairs_class_changed']} "
                      f"left={r['left_P_C']} entered={r['entered_P_C']} {r['transitions']}")


if __name__ == "__main__":
    main()
