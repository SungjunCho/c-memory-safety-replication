# -*- coding: utf-8 -*-
"""Bench2 pre-registered pair analyses 7-9 (BENCH2_PROTOCOL_v0.3): discordant-pair direction,
chance references, and the PrimeVul-comparable (>=80% similarity) subset."""
from __future__ import annotations

import argparse
import difflib
import json
from collections import Counter
from math import comb
from pathlib import Path

HERE = Path(__file__).resolve().parent
SPLITS = HERE.parent / "datasets" / "bench2"
RES = HERE.parent / "results"


def binom_two_sided(k: int, n: int) -> float:
    if n == 0:
        return 1.0
    pk = comb(n, k)
    return min(1.0, sum(comb(n, i) for i in range(n + 1) if comb(n, i) <= pk) / 2 ** n)


def summarize(cls_by_id: dict, ids) -> dict:
    c = Counter(cls_by_id[i] for i in ids)
    n = sum(c.values())
    if not n:
        return {"pairs": 0}
    qv = (c["P_C"] + c["P_V"]) / n
    qb = (c["P_V"] + c["P_R"]) / n
    disc = c["P_C"] + c["P_R"]
    return {"pairs": n, "Acc.B": round(c["P_C"] / n, 4), **{k: c[k] for k in ("P_C", "P_V", "P_B", "P_R")},
            "vuln_flag_rate": round(qv, 4), "patched_flag_rate": round(qb, 4),
            "rate_matched_random_Acc.B": round(qv * (1 - qb), 4),
            "discordant": disc, "discordant_P_C_share": round(c["P_C"] / disc, 4) if disc else None,
            "discordant_binom_p": round(binom_two_sided(c["P_C"], disc), 4)}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--split", default="val", choices=["dev", "val", "test_T"])
    a = ap.parse_args()
    rows = [json.loads(l) for l in (SPLITS / f"{a.split}.jsonl").open(encoding="utf-8")]
    sim = {r["id"]: difflib.SequenceMatcher(None, r["func_before"], r["func_after"]).ratio() for r in rows}
    pp = json.loads((RES / f"bench2_pairs_{a.split}.json").read_text(encoding="utf-8"))
    k2id = pp["pair_key_to_id"]
    systems = {name: {k2id[k]: v for k, v in cls.items()} for name, cls in pp["systems"].items()}

    import importlib.util
    spec = importlib.util.spec_from_file_location("g2s", HERE / "g2s_lexical.py")
    src = (HERE / "g2s_lexical.py").read_text(encoding="utf-8").split("res = {k: Counter()")[0]
    ns: dict = {}
    exec(compile(src.replace('split = sys.argv[1] if len(sys.argv) > 1 else "val"', f'split = "{a.split}"'), "g2s", "exec"), ns)
    g = {}
    for r in rows:
        v, b = ns["unguarded_sinks"](r["func_before"]) >= 1, ns["unguarded_sinks"](r["func_after"]) >= 1
        g[r["id"]] = "P_C" if v and not b else "P_V" if v and b else "P_B" if not v and not b else "P_R"
    systems["g2s_probe_k1"] = g

    all_ids = [r["id"] for r in rows]
    hi = [i for i in all_ids if sim[i] >= 0.8]
    out = {"split": a.split, "pairs": len(all_ids), "pairs_sim_ge_0.8": len(hi), "systems": {}}
    for name, cls in systems.items():
        out["systems"][name] = {"all": summarize(cls, all_ids), "sim_ge_0.8": summarize(cls, hi)}
    (RES / f"bench2_pair_stats_{a.split}.json").write_text(json.dumps(out, indent=1), encoding="utf-8")
    print(f"{a.split}: pairs={len(all_ids)} sim>=0.8={len(hi)}")
    for name, d in out["systems"].items():
        s, h = d["all"], d["sim_ge_0.8"]
        print(f"  {name:14s} Acc.B {s['Acc.B']:.4f} rate-matched {s['rate_matched_random_Acc.B']:.4f} "
              f"disc {s['discordant']:4d} share {s['discordant_P_C_share']} p {s['discordant_binom_p']} | "
              f"sim>=0.8 Acc.B {h.get('Acc.B')}")


if __name__ == "__main__":
    main()
