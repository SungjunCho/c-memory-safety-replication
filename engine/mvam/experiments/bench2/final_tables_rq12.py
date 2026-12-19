# -*- coding: utf-8 -*-
"""Bench2 final RQ1/RQ2 tables with CVE-cluster bootstrap CIs (exploratory, protocol v0.4).

RQ1: per cohort (dev, val, test_T) and the nested test_TP subset (reported as a subset of test_T, never pooled):
pairs, CVEs, P_C/P_V/P_B/P_R counts, Acc.B, vulnerable/patched flag rates, with CIs. Source: the per-pair classes in
bench2_pairs_<split>.json (no rescoring). The LLM gives a function/pair verdict only; its rows are copied from the
bench2_llm_* files (val 200-pair sample, where the threshold was chosen, and test_TP).

RQ2: the five rule-source configurations of rule_ablation.py, rescored per pair from the same cache, and a 2x2
factorial reading (specialised rules on/off x Track A on/off) with main effects and interaction, all with paired
CVE-cluster CIs (the same resampled CVEs for every configuration).
CIs: CVE-cluster bootstrap within the cohort, 2,000 resamples, seed 42, percentile.
"""
from __future__ import annotations

import json
import pickle
import random
import sys
from collections import Counter, defaultdict
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
sys.path.insert(0, str(HERE))
import run_paper1_v078_review_experiments as V  # noqa: E402
import operation_audit as OA  # noqa: E402

V.SAST_RESTORED_DEFAULT = False
ROOT = HERE.parents[2]
RES = HERE.parent / "results"
B, SEED = 2000, 42
CLASSES = ("P_C", "P_V", "P_B", "P_R")
LLM = {"val_sample200": "bench2_llm_val_sample200_qwen2.5-coder_7b-instruct-q4_K_M_p2_t2.json",
       "test_TP": "bench2_llm_test_TP_qwen2.5-coder_7b-instruct-q4_K_M_p2_t2.json"}


def rates(cls_list):
    c = Counter(cls_list)
    n = len(cls_list)
    return {"Acc.B": c["P_C"] / n, **{f"rate_{k}": c[k] / n for k in CLASSES},
            "vuln_flag_rate": (c["P_C"] + c["P_V"]) / n, "patched_flag_rate": (c["P_V"] + c["P_R"]) / n}


def pct(vals):
    vals = sorted(vals)
    return [round(vals[int(0.025 * len(vals))], 4), round(vals[min(len(vals) - 1, int(0.975 * len(vals)))], 4)]


def cluster_draws(keys):
    by = defaultdict(list)
    for k in keys:
        by[k.rsplit("_", 1)[0]].append(k)
    cves = sorted(by)
    rng = random.Random(SEED)
    for _ in range(B):
        yield [k for c in (rng.choice(cves) for _ in cves) for k in by[c]]


def summarize(cls_by_key, keys):
    c = Counter(cls_by_key[k] for k in keys)
    reps = defaultdict(list)
    for draw in cluster_draws(keys):
        for m, v in rates([cls_by_key[k] for k in draw]).items():
            reps[m].append(v)
    return {"pairs": len(keys), "cves": len({k.rsplit("_", 1)[0] for k in keys}), **{k: c[k] for k in CLASSES},
            "point": {m: round(v, 4) for m, v in rates([cls_by_key[k] for k in keys]).items()},
            "ci95_cve_cluster": {m: pct(v) for m, v in reps.items()}}


def split_rows(split):
    rows = [json.loads(l) for l in (OA.SPLITS / f"{split}.jsonl").open(encoding="utf-8")]
    return {f"{r['cve']}_{i}": bool(r.get("test_TP")) for i, r in enumerate(rows)}


def rq1():
    out = {}
    for split in ("dev", "val", "test_T"):
        tp = split_rows(split)
        pp = json.loads((RES / f"bench2_pairs_{split}.json").read_text(encoding="utf-8"))
        out[split] = {}
        for name, cls in pp["systems"].items():
            keys = sorted(cls)
            out[split][name] = {"all": summarize(cls, keys)}
            if split == "test_T":
                out[split][name]["test_TP_subset"] = summarize(cls, [k for k in keys if tp.get(k)])
    out["llm_qwen2.5-coder-7b_p2_t2"] = {}
    for sub, f in LLM.items():
        d = json.loads((RES / f).read_text(encoding="utf-8"))
        out["llm_qwen2.5-coder-7b_p2_t2"][sub] = {k: d[k] for k in ("split", "subset", "pairs", "Acc.B", *CLASSES,
                                                                   "patched_flag_rate", "cve_cluster_ci95",
                                                                   "unparseable", "truncated")}
        out["llm_qwen2.5-coder-7b_p2_t2"][sub]["source"] = f
    out["llm_qwen2.5-coder-7b_p2_t2"]["note"] = ("pair-level verdict only; threshold chosen on val_sample200 "
                                                "(not held out for the LLM); test_TP is a subset of test_T")
    return out


CFGS = ("full", "full_noTrackA", "generic", "generic_noTrackA", "specialised")


def ablation_classes(split):
    samples = V.RC.filter_memory(V.RC.load_realcve(str(ROOT / "tmp" / "bench2" / f"{split}_realcve.json")))
    cache = pickle.loads((V.CACHE / f"bench2_{split}.pkl").read_bytes())
    specialised = set(OA.rule_inventory()) - OA.GENERIC_RULES
    kw = {"full": dict(pat="patA"), "full_noTrackA": dict(pat="patNoA"),
          "generic": dict(pat="patA", drop=specialised), "generic_noTrackA": dict(pat="patNoA", drop=specialised),
          "specialised": dict(pat="patA", drop=OA.GENERIC_RULES)}
    return {name: V.score(samples, V.build_fm(samples, cache, ("cppcheck", "patterns"), **kw[name]),
                          use_guard=True)["_cls"] for name in CFGS}


def factorial(acc):
    s1a1, s1a0, s0a1, s0a0 = acc["full"], acc["full_noTrackA"], acc["generic"], acc["generic_noTrackA"]
    return {"main_effect_specialised": ((s1a1 - s0a1) + (s1a0 - s0a0)) / 2,
            "main_effect_trackA": ((s1a1 - s1a0) + (s0a1 - s0a0)) / 2,
            "interaction": (s1a1 - s0a1) - (s1a0 - s0a0),
            "specialised_given_trackA": s1a1 - s0a1, "specialised_given_noTrackA": s1a0 - s0a0,
            "trackA_given_specialised": s1a1 - s1a0, "trackA_given_generic_only": s0a1 - s0a0}


def rq2(split, tp):
    cls = ablation_classes(split)
    subsets = [("all", sorted(cls["full"]))]
    if split == "test_T":
        subsets.append(("test_TP_subset", sorted(k for k in cls["full"] if tp.get(k))))
    out = {}
    for sname, keys in subsets:
        res = {"pairs": len(keys), "configs": {}}
        point = {}
        for name in CFGS:
            c = Counter(cls[name][k] for k in keys)
            point[name] = c["P_C"] / len(keys)
            res["configs"][name] = {"Acc.B": round(point[name], 4), **{k: c[k] for k in CLASSES},
                                    "patched_flag_rate": round((c["P_V"] + c["P_R"]) / len(keys), 4)}
        reps = defaultdict(list)
        for draw in cluster_draws(keys):
            acc = {name: sum(1 for k in draw if cls[name][k] == "P_C") / len(draw) for name in CFGS}
            for name in CFGS:
                reps[name].append(acc[name])
            for m, v in factorial(acc).items():
                reps[m].append(v)
        for name in CFGS:
            res["configs"][name]["ci95_cve_cluster"] = pct(reps[name])
        res["factorial_2x2"] = {m: {"point": round(v, 4), "ci95_cve_cluster": pct(reps[m])}
                                for m, v in factorial(point).items()}
        out[sname] = res
    return out


def main():
    allres = {"meta": {"bootstrap": f"CVE-cluster within cohort, B={B}, seed={SEED}, percentile",
                       "status": "exploratory / post hoc (BENCH2_PROTOCOL_v0.4)",
                       "note": "test_TP_subset is nested in test_T; do not pool. RQ2 CIs are paired across configs."},
              "RQ1": rq1(), "RQ2": {}}
    for split in ("dev", "val", "test_T"):
        allres["RQ2"][split] = rq2(split, split_rows(split))
    (RES / "bench2_final_tables_rq12.json").write_text(json.dumps(allres, indent=1), encoding="utf-8")
    for split in ("dev", "val", "test_T"):
        for name, d in allres["RQ1"][split].items():
            for sub, r in d.items():
                print(f"RQ1 {split:6s} {sub:14s} {name:11s} n={r['pairs']:4d} cves={r['cves']:4d} "
                      f"Acc.B={r['point']['Acc.B']} {r['ci95_cve_cluster']['Acc.B']} "
                      f"P_C/V/B/R={r['P_C']}/{r['P_V']}/{r['P_B']}/{r['P_R']}")
    for split, d in allres["RQ2"].items():
        for sub, r in d.items():
            print(f"RQ2 {split} {sub}: " + "; ".join(f"{n} {c['Acc.B']} {c['ci95_cve_cluster']}"
                                                   for n, c in r["configs"].items()))
            print("    " + "; ".join(f"{m} {v['point']} {v['ci95_cve_cluster']}" for m, v in r["factorial_2x2"].items()))


if __name__ == "__main__":
    main()
