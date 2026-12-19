# -*- coding: utf-8 -*-
"""Bench2 cross-tool warning-fix alignment and failure stages (BENCH2_PROTOCOL_v0.4, A3).

For each split (dev, val, test_T, plus the test_TP subset) and each system (MVAM v1.164, cppcheck, flawfinder,
semgrep standalone): pair classes, discordant direction, spatial alignment of findings to the fix (+-1 line),
and failure stages. Diff used for post-hoc diagnosis only.
"""
from __future__ import annotations

import json
import pickle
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
SYSTEMS = {
    "mvam_v1164": dict(tools=("cppcheck", "patterns"), guard=True),
    "cppcheck": dict(tools=("cppcheck",), guard=False, sast_restored=True),
    "flawfinder": dict(tools=("flawfinder",), guard=False, sast_restored=True),
    "semgrep": dict(tools=("semgrep",), guard=False, sast_restored=True),
}


def analyse(split: str) -> dict:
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
        ac, bc = OA.strip_comments("\n".join(al)).splitlines(), OA.strip_comments("\n".join(bl)).splitlines()
        t = set()
        for ln in cv:
            t |= OA.line_ops(ac[ln - 1]) if ln <= len(ac) else set()
        for ln in cb:
            t |= OA.line_ops(bc[ln - 1]) if ln <= len(bc) else set()
        meta[key] = {"sv": sv, "sb": sb, "cv": cv, "cb": cb, "mem_at_fix": bool(t - {"user_call"}), "tp": bool(r.get("test_TP"))}

    out = {}
    for name, kw in SYSTEMS.items():
        kw = dict(kw)
        guard = kw.pop("guard")
        fm = V.build_fm(samples, cache, **kw)
        cls = V.score(samples, fm, use_guard=guard)["_cls"]
        res = {}
        for subset in (("all", lambda m: True), ("test_TP", lambda m: m["tp"])) if split == "test_T" else (("all", lambda m: True),):
            sname, pred = subset
            c, st, al = Counter(), Counter(), Counter()
            for key, m in meta.items():
                if not pred(m):
                    continue
                k = cls[key]
                c[k] += 1
                fv, fb = fm[m["sv"].id], fm[m["sb"].id]
                v_rel = [f for f in fv if OA.near(int(f.line), m["cv"])]
                b_rel = [f for f in fb if OA.near(int(f.line), m["cb"])]
                al["V_findings"] += len(fv)
                al["V_spatially_matched"] += len(v_rel)
                al["B_findings"] += len(fb)
                al["B_spatially_unmatched"] += len(fb) - len(b_rel)
                if k == "P_B":
                    st["P_B:no_classified_memory_op_at_fix" if not m["mem_at_fix"] else "P_B:op_at_fix_not_flagged"] += 1
                elif k == "P_V":
                    st["P_V:V_flags_spatially_unmatched" if not v_rel else
                       ("P_V:fix_site_still_flagged_in_B" if b_rel else "P_V:fix_site_cleared_unmatched_B_flags_remain")] += 1
                elif k == "P_C":
                    st["P_C:V_flag_matched" if v_rel else "P_C:V_flag_unmatched"] += 1
            n = sum(c.values())
            disc = c["P_C"] + c["P_R"]
            res[sname] = {
                "pairs": n, "Acc.B": round(c["P_C"] / n, 4), **{x: c[x] for x in ("P_C", "P_V", "P_B", "P_R")},
                "discordant": disc, "discordant_P_C_share": round(c["P_C"] / disc, 3) if disc else None,
                "V_finding_spatial_match_rate": round(al["V_spatially_matched"] / al["V_findings"], 3) if al["V_findings"] else None,
                "B_finding_spatial_unmatch_rate": round(al["B_spatially_unmatched"] / al["B_findings"], 3) if al["B_findings"] else None,
                "findings_V": al["V_findings"], "findings_B": al["B_findings"], "stages": dict(st),
            }
        out[name] = res
    return out


def main():
    allres = {s: analyse(s) for s in ("dev", "val", "test_T")}
    (RES / "bench2_tool_alignment.json").write_text(json.dumps(allres, indent=1), encoding="utf-8")
    for s, d in allres.items():
        for name, res in d.items():
            for sub, r in res.items():
                print(f"{s:6s} {sub:7s} {name:11s} Acc.B {r['Acc.B']:.4f} P_V {r['P_V']:4d} P_B {r['P_B']:4d} "
                      f"disc {r['discordant']:3d} share {r['discordant_P_C_share']} V-match {r['V_finding_spatial_match_rate']} "
                      f"B-unmatch {r['B_finding_spatial_unmatch_rate']}")


if __name__ == "__main__":
    main()
