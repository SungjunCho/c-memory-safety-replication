# -*- coding: utf-8 -*-
"""Paper B (SQJ) LaTeX table rows from the frozen result files (pasted into main.tex, which must stay a single file).

Writes mvam/docs/manuscripts/Paper_B_SQJ/tables_generated.tex (not \\input by main.tex; kept for diffing).
"""
from __future__ import annotations

import json
from decimal import ROUND_HALF_UP, Decimal
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
RES = HERE.parent / "results"
OUT = ROOT / "mvam" / "docs" / "manuscripts" / "Paper_B_SQJ" / "tables_generated.tex"
COH = [("dev", "all", "Development-overlap"), ("val", "all", "Intermediate temporal"),
       ("test_T", "all", "Later temporal"), ("test_T", "test_TP_subset", "\\quad Project-disjoint subset")]
SYS = [("mvam_v1164", "MVAM v1.164"), ("cppcheck", "cppcheck"), ("flawfinder", "flawfinder"), ("semgrep", "semgrep")]


def f3(x):
    d = Decimal(str(x)).quantize(Decimal("0.001"), rounding=ROUND_HALF_UP)
    s = f"{d:.3f}"
    if s == "-0.000":
        s = "0.000"
    return s.replace("-", "$-$")


def ci(c):
    return f"[{f3(c[0])}, {f3(c[1])}]"


def rq1(t):
    rows = []
    q = t["llm_qwen2.5-coder-7b_p2_t2"]
    for split, sub, cname in COH:
        for i, (k, name) in enumerate(SYS):
            r = t[split][k][sub]
            p, c = r["point"], r["ci95_cve_cluster"]
            lead = f"{cname} ({r['pairs']:,})" if i == 0 else ""
            rows.append(f"{lead} & {name} & {r['P_C']} / {r['P_V']} / {r['P_B']} / {r['P_R']} & "
                        f"{f3(p['Acc.B'])} {ci(c['Acc.B'])} & {f3(p['vuln_flag_rate'])} & {f3(p['patched_flag_rate'])} \\\\")
        qs = {"val": "val_sample200", "test_TP_subset": "test_TP"}.get(sub if sub != "all" else split)
        if qs:
            d = q[qs]
            n = d["pairs"]
            rows.append(f" & Qwen2.5-Coder-7B$^{{a}}$ ({n}) & {d['P_C']} / {d['P_V']} / {d['P_B']} / {d['P_R']} & "
                        f"{f3(d['Acc.B'])} {ci(d['cve_cluster_ci95'])} & {f3((d['P_C'] + d['P_V']) / n)} & "
                        f"{f3(d['patched_flag_rate'])} \\\\")
        rows.append("\\midrule")
    return "\n".join(rows[:-1])


def rq2(t):
    cfgs = [("full", "Full", "on", "on"), ("full_noTrackA", "No Track A", "on", "off"),
            ("generic", "Generic-only", "off", "on"), ("generic_noTrackA", "Generic-only, no Track A", "off", "off"),
            ("specialised", "Specialised-only", "only", "on")]
    rows = []
    for k, name, s, a in cfgs:
        cells = []
        for split, sub, _ in COH:
            c = t[split][sub]["configs"][k]
            cells.append(f"{f3(c['Acc.B'])} {ci(c['ci95_cve_cluster'])}")
        rows.append(f"{name} & {s} & {a} & " + " & ".join(cells) + " \\\\")
    fx = t["dev"]["all"]["factorial_2x2"]
    eff = [("main_effect_specialised", "Main effect, specialised rules"), ("main_effect_trackA", "Main effect, Track A"),
           ("interaction", "Interaction")]
    erows = [f"{name} & {f3(fx[k]['point'])} {ci(fx[k]['ci95_cve_cluster'])} \\\\" for k, name in eff]
    return "\n".join(rows), "\n".join(erows)


def rq3(s, a):
    rows = []
    cmap = {"dev": "dev", "val": "val", "test_T": "test_T", "test_TP": "test_TP"}
    for cid, cname in (("dev", "Development-overlap"), ("val", "Intermediate temporal"), ("test_T", "Later temporal"),
                       ("test_TP", "\\quad Project-disjoint subset")):
        for i, (k, name) in enumerate(SYS):
            r = s["cohorts"][cmap[cid]][k]
            p, c = r["point"], r["ci95"]
            rows.append(f"{cname if i == 0 else ''} & {name} & {r['V_findings']:,} & {f3(p['fn_coverage'])} & "
                        f"{f3(p['warning_match_rate'])} & {f3(p['excess_over_line_null'])} {ci(c['excess_over_line_null'])} & "
                        f"{f3(p['excess_over_op_null'])} {ci(c['excess_over_op_null'])} & {f3(p['fn_match_rate_all'])} \\\\")
        rows.append("\\midrule")
    con = []
    names = {"dev-val": "Dev.-overlap $-$ intermediate", "dev-test_T": "Dev.-overlap $-$ later",
             "val-test_T": "Intermediate $-$ later", "dev-test_TP": "Dev.-overlap $-$ project-disjoint"}
    for key, label in names.items():
        r = s["contrasts"][key]["mvam_v1164"]
        cells = []
        for m in ("excess_over_line_null", "excess_over_op_null", "fn_match_rate_all"):
            v = r[m]
            rel = v["relative_reduction_point"]
            rels = f" ({rel * 100:.0f}\\%)" if rel is not None and v["diff_ci95"][0] > 0 else ""
            cells.append(f"{f3(v['diff_point'])} {ci(v['diff_ci95'])}{rels}")
        con.append(f"{label} & " + " & ".join(cells) + " \\\\")
    return "\n".join(rows[:-1]), "\n".join(con)


def main():
    t = json.loads((RES / "bench2_final_tables_rq12.json").read_text(encoding="utf-8"))
    s = json.loads((RES / "bench2_alignment_sensitivity.json").read_text(encoding="utf-8"))
    a = json.loads((RES / "bench2_alignment_ci.json").read_text(encoding="utf-8"))
    r2, e2 = rq2(t["RQ2"])
    r3, c3 = rq3(s, a)
    OUT.write_text("% generated by mvam/experiments/bench2/make_paper_b_tables.py\n"
                   f"% RQ1\n{rq1(t['RQ1'])}\n\n% RQ2 configs\n{r2}\n\n% RQ2 effects (dev)\n{e2}\n\n"
                   f"% RQ3 alignment\n{r3}\n\n% RQ3 contrasts (MVAM)\n{c3}\n", encoding="utf-8")
    print(OUT.read_text(encoding="utf-8"))


if __name__ == "__main__":
    main()
