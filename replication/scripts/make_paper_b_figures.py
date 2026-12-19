# -*- coding: utf-8 -*-
"""Paper B (SQJ) figures from the frozen result files; no recomputation.

Writes pgfplots data tables and standalone TikZ sources to mvam/docs/manuscripts/Paper_B_SQJ/figures/ and compiles
each to a vector PDF with pdflatex (aux files on D: tmp). Sources: bench2_split_verification.json (Fig. 1),
bench2_final_tables_rq12.json (Figs. 2-3), bench2_alignment_sensitivity.json (Figs. 4-5).
"""
from __future__ import annotations

import json
import os
import subprocess
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
RES = HERE.parent / "results"
OUT = ROOT / "mvam" / "docs" / "manuscripts" / "Paper_B_SQJ" / "figures"
AUX = ROOT / "tmp" / "cursor-temp" / "paper_b_fig_aux"

COH = [("dev", "Development-overlap"), ("val", "Intermediate temporal"), ("test_T", "Later temporal"),
       ("test_TP", "Project-disjoint subset")]
SHORT = {"dev": "Dev.", "val": "Interm.", "test_T": "Later", "test_TP": "Proj.-disj."}
LETTER_TICKS = "xtick={1,2,3,4}, xticklabels={D, I, L, P}"
SYS = [("mvam_v1164", "MVAM v1.164", "*", "fill=black"), ("cppcheck", "cppcheck", "square*", "fill=white"),
       ("flawfinder", "flawfinder", "triangle*", "fill=gray"), ("semgrep", "semgrep", "diamond*", "fill=white")]
QWEN = ("Qwen2.5-Coder-7B", "star", "")

HEAD = r"""\documentclass[border=2pt]{standalone}
\usepackage{pgfplots}
\usepgfplotslibrary{groupplots}
\usetikzlibrary{positioning,arrows.meta,shapes.misc}
\pgfplotsset{compat=1.17}
\begin{document}
"""
TAIL = "\\end{document}\n"


def load(name):
    return json.loads((RES / name).read_text(encoding="utf-8"))


def write(name, text):
    (OUT / name).write_text(text, encoding="utf-8")


def fig1(sv):
    a = sv["accounting_raw_memory_pairs"]
    c = sv["cohort_sizes"]
    dedup = a["total"] - a["duplicate"] - a["comment_or_whitespace_only"]
    assign = dedup - a["conflict"]
    box = "draw, rounded corners=1pt, align=center, font=\\footnotesize, minimum width=46mm, inner sep=3pt"
    side = "draw, dashed, align=left, font=\\scriptsize, inner sep=2pt"
    t = HEAD + rf"""\begin{{tikzpicture}}[node distance=5mm and 6mm, every node/.style={{}}, >={{Stealth[length=2mm]}}]
\node[{box}] (raw) {{CVEfixes v1.0.8 C/C++ method pairs\\ with memory-safety CWEs: {a['total']:,}}};
\node[{box}, below=of raw] (dd) {{Deduplicated pool: {dedup:,}}};
\node[{side}, right=of dd] (x1) {{exact duplicates: $-${a['duplicate']}\\ comment/whitespace-only: $-${a['comment_or_whitespace_only']}}};
\node[{box}, below=of dd] (as) {{Assignable pool: {assign:,}\\ (no CVE split across cohorts)}};
\node[{side}, right=of as] (x2) {{conflict (vulnerable body equals\\ another pair's patched body): $-${a['conflict']}}};
\node[{box}, below=9mm of as, xshift=-34mm, minimum width=30mm] (dev) {{Development-overlap\\ {c['dev']:,} pairs}};
\node[{box}, below=9mm of as, minimum width=30mm] (val) {{Intermediate temporal\\ {c['val']:,} pairs (fix $\le$ 2020)}};
\node[{box}, below=9mm of as, xshift=34mm, minimum width=30mm] (tt) {{Later temporal\\ {c['test_T']:,} pairs (fix $\ge$ 2021)}};
\node[{box}, below=of tt, minimum width=30mm, fill=gray!15] (tp) {{Project-disjoint subset\\ {c['test_TP']:,} pairs (nested)}};
\draw[->] (raw) -- (dd); \draw[->] (dd) -- (as);
\draw[->] (dd) -- (x1); \draw[->] (as) -- (x2);
\draw[->] (as.south) -- ++(0,-3mm) -| (dev.north);
\draw[->] (as.south) -- (val.north);
\draw[->] (as.south) -- ++(0,-3mm) -| (tt.north);
\draw[->] (tt) -- (tp);
\node[font=\scriptsize, align=center, below=1mm of dev] {{shares a CVE or a body\\ with the rule-mining corpus}};
\node[font=\scriptsize, align=left, right=2mm of tp] {{project key unseen in\\ the two earlier cohorts}};
\end{{tikzpicture}}
""" + TAIL
    write("fig1_cohorts.tex", t)


def errrow(y, p, ci):
    return f"{p:.4f} {y} {p - ci[0]:.4f} {ci[1] - p:.4f}"


def fig2(rq1):
    rows = {"dev": [], "rest": []}
    labels = {"dev": [], "rest": []}
    series = {k: {"dev": [], "rest": []} for k in [s[0] for s in SYS] + ["qwen"]}
    y = {"dev": 0, "rest": 0}
    q = rq1["llm_qwen2.5-coder-7b_p2_t2"]
    for cid, cname in COH:
        panel = "dev" if cid == "dev" else "rest"
        split, sub = ("test_T", "test_TP_subset") if cid == "test_TP" else (cid, "all")
        entries = []
        for key, name, _, _ in SYS:
            r = rq1[split][key][sub]
            entries.append((key, name, r["point"]["Acc.B"], r["ci95_cve_cluster"]["Acc.B"]))
        qsub = {"val": "val_sample200", "test_TP": "test_TP"}.get(cid)
        if qsub:
            entries.append(("qwen", "Qwen-7B" + (" (200 pairs)" if cid == "val" else ""),
                            q[qsub]["Acc.B"], q[qsub]["cve_cluster_ci95"]))
        for key, name, p, ci in entries:
            y[panel] -= 1
            series[key][panel].append(errrow(y[panel], p, ci))
            labels[panel].append((y[panel], f"{SHORT[cid]}: {name}" if panel == "rest" else name))
        y[panel] -= 0.6
    for key in series:
        for panel in ("dev", "rest"):
            write(f"fig2_{key}_{panel}.dat", "x y em ep\n" + "\n".join(series[key][panel]) + "\n")
    marks = {s[0]: (s[2], s[3]) for s in SYS}
    marks["qwen"] = (QWEN[1], "")

    def plots(panel):
        out = []
        for key in series:
            if not series[key][panel]:
                continue
            m, opt = marks[key]
            out.append(rf"\addplot[only marks, mark={m}, mark options={{{opt}, scale=1.1}}, error bars/.cd, x dir=both, x explicit] "
                       rf"table[x=x, y=y, x error minus=em, x error plus=ep] {{fig2_{key}_{panel}.dat}};")
        return "\n".join(out)

    def ticks(panel):
        ys = ",".join(str(v) for v, _ in labels[panel])
        ls = ",".join("{" + l + "}" for _, l in labels[panel])
        return ys, ls

    dy, dl = ticks("dev")
    ry, rl = ticks("rest")
    t = HEAD + rf"""\begin{{tikzpicture}}
\begin{{groupplot}}[group style={{group size=1 by 2, vertical sep=20mm}}, width=88mm, xmajorgrids, grid style={{gray!30}},
  tick label style={{font=\footnotesize}}, label style={{font=\footnotesize}}, title style={{font=\footnotesize}},
  scaled x ticks=false, xticklabel style={{/pgf/number format/fixed, /pgf/number format/precision=2}}]
\nextgroupplot[title={{(a) Development-overlap cohort}}, height=34mm, xmin=0, xmax=0.75, ytick={{{dy}}}, yticklabels={{{dl}}},
  ymin={min(v for v, _ in labels['dev']) - 0.7}, ymax=-0.3, xlabel={{Acc.B (pair-correct share) with 95\% CVE-cluster CI}}]
{plots('dev')}
\nextgroupplot[title={{(b) Other cohorts (note the different $x$ scale)}}, height=88mm, xmin=0, xmax=0.16, ytick={{{ry}}}, yticklabels={{{rl}}},
  ymin={min(v for v, _ in labels['rest']) - 0.7}, ymax=-0.3, xlabel={{Acc.B with 95\% CVE-cluster CI}}]
{plots('rest')}
\end{{groupplot}}
\end{{tikzpicture}}
""" + TAIL
    write("fig2_accb.tex", t)


def fig3(rq2):
    d = rq2["dev"]["all"]["configs"]
    def pt(x, cfg):
        c = d[cfg]
        return f"{x} {c['Acc.B']:.4f} {c['Acc.B'] - c['ci95_cve_cluster'][0]:.4f} {c['ci95_cve_cluster'][1] - c['Acc.B']:.4f}"
    write("fig3_spec_on.dat", "x y em ep\n" + pt(0, "full_noTrackA") + "\n" + pt(1, "full") + "\n")
    write("fig3_spec_off.dat", "x y em ep\n" + pt(0, "generic_noTrackA") + "\n" + pt(1, "generic") + "\n")
    write("fig3_spec_only.dat", "x y em ep\n" + pt(1.12, "specialised") + "\n")
    cfgs = [("full", "Full", "*", "fill=black"), ("full_noTrackA", "No Track A", "o", ""),
            ("generic", "Generic-only, Track A", "square*", "fill=gray"),
            ("generic_noTrackA", "Generic-only, no Track A", "square", ""),
            ("specialised", "Specialised-only", "triangle*", "fill=white")]
    cohorts = [("dev", "all"), ("val", "all"), ("test_T", "all"), ("test_T", "test_TP_subset")]
    plots = []
    for j, (cfg, name, m, opt) in enumerate(cfgs):
        lines = []
        for i, (split, sub) in enumerate(cohorts):
            lines.append(f"{i + 1 + (j - 2) * 0.09:.2f} {rq2[split][sub]['configs'][cfg]['Acc.B']:.4f}")
        write(f"fig3_b_{cfg}.dat", "x y\n" + "\n".join(lines) + "\n")
        plots.append(rf"\addplot[only marks, mark={m}, mark options={{{opt}}}] table[x=x, y=y] {{fig3_b_{cfg}.dat}}; \addlegendentry{{{name}}}")
    eb = "error bars/.cd, y dir=both, y explicit"
    t = HEAD + rf"""\begin{{tikzpicture}}
\begin{{groupplot}}[group style={{group size=2 by 1, horizontal sep=16mm}}, height=62mm, tick label style={{font=\footnotesize}},
  label style={{font=\footnotesize}}, title style={{font=\footnotesize}}, legend style={{font=\scriptsize}}]
\nextgroupplot[title={{(a) Dev.-overlap: 2$\times$2 ablation}}, width=56mm, xmin=-0.3, xmax=1.4, ymin=0, ymax=1.05,
  xtick={{0,1}}, xticklabels={{Track A off, Track A on}}, ylabel={{Acc.B (95\% CI)}}, ymajorgrids, grid style={{gray!30}},
  legend pos=north west, legend cell align=left]
\addplot[solid, mark=*, mark options={{fill=black}}, {eb}] table[x=x, y=y, y error minus=em, y error plus=ep] {{fig3_spec_on.dat}};
\addlegendentry{{Specialised rules on}}
\addplot[dashed, mark=square*, mark options={{fill=gray, solid}}, {eb}] table[x=x, y=y, y error minus=em, y error plus=ep] {{fig3_spec_off.dat}};
\addlegendentry{{Generic-only}}
\addplot[only marks, mark=triangle*, mark options={{fill=white}}, {eb}] table[x=x, y=y, y error minus=em, y error plus=ep] {{fig3_spec_only.dat}};
\addlegendentry{{Specialised-only}}
\nextgroupplot[title={{(b) All configurations by cohort}}, width=64mm, ymode=log, ymin=0.003, ymax=1,
  xmin=0.5, xmax=4.5, {LETTER_TICKS}, xlabel={{Cohort}},
  ylabel={{Acc.B (log scale)}}, ymajorgrids, grid style={{gray!30}}, legend cell align=left,
  legend style={{at={{(0.5,-0.3)}}, anchor=north, legend columns=2, /tikz/every even column/.append style={{column sep=3mm}}}}]
{chr(10).join(plots)}
\end{{groupplot}}
\end{{tikzpicture}}
""" + TAIL
    write("fig3_ablation.tex", t)


def fig4(sens):
    tools = [("mvam_v1164", "(a) MVAM v1.164"), ("flawfinder", "(b) flawfinder"), ("semgrep", "(c) semgrep")]
    panels = []
    for key, title in tools:
        for null, off in (("line", -0.12), ("op", 0.12)):
            k = f"excess_over_{null}_null"
            rows = []
            for i, (cid, _) in enumerate(COH):
                r = sens["cohorts"][cid][key]
                p, ci = r["point"][k], r["ci95"][k]
                rows.append(f"{i + 1 + off:.2f} {p:.4f} {p - ci[0]:.4f} {ci[1] - p:.4f}")
            write(f"fig4_{key}_{null}.dat", "x y em ep\n" + "\n".join(rows) + "\n")
        leg = (r"\addlegendentry{Line null}" + "\n" + r"\addlegendentry{Operation-line null}") if key == "mvam_v1164" else ""
        panels.append(rf"""\nextgroupplot[title={{{title}}}]
\addplot[only marks, mark=*, mark options={{fill=black}}, error bars/.cd, y dir=both, y explicit] table[x=x, y=y, y error minus=em, y error plus=ep] {{fig4_{key}_line.dat}};
\addplot[only marks, mark=o, error bars/.cd, y dir=both, y explicit] table[x=x, y=y, y error minus=em, y error plus=ep] {{fig4_{key}_op.dat}};
{leg}
\draw[gray] (axis cs:0.5,0) -- (axis cs:4.5,0);""")
    t = HEAD + rf"""\begin{{tikzpicture}}
\begin{{groupplot}}[group style={{group size=3 by 1, horizontal sep=5mm, y descriptions at=edge left}}, width=48mm, height=62mm,
  xmin=0.5, xmax=4.5, ymin=-0.1, ymax=0.32, {LETTER_TICKS}, xlabel={{Cohort}},
  tick label style={{font=\footnotesize}}, scaled y ticks=false, yticklabel style={{/pgf/number format/fixed, /pgf/number format/precision=1}},
  ylabel={{Excess alignment (95\% CI)}}, label style={{font=\footnotesize}}, title style={{font=\footnotesize}},
  ymajorgrids, grid style={{gray!30}}, legend style={{font=\scriptsize}}, legend pos=north east, legend cell align=left]
{chr(10).join(panels)}
\end{{groupplot}}
\end{{tikzpicture}}
""" + TAIL
    write("fig4_excess.tex", t)


def fig5(sens):
    letters = {"dev": "D", "val": "I", "test_T": "L", "test_TP": "P"}
    plots = []
    for key, name, m, opt in SYS:
        rows = []
        for cid, _ in COH:
            p = sens["cohorts"][cid][key]["point"]
            rows.append(f"{p['fn_coverage']:.4f} {p['warning_match_rate']:.4f} {letters[cid]}")
        write(f"fig5_{key}.dat", "x y lab\n" + "\n".join(rows) + "\n")
        plots.append(rf"\addplot[only marks, mark={m}, mark options={{{opt}, scale=1.2}}, nodes near coords, point meta=explicit symbolic, "
                     rf"every node near coord/.append style={{font=\scriptsize, anchor=south west, inner sep=1pt}}] "
                     rf"table[x=x, y=y, meta=lab] {{fig5_{key}.dat}}; \addlegendentry{{{name}}}")
    t = HEAD + rf"""\begin{{tikzpicture}}
\begin{{axis}}[width=95mm, height=70mm, xmode=log, xmin=0.006, xmax=1, ymin=0, ymax=1.05,
  xlabel={{Share of vulnerable functions with $\ge$1 finding (log scale)}}, ylabel={{Warning-level match rate ($\pm$1 line)}},
  tick label style={{font=\scriptsize}}, label style={{font=\footnotesize}}, legend style={{font=\scriptsize}},
  legend pos=north east, legend cell align=left, grid=major, grid style={{gray!30}}]
{chr(10).join(plots)}
\end{{axis}}
\end{{tikzpicture}}
""" + TAIL
    write("fig5_coverage.tex", t)


def compile_all():
    AUX.mkdir(parents=True, exist_ok=True)
    env = dict(os.environ)
    for f in sorted(OUT.glob("fig*_*.tex")):
        if f.stem.count("_") != 1:
            continue
        p = subprocess.run(["pdflatex", "-interaction=nonstopmode", "-halt-on-error", f"-aux-directory={AUX}", f.name],
                           cwd=OUT, capture_output=True, text=True, env=env, errors="replace")
        ok = (OUT / f"{f.stem}.pdf").exists() and p.returncode == 0
        print(f"{f.name}: {'ok' if ok else 'FAILED'}")
        if not ok:
            print("\n".join(l for l in p.stdout.splitlines() if l.startswith("!") or "Error" in l)[:2000])


def main():
    OUT.mkdir(parents=True, exist_ok=True)
    fig1(load("bench2_split_verification.json"))
    t = load("bench2_final_tables_rq12.json")
    fig2(t["RQ1"])
    fig3(t["RQ2"])
    s = load("bench2_alignment_sensitivity.json")
    fig4(s)
    fig5(s)
    compile_all()


if __name__ == "__main__":
    main()
