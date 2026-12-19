# -*- coding: utf-8 -*-
"""Bench2 method-reporting counts for Paper B (descriptive, protocol v0.4).

1. Insertion-only pairs (no vulnerable-side changed line): per cohort and location-reporting system, the number of
   such pairs and of their vulnerable-side findings. In alignment_ci.py / alignment_sensitivity.py these pairs stay in
   the denominators with zero observed and zero expected matches.
2. Operation-line null fallback: vulnerable functions without any operation line (OA.line_ops) and their findings.
3. Within-period profile of the later temporal cohort: project-disjoint subset vs project-overlapping remainder
   (fix years, CWE shares, function length, changed lines).
"""
from __future__ import annotations

import json
import statistics
import sys
from collections import Counter
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
sys.path.insert(0, str(HERE))
import run_paper1_v078_review_experiments as V  # noqa: E402
import operation_audit as OA  # noqa: E402
import alignment_ci as AC  # noqa: E402
import alignment_sensitivity as AS  # noqa: E402

RES = HERE.parent / "results"


def main():
    out = {"meta": {"status": "descriptive (BENCH2_PROTOCOL_v0.4)"}, "insertion_only": {}, "op_fallback": {},
           "later_cohort_profile": {}}
    for split in ("dev", "val", "test_T"):
        samples, cache, meta = AC.pair_meta(split)
        ops = {k: AS.op_lines(m["sv"].path) for k, m in meta.items()}
        ins = [k for k, m in meta.items() if not m["cv"]]
        noop = [k for k in meta if not ops[k]]
        out["insertion_only"][split] = {"pairs": len(ins), "keys": ins, "findings": {}}
        out["op_fallback"][split] = {"functions": len(noop), "of": len(meta), "findings": {}, "findings_total": {}}
        for name, kw in AC.SYSTEMS.items():
            kw = dict(kw)
            kw.pop("guard")
            fm = V.build_fm(samples, cache, **kw)
            out["insertion_only"][split]["findings"][name] = sum(len(fm[meta[k]["sv"].id]) for k in ins)
            out["op_fallback"][split]["findings"][name] = sum(len(fm[meta[k]["sv"].id]) for k in noop)
            out["op_fallback"][split]["findings_total"][name] = sum(len(fm[m["sv"].id]) for m in meta.values())
        if split == "test_T":
            rows = [json.loads(l) for l in (OA.SPLITS / "test_T.jsonl").open(encoding="utf-8")]
            for grp, pred in (("project_disjoint", lambda r: r.get("test_TP")),
                              ("project_overlapping", lambda r: not r.get("test_TP"))):
                rs = [(i, r) for i, r in enumerate(rows) if pred(r)]
                keys = [f"{r['cve']}_{i}" for i, r in rs]
                cwe = Counter(c for _, r in rs for c in (r.get("cwes") or []))
                n = len(rs)
                out["later_cohort_profile"][grp] = {
                    "pairs": n, "cves": len({r["cve"] for _, r in rs}), "projects": len({r["project"] for _, r in rs}),
                    "commit_years": dict(sorted(Counter(r["commit_date"][:4] for _, r in rs).items())),
                    "cwe_share_top": {c: round(v / n, 3) for c, v in cwe.most_common(8)},
                    "function_lines_median": statistics.median(len(r["func_before"].splitlines()) for _, r in rs),
                    "changed_lines_median": statistics.median(len(meta[k]["cv"]) for k in keys if k in meta),
                }
    (RES / "bench2_alignment_method_counts.json").write_text(json.dumps(out, indent=1), encoding="utf-8")
    print(json.dumps({k: v for k, v in out.items() if k != "meta"}, indent=1)[:4000])


if __name__ == "__main__":
    main()
