# -*- coding: utf-8 -*-
"""Bench2 split verification (post-release audit; no detector involved).

Checks
  1. CVE disjointness between dev / val / test_T.
  2. Function-body (normalised sha) overlap between cohorts, both sides of each pair.
  3. test_TP project disjointness from dev+val under three normalisations:
       key     = build_splits.project_key (aliases / forks merged)
       loose   = key with non-alphanumerics and trailing version digits removed
       owner   = repository owner (host/owner) shared with a dev/val repository
     plus a fuzzy list (difflib ratio >= 0.85 on loose names) for manual review.
  4. Year distribution of test_T nonTP vs test_TP (same-period control for the project-shift comparison).
  5. Flow-chart counts (raw -> pool -> cohorts).
Writes results/bench2_split_verification.json.
"""
from __future__ import annotations

import difflib
import json
import re
from collections import Counter
from pathlib import Path

from build_splits import MANIFEST, OUT_DIR, project_key
from profile_pairs import year

RES = MANIFEST.parent


def loose(k: str) -> str:
    k = k.split("/")[-1]
    k = re.sub(r"[^a-z0-9]", "", k.lower())
    return re.sub(r"\d+$", "", k) or k


def owner(repo: str) -> str:
    u = repo.strip().rstrip("/").lower().removesuffix(".git").split("://", 1)[-1]
    parts = u.split("/")
    return "/".join(parts[:2]) if len(parts) >= 3 else u


def main():
    rows = {s: [json.loads(l) for l in (OUT_DIR / f"{s}.jsonl").open(encoding="utf-8")] for s in ("dev", "val", "test_T")}
    tp = [r for r in rows["test_T"] if r["test_TP"]]
    ntp = [r for r in rows["test_T"] if not r["test_TP"]]
    known = rows["dev"] + rows["val"]
    out = {}

    cves = {s: {r["cve"] for r in rs} for s, rs in rows.items()}
    out["cve_overlap"] = {f"{a}&{b}": len(cves[a] & cves[b]) for a, b in (("dev", "val"), ("dev", "test_T"), ("val", "test_T"))}

    bodies = {s: {r["vuln_sha"] for r in rs} | {r["patched_sha"] for r in rs} for s, rs in rows.items()}
    bodies["test_TP"] = {r["vuln_sha"] for r in tp} | {r["patched_sha"] for r in tp}
    out["body_overlap"] = {f"{a}&{b}": len(bodies[a] & bodies[b])
                           for a, b in (("dev", "val"), ("dev", "test_T"), ("val", "test_T"), ("dev", "test_TP"), ("val", "test_TP"))}

    kk = {project_key(r["repo"]) for r in known}
    kl = {loose(k) for k in kk}
    ko = {owner(r["repo"]) for r in known}
    tpk = Counter(project_key(r["repo"]) for r in tp)
    out["test_TP_projects"] = len(tpk)
    out["test_TP_key_overlap"] = sorted(k for k in tpk if k in kk)
    out["test_TP_loose_overlap"] = sorted(k for k in tpk if loose(k) in kl)
    gh_owner_hits = sorted({owner(r["repo"]) for r in tp if owner(r["repo"]) in ko and owner(r["repo"]).startswith("github.com/")})
    out["test_TP_shared_owner"] = gh_owner_hits
    out["test_TP_shared_owner_pairs"] = sum(1 for r in tp if owner(r["repo"]) in gh_owner_hits)
    fuzzy = []
    for k in sorted(tpk):
        lk = loose(k)
        for m in sorted(kl):
            if lk != m and len(lk) >= 4 and difflib.SequenceMatcher(None, lk, m).ratio() >= 0.85:
                fuzzy.append([k, m, tpk[k]])
    out["test_TP_fuzzy_review"] = fuzzy
    out["stored_vs_recomputed_TP"] = {"stored": len(tp),
                                      "recomputed": sum(1 for r in rows["test_T"] if project_key(r["repo"]) not in kk)}

    out["years"] = {name: dict(sorted(Counter(year(r) for r in rs).items(), key=lambda x: x[0] or 0))
                    for name, rs in (("dev", rows["dev"]), ("val", rows["val"]), ("test_T_nonTP", ntp), ("test_TP", tp))}
    out["cohort_sizes"] = {"dev": len(rows["dev"]), "val": len(rows["val"]), "test_T": len(rows["test_T"]),
                           "test_T_nonTP": len(ntp), "test_TP": len(tp),
                           "cves": {"test_T_nonTP": len({r["cve"] for r in ntp}), "test_TP": len({r["cve"] for r in tp})}}
    man = json.loads(MANIFEST.read_text(encoding="utf-8"))
    out["accounting_raw_memory_pairs"] = man["accounting_raw_memory_pairs"]
    (RES / "bench2_split_verification.json").write_text(json.dumps(out, indent=1, ensure_ascii=False), encoding="utf-8")
    print(json.dumps(out, indent=1, ensure_ascii=False))


if __name__ == "__main__":
    main()
