# -*- coding: utf-8 -*-
"""Bench2 step 1b: profile scanned CVEfixes C/C++ pairs (memory subset, dedup, projects, years, split capacity)."""
from __future__ import annotations

import json
from collections import Counter, defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
SRC = ROOT / "tmp" / "bench2" / "cvefixes_cc_pairs.jsonl"
OUT = ROOT / "mvam" / "experiments" / "results" / "bench2_profile.json"


def year(r):
    d = r["commit_date"] or r["cve_published"]
    return int(d[:4]) if d[:4].isdigit() else None


def main():
    rows = [json.loads(l) for l in SRC.open(encoding="utf-8")]
    mem = [r for r in rows if r["memory"]]
    seen, dedup, dup_pairs = set(), [], 0
    for r in sorted(mem, key=lambda r: (r["commit_date"], r["cve"])):
        k = (r["vuln_sha"], r["patched_sha"])
        if k in seen:
            dup_pairs += 1
            continue
        seen.add(k)
        dedup.append(r)
    v_sha = Counter(r["vuln_sha"] for r in dedup)
    p_sha = set(r["patched_sha"] for r in dedup)
    cross = sum(1 for r in dedup if r["vuln_sha"] in p_sha)
    repos = Counter(r["repo"] for r in dedup)
    years = Counter(year(r) for r in dedup)
    cves = len({r["cve"] for r in dedup})
    by_repo_year = defaultdict(list)
    for r in dedup:
        by_repo_year[r["repo"]].append(year(r) or 0)
    first_year = {repo: min(ys) for repo, ys in by_repo_year.items()}

    def split_capacity(cut_dev, cut_val):
        dev = [r for r in dedup if (year(r) or 0) <= cut_dev]
        dev_repos = {r["repo"] for r in dev}
        val = [r for r in dedup if cut_dev < (year(r) or 0) <= cut_val and r["repo"] not in dev_repos]
        val_repos = {r["repo"] for r in val}
        test = [r for r in dedup if (year(r) or 0) > cut_val and r["repo"] not in dev_repos | val_repos]
        test_same_proj = [r for r in dedup if (year(r) or 0) > cut_val]
        return {"dev_pairs": len(dev), "dev_repos": len(dev_repos), "val_pairs_new_repos": len(val),
                "val_repos": len(val_repos), "test_pairs_new_repos": len(test),
                "test_repos": len({r["repo"] for r in test}),
                "test_pairs_time_only": len(test_same_proj)}

    out = {
        "all_cc_pairs": len(rows), "memory_pairs": len(mem), "memory_pairs_dedup": len(dedup),
        "exact_duplicate_pairs_removed": dup_pairs, "vuln_body_equals_some_patched_body": cross,
        "vuln_bodies_repeated": sum(1 for c in v_sha.values() if c > 1),
        "cves": cves, "repos": len(repos), "top_repos": repos.most_common(15),
        "repo_share_top5": round(sum(c for _, c in repos.most_common(5)) / len(dedup), 3),
        "years": dict(sorted((k, v) for k, v in years.items() if k)),
        "cwe_top": Counter(next((c for c in r["cwes"] if c.startswith("CWE-")), "none") for r in dedup).most_common(12),
        "split_capacity": {f"dev<= {a} / val<= {b} / test> {b}": split_capacity(a, b)
                           for a, b in ((2016, 2018), (2017, 2019), (2018, 2020), (2019, 2021))},
    }
    OUT.write_text(json.dumps(out, indent=1, ensure_ascii=False), encoding="utf-8")
    print(json.dumps(out, indent=1, ensure_ascii=False))


if __name__ == "__main__":
    main()
