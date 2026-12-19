# -*- coding: utf-8 -*-
"""Bench2: do the projects of the project-disjoint subset (test_TP) appear in the v1.164 rule-mining corpus?

The rule-mining corpus (datasets/realcve.json) stores no repository. Repositories are recovered from the
CVEfixes C/C++ pair scan in two ways:
  * body match  = a CVEfixes pair of the same CVE whose normalised vulnerable or patched body equals the corpus
                  pair's func_before / func_after (exact provenance);
  * CVE match   = every repository that has a fix commit for a corpus CVE (upper bound, includes multi-repo CVEs).
Projects are compared by build_splits.project_key (aliases, mirrors and code-sharing forks merged).
Writes results/bench2_mining_corpus_project_overlap.json.
"""
from __future__ import annotations

import json
from collections import defaultdict

from build_splits import DATA, OUT_DIR, project_key
from profile_pairs import ROOT, SRC
from scan_cvefixes_pairs import norm_sha

RES = ROOT / "mvam" / "experiments" / "results"


def main():
    corpus = json.loads((DATA / "realcve.json").read_text(encoding="utf-8"))
    corpus_cves = {x["cve"] for x in corpus}
    bodies = defaultdict(set)
    for x in corpus:
        bodies[x["cve"]] |= {norm_sha(x["func_before"]), norm_sha(x["func_after"])}

    repos_by_cve, body_repos = defaultdict(set), set()
    for line in SRC.open(encoding="utf-8"):
        r = json.loads(line)
        if r["cve"] not in corpus_cves:
            continue
        repos_by_cve[r["cve"]].add(r["repo"])
        if r["vuln_sha"] in bodies[r["cve"]] or r["patched_sha"] in bodies[r["cve"]]:
            body_repos.add(r["repo"])
    cve_repos = set().union(*repos_by_cve.values()) if repos_by_cve else set()
    body_proj = {project_key(u) for u in body_repos}
    cve_proj = {project_key(u) for u in cve_repos}

    test = [json.loads(l) for l in (OUT_DIR / "test_T.jsonl").open(encoding="utf-8")]
    tp = [r for r in test if r["test_TP"]]
    tp_proj = {r["project"] for r in tp}

    def overlap(proj):
        hit = sorted(tp_proj & proj)
        pairs = [r for r in tp if r["project"] in proj]
        return {"projects": len(hit), "project_keys": hit, "pairs": len(pairs),
                "cves": len({r["cve"] for r in pairs})}

    tp_keys = {f"{r['cve']}_{i}" for i, r in enumerate(test) if r["test_TP"]}
    shared_keys = {f"{r['cve']}_{i}" for i, r in enumerate(test) if r["test_TP"] and r["project"] in cve_proj}
    pp = json.loads((RES / "bench2_pairs_test_T.json").read_text(encoding="utf-8"))
    sensitivity = {}
    for name, cls in pp["systems"].items():
        keys, kept = sorted(tp_keys), sorted(tp_keys - shared_keys)
        acc = lambda ks: sum(cls[k] == "P_C" for k in ks) / len(ks)
        sensitivity[name] = {"shared_pair_classes": {k: cls[k] for k in sorted(shared_keys)},
                             "Acc.B_all": round(acc(keys), 4), "Acc.B_excluding_shared": round(acc(kept), 4)}

    out = {
        "rules": __doc__,
        "sensitivity_excluding_shared_projects": sensitivity,
        "corpus": {"pairs": len(corpus), "cves": len(corpus_cves),
                   "cves_found_in_cvefixes_scan": len(repos_by_cve),
                   "repos_body_match": len(body_repos), "projects_body_match": len(body_proj),
                   "repos_cve_match": len(cve_repos), "projects_cve_match": len(cve_proj)},
        "test_TP": {"pairs": len(tp), "cves": len({r["cve"] for r in tp}), "projects": len(tp_proj)},
        "overlap_body_match": overlap(body_proj),
        "overlap_cve_match": overlap(cve_proj),
    }
    (RES / "bench2_mining_corpus_project_overlap.json").write_text(
        json.dumps(out, indent=1, ensure_ascii=False), encoding="utf-8")
    print(json.dumps({k: v for k, v in out.items() if k != "rules"}, indent=1, ensure_ascii=False))


if __name__ == "__main__":
    main()
