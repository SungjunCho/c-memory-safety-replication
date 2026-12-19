# -*- coding: utf-8 -*-
"""Bench2 step 2: build dev / validation / sealed test splits from the CVEfixes memory pool.

Rules (fixed before any detector is run on validation or test):
  * pool       = memory-CWE C/C++ method pairs, exact (vuln, patched) duplicates removed, comment/whitespace-only
                 changes removed.
  * conflict   = a vulnerable body that equals some pair's patched body (or the reverse); never used for val/test.
  * dev        = pairs that share a CVE or a function body with the v1.164 rule-mining corpus (Stage3).
  * val        = remaining CVEs whose earliest fix commit is in 2019-2020, plus every CVE of the old 120-pair holdout.
  * test_T     = remaining CVEs whose earliest fix commit is in 2021 or later (time split; sealed).
  * test_TP    = test_T pairs whose repository never appears in dev or val (time + project split; sealed).
A CVE is never split across val and test. Repositories are compared by project key (renames, mirrors, and
code-sharing forks merged; see project_key). Every raw memory pair ends in exactly one status (accounting check).
"""
from __future__ import annotations

import hashlib
import json
from collections import Counter, defaultdict
from pathlib import Path

from profile_pairs import ROOT, SRC, year
from scan_cvefixes_pairs import norm_sha

DATA = ROOT / "mvam" / "experiments" / "datasets"
OUT_DIR = ROOT / "tmp" / "bench2" / "splits"
MANIFEST = ROOT / "mvam" / "experiments" / "results" / "bench2_split_manifest.json"


SAME_NAME_DIFFERENT_PROJECT = {"core"}
FAMILIES = {
    "imagemagick6": "imagemagick", "libav": "ffmpeg", "rizin": "radare2", "rz-libdemangle": "radare2",
    "linux-uek": "linux", "media-tree": "linux", "tflite-micro": "tensorflow", "gd-libgd": "libgd",
    "neomutt": "mutt", "frr": "quagga", "bfgminer": "cgminer", "sgminer": "cgminer",
    "libjpeg-turbo": "libjpeg", "turbovnc": "tigervnc", "mongo-c-driver-legacy": "mongo-c-driver",
    "libraw-demosaic-pack-gpl2": "libraw", "portable": "openssl", "github.com/openbsd/src": "openssl",
}


def project_key(repo: str) -> str:
    u = repo.strip().rstrip("/").lower().removesuffix(".git")
    host_path = u.split("://", 1)[-1]
    name = host_path.split("/")[-1]
    if host_path in FAMILIES:
        return FAMILIES[host_path]
    if name in SAME_NAME_DIFFERENT_PROJECT:
        return host_path
    return FAMILIES.get(name, name)


def pair_id(r):
    return f"{r['cve']}::{r['file']}::{r['method']}::{r['vuln_sha'][:12]}"


def main():
    rows = [json.loads(l) for l in SRC.open(encoding="utf-8")]
    raw = [r for r in rows if r["memory"]]
    seen, pool, status_raw = set(), [], Counter()
    for r in sorted(raw, key=lambda r: (r["commit_date"], r["cve"], r["method"])):
        k = (r["vuln_sha"], r["patched_sha"])
        if k in seen:
            status_raw["duplicate"] += 1
            continue
        seen.add(k)
        if r["vuln_sha"] == r["patched_sha"]:
            status_raw["comment_or_whitespace_only"] += 1
            continue
        r["id"] = pair_id(r)
        r["project"] = project_key(r["repo"])
        pool.append(r)

    v_set = {r["vuln_sha"] for r in pool}
    p_set = {r["patched_sha"] for r in pool}
    st = json.loads((DATA / "realcve.json").read_text(encoding="utf-8"))
    ho = json.loads((DATA / "untouched_temporal_ge2020_clean_v1164.json").read_text(encoding="utf-8"))
    st_cve = {x["cve"] for x in st}
    st_sha = {norm_sha(x["func_before"]) for x in st} | {norm_sha(x["func_after"]) for x in st}
    ho_cve = {x["cve"] for x in ho}

    split = {}
    for r in pool:
        if r["vuln_sha"] in p_set or r["patched_sha"] in v_set:
            split[r["id"]] = "conflict"
        elif r["cve"] in st_cve or r["vuln_sha"] in st_sha or r["patched_sha"] in st_sha:
            split[r["id"]] = "dev"
    first = defaultdict(lambda: 9999)
    for r in pool:
        if r["id"] not in split:
            first[r["cve"]] = min(first[r["cve"]], year(r) or 9999)
    for r in pool:
        if r["id"] in split:
            continue
        if r["cve"] in ho_cve or first[r["cve"]] <= 2020:
            split[r["id"]] = "val"
        else:
            split[r["id"]] = "test_T"
    known_projects = {r["project"] for r in pool if split[r["id"]] in ("dev", "val")}
    test_tp = {r["id"] for r in pool if split[r["id"]] == "test_T" and r["project"] not in known_projects}
    status_raw.update(Counter(split.values()))
    assert sum(status_raw.values()) == len(raw), (sum(status_raw.values()), len(raw))
    assert len(split) == len(pool) == len({r["id"] for r in pool})

    OUT_DIR.mkdir(parents=True, exist_ok=True)
    files = {}
    for name in ("dev", "val", "test_T"):
        sel = [r for r in pool if split[r["id"]] == name]
        p = OUT_DIR / f"{name}.jsonl"
        with p.open("w", encoding="utf-8", newline="\n") as f:
            for r in sel:
                f.write(json.dumps({**r, "test_TP": r["id"] in test_tp}, ensure_ascii=False) + "\n")
        files[name] = {"path": str(p.relative_to(ROOT)), "sha256": hashlib.sha256(p.read_bytes()).hexdigest()}

    def stats(ids):
        sel = [r for r in pool if r["id"] in ids]
        return {"pairs": len(sel), "cves": len({r["cve"] for r in sel}), "repos": len({r["repo"] for r in sel}),
                "projects": len({r["project"] for r in sel}),
                "years": dict(sorted(Counter(year(r) for r in sel).items(), key=lambda x: x[0] or 0)),
                "top_repo_share": round(Counter(r["repo"] for r in sel).most_common(1)[0][1] / max(1, len(sel)), 3),
                "cwe_top": Counter(next((c for c in r["cwes"] if c.startswith("CWE-")), "none")
                                   for r in sel).most_common(6)}

    by = defaultdict(set)
    for i, s in split.items():
        by[s].add(i)
    manifest = {
        "rules": __doc__,
        "accounting_raw_memory_pairs": {"total": len(raw), **dict(status_raw)},
        "project_families": FAMILIES,
        "splits": {s: stats(ids) for s, ids in by.items()},
        "test_TP": stats(test_tp),
        "files": files,
        "ids": {s: sorted(ids) for s, ids in by.items()} | {"test_TP": sorted(test_tp)},
    }
    MANIFEST.write_text(json.dumps(manifest, indent=1, ensure_ascii=False), encoding="utf-8")
    print(json.dumps({k: v for k, v in manifest.items() if k not in ("ids", "rules")}, indent=1, ensure_ascii=False))


if __name__ == "__main__":
    main()
