# -*- coding: utf-8 -*-
"""Bench2 step 1: full scan of CVEfixes C/C++ method-level vulnerable/patched pairs with project and time metadata.

Writes one JSON line per pair (cve, cwes, repo, fix commit, commit date, CVE published date, file, method,
before/after code, normalized SHA-256) and a summary of what project-disjoint, time-ordered splits can support.
No pair is filtered by detector output; this is dataset construction only.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sqlite3
import time
from collections import Counter, defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
DB = Path(os.environ.get("MVAM_CVEFIXES_DB", ROOT / "mvam" / "experiments" / "datasets" / "CVEfixes.db"))
OUT_DIR = ROOT / "tmp" / "bench2"
MEMORY_CWES = {"CWE-119", "CWE-120", "CWE-121", "CWE-122", "CWE-124", "CWE-125", "CWE-126", "CWE-127",
               "CWE-787", "CWE-788", "CWE-416", "CWE-415", "CWE-476", "CWE-190", "CWE-191", "CWE-369",
               "CWE-401", "CWE-457", "CWE-590", "CWE-763", "CWE-134"}
_COMMENT = re.compile(r"/\*.*?\*/|//[^\n]*", re.S)


def norm_sha(code: str) -> str:
    return hashlib.sha256(" ".join(_COMMENT.sub(" ", code).split()).encode("utf-8", "ignore")).hexdigest()


def is_true(v) -> bool:
    return str(v) in ("True", "1")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--db", default=str(DB))
    ap.add_argument("--limit-files", type=int, default=0)
    a = ap.parse_args()
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    tmp = OUT_DIR / "_sqlite_tmp"
    tmp.mkdir(exist_ok=True)
    con = sqlite3.connect(a.db)
    con.execute("PRAGMA temp_store=FILE")
    con.execute(f"PRAGMA temp_directory='{str(tmp).replace(chr(92), '/')}'")

    cwes = defaultdict(list)
    for cve, cwe in con.execute("SELECT cve_id, cwe_id FROM cwe_classification"):
        if cwe:
            cwes[cve].append(str(cwe))
    pub = {cve: str(d or "")[:10] for cve, d in con.execute("SELECT cve_id, published_date FROM cve")}
    fix = defaultdict(list)
    for cve, h, repo in con.execute("SELECT cve_id, hash, repo_url FROM fixes"):
        fix[h].append((cve, repo))
    cdate = {h: str(d or "")[:10] for h, d in con.execute("SELECT hash, committer_date FROM commits")}
    print(f"[meta] cves={len(pub)} fixes={len(fix)} commits={len(cdate)}", flush=True)

    out = (OUT_DIR / "cvefixes_cc_pairs.jsonl").open("w", encoding="utf-8")
    t0, n_files, n_pairs = time.time(), 0, 0
    q = ("SELECT file_change_id, hash, filename FROM file_change "
         "WHERE programming_language IN ('C','C++')")
    files = list(con.execute(q + (f" LIMIT {a.limit_files}" if a.limit_files else "")))
    print(f"[scan] C/C++ file changes: {len(files)} ({time.time() - t0:.0f}s)", flush=True)
    for fc_id, h, fname in files:
        n_files += 1
        by = defaultdict(dict)
        for name, sig, before, code in con.execute(
                "SELECT name, signature, before_change, code FROM method_change WHERE file_change_id=?", (fc_id,)):
            if code:
                by[(name, sig)]["B" if is_true(before) else "A"] = code
        for (name, sig), d in by.items():
            if "B" not in d or "A" not in d or d["B"] == d["A"]:
                continue
            for cve, repo in fix.get(h, [("", "")]):
                cl = cwes.get(cve, [])
                rec = {"cve": cve, "cwes": cl, "memory": any(c in MEMORY_CWES for c in cl),
                       "repo": repo, "fix_hash": h, "commit_date": cdate.get(h, ""), "cve_published": pub.get(cve, ""),
                       "file": fname, "method": name, "signature": sig,
                       "vuln_sha": norm_sha(d["B"]), "patched_sha": norm_sha(d["A"]),
                       "func_before": d["B"], "func_after": d["A"]}
                out.write(json.dumps(rec, ensure_ascii=False) + "\n")
                n_pairs += 1
        if n_files % 5000 == 0:
            print(f"[scan] files {n_files}/{len(files)} pairs {n_pairs} ({time.time() - t0:.0f}s)", flush=True)
    out.close()
    print(f"[done] files={n_files} pairs={n_pairs} ({time.time() - t0:.0f}s)", flush=True)


if __name__ == "__main__":
    main()
