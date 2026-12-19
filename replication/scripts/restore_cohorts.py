# -*- coding: utf-8 -*-
"""Paper B replication: restore the exact cohort files (with function code) from CVEfixes and the public assignment.

Inputs:
  tmp/bench2/cvefixes_cc_pairs.jsonl           output of scan_cvefixes_pairs.py on CVEfixes v1.0.8
  <package>/cohorts/<cohort>_assignment.jsonl  public, code-free cohort assignment
  <package>/results/bench2_split_manifest.json SHA-256 of the original cohort files
Output: mvam/experiments/datasets/bench2/<cohort>.jsonl, byte-identical to the files used in the paper
(each file's SHA-256 is checked against the split manifest).
Usage: python restore_cohorts.py <package_dir>
"""
from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path

from profile_pairs import ROOT, SRC

OUT = ROOT / "mvam" / "experiments" / "datasets" / "bench2"
COHORTS = ("dev", "val", "test_T")


def main(pkg: Path) -> int:
    expected = json.loads((pkg / "results" / "bench2_split_manifest.json").read_text(encoding="utf-8"))["files"]
    wanted = {}
    for c in COHORTS:
        for line in (pkg / "cohorts" / f"{c}_assignment.jsonl").open(encoding="utf-8"):
            a = json.loads(line)
            wanted[(a["vuln_sha"], a["patched_sha"], a["id"], a["repo"], a["fix_hash"])] = None
    found = {}
    for line in SRC.open(encoding="utf-8"):
        r = json.loads(line)
        k = (r["vuln_sha"], r["patched_sha"],
             f"{r['cve']}::{r['file']}::{r['method']}::{r['vuln_sha'][:12]}", r["repo"], r["fix_hash"])
        if k in wanted and k not in found:
            found[k] = r
    OUT.mkdir(parents=True, exist_ok=True)
    bad = 0
    for c in COHORTS:
        p = OUT / f"{c}.jsonl"
        with p.open("w", encoding="utf-8", newline="\n") as f:
            for line in (pkg / "cohorts" / f"{c}_assignment.jsonl").open(encoding="utf-8"):
                a = json.loads(line)
                r = found[(a["vuln_sha"], a["patched_sha"], a["id"], a["repo"], a["fix_hash"])]
                row = {**r, "id": a["id"], "project": a["project"], "test_TP": a["test_TP"]}
                f.write(json.dumps(row, ensure_ascii=False) + "\n")
        got = hashlib.sha256(p.read_bytes()).hexdigest()
        ok = got == expected[c]["sha256"]
        bad += not ok
        print(f"{'OK ' if ok else 'BAD'} {c}: {got}")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(Path(sys.argv[1])))
