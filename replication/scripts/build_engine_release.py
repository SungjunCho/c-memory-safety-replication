# -*- coding: utf-8 -*-
"""Paper B: stage the public MVAM v1.164 engine release (code + scripts + rules, no function code).

Output: tmp/mvam_core_release/mvam-core-v1.164/ with the workspace layout kept (mvam/backend, mvam/experiments,
mvam/tools/semgrep/rules), so every analysis script runs unmodified and keeps the SHA-256 listed in the paper.
Not included: function code of any kind (cohort files are restored from CVEfixes with restore_cohorts.py), the
rule-mining corpus text (an index of CVEs and body hashes is included), score caches (they hold source lines).
"""
from __future__ import annotations

import hashlib
import json
import shutil
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
MVAM = ROOT / "mvam"
OUT = ROOT / "tmp" / "mvam_core_release" / "mvam-core-v1.164"
PKG = ROOT / "tmp" / "paper_b_replication"

ENGINE = ["backend/app/__init__.py", "backend/app/config.py", "backend/app/services/__init__.py"] + [
    f"backend/app/services/{m}.py" for m in (
        "abstraction_transfer_engine", "ast_engine", "batch_eval_engine", "confidence_engine", "cwe_map",
        "dataset_loader", "eval_schema", "function_escape_engine", "guard_engine", "juliet_tier_engine",
        "metrics_engine", "realcve_adapter", "semantic_engine", "semgrep_engine", "slice_engine", "tools_engine",
        "track_a_table")]
RUNNER = ["experiments/run_paper1_v078_review_experiments.py"]
BENCH2 = ["alignment_ci", "alignment_method_counts", "alignment_sensitivity", "build_replication_package",
          "build_splits", "discordant_and_switch", "export_warning_logs", "final_tables_rq12", "make_paper_b_figures",
          "make_paper_b_tables", "mining_corpus_project_overlap", "operation_audit", "pair_stats", "profile_pairs",
          "project_shift", "recompute_from_logs", "restore_cohorts", "rule_ablation", "run_baselines", "run_llm",
          "scan_cvefixes_pairs", "tool_alignment", "verify_splits", "build_engine_release"]
RULES = ["tools/semgrep/rules/mvam-memory.yaml"]

LICENSE = """MIT License

Copyright (c) 2026 [Author names]

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
"""

NOTICE = """# Notice: provenance of patch-derived rule content

The specialised rules in `mvam/backend/app/services/semantic_engine.py` and the Track A entries in
`mvam/backend/app/services/track_a_table.py` contain short regular expressions, identifiers and CVE
identifiers derived from vulnerability-fixing commits of open-source projects, as recorded in CVEfixes
v1.0.8 (Bhandari et al., 2021; data licensed CC BY 4.0, https://doi.org/10.5281/zenodo.13118970).
The original code remains subject to the licences of the respective projects. No function bodies are
redistributed in this release.
"""

CITATION = """cff-version: 1.2.0
message: "If you use this software, please cite the paper and this release."
title: "MVAM v1.164: rule-based C/C++ memory-safety analyser (Paper B replication release)"
version: "1.164"
license: MIT
authors:
  - family-names: "[Family name]"
    given-names: "[Given name]"
identifiers:
  - type: doi
    value: "[Zenodo DOI to be added]"
"""

REQUIREMENTS = """pydantic==2.13.4
pydantic-settings==2.14.1
flawfinder==2.0.20
semgrep==1.168.0
"""

DOCKERFILE = """FROM python:3.13-slim
ARG CPPCHECK_VERSION=2.21.0
RUN apt-get update && apt-get install -y --no-install-recommends build-essential cmake git ca-certificates \\
 && git clone --depth 1 --branch ${CPPCHECK_VERSION} https://github.com/danmar/cppcheck.git /opt/cppcheck-src \\
 && cmake -S /opt/cppcheck-src -B /opt/cppcheck-build -DCMAKE_BUILD_TYPE=Release -DUSE_MATCHCOMPILER=ON \\
 && cmake --build /opt/cppcheck-build -j"$(nproc)" && cmake --install /opt/cppcheck-build \\
 && rm -rf /opt/cppcheck-src /opt/cppcheck-build && apt-get purge -y build-essential cmake git \\
 && apt-get autoremove -y && rm -rf /var/lib/apt/lists/*
WORKDIR /work
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY . .
ENV PYTHONUTF8=1
CMD ["bash", "reproduce.sh"]
"""

REPRODUCE = """#!/usr/bin/env bash
# Rebuild the cohorts from CVEfixes v1.0.8, re-run all analysers (including MVAM) and regenerate the results.
# Requires: MVAM_CVEFIXES_DB=<path to CVEfixes v1.0.8 SQLite db>; PKG=<path to the Paper B replication package>.
set -euo pipefail
: "${MVAM_CVEFIXES_DB:?set MVAM_CVEFIXES_DB}"; : "${PKG:?set PKG}"
cd mvam/experiments/bench2
python scan_cvefixes_pairs.py
python restore_cohorts.py "$PKG"
for s in dev val test_T; do python run_baselines.py --split "$s"; done
for s in dev val test_T; do python rule_ablation.py --split "$s"; python operation_audit.py --split "$s"; done
python tool_alignment.py
python alignment_ci.py
python alignment_sensitivity.py
python alignment_method_counts.py
for s in dev val test_T; do python pair_stats.py --split "$s"; done
python final_tables_rq12.py
python discordant_and_switch.py
python project_shift.py
python make_paper_b_tables.py
python make_paper_b_figures.py
python export_warning_logs.py
echo "Compare mvam/experiments/results/*.json with the replication package (results/, decisions/, logs/)."
"""

README = """# MVAM v1.164 — replication release for Paper B

Engine and analysis scripts for *Assessing Generalization and Warning–Patch Alignment in C/C++
Memory-Safety Vulnerability Detection: A Multi-Tool Study* (Software Quality Journal, submitted).
MVAM is the analysed case of the paper, not a proposed detector. This release is frozen at the
configuration used in the paper (v1.164); the file hashes match the manifest in the replication package.

## Contents

| Path | Content |
|---|---|
| `mvam/backend/app/services/` | Engine: 394 semantic rules (70 generic, 324 specialised; `semantic_engine.py`), 406 Track A suppression entries (`track_a_table.py`), guard component (`guard_engine.py`), cppcheck/semgrep integration, scoring (`batch_eval_engine.py`) |
| `mvam/backend/app/config.py` | Settings of the larger MVAM platform; only `cppcheck_path` is relevant here (or set `MVAM_CPPCHECK_PATH`) |
| `mvam/experiments/run_paper1_v078_review_experiments.py` | Tool runners, composition of findings, five rule-source configurations |
| `mvam/experiments/bench2/` | All Paper B analysis scripts (cohorts, scoring, ablation, alignment, tables, figures) |
| `mvam/tools/semgrep/rules/mvam-memory.yaml` | The 17 local semgrep rules used as a comparison configuration |
| `mvam/experiments/datasets/` | Code-free inputs: earlier holdout CVE list, rule-mining corpus index (CVE, CWE, method, body hashes) |
| `Dockerfile`, `requirements.txt`, `reproduce.sh` | Pinned environment (Python 3.13, cppcheck 2.21.0, flawfinder 2.0.20, semgrep 1.168.0) and full pipeline |

Not included: function code (rebuilt from CVEfixes v1.0.8), the text of the rule-mining corpus (144 of its
pairs are not recoverable from CVEfixes v1.0.8, so `build_splits.py` cannot be re-run; the exact cohort files
are restored instead), and score caches (they contain source lines; they are regenerated on the first run).

## Rule-source configurations (RQ2)

`final_tables_rq12.ablation_classes()` and `rule_ablation.py` score five configurations from the same cache:
`full` (patterns with Track A), `full_noTrackA` (patterns without Track A), `generic` / `generic_noTrackA`
(specialised rules dropped) and `specialised` (generic rules dropped). cppcheck findings and the guard
component are kept in all five.

## Reproduce

```bash
docker build -t mvam-core:1.164 .
docker run --rm -v /path/to/CVEfixes.db:/data/CVEfixes.db -v /path/to/paper_b_replication:/pkg \\
  -e MVAM_CVEFIXES_DB=/data/CVEfixes.db -e PKG=/pkg mvam-core:1.164
```

Without Docker: install cppcheck 2.21.0 and `pip install -r requirements.txt`, set `MVAM_CPPCHECK_PATH` if
cppcheck is not on PATH, then run `bash reproduce.sh`. `restore_cohorts.py` checks every restored cohort
file against the SHA-256 recorded in the paper's manifest. The language-model run (`run_llm.py`) needs a
local Ollama server with `qwen2.5-coder:7b-instruct-q4_K_M`.

Notes. (a) semgrep prefixes each rule id with a form of the rules path, so `check_id` values differ between
installations; the published logs use `mvam.tools.semgrep.rules.mvam.<rule>`, and scoring uses only the
finding lines. (b) The runner sets `TEMP` to `<release root>/tmp/cursor-temp`. On Windows, semgrep 1.168.0
fails with `<ERROR: missing output>` when this path is long, so extract the release to a short root such as
`D:\\mvam` (the Docker image is not affected).

## Licence

Code: MIT (see `LICENSE`). Provenance of patch-derived rule content: see `NOTICE.md`.
"""


def sha(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


def main():
    if OUT.exists():
        shutil.rmtree(OUT)
    files = ENGINE + RUNNER + [f"experiments/bench2/{s}.py" for s in BENCH2] + RULES
    for rel in files:
        dst = OUT / "mvam" / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(MVAM / rel, dst)
    ds = OUT / "mvam" / "experiments" / "datasets"
    ds.mkdir(parents=True, exist_ok=True)
    ho = json.loads((MVAM / "experiments" / "datasets" / "untouched_temporal_ge2020_clean_v1164.json")
                    .read_text(encoding="utf-8"))
    (ds / "untouched_temporal_ge2020_clean_v1164.json").write_text(
        json.dumps([{k: x[k] for k in ("cve", "cwe", "method", "year") if k in x} for x in ho], indent=1),
        encoding="utf-8")
    shutil.copy2(PKG / "cohorts" / "rule_mining_corpus_index.json", ds / "rule_mining_corpus_index.json")
    for d in (OUT / "mvam" / "experiments" / "results", OUT / "tmp" / "bench2"):
        d.mkdir(parents=True, exist_ok=True)
        (d / ".gitkeep").write_text("", encoding="utf-8")
    for name, text in (("LICENSE", LICENSE), ("NOTICE.md", NOTICE), ("CITATION.cff", CITATION),
                       ("requirements.txt", REQUIREMENTS), ("Dockerfile", DOCKERFILE), ("reproduce.sh", REPRODUCE),
                       ("README.md", README)):
        (OUT / name).write_text(text, encoding="utf-8", newline="\n")
    allf = sorted(p for p in OUT.rglob("*") if p.is_file())
    (OUT / "SHA256SUMS.txt").write_text("".join(f"{sha(p)}  {p.relative_to(OUT).as_posix()}\n" for p in allf),
                                        encoding="utf-8", newline="\n")
    print(json.dumps({"out": str(OUT), "files": len(allf) + 1,
                      "bytes": sum(p.stat().st_size for p in allf)}, indent=1))


if __name__ == "__main__":
    main()
