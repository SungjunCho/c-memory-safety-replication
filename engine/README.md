# MVAM v1.164 — replication release for Paper B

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
docker run --rm -v /path/to/CVEfixes.db:/data/CVEfixes.db -v /path/to/paper_b_replication:/pkg \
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
`D:\mvam` (the Docker image is not affected).

## Licence

Code: MIT (see `LICENSE`). Provenance of patch-derived rule content: see `NOTICE.md`.
