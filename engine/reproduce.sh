#!/usr/bin/env bash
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
