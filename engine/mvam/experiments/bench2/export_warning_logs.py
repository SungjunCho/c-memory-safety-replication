# -*- coding: utf-8 -*-
"""Paper B replication: export code-free warning logs and line metadata (reproducibility level 2).

Per cohort (dev, val, test_T) and pair key:
  * cve, test_TP flag, vulnerable-function length, changed lines of each side (OA.changed_lines),
    operation lines of the vulnerable function (OA.line_ops after comment stripping);
  * findings of every location-reporting system on both sides as [tool, rule, cwe, line] (no source text),
    for MVAM v1.164 under each of the five rule-source configurations (findings before the guard component;
    the guard's pair-level effect is in ablation_classes_<split>.json).
Also writes the MVAM rule inventory (generic/specialised, firing counts per cohort under the full configuration)
and Track A entry metadata (id, version, CVE, cleared rules, source pairs; regex markers withheld).
Outputs: tmp/paper_b_replication_logs/ (copied into the package by build_replication_package.py).
"""
from __future__ import annotations

import gzip
import json
import pickle
from collections import Counter
from pathlib import Path

import alignment_ci as AC
import final_tables_rq12 as FT
import operation_audit as OA
from alignment_sensitivity import op_lines

V = AC.V
ROOT = AC.ROOT
OUT = ROOT / "tmp" / "paper_b_replication_logs"
SPLITS = ("dev", "val", "test_T")


def configs():
    specialised = set(OA.rule_inventory()) - OA.GENERIC_RULES
    return {"full": dict(pat="patA"), "full_noTrackA": dict(pat="patNoA"),
            "generic": dict(pat="patA", drop=specialised), "generic_noTrackA": dict(pat="patNoA", drop=specialised),
            "specialised": dict(pat="patA", drop=OA.GENERIC_RULES)}


def rows_of(findings):
    return [[f.tool, f.rule, f.cwe, int(f.line)] for f in findings]


def export(split: str, firing: dict) -> dict:
    samples, cache, meta = AC.pair_meta(split)
    fms = {f"mvam_v1164:{c}": V.build_fm(samples, cache, ("cppcheck", "patterns"), **kw)
           for c, kw in configs().items()}
    for name, kw in AC.SYSTEMS.items():
        if name != "mvam_v1164":
            kw = dict(kw)
            kw.pop("guard")
            fms[name] = V.build_fm(samples, cache, **kw)
    pairs = {}
    for key, m in meta.items():
        n = len(Path(m["sv"].path).read_text(encoding="utf-8", errors="replace").splitlines())
        pairs[key] = {"cve": m["cve"], "test_TP": m["tp"], "n_lines_V": max(n, 1),
                      "changed_V": sorted(m["cv"]), "changed_B": sorted(m["cb"]),
                      "op_lines_V": sorted(op_lines(m["sv"].path)),
                      "findings": {s: {"V": rows_of(fm[m["sv"].id]), "B": rows_of(fm[m["sb"].id])}
                                   for s, fm in fms.items()}}
    full = fms["mvam_v1164:full"]
    firing[split] = Counter(f.rule for v in full.values() for f in v)
    return {"cohort": split, "window": "+-1 line", "pairs": pairs}


def main():
    OUT.mkdir(parents=True, exist_ok=True)
    firing = {}
    for split in SPLITS:
        data = export(split, firing)
        with gzip.open(OUT / f"warning_log_{split}.json.gz", "wt", encoding="utf-8") as f:
            json.dump(data, f, separators=(",", ":"))
    inv = OA.rule_inventory()
    rules = [{"rule": r, "kind": "generic" if r in OA.GENERIC_RULES else "specialised",
              "fires_full_config": {s: firing[s].get(r, 0) for s in SPLITS}} for r in sorted(inv)]
    (OUT / "mvam_rule_inventory.json").write_text(json.dumps(
        {"rules": rules, "n_generic": sum(r["kind"] == "generic" for r in rules),
         "n_specialised": sum(r["kind"] == "specialised" for r in rules)}, indent=1), encoding="utf-8")
    ta = V.TA.TRACK_A_ENTRIES
    (OUT / "mvam_track_a_entries.json").write_text(json.dumps(
        {"note": "regex markers withheld; each entry clears the listed rules when one of its markers is present",
         "entries": [{k: e.get(k) for k in ("id", "version", "cve", "clear_rules", "pairs")} for e in ta]},
        indent=1), encoding="utf-8")
    print({p.name: p.stat().st_size for p in OUT.iterdir()}, "track_a", len(ta), "rules", len(rules))


if __name__ == "__main__":
    main()
