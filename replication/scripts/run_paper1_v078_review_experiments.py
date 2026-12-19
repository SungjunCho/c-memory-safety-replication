# -*- coding: utf-8 -*-
"""Paper1 v0.78 review experiments (evaluation-only, frozen engine v1.164).

1. Lock reproduction from per-tool cache (Stage3 / cleaned temporal holdout).
2. SAST toolchain audit: flawfinder / semgrep re-run through a working interpreter
   (the bundled venv launcher points at a missing base interpreter, so batch runs
   silently returned no findings for these two tools).
3. Clone audit: holdout functions vs Stage3 functions (token 3-gram Jaccard).
4. Stage3 Acc.B restricted to the 10 primary CWEs.
5. CVE-grouped 5-fold leave-provenance-out (Track A entries and only_v rules whose
   provenance falls in the test fold are disabled; no re-mining).

Does NOT modify engine code, scie_primary_kpis_v1164.json, or the KPI lock.
"""
from __future__ import annotations

import copy
import csv
import json
import os
import pickle
import random
import re
import subprocess
import sys
import time
from collections import Counter, defaultdict
from pathlib import Path
from typing import Dict, List, Set

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
BACKEND = HERE.parent / "backend"
sys.path.insert(0, str(BACKEND))
sys.path.insert(0, str(BACKEND / "app" / "services"))

_REPO_TMP = ROOT / "tmp"
for _p in (_REPO_TMP, _REPO_TMP / "cursor-temp", _REPO_TMP / "pycache", _REPO_TMP / "realcve"):
    _p.mkdir(parents=True, exist_ok=True)
os.environ["TEMP"] = str(_REPO_TMP / "cursor-temp")
os.environ["TMP"] = os.environ["TEMP"]
os.environ["TMPDIR"] = os.environ["TEMP"]
os.environ["PYTHONPYCACHEPREFIX"] = str(_REPO_TMP / "pycache")
os.environ["MVAM_REALCVE_WORKDIR"] = str(_REPO_TMP / "realcve")

import batch_eval_engine as B  # noqa: E402
import realcve_adapter as RC  # noqa: E402
import semantic_engine as SE  # noqa: E402
import track_a_table as TA  # noqa: E402
from app.services import eval_schema  # noqa: E402
from app.services import semgrep_engine as SG  # noqa: E402

OUT_DIR = HERE / "results"
DATA = HERE / "datasets"
REALCVE = DATA / "realcve.json"
HOLDOUT = DATA / "untouched_temporal_ge2020_clean_v1164.json"
PROV = DATA / "rule_provenance.json"
CACHE = _REPO_TMP / "v078_cache"
CACHE.mkdir(parents=True, exist_ok=True)

VENV_SP = HERE.parent / "tools" / "python" / "venv" / "Lib" / "site-packages"
SEMGREP_RULES = SG.rules_path()
TOOLS_ORDER = ("flawfinder", "semgrep", "cppcheck", "patterns")
PRIMARY_CWES = {f"CWE-{c}" for c in (119, 120, 122, 125, 190, 401, 415, 416, 476, 787)}
K_FOLDS = 5
SEED = 42


def log(msg: str) -> None:
    print(f"[{time.strftime('%H:%M:%S')}] {msg}", flush=True)


def _cve_of(x: str) -> str:
    m = re.match(r"(CVE-\d+-\d+)", str(x))
    return m.group(1) if m else str(x)


def _norm(p: str) -> str:
    return os.path.normcase(os.path.abspath(p))


def _tool_env() -> dict:
    env = dict(os.environ)
    env["PYTHONPATH"] = str(VENV_SP)
    env["PYTHONUTF8"] = "1"
    env["PYTHONIOENCODING"] = "utf-8"
    return env


# ---------------------------------------------------------------- raw tool caches
def _bind_track_a_apply(fn) -> None:
    SE._apply_track_a_table = fn
    try:
        import app.services.semantic_engine as SE2  # type: ignore
        SE2._apply_track_a_table = fn
    except Exception:
        pass


def patterns_pass(samples: List, entries: List[dict], label: str) -> Dict[str, list]:
    saved = list(TA.TRACK_A_ENTRIES)
    TA.TRACK_A_ENTRIES[:] = entries
    _bind_track_a_apply(TA.apply_track_a_table)
    out: Dict[str, list] = {}
    try:
        n = len(samples)
        for i, s in enumerate(samples):
            out[s.id] = B._patterns_findings(s.path)
            if (i + 1) % 500 == 0 or i + 1 == n:
                log(f"  [{label}] patterns {i+1}/{n}")
    finally:
        TA.TRACK_A_ENTRIES[:] = saved
        _bind_track_a_apply(TA.apply_track_a_table)
    return out


def cppcheck_pass(samples: List, label: str) -> Dict[str, list]:
    from concurrent.futures import ThreadPoolExecutor
    with ThreadPoolExecutor(max_workers=8) as ex:
        res = list(ex.map(lambda s: (s.id, B._cppcheck_findings(s.path)), samples))
    log(f"  [{label}] cppcheck done")
    return dict(res)


def flawfinder_dir(samples: List, label: str) -> Dict[str, list]:
    dirs = sorted({str(Path(s.path).parent) for s in samples})
    rows_by_file: Dict[str, list] = defaultdict(list)
    version = None
    for d in dirs:
        p = subprocess.run([sys.executable, "-m", "flawfinder", "--csv", "--minlevel=1", d],
                           capture_output=True, text=True, env=_tool_env(), encoding="utf-8", errors="replace")
        for row in csv.DictReader(p.stdout.splitlines()):
            rows_by_file[_norm(row.get("File", ""))].append(row)
            version = version or row.get("ToolVersion")
    out: Dict[str, list] = {}
    for s in samples:
        res = []
        for row in rows_by_file.get(_norm(s.path), []):
            name = (row.get("Name", "") or "").strip().lower()
            if name in B._FF_LOWSIGNAL:
                continue
            res.append(eval_schema.from_flawfinder({
                "cwe": row.get("CWEs", ""), "level": int(row.get("Level") or 0),
                "line": int(row.get("Line") or 0), "name": row.get("Name", ""),
                "context": row.get("Context", "")}))
        out[s.id] = res
    log(f"  [{label}] flawfinder {version}: files_with_rows={sum(1 for s in samples if rows_by_file.get(_norm(s.path)))}")
    return out


def semgrep_dir(samples: List, label: str) -> Dict[str, list]:
    dirs = sorted({str(Path(s.path).parent) for s in samples})
    code = "import sys; from semgrep.cli import cli; sys.argv=['semgrep']+sys.argv[1:]; cli()"
    by_file: Dict[str, list] = defaultdict(list)
    version = None
    scanned = 0
    for d in dirs:
        p = subprocess.run([sys.executable, "-c", code, "--config", str(SEMGREP_RULES), "--json", "--quiet",
                            "--metrics=off", "--no-git-ignore", "--timeout", "20", d],
                           capture_output=True, text=True, env=_tool_env(), encoding="utf-8", errors="replace")
        data = json.loads(p.stdout or "{}")
        version = version or data.get("version")
        scanned += len((data.get("paths") or {}).get("scanned") or [])
        for item in data.get("results", []):
            extra = item.get("extra", {})
            meta = extra.get("metadata", {}) or {}
            cwe = meta.get("cwe", "")
            if isinstance(cwe, list):
                cwe = cwe[0] if cwe else ""
            by_file[_norm(item.get("path", ""))].append(SG.SemgrepFinding(
                rule_id=item.get("check_id", "semgrep"),
                message=extra.get("message", item.get("check_id", "")),
                severity=str(extra.get("severity", "WARNING")).upper(),
                line=int(item.get("start", {}).get("line", 0)),
                cwe=str(cwe), path=item.get("path", "")))
    out: Dict[str, list] = {}
    for s in samples:
        fs = by_file.get(_norm(s.path), [])
        r = SG.SemgrepResult(success=bool(fs), findings=fs, rules_path=str(SEMGREP_RULES), engine="semgrep")
        d = SG.semgrep_result_to_dict(r)
        out[s.id] = [B.semgrep_finding_from_dict(x) for x in d.get("findings", [])]
    log(f"  [{label}] semgrep {version}: scanned={scanned} files_with_hits={sum(1 for s in samples if out[s.id])}")
    return out


def build_cache(samples: List, label: str) -> dict:
    f = CACHE / f"{label}.pkl"
    if f.exists():
        log(f"cache hit {f.name}")
        return pickle.loads(f.read_bytes())
    t0 = time.time()
    c = {
        "patA": patterns_pass(samples, list(TA.TRACK_A_ENTRIES), f"{label}/patA"),
        "patNoA": patterns_pass(samples, [], f"{label}/patNoA"),
        "cppcheck": cppcheck_pass(samples, label),
        "flawfinder": flawfinder_dir(samples, label),
        "semgrep": semgrep_dir(samples, label),
    }
    c["elapsed_s"] = round(time.time() - t0, 1)
    f.write_bytes(pickle.dumps(c))
    return c


# ---------------------------------------------------------------- composition / eval
def compose(raw_by_tool: Dict[str, list], tools) -> list:
    raw = []
    for t in TOOLS_ORDER:
        if t in tools:
            raw += copy.deepcopy(raw_by_tool.get(t) or [])
    if "patterns" in tools and ("semgrep" in tools or "cppcheck" in tools):
        raw = B._corroborate_lifecycle(raw)
    if "patterns" in tools and "flawfinder" in tools:
        raw = B._corroborate_flawfinder(raw)
    raw = [f for f in raw if getattr(f, "severity", 0) >= 1]
    raw = eval_schema.dedup(raw)
    return B._corroborate_cwe_cross_line(raw)


SAST_RESTORED_DEFAULT = False


def build_fm(samples, cache, tools, *, pat="patA", sast_restored=None, pat_override=None, drop=None) -> Dict[str, list]:
    if sast_restored is None:
        sast_restored = SAST_RESTORED_DEFAULT
    fm = {}
    for s in samples:
        rbt = {
            "patterns": (pat_override or cache[pat])[s.id],
            "cppcheck": cache["cppcheck"][s.id],
            "flawfinder": cache["flawfinder"][s.id] if sast_restored else [],
            "semgrep": cache["semgrep"][s.id] if sast_restored else [],
        }
        fs = compose(rbt, tools)
        d = (drop or {}).get(s.id) if isinstance(drop, dict) else drop
        if d:
            fs = [f for f in fs if getattr(f, "rule", "") not in d]
        fm[s.id] = fs
    return fm


def score(samples, fm, use_guard=True) -> dict:
    res = B.evaluate(samples, lambda p: [], tau=1, use_guard=use_guard, dual_metrics=False, findings_map=fm)
    preds = (res.get("_preds") or {}).get("preds") or {}
    by_pair: Dict[str, dict] = {}
    for s in samples:
        by_pair.setdefault(s.pair, {})[s.label] = bool(preds.get(s.id))
    cls = {}
    for p, d in by_pair.items():
        v, b = d.get("vulnerable"), d.get("benign")
        cls[p] = "P_C" if (v and not b) else "P_V" if (v and b) else "P_B" if (not v and not b) else "P_R"
    c = Counter(cls.values())
    n = len(cls)
    ident = res.get("identification") or {}
    return {"pairs": n, "Acc.B": round(c["P_C"] / n, 4) if n else None,
            "P_C": c["P_C"], "P_V": c["P_V"], "P_B": c["P_B"], "P_R": c["P_R"],
            "F1": ident.get("F1"), "_cls": cls, "_preds": preds}


def strip(r: dict) -> dict:
    return {k: v for k, v in r.items() if not k.startswith("_")}


def accb_ci(cls: Dict[str, str], n_boot=2000, seed=SEED) -> list:
    rng = random.Random(seed)
    xs = [1 if v == "P_C" else 0 for v in cls.values()]
    n = len(xs)
    if not n:
        return [None, None]
    bs = sorted(sum(xs[rng.randrange(n)] for _ in range(n)) / n for _ in range(n_boot))
    return [round(bs[int(0.025 * n_boot)], 4), round(bs[int(0.975 * n_boot) - 1], 4)]


# ---------------------------------------------------------------- clone audit
_COMMENT = re.compile(r"/\*.*?\*/|//[^\n]*", re.S)
_TOK = re.compile(r"[A-Za-z_]\w*|\d+|\S")


def shingles(code: str, k=3) -> Set[tuple]:
    toks = _TOK.findall(_COMMENT.sub(" ", code or ""))
    return {tuple(toks[i:i + k]) for i in range(max(0, len(toks) - k + 1))}


def clone_audit(stage3, holdout, hold_cls) -> dict:
    st = [(s.id, s.pair, shingles(s.code())) for s in stage3]
    rows = []
    for s in holdout:
        sh = shingles(s.code())
        best, best_id = 0.0, None
        for sid, _pp, o in st:
            if not sh or not o:
                continue
            inter = len(sh & o)
            if not inter:
                continue
            j = inter / len(sh | o)
            if j > best:
                best, best_id = j, sid
        rows.append({"id": s.id, "pair": s.pair, "label": s.label, "max_jaccard": round(best, 4), "nn": best_id})
    js = sorted(r["max_jaccard"] for r in rows)

    def q(p):
        return js[min(len(js) - 1, int(p * len(js)))]

    pair_max = defaultdict(float)
    for r in rows:
        pair_max[r["pair"]] = max(pair_max[r["pair"]], r["max_jaccard"])
    thr = {}
    for t in (0.5, 0.7, 0.8, 0.9, 0.95):
        hit = [p for p, m in pair_max.items() if m >= t]
        thr[f">={t}"] = {"functions": sum(1 for x in js if x >= t), "pairs": len(hit),
                         "pair_outcomes": dict(Counter(hold_cls.get(p) for p in hit))}
    return {
        "method": "token 3-gram shingle Jaccard (comments stripped), each holdout function vs all 3,682 Stage3 functions",
        "n_holdout_functions": len(rows),
        "quantiles_max_jaccard": {"min": js[0], "p25": q(0.25), "median": q(0.5), "p75": q(0.75),
                                  "p90": q(0.9), "max": js[-1]},
        "thresholds": thr,
        "top10": sorted(rows, key=lambda r: -r["max_jaccard"])[:10],
    }


# ---------------------------------------------------------------- leave-provenance-out
def make_folds(stage3, k=K_FOLDS, seed=SEED) -> Dict[str, int]:
    size = Counter(_cve_of(s.pair) for s in stage3 if s.label == "vulnerable")
    cves = sorted(size)
    random.Random(seed).shuffle(cves)
    cves.sort(key=lambda c: -size[c])
    load = [0] * k
    fold = {}
    for c in cves:
        i = min(range(k), key=lambda j: load[j])
        fold[c] = i
        load[i] += size[c]
    return fold


def _entry_cves(e: dict) -> Set[str]:
    cv = {_cve_of(p) for p in (e.get("pairs") or [])}
    c = e.get("cve")
    if isinstance(c, str) and c.startswith("CVE-"):
        cv.add(_cve_of(c))
    elif isinstance(c, (list, tuple)):
        cv |= {_cve_of(x) for x in c}
    return cv


def _disabled(prov_cves: Set[str], test: Set[str], stage3_cves: Set[str], mode: str) -> bool:
    ps = prov_cves & stage3_cves
    if not ps:
        return False
    if mode == "strict":
        return bool(ps & test)
    return ps <= test


def leave_provenance_out(stage3, cache, mode: str) -> dict:
    fold = make_folds(stage3)
    stage3_cves = set(fold)
    prov = json.loads(PROV.read_text(encoding="utf-8"))
    only_v = [r for r in prov.get("rules") or [] if r.get("kind") == "only_v"]
    entries = list(TA.TRACK_A_ENTRIES)
    pooled_fm: Dict[str, list] = {}
    folds = []
    for f in range(K_FOLDS):
        test = {c for c, i in fold.items() if i == f}
        ts = [s for s in stage3 if _cve_of(s.pair) in test]
        keep_e = [e for e in entries if not _disabled(_entry_cves(e), test, stage3_cves, mode)]
        drop_ov = {r["rule"] for r in only_v
                   if _disabled({_cve_of(p) for p in r.get("pairs") or []}, test, stage3_cves, mode)}
        pat = patterns_pass(ts, keep_e, f"lpo-{mode}-f{f}")
        fm = build_fm(ts, cache, TOOLS_ORDER, pat_override=pat, drop=drop_ov)
        pooled_fm.update(fm)
        r_lpo = score(ts, fm)
        r_full = score(ts, build_fm(ts, cache, TOOLS_ORDER))
        folds.append({"fold": f, "test_cves": len(test), "test_pairs": r_lpo["pairs"],
                      "track_a_disabled": len(entries) - len(keep_e), "only_v_disabled": len(drop_ov),
                      "AccB_full_rules": r_full["Acc.B"], "AccB_lpo": r_lpo["Acc.B"],
                      "lpo": strip(r_lpo)})
        log(f"  LPO[{mode}] fold {f}: pairs={r_lpo['pairs']} full={r_full['Acc.B']} lpo={r_lpo['Acc.B']} "
            f"(TA off {len(entries)-len(keep_e)}, only_v off {len(drop_ov)})")
    pooled = score(stage3, pooled_fm)
    return {"mode": mode, "k": K_FOLDS, "seed": SEED, "grouping": "CVE id (pairs of one CVE never split)",
            "pooled": strip(pooled), "pooled_ci95": accb_ci(pooled["_cls"]), "folds": folds,
            "_cls": pooled["_cls"]}


# ---------------------------------------------------------------- main
def main() -> None:
    t_all = time.time()
    stage3 = RC.filter_memory(RC.load_realcve(str(REALCVE)))
    holdout = RC.filter_memory(RC.load_realcve(str(HOLDOUT)))
    log(f"Stage3 func={len(stage3)} pairs={len({s.pair for s in stage3})}; "
        f"holdout func={len(holdout)} pairs={len({s.pair for s in holdout})}")

    c3 = build_cache(stage3, "stage3")
    ch = build_cache(holdout, "holdout")
    out: dict = {"experiment": "paper1_v078_review_experiments_v1164", "engine": "v1.164 (frozen, unchanged)"}

    # 1. lock reproduction (flawfinder/semgrep empty, as in the locked runs)
    lock3 = score(stage3, build_fm(stage3, c3, TOOLS_ORDER))
    lockh = score(holdout, build_fm(holdout, ch, TOOLS_ORDER))
    noTracks3 = score(stage3, build_fm(stage3, c3, TOOLS_ORDER, pat="patNoA",
                                       drop={r["rule"] for r in json.loads(PROV.read_text(encoding="utf-8"))["rules"]
                                             if r.get("kind") == "only_v"}))
    out["lock_reproduction"] = {"stage3": strip(lock3), "holdout": strip(lockh),
                                "stage3_no_tracks": strip(noTracks3),
                                "expected": {"stage3_AccB": 0.6855, "holdout_AccB": 0.0167}}
    log(f"lock repro: stage3 {lock3['Acc.B']} holdout {lockh['Acc.B']} no-tracks {noTracks3['Acc.B']}")

    # 2. SAST audit (restored flawfinder / semgrep)
    sast = {}
    presets = [("flawfinder_only", ("flawfinder",), False), ("semgrep_only", ("semgrep",), False),
               ("cppcheck_only", ("cppcheck",), False),
               ("lexical_ensemble", ("flawfinder", "semgrep", "cppcheck"), False),
               ("full_guard_on_restored", TOOLS_ORDER, True)]
    for nm, samples, cache in (("stage3", stage3, c3), ("holdout", holdout, ch)):
        rows = {}
        for preset, tools, guard in presets:
            r = score(samples, build_fm(samples, cache, tools, sast_restored=True), use_guard=guard)
            rows[preset] = strip(r)
            log(f"  SAST[{nm}] {preset}: {strip(r)}")
        rows["functions_with_findings"] = {t: sum(1 for s in samples if cache[t][s.id])
                                           for t in ("flawfinder", "semgrep", "cppcheck")}
        sast[nm] = rows
    out["sast_restored"] = sast
    out["sast_settings"] = {
        "flawfinder": "flawfinder 2.0.20 --csv --minlevel=1; names {char,buffer,strlen,wcslen,fopen,open,read} dropped; "
                      "in the ensemble, FF-only sinks {memcpy,strcpy,fgetc,printf,realpath,atoi,atol,strcat,sprintf,gets,scanf,sscanf,getchar} "
                      "are kept only when the semantic layer fires",
        "semgrep": f"semgrep OSS --config {SEMGREP_RULES.name} (17 local rules) --json; lifecycle CWEs 415/416/476 kept only with semantic corroboration",
        "cppcheck": "cppcheck --enable=all --xml; only memory-related CWEs kept; ids syntaxError/unusedFunction/uninitvar/... skipped; "
                    "CWE-415/416/476 kept only with semantic corroboration",
        "decision": "a function is predicted vulnerable if >=1 finding with severity>=1 survives corroboration/dedup (tau=1); Guard ON only for full stack",
    }

    # 3. clone audit
    out["clone_audit"] = clone_audit(stage3, holdout, lockh["_cls"])
    log(f"clone audit: {out['clone_audit']['quantiles_max_jaccard']}")

    # 4. 10 primary CWEs
    cwe_of_pair = {s.pair: s.cwe for s in stage3 if s.label == "vulnerable"}
    sub = {p: c for p, c in lock3["_cls"].items() if cwe_of_pair.get(p) in PRIMARY_CWES}
    cnt = Counter(sub.values())
    out["stage3_primary_cwes"] = {"cwes": sorted(PRIMARY_CWES), "pairs": len(sub),
                                  "other_cwe_pairs": len(lock3["_cls"]) - len(sub),
                                  "Acc.B": round(cnt["P_C"] / len(sub), 4), **dict(cnt),
                                  "other_cwe_hist": dict(Counter(c for p, c in cwe_of_pair.items()
                                                                 if c not in PRIMARY_CWES).most_common())}
    log(f"10-CWE: {out['stage3_primary_cwes']}")

    # 5. leave-provenance-out
    lpo = {}
    for mode in ("strict", "train_supported"):
        r = leave_provenance_out(stage3, c3, mode)
        r.pop("_cls", None)
        lpo[mode] = r
        log(f"LPO[{mode}] pooled {r['pooled']} ci {r['pooled_ci95']}")
    out["leave_provenance_out"] = lpo
    out["leave_provenance_out_notes"] = [
        "strict: a Track A entry / only_v rule is disabled if ANY of its Stage3 provenance CVEs is in the test fold",
        "train_supported: disabled only if ALL of its Stage3 provenance CVEs are in the test fold",
        "hand-written semantic patterns and legacy inline filters cannot be attributed to pairs and stay enabled",
        "Track A entries / rules without Stage3 provenance stay enabled",
    ]
    out["elapsed_s"] = round(time.time() - t_all, 1)
    dst = OUT_DIR / "paper1_v078_review_experiments_v1164.json"
    dst.write_text(json.dumps(out, ensure_ascii=False, indent=2), encoding="utf-8")
    log(f"wrote {dst}")


if __name__ == "__main__":
    main()
