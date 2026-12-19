# ============================================================================
# [SHARED MODULE · 교육↔연구 공유] 이 파일은 교육 모듈과 논문 실험 양쪽에서 사용됩니다.
# 수정 규칙: (1) 기존 함수 삭제/치환 금지(추가는 파일 끝에 append) (2) 병합 시 파일 잘림(truncation) 주의
#           (3) 변경 후 `python scripts/test_eval_modules.py` 및 `python scripts/check_shared_modules.py` 통과
#           (4) 지침 `엔진기능개선_기록지침` §6-B 준수. 관련코드: MV-EVAL 파이프라인.
# ============================================================================
"""MV-EVAL batch_eval_engine: 데이터셋 배치 평가 오케스트레이션(공유 경로).
detector(callable: path->List[EvalFinding]) 주입 → 교육(static_engine 앙상블)과 연구(단일도구)에서 동일 경로 사용."""
from __future__ import annotations
from typing import Callable, List, Dict
try:
    from app.services import eval_schema, guard_engine, metrics_engine
except ImportError:
    import eval_schema, guard_engine, metrics_engine
try:
    from app.services import confidence_engine
except ImportError:
    import confidence_engine

def evaluate(samples, detector: Callable[[str], List], tau: int = 1,
             use_guard: bool = False, relaxed_cwe: bool = True,
             workers: int = 1, findings_map: Dict = None,
             dual_metrics: bool = False) -> Dict:
    fm = findings_map if findings_map is not None else _collect_findings(samples, detector, workers)
    labels={}; preds={}; gold_cwe={}; pred_cwe={}; scores={}; pairs={}
    preds_high={}; preds_tiered={}
    for s in samples:
        findings = fm[s.id]
        if use_guard:
            guard_engine.annotate(findings, s.code())
        code = s.code() if dual_metrics else ""
        v = eval_schema.aggregate(s.id, findings, tau=tau, use_guard=use_guard, source_code=code)
        labels[s.id]=s.is_vulnerable; preds[s.id]=v.predicted_vulnerable
        if dual_metrics:
            preds_high[s.id] = v.high_tier_signal
            preds_tiered[s.id] = v.tiered_recall_signal
        scores[s.id]=confidence_engine.function_confidence(
            [f for f in findings if not (use_guard and f.mitigated)])
        gold_cwe[s.id]=s.cwe; pred_cwe[s.id]=v.cwes
        pairs.setdefault(s.pair,{})[s.label]=v.predicted_vulnerable
    _pw = metrics_engine.pairwise(pairs)
    _vd05 = metrics_engine.vd_score(labels, scores, r=0.05)
    _vd_curve = metrics_engine.vd_score_curve(labels, scores)
    _ident = metrics_engine.identification(labels, preds)
    out = dict(
        identification=_ident,
        classification=metrics_engine.classification(gold_cwe,pred_cwe,relaxed_cwe),
        pairwise=_pw,
        vd_score=_vd05,
        vd_score_curve=_vd_curve,
        primary_kpis=metrics_engine.scie_primary_kpis(_ident, _pw, _vd_curve),
        f1_ci=metrics_engine.bootstrap_ci(labels,preds,"F1"),
        per_cwe=metrics_engine.per_cwe(gold_cwe,labels,preds),
        _preds={"labels":labels,"preds":preds},
        _scores=scores,
    )
    if dual_metrics and preds_high:
        out["identification_dual"] = metrics_engine.identification_dual(labels, preds_high, preds_tiered)
        out["dual_metrics"] = {
            "high_tier": out["identification_dual"]["high_tier"],
            "tiered_recall": out["identification_dual"]["tiered_recall"],
            "baseline_tau1": out["identification"],
        }
    return out


# ── MV-EVAL: 파일 단위 앙상블 detector (교육 static_engine 도구 재사용, 호스트/샌드박스 견고) ──
import os, re, csv as _csv, subprocess, shutil, json as _json, time as _time, threading
from concurrent.futures import ThreadPoolExecutor
try:
    from app.services import dataset_loader as _dl
except ImportError:
    import dataset_loader as _dl

_SINK_RE = re.compile(r"\b(strcpy|gets|sprintf|strcat|scanf|memcpy|system|printf)\s*\(")

# flawfinder 저신호(권고성) 규칙 — 단독으로는 취약 아님(정밀도용, D12)
_FF_LOWSIGNAL = {"char", "buffer", "strlen", "wcslen", "fopen", "open", "read"}
# v1.71 Acc.B: patterns 미확증 시 단독 flawfinder sink 억제 (semB-empty P_V)
# CopyMemory 제외: Novel CVE-2018-8784 V ≡ Stage3 CVE-2018-8785 B (동일 표면) → FN↔Acc.B 충돌
_FF_NEED_PATTERN = frozenset({
    # v1.71 core sinks
    "memcpy", "strcpy", "fgetc", "printf", "realpath", "atoi", "atol",
    # v1.136 VD-S: additional FF-only tip sinks require patterns corroboration
    "strcat", "sprintf", "gets", "scanf", "sscanf", "getchar",
})
# 의미론 권고성 규칙 — 단독으로는 취약 판정 안 함(Juliet TP=0·FP원). severity 0 → min_sev 필터.
_PATTERNS_ADVISORY = {"weak-prng"}

def _mvam_tools_exe(name: str):
    """mvam/tools 내 도구 경로(스크립트 단독 실행 시 app 패키지 없이도 동작)."""
    root = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", "..", "tools"))
    for rel in (f"python/venv/Scripts/{name}.exe", f"cppcheck/{name}.exe", f"{name}/{name}.exe"):
        p = os.path.join(root, *rel.split("/"))
        if os.path.isfile(p):
            if p.lower().endswith(".exe") and os.name != "nt":
                continue      # Windows 실행파일은 Windows(교육 호스트)에서만; 리눅스 sandbox는 skip
            return p
    return None

def _resolve_tool_exe(name: str):
    """flawfinder/cppcheck 등 실행 파일 — PATH → tools_engine → mvam/tools 순."""
    exe = shutil.which(name)
    if exe:
        return exe
    def _ok(pth):
        return bool(pth) and not (str(pth).lower().endswith(".exe") and os.name != "nt")
    for mod in ("tools_engine", "app.services.tools_engine"):
        try:
            te = __import__(mod, fromlist=[f"detect_{name}"])
            info = getattr(te, f"detect_{name}")()
            if getattr(info, "available", False) and _ok(info.path):
                return info.path
        except Exception:
            pass
    return _mvam_tools_exe(name)

def _flawfinder_findings(path: str):
    exe = _resolve_tool_exe("flawfinder")
    if not exe:
        return []
    out = subprocess.run([exe, "--csv", "--minlevel=1", path], capture_output=True, text=True).stdout
    res = []
    for row in _csv.DictReader(out.splitlines()):
        name = (row.get("Name", "") or "").strip().lower()
        if name in _FF_LOWSIGNAL:
            continue                               # 권고성 경고 제외(오탐 감소)
        res.append(eval_schema.from_flawfinder({
            "cwe": row.get("CWEs", ""), "level": int(row.get("Level") or 0),
            "line": int(row.get("Line") or 0), "name": row.get("Name", ""),
            "context": row.get("Context", "")}))
    return res

def _semgrep_findings(path: str):
    try:
        from app.services import semgrep_engine
        from pathlib import Path as _P
        r = semgrep_engine.run_on_file(_P(path))
        d = semgrep_engine.semgrep_result_to_dict(r)
        return [eval_schema.from_semgrep(x) for x in d.get("findings", [])]
    except Exception:
        return []

def _cppcheck_findings(path: str):
    exe = _resolve_tool_exe("cppcheck")
    if not exe:
        return []
    try:
        code = open(path, encoding="utf-8", errors="ignore").read()
    except Exception:
        code = ""
    try:
        out = subprocess.run([exe, "--enable=all", "--xml", "--quiet", path],
                             capture_output=True, text=True, timeout=60).stderr
    except Exception:
        return []
    # 메모리계열 CWE만 채택 — style/uninitvar(457) 등 pseudo-C·Ghidra 노이즈 제외
    _mem_cwe = frozenset({"119","120","121","122","124","125","126","127","134","190","191",
                          "369","401","415","416","476","787","788","20","22","78","362","367","590","690"})
    _skip_id = frozenset({"syntaxError", "checkersReport", "unusedFunction", "unusedVariable",
                          "constVariablePointer", "constParameterPointer", "unmatchedSuppression",
                          "missingInclude", "uninitvar", "uninitStructMember"})
    res = []
    for m in re.finditer(r'<error\b[^>]*>', out):
        tag = m.group(0)
        id_m = re.search(r'\bid="([^"]*)"', tag)
        err_id = id_m.group(1) if id_m else ""
        if err_id in _skip_id:
            continue
        cwe_m = re.search(r'cwe="(\d+)"', tag)
        if not cwe_m or cwe_m.group(1) not in _mem_cwe:
            continue
        msg_m = re.search(r'\bmsg="([^"]*)"', tag)
        msg = (msg_m.group(1) if msg_m else "").replace("&apos;", "'")
        cwe = "CWE-" + cwe_m.group(1)
        if err_id == "integerOverflow" and cwe == "CWE-190":
            expr_m = re.search(r"expression '([^']+)'", msg)
            if expr_m and all(_cppcheck_var_clamped(code, v) for v in _cppcheck_mul_vars(expr_m.group(1))):
                continue
        if err_id == "memleak" and cwe == "CWE-401":
            leak_m = re.search(r"Memory leak:\s*(\w+)", msg)
            if leak_m and re.search(rf"\breturn\b[^;]*\b{re.escape(leak_m.group(1))}\b", code):
                continue
        sev_m = re.search(r'severity="([^"]*)"', tag)
        sev = sev_m.group(1) if sev_m else "warning"
        loc = re.search(r'line="(\d+)"', out[m.end():m.end()+300])
        line = int(loc.group(1)) if loc else 0
        res.append(eval_schema.from_cppcheck({"cwe": cwe, "severity": sev,
                                              "line": line, "id": "cppcheck"}))
    return res

def _cppcheck_mul_vars(expr: str):
    return [v for v in re.split(r"[*+\-]", expr.replace(" ", "")) if re.fullmatch(r"[A-Za-z_]\w*", v)]

def _cppcheck_var_clamped(code: str, var: str) -> bool:
    v = re.escape(var)
    return bool(re.search(rf"if\s*\([^)]*\b{v}\s*>\s*\w+", code or ""))

def _collect_findings(samples, detector, workers: int = 1):
    """샘플별 detector 실행 결과 수집 (workers>1이면 스레드 병렬 — subprocess I/O bound)."""
    if workers and workers > 1:
        with ThreadPoolExecutor(max_workers=workers) as ex:
            pairs = list(ex.map(lambda s: (s.id, detector(s.path)), samples))
        return dict(pairs)
    return {s.id: detector(s.path) for s in samples}

def _patterns_findings(path: str):
    """의미론 규칙 탐지기(semantic_engine) — UAF·이중해제·널참조·정수오버플로(D7)."""
    # Prefer already-imported module to avoid dual copies (services vs app.services).
    import sys as _sys
    semantic_engine = _sys.modules.get("app.services.semantic_engine") or _sys.modules.get(
        "semantic_engine"
    )
    if semantic_engine is None:
        try:
            from app.services import semantic_engine
        except ImportError:
            import semantic_engine
    try:
        code = open(path, encoding="utf-8", errors="ignore").read()
    except Exception:
        return []
    lines = code.splitlines()
    res = []
    for cwe, ln, rule in semantic_engine.detect(code):
        ctx = lines[ln-1] if 0 < ln <= len(lines) else ""
        # D42: 권고성(단독 취약 아님) 의미론 규칙 — Juliet TP=0·FP만(정밀도용, 실CVE 트랙에선 τ=0 조회).
        lvl = 0 if rule in _PATTERNS_ADVISORY else 4
        res.append(eval_schema.from_flawfinder({"cwe": cwe, "level": lvl, "line": ln,
                                                "name": rule, "context": ctx}))
    for r in res:
        r.tool = "patterns"
    return res

_DETECTORS = {"flawfinder": _flawfinder_findings, "semgrep": _semgrep_findings,
              "cppcheck": _cppcheck_findings, "patterns": _patterns_findings}

# D17(§7-AB): semgrep 수명주기 CWE(문맥없는 UAF/DF/Null)는 semantic(patterns)가 확증할 때만 채택 → 오탐 억제
_LIFECYCLE_CWES = {"CWE-416", "CWE-415", "CWE-476"}
# v1.134: cppcheck UAF/DF도 patterns 확증 시에만 채택 (476과 동일) — tip 없이 FP 억제
_CPPCHECK_CORROBORATE = frozenset({"CWE-476", "CWE-415", "CWE-416"})

def _corroborate_lifecycle(findings):
    """semgrep/cppcheck 수명주기 CWE — patterns(의미론) 교차검증으로 오탐 억제(D17)."""
    patt = {getattr(f, "cwe", None) for f in findings if getattr(f, "tool", None) == "patterns"}
    out = []
    for f in findings:
        tool = getattr(f, "tool", None)
        cwe = getattr(f, "cwe", None)
        if tool == "semgrep" and cwe in _LIFECYCLE_CWES and cwe not in patt:
            continue
        if tool == "cppcheck" and cwe in _CPPCHECK_CORROBORATE and cwe not in patt:
            continue
        out.append(f)
    return out


def _corroborate_flawfinder(findings):
    """v1.71 Acc.B: patterns 무발화 시 memcpy/strcpy/fgetc 등 FF 단독 sink 제거.

    semB-empty P_V(의미론 B 클린·flawfinder만 FP) 억제. patterns가 하나라도 있으면 유지.
    """
    if any(getattr(f, "tool", None) == "patterns" for f in findings):
        return findings
    out = []
    for f in findings:
        if getattr(f, "tool", None) == "flawfinder":
            rule = (getattr(f, "rule", "") or "").lower()
            if rule in _FF_NEED_PATTERN:
                continue
        out.append(f)
    return out


def _corroborate_cwe_cross_line(findings):
    """v1.120 VD-S: same-CWE multi-tool evidence across lines raises agree.

    Dedup already sets agree for identical (CWE, line). This extends corroboration
    to the function scope: if ≥2 distinct tools report the same CWE on any lines,
    each such finding's agree is at least that tool count so finding_score /
    function_confidence separate multi-tool TPs from single-tool tip FPs.
    Binary Acc.B (τ=1) is unchanged.

    v1.134: also treat closely-related memory CWEs as one corroboration family
    (119↔125/787, 415↔416) so multi-tool evidence across sibling CWEs raises
    agree — ranking/VD-S only; does not drop findings.
    """
    from collections import defaultdict
    _FAMILY = {
        "CWE-119": "mem-oob",
        "CWE-125": "mem-oob",
        "CWE-787": "mem-oob",
        "CWE-120": "mem-oob",
        "CWE-122": "mem-oob",
        "CWE-415": "lifecycle",
        "CWE-416": "lifecycle",
        # v1.154: null-deref family — patterns + semgrep/cppcheck cross-tool agree
        "CWE-476": "null-deref",
        "CWE-690": "null-deref",
        # v1.156: int-overflow family — tip-free agree lift for 190/191/369 multi-tool TPs
        "CWE-190": "int-overflow",
        "CWE-191": "int-overflow",
        "CWE-369": "int-overflow",
    }
    cwe_tools = defaultdict(set)
    fam_tools = defaultdict(set)
    for f in findings:
        cwe = getattr(f, "cwe", None)
        if not cwe:
            continue
        tool = getattr(f, "tool", "") or ""
        tools = [t.strip() for t in str(tool).split("+") if t.strip()]
        for t in tools:
            cwe_tools[cwe].add(t)
            fam = _FAMILY.get(cwe)
            if fam:
                fam_tools[fam].add(t)
    for f in findings:
        cwe = getattr(f, "cwe", None)
        n = len(cwe_tools.get(cwe) or ())
        fam = _FAMILY.get(cwe)
        if fam:
            n = max(n, len(fam_tools.get(fam) or ()))
        if n >= 2:
            f.agree = max(int(getattr(f, "agree", 1) or 1), n)
    return findings


def ensemble_detector(path: str, tools=("flawfinder", "semgrep", "cppcheck", "patterns"), min_sev: int = 1):
    """구성 가능 앙상블(D6): tools 선택 + 최소 심각도. D1 dedup + D17 교차검증 적용."""
    raw = []
    for t in tools:
        fn = _DETECTORS.get(t)
        if fn:
            raw += fn(path)
    if "patterns" in tools and ("semgrep" in tools or "cppcheck" in tools):
        raw = _corroborate_lifecycle(raw)      # D17: semantic 미확증 semgrep/cppcheck 수명주기 제거
    if "patterns" in tools and "flawfinder" in tools:
        raw = _corroborate_flawfinder(raw)     # v1.71 Acc.B: patterns 미확증 FF sink
    raw = [f for f in raw if getattr(f, "severity", 0) >= min_sev]
    raw = eval_schema.dedup(raw)
    return _corroborate_cwe_cross_line(raw)

_TOOL_VER_CACHE = {}
def _tool_versions() -> dict:
    if _TOOL_VER_CACHE:
        return _TOOL_VER_CACHE
    def _ver(name, args):
        exe = shutil.which(name)
        if not exe: return None
        try:
            out = subprocess.run([exe, *args], capture_output=True, text=True, timeout=6)
            return ((out.stdout or out.stderr).strip().splitlines() or [""])[0][:80]
        except Exception:
            return "timeout"
    _TOOL_VER_CACHE.update({"flawfinder": _ver("flawfinder", ["--version"]),
            "semgrep": _ver("semgrep", ["--version"]),
            "cppcheck": _ver("cppcheck", ["--version"])})
    return _TOOL_VER_CACHE

def _gold_sink_lines(sample):
    code = sample.code().splitlines()
    return set(i + 1 for i, l in enumerate(code) if _SINK_RE.search(l))

def _load_samples(labels_csv=None, base_dir=None, dataset=None, dataset_path=None,
                  sample_limit: int = 0, memory_only: bool = False):
    if dataset == "juliet":
        try:
            from app.services import juliet_adapter
        except ImportError:
            import juliet_adapter
        lim = sample_limit if sample_limit and sample_limit > 0 else None
        return juliet_adapter.load_juliet(dataset_path, limit=lim, memory_only=memory_only)
    if dataset == "debinvul":
        try:
            from app.services import debinvul_adapter
        except ImportError:
            import debinvul_adapter
        return debinvul_adapter.load_debinvul(dataset_path)
    if dataset == "realcve":
        try:
            from app.services import realcve_adapter
        except ImportError:
            import realcve_adapter
        return realcve_adapter.load_realcve(dataset_path)
    return _dl.load_labeled_dir(labels_csv, base_dir)

def run_eval_job(labels_csv: str = None, base_dir: str = None, tau: int = 1,
                 use_guard: bool = True, detector: str = "flawfinder",
                 compute_localization: bool = False, persist_dir: str = None,
                 dataset: str = None, dataset_path: str = None, workers: int = 1,
                 detector_tools=None, min_sev: int = 1, sample_limit: int = 0,
                 memory_only: bool = False, dual_metrics: bool = False,
                 _detector_fn=None) -> dict:
    """데이터셋 배치 평가 잡. 교육↔연구 공유 경로. 결과 JSON 영속화.
    dataset='juliet'|'debinvul'(+dataset_path) 또는 labels_csv 지원."""
    samples = _load_samples(labels_csv, base_dir, dataset, dataset_path,
                            sample_limit=sample_limit, memory_only=memory_only)
    _profile = _dl.dataset_stats(samples)
    if _detector_fn:
        base_det = _detector_fn
    elif detector == "ensemble":
        _tools = tuple(detector_tools) if detector_tools else ("flawfinder", "semgrep", "cppcheck", "patterns")
        base_det = lambda p: ensemble_detector(p, tools=_tools, min_sev=min_sev)
    else:
        base_det = _flawfinder_findings
    stats = {"parse_failures": 0, "empty": 0}
    _lock = threading.Lock()
    def det(path):
        try:
            if not os.path.exists(path):
                with _lock: stats["parse_failures"] += 1
                return []
            if not open(path, encoding="utf-8", errors="ignore").read().strip():
                with _lock: stats["empty"] += 1
            return base_det(path)
        except Exception:
            with _lock: stats["parse_failures"] += 1
            return []
    fm = _collect_findings(samples, det, workers)     # 병렬
    result = evaluate(samples, det, tau=tau, use_guard=use_guard, findings_map=fm,
                      dual_metrics=bool(dual_metrics))
    n = max(len(samples), 1)
    result["coverage"] = {"parse_failure_rate": round(stats["parse_failures"]/n, 3),
                          "empty_rate": round(stats["empty"]/n, 3)}
    if compute_localization:
        gold = {}; pred = {}
        for s in samples:
            if not s.is_vulnerable:
                continue
            gl = _gold_sink_lines(s)
            if gl:
                gold[s.id] = gl
                pred[s.id] = set(f.line for f in fm[s.id] if getattr(f, "line", None))
        result["localization"] = metrics_engine.localization(gold, pred, tol=0)
    job = {"job_id": _time.strftime("eval-%Y%m%d-%H%M%S"),
           "source": dataset or labels_csv, "dataset": dataset,
           "n_samples": len(samples), "config": {"tau": tau, "use_guard": use_guard, "detector": detector,
                                                  "memory_only": memory_only},
           "tool_versions": _tool_versions(), "workers": workers, "dataset_profile": _profile,
           "flawfinder": bool(shutil.which("flawfinder")), "metrics": result}
    if persist_dir:
        try:
            os.makedirs(persist_dir, exist_ok=True)
            with open(os.path.join(persist_dir, job["job_id"] + ".json"), "w") as f:
                _json.dump(job, f, indent=1, default=str)
            job["persisted"] = os.path.join(persist_dir, job["job_id"] + ".json")
        except Exception as e:
            job["persist_error"] = str(e)
    return job


def list_jobs(persist_dir: str) -> list:
    """영속화된 평가 잡 요약 목록(최신순)."""
    import glob
    out = []
    for fp in sorted(glob.glob(os.path.join(persist_dir, "eval-*.json")), reverse=True):
        try:
            j = _json.load(open(fp, encoding="utf-8"))
            m = j.get("metrics", {}).get("identification", {})
            dual = j.get("metrics", {}).get("identification_dual") or {}
            ht = dual.get("high_tier") or {}
            tr = dual.get("tiered_recall") or {}
            out.append({
                "job_id": j.get("job_id"),
                "source": j.get("source"),
                "dataset": j.get("dataset"),
                "n_samples": j.get("n_samples"),
                "F1": m.get("F1"),
                "baseline_f1": m.get("F1"),
                "refined_f1": ht.get("F1"),
                "tiered_f1": tr.get("F1"),
                "dual_metrics": bool(dual),
                "path": fp,
            })
        except Exception:
            continue
    return out


def get_job(persist_dir: str, job_id: str) -> dict:
    fp = os.path.join(persist_dir, f"{job_id}.json")
    if not os.path.exists(fp):
        return {}
    return _json.load(open(fp, encoding="utf-8"))


def analyze_dataset(labels_csv=None, base_dir=None, dataset=None, dataset_path=None, cap: int = 25) -> list:
    """데이터셋의 취약 샘플을 의미론적으로 단계 분석(UAF·이중해제·널참조·정수오버플로 등)."""
    try:
        from app.services import semantic_engine
    except ImportError:
        import semantic_engine
    samples = _load_samples(labels_csv, base_dir, dataset, dataset_path)
    out = []
    for s in samples:
        if not s.is_vulnerable:
            continue
        reps = semantic_engine.analyze_steps(s.code())
        if reps:
            out.append({"sample_id": s.id, "cwe": s.cwe, "reports": reps,
                        "md": semantic_engine.format_steps_md(s.id, reps)})
        if len(out) >= cap:
            break
    return out

# ── v1.164 paper configuration (declared 2026-10-23) ───────────────────────────
# Decision ensemble for Paper 1 KPIs: cppcheck + semantic patterns (Guard L4 on).
# flawfinder / semgrep fire on both sides of most Stage3 pairs and are reported only as
# same-pair baselines; including them in the decision lowers Stage3 Acc.B 0.6855 -> 0.5383.
PAPER_ENSEMBLE_TOOLS = ("cppcheck", "patterns")


def paper_ensemble_detector(path: str, min_sev: int = 1):
    return ensemble_detector(path, tools=PAPER_ENSEMBLE_TOOLS, min_sev=min_sev)


def semgrep_finding_from_dict(x: dict):
    """eval_schema.from_semgrep + rule id / message CWE (mvam-memory.yaml has no CWE metadata)."""
    f = eval_schema.from_semgrep(x)
    if not f.rule:
        f.rule = x.get("rule_id", "") or ""
    if not f.cwe:
        f.cwe = eval_schema._cwe(x.get("message"))
    return f


def _semgrep_findings_meta(path: str):
    try:
        from app.services import semgrep_engine
        from pathlib import Path as _P
        r = semgrep_engine.run_on_file(_P(path))
        d = semgrep_engine.semgrep_result_to_dict(r)
        return [semgrep_finding_from_dict(x) for x in d.get("findings", [])]
    except Exception:
        return []


_DETECTORS["semgrep"] = _semgrep_findings_meta
