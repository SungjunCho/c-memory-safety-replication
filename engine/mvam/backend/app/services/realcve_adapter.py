# ============================================================================
# [SHARED MODULE · 교육↔연구 공유] 이 파일은 교육 모듈과 논문 실험 양쪽에서 사용됩니다.
# 수정 규칙: (1) 기존 함수 삭제/치환 금지(추가는 파일 끝에 append) (2) 병합 시 파일 잘림(truncation) 주의
#           (3) 변경 후 scripts/test_eval_modules.py 및 scripts/check_shared_modules.py 통과
#           (4) 지침 엔진기능개선_기록지침 §6-B 준수. 관련코드: MV-EVAL 파이프라인.
# ============================================================================
"""MV-EVAL realcve_adapter: 실제 신규 CVE 데이터셋 → 공유 Sample (신규취약점 탐지용).
지원: CVEfixes/MegaVul 형식(func_before/func_after 쌍), DiverseVul/ICVul 형식(func + target 라벨).
공개 소스에서 받은 실 CVE 취약/패치 함수를 그대로 평가·오차분석에 투입."""
from __future__ import annotations
import os, json, tempfile
from pathlib import Path
from typing import List
try:
    from app.services.dataset_loader import Sample
except ImportError:
    from dataset_loader import Sample

_BEFORE = ("func_before", "method_before", "vuln_func", "before", "code_before")
_AFTER = ("func_after", "method_after", "fixed_func", "after", "code_after")
_CODE = ("func", "code", "function", "source")
_LABEL = ("target", "vul", "vulnerable", "label", "is_vulnerable")
_CWE = ("cwe", "cwe_id", "cwe_ids")
_CVE = ("cve", "cve_id", "cve_ids")

def _pick(d, keys, default=None):
    for k in keys:
        if k in d and d[k] not in (None, "", []):
            v = d[k]
            return v[0] if isinstance(v, list) and v else v
    return default

def _norm_cwe(v):
    s = str(v or "").upper()
    if s.startswith("CWE-"): return s
    return f"CWE-{s}" if s.isdigit() else "none"

def _is_vuln(v):
    if isinstance(v, bool): return v
    if isinstance(v, (int, float)): return int(v) == 1
    return str(v).strip().lower() in ("1", "yes", "true", "vulnerable", "vul", "bad")

def _read_records(path):
    txt = Path(path).read_text(encoding="utf-8", errors="ignore").strip()
    try:
        j = json.loads(txt)
        return j if isinstance(j, list) else j.get("data", [j])
    except Exception:
        out = []
        for line in txt.splitlines():
            line = line.strip()
            if line:
                try: out.append(json.loads(line))
                except Exception: pass
        return out

def _default_realcve_workdir() -> str:
    """Prefer D: project tmp (C: TEMP is often full). Override via MVAM_REALCVE_WORKDIR."""
    env = os.environ.get("MVAM_REALCVE_WORKDIR")
    if env:
        Path(env).mkdir(parents=True, exist_ok=True)
        return tempfile.mkdtemp(prefix="realcve_", dir=env)
    # services → app → backend → mvam → repo root
    here = Path(__file__).resolve()
    repo = None
    for p in here.parents:
        if (p / "mvam" / "experiments").is_dir():
            repo = p
            break
    base = (repo / "tmp" / "realcve") if repo else Path(
        r"D:\security-Platform\Memory Vulnerability\tmp\realcve"
    )
    base.mkdir(parents=True, exist_ok=True)
    return tempfile.mkdtemp(prefix="realcve_", dir=str(base))


def load_realcve(path: str, workdir: str = None, limit: int = None) -> List[Sample]:
    """실 CVE 데이터셋(JSON/JSONL) → Sample 리스트. 쌍(before/after) 또는 단일(func+label) 자동 인식."""
    workdir = workdir or _default_realcve_workdir()
    os.makedirs(workdir, exist_ok=True)
    samples: List[Sample] = []
    for i, r in enumerate(_read_records(path)):
        if not isinstance(r, dict): continue
        cwe = _norm_cwe(_pick(r, _CWE, "none"))
        cve = _pick(r, _CVE, f"rec{i}")
        pair = str(cve).replace("/", "_")
        before = _pick(r, _BEFORE); after = _pick(r, _AFTER)
        if before:                                   # 쌍(before/after)
            vp = Path(workdir) / f"{pair}_{i}_vuln.c"; vp.write_text(str(before), encoding="utf-8")
            samples.append(Sample(f"{pair}_{i}::vuln", str(vp), cwe, "vulnerable", f"{pair}_{i}", False))
            if after:
                bp = Path(workdir) / f"{pair}_{i}_patched.c"; bp.write_text(str(after), encoding="utf-8")
                samples.append(Sample(f"{pair}_{i}::patched", str(bp), "none", "benign", f"{pair}_{i}", False))
        else:                                        # 단일(func + label)
            code = _pick(r, _CODE)
            if not code: continue
            vuln = _is_vuln(_pick(r, _LABEL, 0))
            fp = Path(workdir) / f"{pair}_{i}.c"; fp.write_text(str(code), encoding="utf-8")
            samples.append(Sample(f"{pair}_{i}", str(fp), cwe if vuln else "none",
                                  "vulnerable" if vuln else "benign", f"{pair}_{i}", False))
        if limit and len(samples) >= limit:
            break
    return samples

# 메모리계열 CWE 필터(신규취약점 탐지 집중)
MEMORY_CWES = {"CWE-119","CWE-120","CWE-121","CWE-122","CWE-124","CWE-125","CWE-126",
               "CWE-127","CWE-787","CWE-788","CWE-416","CWE-415","CWE-476","CWE-190",
               "CWE-191","CWE-369","CWE-401","CWE-457","CWE-590","CWE-763","CWE-134"}

def filter_memory(samples: List[Sample]) -> List[Sample]:
    keep = set()
    for s in samples:
        if s.cwe in MEMORY_CWES:
            keep.add(s.pair)
    return [s for s in samples if s.pair in keep]
