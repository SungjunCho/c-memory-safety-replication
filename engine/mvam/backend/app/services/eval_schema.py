# ============================================================================
# [SHARED MODULE · 교육↔연구 공유] 이 파일은 교육 모듈과 논문 실험 양쪽에서 사용됩니다.
# 수정 규칙: (1) 기존 함수 삭제/치환 금지(추가는 파일 끝에 append) (2) 병합 시 파일 잘림(truncation) 주의
#           (3) 변경 후 `python scripts/test_eval_modules.py` 및 `python scripts/check_shared_modules.py` 통과
#           (4) 지침 `엔진기능개선_기록지침` §6-B 준수. 관련코드: MV-EVAL 파이프라인.
# ============================================================================
"""MV-EVAL eval_schema: 교육↔연구 공유 findings 정규화 계층.
교육 트랙(static_engine/flawfinder/semgrep/cppcheck)의 결과를 EvalFinding으로 통일하여
연구 트랙(metrics)과 교육 피드백에서 함께 사용한다."""
from __future__ import annotations
import re
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

_SEV = {"ERROR": 4, "WARNING": 2, "INFO": 1, "HIGH": 4, "MEDIUM": 2, "LOW": 1,
        "STYLE": 0, "PERFORMANCE": 0, "PORTABILITY": 0, "INFORMATION": 0}
_CWE_RE = re.compile(r"CWE-\d+", re.IGNORECASE)

@dataclass
class EvalFinding:
    tool: str
    cwe: Optional[str] = None
    severity: int = 0            # 0-5
    line: Optional[int] = None
    rule: str = ""               # 위험 함수/룰 이름 (sink)
    context: str = ""            # 해당 라인 텍스트
    mitigated: bool = False      # guard_engine이 완화로 판정
    note: str = ""
    agree: int = 1               # 동일 (CWE,line)에 합의한 도구 수(D1)
    tainted: object = None       # D4: 신뢰불가 입력 오염 여부(True/False/None)

def _cwe(*vals) -> Optional[str]:
    for v in vals:
        if not v: continue
        m = _CWE_RE.search(str(v))
        if m: return m.group(0).upper()
    return None

def _sev(v) -> int:
    if isinstance(v, (int, float)): return int(v)
    return _SEV.get(str(v).upper(), 1)

def from_flawfinder(d: Dict[str, Any]) -> EvalFinding:
    return EvalFinding("flawfinder", _cwe(d.get("cwe"), d.get("cwes"), d.get("warning")),
                       _sev(d.get("level", d.get("severity", 1))),
                       d.get("line"), d.get("rule", d.get("name", "")), d.get("context", ""))

def from_semgrep(d: Dict[str, Any]) -> EvalFinding:
    return EvalFinding("semgrep", _cwe(d.get("cwe"), d.get("metadata_cwe")),
                       _sev(d.get("severity", "WARNING")), d.get("line"),
                       d.get("rule", d.get("check_id", "")), d.get("context", ""))

def from_cppcheck(d: Dict[str, Any]) -> EvalFinding:
    return EvalFinding("cppcheck", _cwe(d.get("cwe"), d.get("id")),
                       _sev(d.get("severity", "WARNING")), d.get("line"),
                       d.get("rule", d.get("id", "")), d.get("context", ""))

@dataclass
class FunctionVerdict:
    sample_id: str
    predicted_vulnerable: bool
    top_cwe: Optional[str]
    top_severity: int
    cwes: List[str] = field(default_factory=list)
    findings: List[EvalFinding] = field(default_factory=list)
    mitigations: List[str] = field(default_factory=list)  # 교육 피드백용
    risk_tier: str = "none"      # D5: high/med/low/none
    high_tier_signal: bool = False       # D48 §3: M1 refined high
    tiered_recall_signal: bool = False   # D48 §3: High+Med triage

def aggregate(sample_id: str, findings: List[EvalFinding], tau: int = 1,
              use_guard: bool = False, *, source_code: str = "") -> FunctionVerdict:
    active = [f for f in findings if not (use_guard and f.mitigated)]
    sev = [f for f in active if f.severity >= tau]
    cwes = [f.cwe for f in sev if f.cwe]
    top = max(sev, key=lambda f: f.severity, default=None)
    mit = [f"{f.rule}:{f.cwe}({f.note})" for f in findings if f.mitigated]
    # D5: 리스크 등급 — 심각도 + 합의 + 테인트
    tier = "none"
    if top:
        agree = getattr(top, "agree", 1); tainted = getattr(top, "tainted", None)
        if top.severity >= 4 and (agree >= 2 or tainted is True):
            tier = "high"
        elif top.severity >= 4 or (top.severity >= 2 and tainted is not False):
            tier = "med"
        elif top.severity >= 1:
            tier = "low"
    high_sig = False
    tiered_sig = bool(sev)
    if source_code.strip():
        try:
            from app.services.juliet_tier_engine import juliet_dual_predictions
            tier_profile = "realcve" if str(sample_id).startswith("CVE-") else "juliet"
            dual = juliet_dual_predictions(
                findings, code=source_code, use_guard=use_guard, tau=tau, profile=tier_profile,
            )
            high_sig = dual.get("high_tier_signal", False)
            tiered_sig = dual.get("tiered_recall_signal", bool(sev))
        except ImportError:
            high_sig = tier == "high"
            tiered_sig = tier in ("high", "med")
    else:
        high_sig = tier == "high"
        tiered_sig = tier in ("high", "med")
    return FunctionVerdict(sample_id, bool(sev), (top.cwe if top else None),
                           (top.severity if top else 0), cwes, findings, mit, risk_tier=tier,
                           high_tier_signal=high_sig, tiered_recall_signal=tiered_sig)

def collect(flaw_findings=None, semgrep_findings=None, cppcheck_findings=None) -> List[EvalFinding]:
    """교육 트랙 앙상블(각 엔진의 *_result_to_dict findings 리스트)을 공유 EvalFinding으로 통합."""
    out: List[EvalFinding] = []
    for d in (flaw_findings or []): out.append(from_flawfinder(d))
    for d in (semgrep_findings or []): out.append(from_semgrep(d))
    for d in (cppcheck_findings or []): out.append(from_cppcheck(d))
    return out

def dedup(findings: List[EvalFinding]) -> List[EvalFinding]:
    """도구 간 중복 findings를 (CWE, line)로 병합. 최고 심각도 유지, 합의 도구 수(agree) 집계."""
    groups = {}
    order = []
    for f in findings:
        key = (f.cwe, f.line)
        if key not in groups:
            groups[key] = []; order.append(key)
        groups[key].append(f)
    out = []
    for key in order:
        g = groups[key]
        top = max(g, key=lambda x: x.severity)
        tools = {x.tool for x in g}
        merged = EvalFinding(tool="+".join(sorted(tools)), cwe=top.cwe, severity=top.severity,
                             line=top.line, rule=top.rule, context=top.context,
                             mitigated=all(x.mitigated for x in g),
                             note=top.note, agree=len(tools))
        out.append(merged)
    return out
