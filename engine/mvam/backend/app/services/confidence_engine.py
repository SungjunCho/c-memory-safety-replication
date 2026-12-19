# ============================================================================
# [SHARED MODULE · 교육↔연구 공유] 이 파일은 교육 모듈과 논문 실험 양쪽에서 사용됩니다.
# 수정 규칙: (1) 기존 함수 삭제/치환 금지(추가는 파일 끝에 append) (2) 병합 시 파일 잘림(truncation) 주의
#           (3) 변경 후 `python scripts/test_eval_modules.py` 및 `python scripts/check_shared_modules.py` 통과
#           (4) 지침 `엔진기능개선_기록지침` §6-B 준수. 관련코드: MV-EVAL 파이프라인.
# ============================================================================
"""MV-EVAL confidence_engine: 계층적 신뢰도 집계(HAN-BSVD 아이디어 흡수, 무학습).
도구·심각도·완화 증거를 결합해 함수 단위 연속 신뢰도[0,1] 산출 → VD-Score 등 랭킹·연속지표에 사용."""
from __future__ import annotations
from typing import List

TOOL_WEIGHT = {
    "flawfinder": 0.8,
    "semgrep": 0.9,
    "cppcheck": 0.85,
    # v1.154: MVAM semantic track (patterns) was falling through to default 0.7,
    # under-ranking oob-read/null-deref TPs at VD-S@0.5% tip. Align with semgrep.
    # Not a single-tool ceiling / tip damp — native detector weight only.
    "patterns": 0.9,
}


def finding_score(f) -> float:
    base = min(max(getattr(f, "severity", 0), 0), 5) / 5.0
    w = TOOL_WEIGHT.get(getattr(f, "tool", ""), 0.7)
    s = base * w
    agree = getattr(f, "agree", 1)
    if agree > 1:
        s = min(1.0, s * (1.0 + 0.15 * (agree - 1)))  # D1: 도구 합의 → 신뢰도↑
    if getattr(f, "tainted", None) is False:
        s *= 0.6    # D4: 미오염(상수 인자) → 신뢰도 하향(오탐 완화)
    if getattr(f, "mitigated", False):
        s *= 0.15   # 완화 증거 → 대폭 하향(패치본)
    return round(s, 4)

def function_confidence(findings: List) -> float:
    """noisy-OR 결합: 여러 증거가 있을수록 신뢰도↑, 완화되면↓.

    v1.113: 동일 rule 반복(특히 patterns null-deref 다발)이 conf→1.0 포화되어
    VD-S@0.5%(FPR≤0.5%) 임계를 열지 못하는 문제를 완화하기 위해,
    rule 단위로 최고 finding_score만 noisy-OR에 참여시킨다.
    (binary Acc.B/F1는 τ 기반이라 불변 · 랭킹/VD-S만 영향)

    v1.117 asymmetric generic-damp/specific-boost was tried then **reverted**
    (2026-07-31): external-style ranking tweaks are deferred; detection gains
    proceed via MVAM-native Track A / Track B′ (engine-characteristic analysis).

    v1.121: a single-tool confidence ceiling (cap 0.85) was tried for VD-S@0.5%
    then **reverted** — it also capped single-tool true positives and worsened
    VD-S@0.5%/1% (0.984→0.997). Prefer Track A FP clear + CWE corroboration.

    v1.154: set TOOL_WEIGHT['patterns']=0.9 (was implicit 0.7) so the MVAM
    semantic track is not under-weighted vs semgrep — tip-free native weight
    alignment, not a ceiling/damp on other tools.
    """
    best_by_rule = {}
    for f in findings:
        r = getattr(f, "rule", "") or getattr(f, "name", "") or ""
        sc = finding_score(f)
        prev = best_by_rule.get(r)
        if prev is None or sc > prev:
            best_by_rule[r] = sc
    prod = 1.0
    for sc in best_by_rule.values():
        prod *= (1.0 - sc)
    return round(1.0 - prod, 4)
