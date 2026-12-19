# ============================================================================
# [SHARED MODULE · 교육↔연구 공유] 이 파일은 교육 모듈과 논문 실험 양쪽에서 사용됩니다.
# 수정 규칙: (1) 기존 함수 삭제/치환 금지(추가는 파일 끝에 append) (2) 병합 시 파일 잘림(truncation) 주의
#           (3) 변경 후 `python scripts/test_eval_modules.py` 및 `python scripts/check_shared_modules.py` 통과
#           (4) 지침 `엔진기능개선_기록지침` §6-B 준수. 관련코드: MV-EVAL 파이프라인.
# ============================================================================
"""MV-EVAL cwe_map: MITRE CWE 부모/자식(계층) 매핑 — 정확/완화 CWE 매칭 (공유 계층)."""
from __future__ import annotations
# child -> parents (메모리 취약점 중심, 부분 계층)
CWE_PARENTS = {
    # 버퍼/메모리 (Juliet·상위25 핵심)
    "CWE-121": ["CWE-787", "CWE-119"], "CWE-122": ["CWE-787", "CWE-119"],
    "CWE-123": ["CWE-787", "CWE-119"], "CWE-124": ["CWE-786", "CWE-119"],
    "CWE-125": ["CWE-119"], "CWE-126": ["CWE-125"], "CWE-127": ["CWE-125"],
    "CWE-786": ["CWE-119"], "CWE-787": ["CWE-119"], "CWE-788": ["CWE-119"],
    "CWE-120": ["CWE-119"], "CWE-131": ["CWE-119"], "CWE-193": [],
    "CWE-119": [], "CWE-416": ["CWE-119"], "CWE-415": ["CWE-119"],
    "CWE-590": ["CWE-762"], "CWE-761": ["CWE-763"], "CWE-762": [], "CWE-763": [],
    "CWE-476": [], "CWE-457": [], "CWE-562": [], "CWE-401": ["CWE-404"], "CWE-404": [],
    "CWE-822": ["CWE-119"], "CWE-823": ["CWE-119"], "CWE-824": ["CWE-119"], "CWE-825": ["CWE-119"],
    # 정수/수치
    "CWE-190": [], "CWE-191": [], "CWE-192": [], "CWE-197": [], "CWE-369": [], "CWE-682": [],
    # 인젝션/문자열/포맷
    "CWE-134": [], "CWE-78": ["CWE-77"], "CWE-77": [], "CWE-88": ["CWE-77"],
    "CWE-89": [], "CWE-79": [], "CWE-134s": [],
    # 경로/입력검증
    "CWE-22": ["CWE-706"], "CWE-23": ["CWE-22"], "CWE-36": ["CWE-22"], "CWE-706": [],
    "CWE-20": [], "CWE-129": ["CWE-20"], "CWE-170": [], "CWE-606": [],
    # 위험 API/기타
    "CWE-242": ["CWE-676"], "CWE-676": [], "CWE-338": ["CWE-330"], "CWE-330": [],
    "CWE-259": ["CWE-798"], "CWE-798": [], "CWE-367": [], "CWE-772": ["CWE-404"],
}
def ancestors(cwe: str, _seen=None) -> set:
    _seen = _seen or set()
    for p in CWE_PARENTS.get(cwe, []):
        if p not in _seen:
            _seen.add(p); ancestors(p, _seen)
    return _seen
def related(a: str, b: str) -> bool:
    if not a or not b: return False
    if a == b: return True
    return b in ancestors(a) or a in ancestors(b)
def match(pred_cwes, gold: str, relaxed: bool = True) -> bool:
    if not gold or gold == "none": return False
    pred_cwes = pred_cwes or []
    if gold in pred_cwes: return True
    if relaxed:
        return any(related(p, gold) for p in pred_cwes)
    return False
