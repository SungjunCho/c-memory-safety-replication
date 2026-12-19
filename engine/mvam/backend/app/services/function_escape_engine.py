# ============================================================================
# [SHARED MODULE · 교육↔연구 공유] M6 — 함수 스코프 수명/escape 인지.
# alloc-free 수명주기 · use-before-init · 소유권 이전(escape) 판정.
# ============================================================================
"""function_escape_engine — 함수 단위 수명·escape 분석 (M6).

malloc/free 수명주기를 함수 스코프에서 추적하고,
반환·전역/구조체 저장·인자 전달 등 escape 시 누수 FP를 완화한다.

근거: 함수단위_탐지능력향상_분석제안_v1.0.md §2 M6.
"""
from __future__ import annotations

import re
from typing import Any, Dict, List, Optional, Set, Tuple

_ALLOC_RE = re.compile(
    r"\b(\w+)\s*=\s*(?:\([^)]*\)\s*)?(?:malloc|calloc|realloc|new)\s*\(",
    re.I,
)
_FREE_RE = re.compile(r"\bfree\s*\(\s*(\w+)\s*\)", re.I)
_DELETE_RE = re.compile(r"\bdelete\s*(?:\[\s*\])?\s*(\w+)", re.I)
_RETURN_RE = re.compile(r"\breturn\b")
_GLOBAL_ASSIGN_RE = re.compile(
    r"\b([A-Za-z_]\w*)\s*=\s*(\w+)\s*;",
    re.I,
)
_STRUCT_STORE_RE = re.compile(
    r"\b(\w+)\s*(?:\.|->)\s*(\w+)\s*=(?!=)\s*(\w+)\b",
    re.I,
)
_CALL_ARG_RE = re.compile(
    r"\b([A-Za-z_]\w*)\s*\([^;]*\b(\w+)\b[^;]*\)",
    re.I,
)
_USE_BEFORE_INIT_SINK = re.compile(
    r"\b(?:printf|sprintf|strcpy|memcpy|strlen|atoi|free)\s*\([^)]*\b(\w+)\b",
    re.I,
)
_DECL_RE = re.compile(
    r"\b(?:char|int|short|long|unsigned|float|double|void|size_t|"
    r"undefined\d*|\w+)\s*(\*?\s*\w+)\s*(?:=|;|\[)",
    re.I,
)


def _lines(code: str) -> List[Tuple[int, str]]:
    return [(i, ln) for i, ln in enumerate((code or "").splitlines(), 1)]


def detect_allocations(code: str) -> List[Dict[str, Any]]:
    """함수 내 heap 할당 변수."""
    out: List[Dict[str, Any]] = []
    for ln, line in _lines(code):
        for m in _ALLOC_RE.finditer(line):
            out.append({"var": m.group(1), "line": ln, "stmt": line.strip()[:120]})
    return out


def detect_frees(code: str) -> Set[str]:
    freed: Set[str] = set()
    for _, line in _lines(code):
        for m in _FREE_RE.finditer(line):
            freed.add(m.group(1))
        for m in _DELETE_RE.finditer(line):
            freed.add(m.group(1))
    return freed


def classify_escape(code: str, var: str) -> Dict[str, Any]:
    """단일 포인터의 escape 종류 (소유권 이전)."""
    v = (var or "").strip()
    if not v or not (code or "").strip():
        return {
            "var": v,
            "escapes": False,
            "escape_kinds": [],
            "analysis_method": "lifetime_escape_m6",
        }

    kinds: List[str] = []
    text = code or ""

    # v1.54: return p[0] / *p / p->x 는 포인터 소유권 escape가 아님
    e = re.escape(v)
    if re.search(rf"\breturn\b\s*(?:\([^;)]*\)\s*)?{e}\s*;", text) or re.search(
        rf"\breturn\b\s*{e}\s*[+\-]", text
    ):
        kinds.append("return")

    # 전역/정적 저장 (대문자 시작 또는 static/global 힌트)
    for m in _GLOBAL_ASSIGN_RE.finditer(text):
        lhs, rhs = m.group(1), m.group(2)
        if rhs == v and (lhs[0].isupper() or "static" in text[: m.start()].lower()):
            kinds.append("global_store")
            break

    for m in _STRUCT_STORE_RE.finditer(text):
        if m.group(3) == v:
            kinds.append("struct_member")
            break

    # 인자 전달 — free가 아닌 호출 (소유권 이전 후보, 보수적)
    for m in _CALL_ARG_RE.finditer(text):
        callee, arg = m.group(1), m.group(2)
        if arg == v and callee.lower() not in ("free", "delete", "printf", "puts"):
            kinds.append("arg_pass")
            break

    return {
        "var": v,
        "escapes": bool(kinds),
        "escape_kinds": kinds,
        "analysis_method": "lifetime_escape_m6",
    }


def analyze_use_before_init(code: str) -> List[Dict[str, Any]]:
    """정의 전 사용 (CWE-457/416 경량)."""
    text = code or ""
    if not text.strip():
        return []

    declared: Set[str] = set()
    initialized: Set[str] = set()
    issues: List[Dict[str, Any]] = []
    keywords = {"NULL", "null", "true", "false", "sizeof", "if", "for", "while", "return"}

    for ln, line in _lines(text):
        for m in re.finditer(
            r"\b(?:char|int|short|long|unsigned|float|double|void|size_t|undefined\d*)\s+\*?\s*(\w+)\s*;",
            line,
        ):
            declared.add(m.group(1))
        for m in re.finditer(
            r"\b(?:char|int|short|long|unsigned|float|double|void|size_t|undefined\d*)\s+\*?\s*(\w+)\s*=",
            line,
        ):
            declared.add(m.group(1))
            initialized.add(m.group(1))
        for m in re.finditer(r"\b(\w+)\s*=(?!=)", line):
            initialized.add(m.group(1))

        for m in _USE_BEFORE_INIT_SINK.finditer(line):
            var = m.group(1)
            if var in keywords or var in initialized:
                continue
            if var in declared or var not in initialized:
                issues.append({"var": var, "line": ln, "kind": "use_before_init"})
                initialized.add(var)

    return issues[:6]


def analyze_lifetime_escape(fn_code: str) -> Dict[str, Any]:
    """M6 — alloc/free 수명 + escape + use-before-init."""
    code = fn_code or ""
    allocs = detect_allocations(code)
    freed = detect_frees(code)
    escapes: List[Dict[str, Any]] = []
    unfreed: List[Dict[str, Any]] = []
    pure_local_leaks: List[str] = []

    seen_vars: Set[str] = set()
    for item in allocs:
        var = item["var"]
        if var in seen_vars:
            continue
        seen_vars.add(var)
        esc = classify_escape(code, var)
        escapes.append(esc)
        if var not in freed:
            entry = {**item, **esc}
            unfreed.append(entry)
            if not esc["escapes"]:
                pure_local_leaks.append(var)

    ubi = analyze_use_before_init(code)
    dangling_vars = list(dict.fromkeys(
        m.group(1) for m in _FREE_RE.finditer(code)
        if re.search(rf"\b{re.escape(m.group(1))}\b", code[m.end() :])
    ))

    return {
        "function_scope": True,
        "analysis_method": "lifetime_escape_m6",
        "allocations": allocs[:8],
        "alloc_count": len(allocs),
        "freed_vars": sorted(freed),
        "unfreed_allocs": unfreed[:6],
        "pure_local_leaks": pure_local_leaks,
        "pure_local_leak": bool(pure_local_leaks),
        "ownership_escapes": [e for e in escapes if e.get("escapes")],
        "ownership_transferred": any(e.get("escapes") for e in escapes),
        "escape_count": sum(1 for e in escapes if e.get("escapes")),
        "use_before_init": ubi,
        "use_before_init_detected": bool(ubi),
        "dangling_vars_after_free": dangling_vars[:4],
        "lifetime_dangling": bool(dangling_vars),
    }


def enrich_artifact_escape(
    art: Dict[str, Any],
    *,
    fn_code: str = "",
) -> Dict[str, Any]:
    """Ghidra artifact에 M6 escape 분석 병합."""
    if not (fn_code or "").strip():
        return art
    esc = analyze_lifetime_escape(fn_code)
    art["escape_analysis"] = esc
    art["escape_pure_local_leak"] = esc.get("pure_local_leak", False)
    art["escape_ownership_transferred"] = esc.get("ownership_transferred", False)
    art["use_before_init_detected"] = esc.get("use_before_init_detected", False)
    art["lifetime_dangling"] = esc.get("lifetime_dangling", False)
    return art


def refine_tier_with_escape(
    tier: Dict[str, Any],
    art: Dict[str, Any],
    *,
    profile: str = "uaf",
) -> Dict[str, Any]:
    """M6 — 수명/escape로 tier 정밀화."""
    esc = art.get("escape_analysis") or {}
    if not esc and not art.get("escape_pure_local_leak"):
        return tier

    current = tier.get("risk_tier", "none")
    reason = str(tier.get("tier_reason", ""))

    if profile == "uaf":
        # 순수 지역 누수 — tiered recall 강화
        if esc.get("pure_local_leak") and current in ("low", "none"):
            tier = {**tier, **_tier_payload_m6("med", f"{reason}+m6_pure_local_leak", esc)}
        # dangling + defuse — High 유지/강화는 M2가 담당; escape로 FP 완화
        if esc.get("ownership_transferred") and not esc.get("lifetime_dangling"):
            if current == "high" and not art.get("defuse_dangling_detected") and "dangling" not in reason:
                tier = {**tier, **_tier_payload_m6("med", f"{reason}+m6_ownership_escape", esc)}
        if esc.get("use_before_init_detected") and current in ("low", "none"):
            tier = {**tier, **_tier_payload_m6("med", f"{reason}+m6_use_before_init", esc)}
        if esc.get("lifetime_dangling") and art.get("defuse_dangling_detected") and current == "med":
            tier = {**tier, **_tier_payload_m6("high", f"{reason}+m6_lifetime_dangling", esc)}
    elif profile == "bof":
        # BOF 프로필: leak-like FP 완화만 (malloc+no free+escape)
        if esc.get("ownership_transferred") and esc.get("unfreed_allocs") and current == "high":
            if not art.get("defuse_taint_reaches_sink"):
                tier = {**tier, **_tier_payload_m6("med", f"{reason}+m6_leak_escape_fp", esc)}

    return tier


def _tier_payload_m6(tier: str, reason: str, esc: Dict[str, Any]) -> Dict[str, Any]:
    high = tier == "high"
    return {
        "risk_tier": tier,
        "ghidra_risk_tier": tier,
        "tier_reason": reason,
        "high_tier_signal": high,
        "tiered_recall_signal": tier in ("high", "med"),
        "escape_refined": True,
        "escape_pure_local_leak": esc.get("pure_local_leak", False),
        "escape_ownership_transferred": esc.get("ownership_transferred", False),
    }
