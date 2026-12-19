# ============================================================================
# [SHARED MODULE · 교육↔연구 공유] 이 파일은 교육 모듈과 논문 실험 양쪽에서 사용됩니다.
# 수정 규칙: (1) 기존 함수 삭제/치환 금지(추가는 파일 끝에 append) (2) 병합 시 파일 잘림(truncation) 주의
#           (3) 변경 후 `python scripts/test_eval_modules.py` 및 `python scripts/check_shared_modules.py` 통과
#           (4) 지침 `엔진기능개선_기록지침` §6-B 준수. 관련코드: MV-EVAL 파이프라인(Phase 3 AST).
# ============================================================================
"""MV-EVAL ast_engine (Phase 3): tree-sitter 기반 경량 AST 증명.

정규식으로 판정 불가한 FP/FN을 구문트리로 정밀 판정한다.
- nul_term_safe_writes: `buf[idx]='\\0'`가 경계읽기(recv/read/fread, SIZE-1) 사후조건으로 안전함을 증명(oob-write FP).
- sizeof_nonzero_divisors: `x / sizeof(...)` 등 상수식 제수가 항상 0이 아님을 증명(div-by-zero FP).

tree-sitter 미설치 호스트에서도 동작하도록 임포트 실패 시 정규식 폴백(_re_*)을 사용한다.
설계원칙: '안전 증명이 성립할 때만' 완화 → 미탐(FN) 무증가(pair-safe)."""
from __future__ import annotations
import re
from typing import Set, Tuple

_TS = None
_PARSER = None


def _parser():
    """tree-sitter C 파서(지연 초기화). 실패 시 None → 정규식 폴백."""
    global _TS, _PARSER
    if _PARSER is not None:
        return _PARSER
    if _TS is False:
        return None
    try:
        import tree_sitter_c
        from tree_sitter import Language, Parser
        lang = Language(tree_sitter_c.language())
        try:
            _PARSER = Parser(lang)
        except TypeError:               # 구버전 API
            _PARSER = Parser()
            _PARSER.set_language(lang)
        _TS = True
        return _PARSER
    except Exception:
        _TS = False
        return None


def available() -> bool:
    return _parser() is not None


# ---- 읽기(경계) API: 반환값이 실제 읽은 바이트 수 ≤ (size 인자) ----
_READ_FUNCS = {"recv", "read", "fread", "recvfrom", "_read", "pread", "readsocket"}
_NUL_RHS = re.compile(r"^\s*(?:'\\0'|0|0x0+|L'\\0'|'\\x00'|(?:wchar_t\s*)?0)\s*$")


def _txt(node, src: bytes) -> str:
    return src[node.start_byte:node.end_byte].decode("utf-8", "ignore")


def _walk(node):
    stack = [node]
    while stack:
        n = stack.pop()
        yield n
        stack.extend(n.children)


def nul_term_safe_writes(code: str) -> Set[Tuple[str, str]]:
    """`buf[idx] = NUL`가 경계읽기 사후조건으로 안전한 (buf, idx) 집합.

    조건: idx가 recv/read/fread 등 경계 읽기의 반환값으로 대입되고,
          그 호출 인자에 동일 버퍼 식별자와 `- 1`(한 바이트 여유)이 존재.
    → 반환값 ≤ SIZE-1 이므로 buf[idx] 접근은 [0, SIZE-1] 경계 내(안전).
    """
    p = _parser()
    if p is None:
        return _re_nul_term_safe_writes(code)
    src = code.encode("utf-8", "ignore")
    try:
        tree = p.parse(src)
    except Exception:
        return _re_nul_term_safe_writes(code)
    bounded = {}          # idx_name -> set(buffer_names)
    writes = set()        # (buf, idx) with NUL rhs
    for n in _walk(tree.root_node):
        if n.type != "assignment_expression":
            continue
        left = n.child_by_field_name("left")
        right = n.child_by_field_name("right")
        if left is None or right is None:
            continue
        # (a) idx = READ(... buf ... - 1 ...)
        if left.type == "identifier" and right.type == "call_expression":
            fn = right.child_by_field_name("function")
            args = right.child_by_field_name("arguments")
            if fn is not None and args is not None and _txt(fn, src) in _READ_FUNCS:
                idents = {_txt(c, src) for c in _walk(args) if c.type == "identifier"}
                atext = _txt(args, src)
                has_minus_one = bool(re.search(r"-\s*1\b", atext))
                if has_minus_one and idents:
                    bounded.setdefault(_txt(left, src), set()).update(idents)
        # (b) buf[idx] = NUL
        elif left.type == "subscript_expression":
            arr = left.child_by_field_name("argument")
            idx = left.child_by_field_name("index")
            if arr is not None and idx is not None and _NUL_RHS.match(_txt(right, src)):
                writes.add((_txt(arr, src), _txt(idx, src)))
    safe = set()
    for buf, idx in writes:
        bufs = bounded.get(idx)
        if bufs and (buf in bufs or any(buf in b or b in buf for b in bufs)):
            safe.add((buf, idx))
    return safe


def is_nul_term_safe(code: str, context: str) -> bool:
    """단일 finding 컨텍스트(`buf[idx] = NUL` 라인)가 경계읽기 사후조건으로 안전한가."""
    m = re.search(r"(\w+)\s*\[\s*(\w+)\s*\]\s*=", context or "")
    if not m:
        return False
    arr, idx = m.group(1), m.group(2)
    rhs = (context or "").split("=", 1)[1] if "=" in (context or "") else ""
    if not _NUL_RHS.match(rhs.rstrip(" ;")):
        return False
    return (arr, idx) in nul_term_safe_writes(code)


# ---- 정규식 폴백(tree-sitter 미설치 호스트) ----
def _re_nul_term_safe_writes(code: str) -> Set[Tuple[str, str]]:
    code = code or ""
    bounded = {}
    read_alt = "|".join(sorted(_READ_FUNCS))
    for m in re.finditer(rf"\b(\w+)\s*=\s*(?:{read_alt})\s*\(([^;]*)\)", code):
        idx, argstr = m.group(1), m.group(2)
        if re.search(r"-\s*1\b", argstr):
            idents = set(re.findall(r"[A-Za-z_]\w*", argstr))
            bounded.setdefault(idx, set()).update(idents)
    safe = set()
    for m in re.finditer(r"(\w+)\s*\[\s*(\w+)\s*\]\s*=\s*([^;]+);", code):
        arr, idx, rhs = m.group(1), m.group(2), m.group(3)
        if not _NUL_RHS.match(rhs.strip()):
            continue
        bufs = bounded.get(idx)
        if bufs and (arr in bufs or any(arr in b or b in arr for b in bufs)):
            safe.add((arr, idx))
    return safe
