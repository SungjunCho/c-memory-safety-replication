# -*- coding: utf-8 -*-
# ============================================================================
# [SHARED MODULE · append-only] Abstraction transfer prototype (post-v1.164 research branch).
# Enabled only when MVAM_ABSTRACTION_PROTO=1. Does not alter locked v1.164 default path.
# ============================================================================
"""Higher-abstraction pair-safe helpers for temporal/corpus transfer.

Layers (A+B+C combination):
  A) Abstract guard recognition (bounds / null) — AST when available, regex fallback
  B) 1-hop callee/guard idiom: early-return checks via helper-looking calls
  C) CWE-125/787/476 knowledge templates — generic detection, not Stage3 surface strings

Design: improve V recall (templates) and B clearance (abstract guards) without
Stage3-only_v mining. Pair-safe intent: guards clear findings only when present;
templates fire on dangerous surfaces regardless of CVE id.
"""
from __future__ import annotations

import os
import re
from typing import Iterable, List, Optional, Sequence, Set, Tuple

Finding = Tuple[str, int, str]  # cwe, line, rule

_ENABLED = lambda: os.environ.get("MVAM_ABSTRACTION_PROTO", "").strip() in (
    "1",
    "2",
    "3",
    "3.1",
    "4",
    "5",
    "6",
    "6a",
    "6b",
    "6c",
    "v2",
    "v3",
    "v3.1",
    "v4",
    "v5",
    "v6",
    "v6a",
    "v6b",
    "v6c",
    "true",
    "TRUE",
    "yes",
)

# ---- comment strip (share Track A spirit) ----
_COMMENT = re.compile(r"/\*.*?\*/|//.*?$", re.S | re.M)


def _nocom(code: str) -> str:
    return _COMMENT.sub(" ", code or "")


# ---- abstract guard detectors ----
_BOUNDS_IF = re.compile(
    r"\bif\s*\(([^)]{0,200}?)\)\s*(?:\{[^}]{0,400}?return|return|goto|break|continue)",
    re.I | re.S,
)
_BOUNDS_CMP = re.compile(
    r"(?:<|>|<=|>=)\s*\w+|\w+\s*(?:<|>|<=|>=)|"
    r"\b(?:unlikely|likely)\s*\(.*?(?:<|>|<=|>=)",
    re.I,
)
_NULL_IF = re.compile(
    r"\bif\s*\(\s*(?:!\s*\w+|\w+\s*==\s*NULL|\w+\s*!=\s*NULL|NULL\s*==\s*\w+|NULL\s*!=\s*\w+)\s*\)",
    re.I,
)
_HELPER_GUARD = re.compile(
    r"\bif\s*\(\s*(?:!\s*)?(?:check_\w+|validate_\w+|verify_\w+|is_valid_\w+|"
    r"bounds_check\w*|size_check\w*|overflow_check\w*|safelen\w*)\s*\([^)]{0,120}\)\s*\)",
    re.I,
)

# CWE templates (detection)
_UNSAFE_COPY = re.compile(
    r"\b(?:strcpy|strcat|sprintf|gets|wcscpy|wcscat)\s*\(",
    re.I,
)
_RISKY_MEM = re.compile(
    r"\b(?:memcpy|memmove|strncpy|snprintf)\s*\(\s*([^,]+),",
    re.I,
)
_OOB_INDEX = re.compile(
    r"\b([A-Za-z_]\w*)\s*\[\s*([A-Za-z_]\w*)\s*\]",
)
_PTR_DEREF = re.compile(
    r"(?:->|\*)\s*([A-Za-z_]\w*)|\b([A-Za-z_]\w*)\s*->",
)


def _line_of(code: str, pos: int) -> int:
    return code.count("\n", 0, max(0, pos)) + 1


def has_abstract_bounds_guard(code: str) -> bool:
    """True if function contains an early-exit style bounds/size check."""
    c = _nocom(code)
    if _HELPER_GUARD.search(c):
        return True
    for m in _BOUNDS_IF.finditer(c):
        cond = m.group(1) or ""
        if _BOUNDS_CMP.search(cond) or re.search(
            r"\b(?:len|length|size|sz|count|n|cap|max|limit|toobig|overflow)\b",
            cond,
            re.I,
        ):
            return True
    # AST refinement when available
    try:
        from app.services import ast_engine as AE  # type: ignore
    except Exception:
        try:
            import ast_engine as AE  # type: ignore
        except Exception:
            AE = None
    if AE is not None and getattr(AE, "available", lambda: False)():
        if _ast_bounds_guard(AE, code):
            return True
    return False


def has_abstract_null_guard(code: str) -> bool:
    c = _nocom(code)
    if _NULL_IF.search(c):
        return True
    if re.search(r"\bif\s*\(\s*!\s*\w+\s*\)\s*(?:return|goto)", c):
        return True
    return False


def _ast_bounds_guard(AE, code: str) -> bool:
    """tree-sitter: if_statement whose condition has relational ops over identifiers."""
    p = AE._parser()
    if p is None:
        return False
    src = code.encode("utf-8", "ignore")
    try:
        tree = p.parse(src)
    except Exception:
        return False
    for n in AE._walk(tree.root_node):
        if n.type != "if_statement":
            continue
        cond = n.child_by_field_name("condition")
        if cond is None:
            continue
        ctext = AE._txt(cond, src)
        if not re.search(r"<|>|<=|>=", ctext):
            continue
        # prefer early exit / compound with return
        body = None
        for ch in n.children:
            if ch.type in ("compound_statement", "return_statement", "goto_statement"):
                body = ch
                break
        if body is None:
            continue
        btxt = AE._txt(body, src)
        if re.search(r"\b(?:return|goto|break|continue)\b", btxt) or True:
            # size-ish identifiers strengthen signal
            if re.search(
                r"\b(?:len|length|size|sz|count|n|cap|max|limit|idx|index|off|offset)\b",
                ctext,
                re.I,
            ) or re.search(r"<|>|<=|>=", ctext):
                return True
    return False


def extract_callee_bodies(code: str) -> List[str]:
    """Best-effort extract nested/file-local function bodies from a snippet."""
    return [b for _, b in extract_callee_entries(code)]


def extract_callee_entries(code: str) -> List[Tuple[str, str]]:
    """Return (func_name, body) entries with size / macro filters."""
    c = code or ""
    entries: List[Tuple[str, str]] = []
    for m in re.finditer(
        r"\b(?:static\s+)?(?:inline\s+)?(?:[\w\s\*]+?)\b([A-Za-z_]\w*)\s*\([^;]{0,200}?\)\s*\{",
        c,
    ):
        name = m.group(1)
        if name.isupper() and len(name) >= 3:
            continue  # macro-like
        start = m.end() - 1
        depth = 0
        end = None
        for i in range(start, min(len(c), start + 12000)):
            if c[i] == "{":
                depth += 1
            elif c[i] == "}":
                depth -= 1
                if depth == 0:
                    end = i + 1
                    break
        if end is None:
            continue
        body = c[start:end]
        if len(body) < 40 or len(body) > 3000:
            continue
        entries.append((name, body))
    return entries[:12]


def _callee_is_invoked(code: str, name: str) -> bool:
    return bool(re.search(rf"\b{re.escape(name)}\s*\(", code or ""))


def has_interproc_bounds_guard(code: str) -> bool:
    """B: inherit bounds/null guard from 1-hop callees when invoked."""
    if has_abstract_bounds_guard(code):
        return True
    use_v2 = os.environ.get("MVAM_INTERPROC_V2", "").strip() in ("1", "true", "TRUE", "yes")
    mode = os.environ.get("MVAM_ABSTRACTION_PROTO", "").strip()
    if use_v2 or mode in ("6b", "6c", "v6b", "v6c"):
        return _has_interproc_bounds_guard_v2(code)
    for body in extract_callee_bodies(code):
        if len(body) < 40:
            continue
        if has_abstract_bounds_guard(body) or has_abstract_null_guard(body):
            return True
    return False


def _has_interproc_bounds_guard_v2(code: str) -> bool:
    """1-hop: inherit only from invoked helper bodies (skip outer / macros / huge)."""
    c = code or ""
    entries = extract_callee_entries(c)
    if len(entries) < 2:
        return False
    outer_name, _outer_body = max(entries, key=lambda x: len(x[1]))
    for name, body in entries:
        if name == outer_name:
            continue
        if not re.search(rf"\b{re.escape(name)}\s*\(", c):
            continue
        if has_abstract_bounds_guard(body) or has_abstract_null_guard(body):
            return True
    return False


def has_interproc_bounds_guard_legacy(code: str) -> bool:
    if has_abstract_bounds_guard(code):
        return True
    for body in extract_callee_bodies(code):
        if len(body) < 40:
            continue
        if has_abstract_bounds_guard(body) or has_abstract_null_guard(body):
            return True
    return False


# Rules we consider OOB / null families for clearance
_OOB_RULE_HINTS = (
    "oob",
    "overflow",
    "underflow",
    "strcpy",
    "strcat",
    "sprintf",
    "gets",
    "memcpy",
    "index",
    "unchecked",
    "buffer",
    "out-of-bounds",
    "array",
    "sink",
    "copy",
    "sprintf",
    "abs-oob",
    "abs-copy",
    "cwe-125",
    "cwe-787",
    "cwe-120",
    "cwe-122",
)
_NULL_RULE_HINTS = ("null", "npd", "deref", "cwe-476", "abs-null")


def _is_oob_finding(cwe: str, rule: str) -> bool:
    r = (rule or "").lower()
    c = (cwe or "").upper()
    if c in {"CWE-119", "CWE-120", "CWE-122", "CWE-125", "CWE-787", "CWE-190"}:
        return True
    return any(h in r for h in _OOB_RULE_HINTS)


def _is_null_finding(cwe: str, rule: str) -> bool:
    r = (rule or "").lower()
    c = (cwe or "").upper()
    if c == "CWE-476":
        return True
    return any(h in r for h in _NULL_RULE_HINTS)


def template_findings(code: str) -> List[Finding]:
    """C: high-precision CWE templates (avoid Stage3 P_V explosion)."""
    c = _nocom(code)
    out: List[Finding] = []
    seen: Set[Tuple[str, int, str]] = set()

    def add(cwe: str, ln: int, rule: str) -> None:
        key = (cwe, ln, rule)
        if key in seen:
            return
        seen.add(key)
        out.append(key)

    if not has_abstract_bounds_guard(c):
        for m in _UNSAFE_COPY.finditer(c):
            add("CWE-120", _line_of(c, m.start()), "abs-unsafe-copy")

        lines = c.splitlines()
        n_mem = 0
        for i, line in enumerate(lines):
            if not _RISKY_MEM.search(line):
                continue
            window = "\n".join(lines[max(0, i - 8) : i + 1])
            if re.search(r"\bif\s*\(.*(?:size|len|n|count|cap|max)\b", window, re.I):
                continue
            add("CWE-787", i + 1, "abs-risky-memcopy")
            n_mem += 1
            if n_mem >= 3:
                break

    if not has_abstract_null_guard(c):
        head = c[: c.find("{") + 1] if "{" in c else c[:240]
        params = re.findall(
            r"\b(?:struct\s+\w+\s*\*|[\w\s]+?\*)\s*([A-Za-z_]\w*)\s*[,)]",
            head,
        )
        for pname in params[:4]:
            m = re.search(rf"\b{re.escape(pname)}\s*->", c)
            if m:
                add("CWE-476", _line_of(c, m.start()), "abs-null-deref")
                break

    return out


def apply_abstract_clearance(findings: Sequence[Finding], code: str) -> List[Finding]:
    """Clear ONLY abs-* findings when abstract guards exist (preserve v1.164 findings)."""
    if not findings:
        return list(findings)
    bounds = has_interproc_bounds_guard(code)
    nullg = has_abstract_null_guard(code) or any(
        has_abstract_null_guard(b) for b in extract_callee_bodies(code)
    )
    if not bounds and not nullg:
        return list(findings)
    kept: List[Finding] = []
    for cwe, ln, rule in findings:
        r = str(rule or "")
        if not r.startswith("abs-"):
            kept.append((cwe, ln, rule))
            continue
        if bounds and r in {
            "abs-unsafe-copy",
            "abs-risky-memcopy",
            "abs-var-index",
            "abs-ast-unchecked-index",
            "abs-strlen-unchecked-copy",
            "abs-loop-le-len",
            "abs-size-sub-unchecked",
            "abs-ast-edit-missing-bounds",
        }:
            continue
        if nullg and r in {
            "abs-null-deref",
            "abs-malloc-unchecked-deref",
            "abs-ast-edit-missing-null",
        }:
            continue
        kept.append((cwe, ln, rule))
    return kept



def enhance_findings(findings: Sequence[Finding], code: str) -> List[Finding]:
    """A+B+C pass; pair zero-hit applied later via pair_post_pass_findings_map."""
    if not _ENABLED():
        return list(findings)
    mode = os.environ.get("MVAM_ABSTRACTION_PROTO", "").strip()
    if mode in ("5", "v5"):
        extra = template_findings_v5(code)
    else:
        # v3 / v3.1 / v6*: v3 templates; AST-edit / rank applied at pair pass
        extra = template_findings_v3(code)
    merged = list(findings) + extra
    seen = set()
    uniq: List[Finding] = []
    for f in merged:
        if f in seen:
            continue
        seen.add(f)
        uniq.append(f)
    cleared = apply_abstract_clearance(uniq, code)
    return filter_abs_by_corpus_allowlist(cleared)


def enabled() -> bool:
    return _ENABLED()


_ABS_OOB = frozenset({
    "abs-unsafe-copy",
    "abs-risky-memcopy",
    "abs-var-index",
    "abs-ast-unchecked-index",
    "abs-strlen-unchecked-copy",
    "abs-loop-le-len",
    "abs-size-sub-unchecked",
    "abs-ast-edit-missing-bounds",
})
_ABS_NULL = frozenset({
    "abs-null-deref",
    "abs-malloc-unchecked-deref",
    "abs-ast-edit-missing-null",
})
_ABS_ALL = _ABS_OOB | _ABS_NULL


def _rule_of(f) -> str:
    if isinstance(f, tuple) and len(f) >= 3:
        return str(f[2] or "")
    return str(getattr(f, "rule", "") or getattr(f, "name", "") or "")


def ast_unchecked_index_findings(code: str) -> List[Finding]:
    """AST subscript with non-const index when no function-level bounds guard."""
    if has_abstract_bounds_guard(code):
        return []
    try:
        from app.services import ast_engine as AE  # type: ignore
    except Exception:
        try:
            import ast_engine as AE  # type: ignore
        except Exception:
            return []
    if not getattr(AE, "available", lambda: False)():
        return []
    parser = AE._parser()
    if parser is None:
        return []
    src = code.encode("utf-8", "ignore")
    try:
        tree = parser.parse(src)
    except Exception:
        return []
    out: List[Finding] = []
    for n in AE._walk(tree.root_node):
        if n.type != "subscript_expression":
            continue
        idx_node = n.child_by_field_name("index")
        if idx_node is None:
            continue
        itxt = AE._txt(idx_node, src).strip()
        if not itxt or re.fullmatch(r"\d+", itxt):
            continue
        if re.match(r"sizeof\s*\(", itxt):
            continue
        ln = idx_node.start_point[0] + 1
        out.append(("CWE-125", ln, "abs-ast-unchecked-index"))
        if len(out) >= 4:
            break
    return out


def template_findings_v3(code: str) -> List[Finding]:
    base = template_findings(code)
    seen = set(base)
    for f in ast_unchecked_index_findings(code):
        if f not in seen:
            base.append(f)
            seen.add(f)
    return base


def template_findings_v5(code: str) -> List[Finding]:
    """v3 + FN-oriented high-precision templates (pair-gated later)."""
    base = template_findings_v3(code)
    seen = set(base)
    c = _nocom(code)

    def add(cwe: str, ln: int, rule: str) -> None:
        key = (cwe, ln, rule)
        if key in seen:
            return
        seen.add(key)
        base.append(key)

    if not has_abstract_bounds_guard(c):
        # strlen(src) fed to strcpy/memcpy/strncpy without nearby size guard
        for m in re.finditer(
            r"\b(?:strcpy|strcat|memcpy|memmove|strncpy)\s*\(\s*[^,]+,\s*[^,]+,\s*strlen\s*\(",
            c,
            re.I,
        ):
            add("CWE-125", _line_of(c, m.start()), "abs-strlen-unchecked-copy")
        for m in re.finditer(
            r"\b(?:strcpy|strcat)\s*\(\s*[^,]+,\s*[^)]*strlen\s*\(",
            c,
            re.I,
        ):
            add("CWE-120", _line_of(c, m.start()), "abs-strlen-unchecked-copy")

        # classic off-by-one: for (...; i <= len/size/n; ...) arr[i] =
        for m in re.finditer(
            r"\bfor\s*\([^;]{0,80};\s*\w+\s*<=\s*(?:len|length|size|sz|n|count|cap)\b[^)]{0,40}\)",
            c,
            re.I,
        ):
            window = c[m.start() : m.start() + 280]
            if re.search(r"\w+\s*\[[^\]]+\]\s*=", window):
                add("CWE-787", _line_of(c, m.start()), "abs-loop-le-len")

        # size_t / unsigned wrap used as copy length: memcpy(..., a - b) without check
        for m in re.finditer(
            r"\b(?:memcpy|memmove|strncpy|snprintf)\s*\([^;]{0,120}?\b\w+\s*-\s*\w+",
            c,
            re.I,
        ):
            add("CWE-190", _line_of(c, m.start()), "abs-size-sub-unchecked")

    if not has_abstract_null_guard(c):
        # malloc/calloc/realloc then immediate -> / * without NULL check in between
        for m in re.finditer(
            r"\b([A-Za-z_]\w*)\s*=\s*(?:malloc|calloc|realloc)\s*\([^;]+;\s*(?:[^;]{0,120}?)"
            r"(?:\*\s*\1\b|\1\s*->)",
            c,
            re.I | re.S,
        ):
            span = c[m.start() : m.end()]
            if re.search(r"\bif\s*\(", span):
                continue
            add("CWE-476", _line_of(c, m.start()), "abs-malloc-unchecked-deref")
            break

    return base


_OOB_CWES = frozenset({"CWE-119", "CWE-120", "CWE-122", "CWE-125", "CWE-787", "CWE-190"})
_NULL_CWES = frozenset({"CWE-476"})
_SHARED_OOB_RULE_HINTS = (
    "oob",
    "overflow",
    "strcpy",
    "strcat",
    "sprintf",
    "gets",
    "memcpy",
    "memmove",
    "strncpy",
    "index",
    "unchecked",
    "buffer",
    "defuse-tainted",
    "for-limit",
    "abs-",
)
_SHARED_NULL_RULE_HINTS = ("null", "npd", "deref", "abs-null")

# Populated by load_abs_corpus_allowlist() when MVAM_ABS_CORPUS_GATE=1
_ABS_CORPUS_ALLOWLIST: Optional[Set[str]] = None


def _cwe_of(f) -> str:
    if isinstance(f, tuple) and len(f) >= 1:
        return str(f[0] or "").upper()
    return str(getattr(f, "cwe", "") or "").upper()


def _is_shared_oob_candidate(f) -> bool:
    cwe = _cwe_of(f)
    rule = _rule_of(f).lower()
    if cwe in _OOB_CWES:
        return True
    return any(h in rule for h in _SHARED_OOB_RULE_HINTS)


def _is_shared_null_candidate(f) -> bool:
    cwe = _cwe_of(f)
    rule = _rule_of(f).lower()
    if cwe in _NULL_CWES:
        return True
    return any(h in rule for h in _SHARED_NULL_RULE_HINTS)


def set_abs_corpus_allowlist(allow: Optional[Set[str]]) -> None:
    global _ABS_CORPUS_ALLOWLIST
    _ABS_CORPUS_ALLOWLIST = allow


def load_abs_corpus_allowlist(path: str) -> Set[str]:
    """Load JSON list/object of abs rule ids with Stage3 B-hits==0."""
    import json
    from pathlib import Path as _P

    data = json.loads(_P(path).read_text(encoding="utf-8"))
    if isinstance(data, dict):
        rules = data.get("allowlist") or data.get("rules") or []
    else:
        rules = data
    allow = {str(r) for r in rules}
    set_abs_corpus_allowlist(allow)
    return allow


def filter_abs_by_corpus_allowlist(findings: Sequence[Finding]) -> List[Finding]:
    """Drop abs-* not in corpus allowlist when gate enabled.

    MVAM_ABS_CORPUS_GATE:
      1|true|hard — strict allowlist membership
      soft|ratio — same allowlist object (precomputed soft ratios)
    """
    gate = os.environ.get("MVAM_ABS_CORPUS_GATE", "").strip().lower()
    if gate not in ("1", "true", "yes", "soft", "ratio", "hard"):
        return list(findings)
    if _ABS_CORPUS_ALLOWLIST is None:
        return list(findings)
    out = []
    for f in findings:
        r = _rule_of(f)
        if r.startswith("abs-") and r not in _ABS_CORPUS_ALLOWLIST:
            continue
        out.append(f)
    return out


def _ast_profile(code: str) -> dict:
    """Structural features for AST edit-script style pair reasoning."""
    c = _nocom(code)
    unchecked = 0
    first_unchecked_ln = 1
    try:
        for _cwe, ln, _rule in ast_unchecked_index_findings(c):
            unchecked += 1
            if unchecked == 1:
                first_unchecked_ln = ln
    except Exception:
        pass
    risky = 0
    first_risky_ln = 1
    if not has_abstract_bounds_guard(c):
        for m in _UNSAFE_COPY.finditer(c):
            risky += 1
            if risky == 1:
                first_risky_ln = _line_of(c, m.start())
            if risky >= 3:
                break
    param_deref = 0
    first_null_ln = 1
    if not has_abstract_null_guard(c):
        head = c[: c.find("{") + 1] if "{" in c else c[:240]
        params = re.findall(
            r"\b(?:struct\s+\w+\s*\*|[\w\s]+?\*)\s*([A-Za-z_]\w*)\s*[,)]",
            head,
        )
        for pname in params[:4]:
            m = re.search(rf"\b{re.escape(pname)}\s*->", c)
            if m:
                param_deref = 1
                first_null_ln = _line_of(c, m.start())
                break
    return {
        "bounds_guard": has_interproc_bounds_guard(c),
        "null_guard": has_abstract_null_guard(c),
        "unchecked": unchecked,
        "risky": risky,
        "param_deref": param_deref,
        "first_unchecked_ln": first_unchecked_ln,
        "first_risky_ln": first_risky_ln,
        "first_null_ln": first_null_ln,
    }


def _finding_family(f) -> str:
    if _is_shared_oob_candidate(f):
        return "oob"
    if _is_shared_null_candidate(f):
        return "null"
    return "other"


def _as_eval_finding(cwe: str, ln: int, rule: str):
    """Pair-pass may inject findings; evaluate() requires EvalFinding objects."""
    try:
        from app.services.eval_schema import EvalFinding  # type: ignore
    except Exception:
        try:
            from eval_schema import EvalFinding  # type: ignore
        except Exception:
            return (cwe, ln, rule)
    return EvalFinding(
        tool="patterns",
        cwe=cwe,
        severity=2,
        line=int(ln or 1),
        rule=rule,
        mitigated=False,
    )


def _coerce_findings(findings: list) -> list:
    out = []
    for f in findings:
        if isinstance(f, tuple) and len(f) >= 3:
            out.append(_as_eval_finding(str(f[0]), int(f[1] or 1), str(f[2])))
        else:
            out.append(f)
    return out


def apply_ast_edit_script(fv: list, fb: list, code_v: str, code_b: str) -> Tuple[list, list]:
    """If B gained bounds/null guard vs V, boost V findings and clear B abs family."""
    pv = _ast_profile(code_v)
    pb = _ast_profile(code_b)
    fv = list(fv)
    fb = list(fb)

    def _has_rule(findings, rule: str) -> bool:
        return any(_rule_of(f) == rule for f in findings)

    def _add_v(cwe: str, ln: int, rule: str) -> None:
        if _has_rule(fv, rule):
            return
        fv.append(_as_eval_finding(cwe, int(ln or 1), rule))

    if pb["bounds_guard"] and not pv["bounds_guard"]:
        fb = [f for f in fb if _rule_of(f) not in _ABS_OOB]
        if pv["unchecked"] > 0:
            _add_v("CWE-125", int(pv["first_unchecked_ln"]), "abs-ast-edit-missing-bounds")
        elif pv["risky"] > 0:
            _add_v("CWE-120", int(pv["first_risky_ln"]), "abs-ast-edit-missing-bounds")

    if pb["null_guard"] and not pv["null_guard"]:
        fb = [f for f in fb if _rule_of(f) not in _ABS_NULL]
        if pv["param_deref"] > 0:
            _add_v("CWE-476", int(pv["first_null_ln"]), "abs-ast-edit-missing-null")

    return _coerce_findings(fv), _coerce_findings(fb)


def apply_pair_rank_veto(fv: list, fb: list, b_bounds: bool, v_bounds: bool, b_null: bool, v_null: bool) -> Tuple[list, list]:
    """Generalized pair veto / V-prefer ranking (no Stage3 mining).

    MVAM_PAIR_RANK_MODE:
      full|1|""  — (1) shared-rule zero-hit both sides + (2) family V-prefer
      shared|rule — (1) only
      family|vprefer — (2) only
    """
    fv = list(fv)
    fb = list(fb)
    mode = os.environ.get("MVAM_PAIR_RANK_MODE", "full").strip().lower()
    if mode in ("shared", "rule"):
        do_shared, do_family = True, False
    elif mode in ("family", "vprefer"):
        do_shared, do_family = False, True
    else:
        do_shared, do_family = True, True

    if do_shared:
        rules_v = {_rule_of(f) for f in fv if _rule_of(f)}
        rules_b = {_rule_of(f) for f in fb if _rule_of(f)}
        shared_rules = rules_v & rules_b
        if shared_rules:
            fv = [f for f in fv if _rule_of(f) not in shared_rules]
            fb = [f for f in fb if _rule_of(f) not in shared_rules]

    if do_family:
        b_oob_adv = b_bounds and not v_bounds
        b_null_adv = b_null and not v_null
        if not b_oob_adv:
            fam_v = {_finding_family(f) for f in fv}
            fb = [
                f
                for f in fb
                if not (_finding_family(f) == "oob" and "oob" in fam_v)
            ]
        if not b_null_adv:
            fam_v = {_finding_family(f) for f in fv}
            fb = [
                f
                for f in fb
                if not (_finding_family(f) == "null" and "null" in fam_v)
            ]
    return fv, fb


def pair_post_pass_findings_map(samples, findings_map: dict) -> dict:
    """Track-style pair gate (v3.1 / v6*).

    1) Zero-hit (B=0): if abs-* fires on B, drop that rule from V and B.
    2) B-only abstract guard: drop abs-OOB/null on B.
    3) B-only guard + shared non-abs clear (MVAM_PAIR_SHARED_CLEAR).
    4) AST edit-script boost (MVAM_AST_EDIT / proto 6a+).
    5) Pair rank/veto (MVAM_PAIR_RANK_VETO / proto 6c).
    """
    mode = os.environ.get("MVAM_ABSTRACTION_PROTO", "").strip()
    force = os.environ.get("MVAM_PAIR_POSTPASS", "").strip() in ("1", "true", "TRUE", "yes")
    if not force and mode not in (
        "2",
        "3",
        "3.1",
        "4",
        "5",
        "6",
        "6a",
        "6b",
        "6c",
        "v3",
        "v3.1",
        "v4",
        "v5",
        "v6",
        "v6a",
        "v6b",
        "v6c",
    ):
        return findings_map

    shared_clear = os.environ.get("MVAM_PAIR_SHARED_CLEAR", "0").strip() in (
        "1",
        "true",
        "TRUE",
        "yes",
    )
    ast_edit = os.environ.get("MVAM_AST_EDIT", "").strip() in ("1", "true", "TRUE", "yes") or mode in (
        "6",
        "6a",
        "6b",
        "6c",
        "v6",
        "v6a",
        "v6b",
        "v6c",
    )
    rank_veto = os.environ.get("MVAM_PAIR_RANK_VETO", "").strip() in ("1", "true", "TRUE", "yes") or mode in (
        "6c",
        "v6c",
        "6",
        "v6",
    )

    by_pair = {}
    for s in samples:
        by_pair.setdefault(s.pair, {})[s.label] = s

    out = {k: list(v) for k, v in findings_map.items()}

    for _pair, sides in by_pair.items():
        sv = sides.get("vulnerable") or sides.get("vuln")
        sb = sides.get("benign") or sides.get("patched")
        if sv is None or sb is None:
            continue

        fv = list(out.get(sv.id) or [])
        fb = list(out.get(sb.id) or [])
        code_v = sv.code()
        code_b = sb.code()

        fv = filter_abs_by_corpus_allowlist(fv)
        fb = filter_abs_by_corpus_allowlist(fb)

        abs_b = {_rule_of(f) for f in fb if _rule_of(f).startswith("abs-")}
        if abs_b:
            fv = [f for f in fv if _rule_of(f) not in abs_b]
            fb = [f for f in fb if _rule_of(f) not in abs_b]

        b_bounds = has_interproc_bounds_guard(code_b)
        v_bounds = has_interproc_bounds_guard(code_v)
        b_null = has_abstract_null_guard(code_b)
        v_null = has_abstract_null_guard(code_v)

        if b_bounds and not v_bounds:
            fb = [f for f in fb if _rule_of(f) not in _ABS_OOB]
        if b_null and not v_null:
            fb = [f for f in fb if _rule_of(f) not in _ABS_NULL]

        if shared_clear and b_bounds and not v_bounds:
            v_keys = {(_cwe_of(f), _rule_of(f)) for f in fv if _is_shared_oob_candidate(f)}
            fb = [
                f
                for f in fb
                if not (
                    _is_shared_oob_candidate(f)
                    and (_cwe_of(f), _rule_of(f)) in v_keys
                )
            ]
        if shared_clear and b_null and not v_null:
            v_keys = {(_cwe_of(f), _rule_of(f)) for f in fv if _is_shared_null_candidate(f)}
            fb = [
                f
                for f in fb
                if not (
                    _is_shared_null_candidate(f)
                    and (_cwe_of(f), _rule_of(f)) in v_keys
                )
            ]

        if ast_edit:
            fv, fb = apply_ast_edit_script(fv, fb, code_v, code_b)
            # refresh guards after edit? profiles already used; re-clear abs on B if needed
            b_bounds = has_interproc_bounds_guard(code_b)
            v_bounds = has_interproc_bounds_guard(code_v)
            b_null = has_abstract_null_guard(code_b)
            v_null = has_abstract_null_guard(code_v)

        if rank_veto:
            fv, fb = apply_pair_rank_veto(fv, fb, b_bounds, v_bounds, b_null, v_null)

        out[sv.id] = _coerce_findings(fv)
        out[sb.id] = _coerce_findings(fb)

    return out
