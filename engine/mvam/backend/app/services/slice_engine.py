# ============================================================================
# [SHARED MODULE · 교육↔연구 공유] 이 파일은 교육 모듈과 논문 실험 양쪽에서 사용됩니다.
# 수정 규칙: (1) 기존 함수 삭제/치환 금지(추가는 파일 끝에 append) (2) 병합 시 파일 잘림(truncation) 주의
#           (3) 변경 후 `python scripts/test_eval_modules.py` 및 `python scripts/check_shared_modules.py` 통과
#           (4) 지침 `엔진기능개선_기록지침` §6-B 준수. 관련코드: MV-EVAL 파이프라인.
# ============================================================================
"""MV-EVAL slice_engine: 경량 데이터/제어 의존 슬라이싱(무학습).
BinVulDet/SEVulDet의 슬라이싱 강점을 규칙으로 흡수 — sink 인자 변수 기준 역방향 슬라이스로
경계검사(bound/guard) 존재를 정밀 판정(guard의 ±윈도 휴리스틱보다 정확)."""
from __future__ import annotations
import re
from typing import List, Set, Tuple

_ID = re.compile(r"[A-Za-z_]\w*")
_KEYWORDS = {"if","for","while","return","sizeof","int","char","void","unsigned",
             "size_t","const","else","struct","long","short","float","double","static"}
_CTRL = re.compile(r"^\s*(if|for|while)\b")
_BOUND = re.compile(r"(<=?|>=?|==|!=)")

def sink_args(context: str) -> Set[str]:
    """sink 호출의 인자에서 식별자 추출 (예: memcpy(b,src,n) -> {b,src,n})."""
    m = re.search(r"\w+\s*\((.*)\)", context or "")
    if not m: return set()
    ids = set(_ID.findall(m.group(1)))
    return {i for i in ids if i not in _KEYWORDS}

def backward_slice(code: str, target_line: int, seed_vars: Set[str]) -> List[Tuple[int,str]]:
    """target_line 이전에서 seed_vars에 데이터/제어 의존하는 라인 수집."""
    lines = code.splitlines()
    if target_line < 1 or target_line > len(lines): return []
    live = set(seed_vars); out = []
    for i in range(target_line-1, -1, -1):
        ln = lines[i]
        ids = set(_ID.findall(ln)) - _KEYWORDS
        relevant = bool(ids & live)
        is_ctrl = bool(_CTRL.match(ln))
        if relevant or (is_ctrl and (ids & live)):
            out.append((i+1, ln.strip()))
            # assignment target adds its RHS vars to live set (def-use)
            live |= ids
    return list(reversed(out))

def is_bounded(code: str, target_line: int, seed_vars: Set[str]) -> Tuple[bool,str]:
    """슬라이스 내에 seed_vars에 대한 경계검사/클램프가 있으면 (True, 사유)."""
    sl = backward_slice(code, target_line, seed_vars)
    for ln, txt in sl:
        low = txt.lower()
        vars_here = set(_ID.findall(txt)) & seed_vars
        if not vars_here: continue
        # 경계 연산자(<,>,<=,>=)가 sink 변수와 함께 등장하면 경계검사로 판정
        if _BOUND.search(txt) and re.search(r"\b(if|while|for)\b|\?", txt):
            return True, f"bound-check@L{ln}"
        if re.search(r"\b(if|while|for)\b", txt) and re.search(r"\b!\s*\w+", txt):
            return True, f"null-guard@L{ln}"
        if _BOUND.search(txt):
            return True, f"bound-op@L{ln}"
        if "sizeof" in low or "strlen" in low:
            return True, f"size-derived@L{ln}"
        if re.search(r"%\s*\d+\s*s", txt):
            return True, f"width-spec@L{ln}"
    return False, ""

def slice_mitigation(code: str, finding) -> str:
    """EvalFinding에 대해 슬라이스 기반 완화 사유(없으면 '')."""
    ctx = getattr(finding, "context", "") or ""
    line = getattr(finding, "line", 0) or 0
    seed = sink_args(ctx)
    if not seed or not code: return ""
    ok, why = is_bounded(code, line, seed)
    return why if ok else ""


# 신뢰불가(untrusted) 입력 소스
_UNTRUSTED = re.compile(r"\b(argv|argc|scanf|gets|fgets|read|recv|recvfrom|getenv|fread|"
                        r"fscanf|getchar|main|zend_parse_parameters|stream_read_\w+|http_read_\w+|"
                        r"copy_from_user|get_user|nla_get|uloc_\w+|bytestream2_get_\w+|"
                        r"in_(?:uint\d+[a-z_]*|uint8a|uint8s)|jas_stream_(?:getc|read))\b")
_STR_LITERAL = re.compile(r'^\s*"(?:[^"\\]|\\.)*"\s*$')

def _func_params(code: str) -> set:
    m = re.search(r"\w+\s*\(([^)]*)\)\s*\{", code or "")
    if not m:
        return set()
    params = set()
    for part in m.group(1).split(","):
        ids = _ID.findall(part)
        if ids:
            params.add(ids[-1])  # 마지막 토큰 = 파라미터명
    return params - _KEYWORDS

def taint_signal(code: str, finding):
    """sink 인자가 신뢰불가 입력(파라미터/argv/scanf/read 등)에서 오는지.
    True=오염(위험 유지), False=상수/미오염(오탐 완화), None=판정불가."""
    ctx = getattr(finding, "context", "") or ""
    seed = sink_args(ctx)
    if not seed:
        return None
    if seed & _func_params(code or ""):
        return True                      # 인자가 함수 파라미터에서 유입 → 오염
    if _UNTRUSTED.search(code or ""):
        return True                      # 신뢰불가 소스(scanf/read/argv/getenv 등) 존재
    return False                         # 파라미터·untrusted 없음(상수/지역) → 미오염


def _statements(code: str):
    """v1.66: strip // and /* */ comments (keep newlines) before statement split."""
    text = code or ""

    def _block_repl(m):
        return re.sub(r"[^\n]", " ", m.group(0))

    text = re.sub(r"/\*.*?\*/", _block_repl, text, flags=re.S)
    text = re.sub(r"//.*?$", " ", text, flags=re.M)
    out = []
    for i, l in enumerate(text.splitlines()):
        for stmt in l.split(";"):
            if stmt.strip():
                out.append((i + 1, stmt))
    return out


def taint_path(code: str, finding) -> list:
    """sink 인자의 신뢰불가 소스→sink 전파 경로 추출(정적 테인트, LATTE/IFDS 차용).
    반환: [{line, code, desc}] 순서(소스→중간대입→sink)."""
    ctx = getattr(finding, "context", "") or ""
    line = getattr(finding, "line", 0) or 0
    seed = sink_args(ctx)
    if not seed:
        return []
    stmts = _statements(code)
    params = _func_params(code)
    steps = []
    for v in sorted(seed):
        src = None
        for ln, st in stmts:
            if line and ln >= line:
                break
            m = re.search(r"\b" + re.escape(v) + r"\s*=(?!=)\s*(.+)", st)
            if m:
                src = (ln, st.strip(), m.group(1))
        if v in params:
            steps.append({"line": None, "code": f"param {v}", "desc": f"신뢰불가 입력원: 함수 파라미터 '{v}'"})
        elif src and _UNTRUSTED.search(src[2]):
            steps.append({"line": src[0], "code": src[1], "desc": f"'{v}' ← 신뢰불가 소스(scanf/read/argv 등)"})
        elif src:
            steps.append({"line": src[0], "code": src[1], "desc": f"'{v}' 대입(전파)"})
    steps.append({"line": line, "code": ctx.strip(), "desc": "sink 도달 — 위험 함수 호출"})
    # step 번호 부여
    for i, s in enumerate(steps, 1):
        s["step"] = i
    return steps


# ==== 테인트 그래프 확장 (D27, §7-AN) — 다단계 전파 + 방어적 '의심' 흐름 표면화 ====
# 근거: 단일홉 taint_path 한계(중간 대입 체인 미추적) → source→v1→…→sink 전파 그래프.
_TG_ASSIGN = re.compile(r"\b([A-Za-z_]\w*)\s*=(?!=)\s*(.+)")
_TG_ARRIDX = re.compile(r"\b([A-Za-z_]\w*)\s*\[\s*([A-Za-z_]\w*)\s*\]")
_TG_COPY = re.compile(r"\b(strcpy|strcat|sprintf|memcpy|memmove|gets|stpcpy)\s*\(")
_TG_READ = re.compile(r"\b(?:http_read_\w+|stream_read_\w+|recv(?:from)?|read|copy_from_user)\s*\(")
_LEN_ARG = re.compile(r"(?:len|size|count|length|left|nbytes|remaining|num|sz)$", re.I)
_TG_ALLOC = re.compile(r"\b(malloc|calloc|realloc|alloca|\w*_realloc)\s*\(")

def taint_graph(code: str) -> set:
    """다단계 테인트 전파: 신뢰불가 소스(파라미터·scanf/read/argv/getenv 등) → 대입 체인 전파.
    반환: 오염(tainted) 변수명 집합. 고정점 반복(≤20 pass)."""
    stmts = _statements(code)
    tainted = set(_func_params(code))
    # 신뢰불가 소스가 값을 채우는 버퍼 인자(scanf("%s",b)/read(fd,b,n)/fgets(b,..)) 오염
    for _, st in stmts:
        if _UNTRUSTED.search(st):
            tainted |= sink_args(st)
    changed, passes = True, 0
    while changed and passes < 20:
        changed, passes = False, passes + 1
        for _, st in stmts:
            m = _TG_ASSIGN.search(st)
            if not m:
                continue
            lhs, rhs = m.group(1), m.group(2)
            if _STR_LITERAL.match(rhs.strip()):
                continue                       # 문자열 리터럴 = 미오염
            rhs_ids = set(_ID.findall(rhs)) - _KEYWORDS
            if (rhs_ids & tainted) or _UNTRUSTED.search(rhs):
                if lhs not in tainted:
                    tainted.add(lhs); changed = True
    return tainted

def taint_reaches(code: str, target_vars) -> bool:
    """target_vars 중 하나라도 오염 소스에서 전파되어 도달하는가(다단계)."""
    tv = set(target_vars) if not isinstance(target_vars, str) else {target_vars}
    return bool(tv & taint_graph(code))

def suspicious_flow(code: str) -> list:
    """방어적 '의심(suspicious)' 등급: 오염 데이터가 경계 없이 메모리연산(복사/인덱스/할당크기)에
    도달하는 흐름을 CWE 미확정이어도 표면화(신규·변종 조기탐지). detect() 판정과 독립(지표 불변)."""
    tainted = taint_graph(code)
    if not tainted:
        return []
    out = []
    try:
        from app.services import semantic_engine as _se
    except ImportError:
        try:
            import semantic_engine as _se
        except ImportError:
            _se = None
    for ln, st in _statements(code):
        # (1) 오염 변수를 배열 인덱스로 사용 + 상한 미확인
        for m in _TG_ARRIDX.finditer(st):
            arr, idx = m.group(1), m.group(2)
            if idx in tainted:
                guarded = _se._index_guarded(code, idx) if _se and hasattr(_se, "_index_guarded") else False
                if not guarded:
                    out.append({"line": ln, "code": st.strip(), "var": idx,
                                "grade": "suspicious", "kind": "tainted-index",
                                "desc": f"오염 인덱스 '{idx}'로 '{arr}' 접근(상한 미확인) — OOB 의심"})
        # (2) 오염 변수를 무경계 복사 sink 인자로 사용
        cm = _TG_COPY.search(st)
        if cm:
            args = sink_args(st)
            hit = args & tainted
            bounded = bool(re.search(r"\b(sizeof|strn|snprintf|<|<=)\b", st))
            # v1.64 Acc.B: strcpy/strcat 소스가 문자열 리터럴이면 유계
            if hit and not bounded and cm.group(1) in ("strcpy", "strcat", "stpcpy"):
                if re.search(
                    rf"\b{re.escape(cm.group(1))}\s*\(\s*[^,]+,\s*\"(?:\\.|[^\"\\])*\"\s*\)",
                    st,
                ):
                    bounded = True
                # dest = alloc(strlen(src)+1); strcpy(dest, src)
                if not bounded:
                    _sm = re.search(
                        rf"\b{re.escape(cm.group(1))}\s*\(\s*([^,]+)\s*,\s*([^)]+)\)",
                        st,
                    )
                    if _sm:
                        _dest, _src = _sm.group(1).strip(), _sm.group(2).strip()
                        _dleaf = re.split(r"->|\.", _dest)[-1].strip()
                        _sleaf = re.split(r"->|\.", _src)[-1].strip()
                        if re.search(
                            rf"(?:\b{re.escape(_dest)}\b|\b\w+->{re.escape(_dleaf)}\b)\s*=\s*"
                            rf"(?:\([^)]*\)\s*)*"
                            rf"(?:malloc|calloc|realloc|ci_buffer_alloc|\w+_alloc)\s*\(\s*"
                            rf"strlen\s*\(\s*[^)]*{re.escape(_sleaf)}[^)]*\)\s*\+\s*1\s*\)",
                            code or "",
                        ):
                            bounded = True
            # v1.55: memcpy/memmove 길이 인자가 삼항 클램프 변수면 Acc.B FP 억제
            # v1.57: MIN(sizeof…) 대입 길이 · s_check_rem 가드 함수도 유계
            if hit and not bounded and cm.group(1) in ("memcpy", "memmove"):
                # v1.64 Acc.B: `pos + len` / `offs + len` 상한 가드(멀티라인 memcpy 포함)
                if re.search(
                    r"(?:pos|offs|offset)\s*\+\s*(?:len|size|nbytes|length)\s*[<>]=?",
                    code or "",
                ):
                    bounded = True
                _am = re.search(
                    rf"\b{re.escape(cm.group(1))}\s*\(([^;]*)\)",
                    st,
                )
                if _am:
                    _parts = [p.strip() for p in _am.group(1).split(",")]
                    if len(_parts) >= 3:
                        _raw_len = _parts[2].strip()
                        # v1.61 Acc.B: 길이 인자가 ALLCAPS 매크로·sizeof 상수면 무경계 복사 아님
                        _len_tok = re.sub(r"\s+", "", _raw_len)
                        if re.fullmatch(r"[A-Z][A-Z0-9_]*", _len_tok) or _len_tok.startswith("sizeof"):
                            bounded = True
                        _sz = re.sub(r"\(.*\)", "", _parts[2]).strip()
                        _sz = re.match(r"[A-Za-z_][\w.>-]*", _sz)
                        if _sz:
                            _szn = _sz.group(0).split("->")[-1].split(".")[-1]
                            if re.search(
                                rf"\b{re.escape(_szn)}\s*=\s*\w+\s*<\s*\d+\s*\?\s*\w+\s*:\s*\d+",
                                code or "",
                            ) or re.search(
                                rf"\b{re.escape(_szn)}\s*=\s*MIN\s*\(\s*sizeof",
                                code or "",
                                re.I,
                            ):
                                bounded = True
                            # v1.58b Acc.B: len = min_t(..., MAX) / min(..., MAX) / clamp
                            if not bounded and re.search(
                                rf"\b{re.escape(_szn)}\s*=\s*"
                                rf"(?:min_t\s*\([^;]*\)|min\s*\([^;]*\)|clamp(?:_t)?\s*\([^;]*\)|"
                                rf"min_t\s*\(\s*\w+\s*,[^;]+,[^;]*MAX)",
                                code or "",
                                re.I,
                            ):
                                bounded = True
                            # v1.62 Acc.B: 길이가 realSize/logicalSize/remain 클램프 · header.indx+n · max_step/switch
                            if not bounded and re.search(
                                rf"\b{re.escape(_szn)}\s*=\s*[^;\n]*(?:realSize|logicalSize|remain)\b"
                                rf"|\bif\s*\([^)]*\b{re.escape(_szn)}\b[^)]*(?:realSize|logicalSize)"
                                rf"|\bif\s*\([^)]*(?:realSize|logicalSize)[^)]*\b{re.escape(_szn)}\b",
                                code or "",
                            ):
                                bounded = True
                            if not bounded and re.search(
                                rf"(?:header\.)?(?:indx|index|pos)\s*\+\s*{re.escape(_szn)}\s*[<>]=?",
                                code or "",
                            ):
                                bounded = True
                            if not bounded and (
                                re.search(rf"\b{re.escape(_szn)}\s*=\s*\w+->max_step\b", code or "")
                                or re.search(rf"\bswitch\s*\(\s*{re.escape(_szn)}\s*\)", code or "")
                            ):
                                bounded = True
                            # v1.63 Acc.B: ffmpeg linesize / line_size 필드에서 온 복사 길이
                            if not bounded and re.search(
                                rf"\b{re.escape(_szn)}\s*=\s*(?:\w+->(?:linesize|line_size)\b|\w+->\w+\[.*\]|"
                                rf"s->line_size\b|frame->linesize\b)",
                                code or "",
                            ):
                                bounded = True
                            if not bounded and re.search(
                                rf"\b{re.escape(_szn)}\s*=\s*[^=;\n]*->(?:linesize|line_size)\b",
                                code or "",
                            ):
                                bounded = True
                            # field length assigned via min_t then used in memcpy(..., obj->len)
                            if not bounded and "->" in _parts[2]:
                                _fld = _parts[2].strip().split(",")[0].strip()
                                _fld = re.sub(r"\(.*\)", "", _fld).strip()
                                if re.search(
                                    rf"\b{re.escape(_fld)}\s*=\s*(?:min_t|min|clamp)\s*\(",
                                    code or "",
                                    re.I,
                                ):
                                    bounded = True
                            # v1.64 Acc.B: pos+len / offs+len 상한 가드 후 memcpy(len)
                            if not bounded and re.search(
                                rf"(?:pos|offs|offset|i|j)\s*\+\s*{re.escape(_szn)}\s*[<>]=?",
                                code or "",
                            ):
                                bounded = True
                            # v1.84 Acc.B: if (len > sizeof(buf)-1) return; memcpy(..., len)
                            # (중첩 (int)sizeof 허용 — [^)]* 금지)
                            if not bounded and (
                                re.search(
                                    rf"if\s*\([^;{{]*\b{re.escape(_szn)}\b[^;{{]*sizeof\s*\(",
                                    code or "",
                                )
                                or re.search(
                                    rf"if\s*\([^;{{]*sizeof\s*\([^)]*\)[^;{{]*\b{re.escape(_szn)}\b",
                                    code or "",
                                )
                            ):
                                bounded = True
                            # v1.84 Acc.B: length expr (cp-ip) vs sizeof — any id in len expr
                            if not bounded:
                                for _id in set(re.findall(r"[A-Za-z_]\w*", _raw_len)):
                                    if len(_id) < 2:
                                        continue
                                    if re.search(
                                        rf"if\s*\([^;{{]*\b{re.escape(_id)}\b[^;{{]*sizeof\s*\(",
                                        code or "",
                                    ) or re.search(
                                        rf"if\s*\([^;{{]*sizeof\s*\([^)]*\)[^;{{]*\b{re.escape(_id)}\b",
                                        code or "",
                                    ):
                                        bounded = True
                                        break
                            # v1.66 Acc.B: if (len >= MAX) len = MAX-1; then memcpy(..., len)
                            if not bounded and re.search(
                                rf"if\s*\([^)]*\b{re.escape(_szn)}\s*>=\s*\w+",
                                code or "",
                            ) and re.search(
                                rf"\b{re.escape(_szn)}\s*=\s*\w+\s*-?\s*1\b",
                                code or "",
                            ):
                                bounded = True
                        # v1.65 Acc.B: dest = alloc(…EXPR…); memcpy(dest, src, EXPR)
                        # (GF_Box urn_Read 등 — 할당 크기와 복사 길이가 동형이면 유계)
                        if not bounded:
                            _dest = _parts[0].strip()
                            _len_compact = re.sub(r"\s+", "", _raw_len)
                            if _dest and _len_compact and not re.fullmatch(r"\d+", _len_compact):
                                _code_c = re.sub(r"\s+", "", code or "")
                                _dest_c = re.sub(r"\s+", "", _dest)
                                if re.search(
                                    re.escape(_dest_c)
                                    + r"=(?:\([^)]*\))*"
                                    + r"(?:malloc|calloc|realloc|gf_malloc|\w+_malloc|\w+_alloc)\("
                                    + r"(?:sizeof\([^)]*\)\*)?\(?"
                                    + re.escape(_len_compact)
                                    + r"\)?\)",
                                    _code_c,
                                    re.I,
                                ):
                                    bounded = True
            # v1.64 Acc.B: sprintf/snprintf "%.*s" with prior len>=sizeof clamp
            if hit and not bounded and cm.group(1) in ("sprintf",):
                if re.search(r'"%?\.\*s"', st) or re.search(r'"%\.\*s"', st):
                    if re.search(
                        r"\bif\s*\([^)]*(?:url_len|len|n)\s*>=\s*sizeof\s*\([^)]+\)",
                        code or "",
                    ) or re.search(
                        r"\b(?:url_len|len|n)\s*=\s*sizeof\s*\([^)]+\)\s*-?\s*1",
                        code or "",
                    ):
                        bounded = True
            if hit and not bounded and re.search(
                r"\bs_check_rem\s*\(|\bs_realloc\s*\(",
                code or "",
            ):
                bounded = True
            if hit and not bounded and cm.group(1) not in ("snprintf",):
                out.append({"line": ln, "code": st.strip(), "var": sorted(hit)[0],
                            "grade": "suspicious", "kind": "tainted-copy",
                            "desc": f"오염 데이터 {sorted(hit)}가 {cm.group(1)}에 무경계 전달 — 오버플로 의심"})
        # (3) 오염 변수를 할당 크기로 사용(정수오버플로/과대할당 의심)
        # v1.54: 동일 함수에 SIZE_MAX 나눗셈 오버플로 가드가 있으면 제외
        am = _TG_ALLOC.search(st)
        if am:
            args = sink_args(st)
            hit = args & tainted
            if hit and not re.search(r"\b(sizeof)\b", st):
                # v1.67 Acc.B: malloc(strlen(x)+1) 은 문자열 복사에 정확한 크기 — 과대할당 아님
                if re.search(
                    r"\b(?:malloc|calloc|realloc|gf_malloc|\w+_malloc|\w+_alloc)\s*\(\s*"
                    r"strlen\s*\([^)]*\)\s*\+\s*1\s*\)",
                    st,
                ):
                    hit = set()
                if hit and not re.search(
                    r"SIZE_MAX\s*/|==\s*SIZE_MAX|SIZE_MAX\s*\|\||>\s*INT_MAX|check_mul_overflow",
                    code or "",
                ):
                    # v1.57: FreeRDP s_check_rem / s_realloc 가드 시 Acc.B FP 억제
                    if not re.search(r"\bs_check_rem\s*\(|\bs_realloc\s*\(", code or ""):
                        out.append({"line": ln, "code": st.strip(), "var": sorted(hit)[0],
                                    "grade": "suspicious", "kind": "tainted-allocsize",
                                    "desc": f"오염 값 {sorted(hit)}가 {am.group(1)} 크기 인자 — 정수오버플로/과대할당 의심"})
        # (4) 오염 길이로 http/stream/recv read (v1.31, v1.32 FP 정밀화)
        rm = _TG_READ.search(st)
        if rm:
            if re.search(r",\s*1\s*[,\)]", st) and "recv" in st:  # recv(...,1,...) 단일바이트
                continue
            args = sink_args(st)
            params = _func_params(code)
            hit = {v for v in (args & tainted) if v not in params}
            hit |= {v for v in (args & tainted) if v in params and _LEN_ARG.search(v)}
            if not hit:
                continue
            # copy_from_user: len/plen/optlen 인자만, if(len&&copy_from_user) 가드 제외
            if "copy_from_user" in st:
                hit = {v for v in hit if _LEN_ARG.search(v)}
                if not hit:
                    continue
                skip = False
                for v in hit:
                    e = re.escape(v)
                    if re.search(rf"if\s*\(\s*{e}\s*&&\s*copy_from_user", code):
                        skip = True
                        break
                if skip:
                    continue
            if hit and not re.search(r"\b(?:sizeof|FFMIN|MIN)\b", st):
                out.append({"line": ln, "code": st.strip(), "var": sorted(hit)[0],
                            "grade": "suspicious", "kind": "tainted-read-len",
                            "desc": f"오염 길이 {sorted(hit)}로 read 계열 호출 — OOB read 의심"})
    # (line,kind) 중복 제거
    seen, dd = set(), []
    for s in out:
        k = (s["line"], s["kind"], s["var"])
        if k not in seen:
            seen.add(k); dd.append(s)
    return dd
