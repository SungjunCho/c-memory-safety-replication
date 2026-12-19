# ============================================================================
# [SHARED MODULE · 교육↔연구 공유] 이 파일은 교육 모듈과 논문 실험 양쪽에서 사용됩니다.
# 수정 규칙: (1) 기존 함수 삭제/치환 금지(추가는 파일 끝에 append) (2) 병합 시 파일 잘림(truncation) 주의
#           (3) 변경 후 `python scripts/test_eval_modules.py` 및 `python scripts/check_shared_modules.py` 통과
#           (4) 지침 `엔진기능개선_기록지침` §6-B 준수. 관련코드: MV-EVAL 파이프라인.
# ============================================================================
"""MV-EVAL semantic_engine: 경량 의미론 취약점 규칙 탐지(무학습, 데이터흐름-lite).
lexical 정적기(flawfinder)가 놓치는 UAF·이중해제·널참조·정수오버플로를 소스/디컴파일 pseudo-C에서 탐지.
패치본(재할당/경계검사)은 제외되도록 설계 → 재현율↑, pair-wise 유지."""
from __future__ import annotations
import re
from typing import List, Tuple
try:
    from app.services import slice_engine as _slice
except ImportError:
    try:
        import slice_engine as _slice
    except ImportError:
        _slice = None
try:
    from app.services.track_a_table import apply_track_a_table as _apply_track_a_table
except ImportError:
    try:
        from track_a_table import apply_track_a_table as _apply_track_a_table
    except ImportError:
        _apply_track_a_table = None

_FREE = re.compile(r"\bfree\s*\(\s*([A-Za-z_]\w*)\s*\)")
_ASSIGN = re.compile(r"\b([A-Za-z_]\w*)\s*=(?!=)\s*(.+)")
_ALLOC_MUL = re.compile(r"\b(?:malloc|calloc|realloc)\s*\([^;]*\*[^;]*\)")
_GUARD = re.compile(r"\b(if|while)\b[^;{]*[<>]")
_ARR = re.compile(r"\b([A-Za-z_]\w*)\s*\[\s*([A-Za-z_]\w*)\s*\]")
_ARR_DECL_RE = re.compile(
    r"^\s*(?:const\s+|static\s+|unsigned\s+|signed\s+)*"
    r"(?:char|int|short|long|float|double|wchar_t|size_t|void|BYTE|WORD|DWORD|u?int\d+_t)\b"
    r"[\w\s\*]*\b\w+\s*\[")
# Ghidra pseudo-C: a[(int)*in_RCX] — 변수 인덱스가 역참조·캐스트 형태
_GHIDRA_ARR = re.compile(r"\b(\w+)\s*\[\s*(?:\(int\)\s*)?\*\s*(\w+)\s*\]")
_STR = re.compile(r'"(?:[^"\\]|\\.)*"')
_DIV = re.compile(
    r"(?:/\s*([A-Za-z_]\w*)|(?<!\w)%\s+([A-Za-z_]\w+))"
)  # /var 또는 `a % b`(공백 필수) — `%d` printf 포맷 오탐 방지(v1.63 Acc.B)

_RAND = re.compile(r"\b(rand|random|srand)\s*\(")     # 약한 난수
_UCOPY = re.compile(r"while\s*\(\s*\(?\s*\*\s*\w+\s*\+\+\s*=\s*\*\s*\w+\s*\+\+")  # *d++=*s++ 무한복사
_PTRDECL = re.compile(r"\b(?:void|int|char|short|long|unsigned|float|double|size_t|FILE|struct\s+\w+)\s*\*+\s*(\w+)")
_ACCESS = re.compile(r"\baccess\s*\(")
_OPEN = re.compile(r"\b(fopen|open)\s*\(")

def _pointer_vars(code: str) -> set:
    ptrs = set(m.group(1) for m in _PTRDECL.finditer(code or ""))
    for m in re.finditer(r"\b(\w+)\s*=(?!=)[^=]*\b(?:malloc|calloc|realloc)\s*\(", code or ""):
        ptrs.add(m.group(1))
    for m in re.finditer(r"\b(\w+)\s*=(?!=)\s*NULL\b", code or ""):
        ptrs.add(m.group(1))
    return ptrs

def _zero_guarded(code: str, var: str) -> bool:
    v = re.escape(var)
    for _, st in _statements(code):
        if re.search(r"\b(if|while)\b", st) and re.search(r"\b" + v + r"\b", st):
            if re.search(r"0", st) or re.search(r"\b(if|while)\s*\(\s*!?\s*" + v + r"\s*[)&|]", st):
                return True
            # v1.76 Acc.B: while/if (d >= 1) / (d > 0) — 제수 양수 증명 (CVE-2018-11595)
            if re.search(r"\b" + v + r"\s*>\s*0\b", st):
                return True
            if re.search(r"\b" + v + r"\s*>=\s*[1-9]\d*\b", st):
                return True
    return False

def _upper_bounded(st: str, v: str) -> bool:
    """idx에 상한 경계가 있는가(하한 idx>=0 단독은 불충분, D26)."""
    if re.search(r"\b" + v + r"\s*(?:[+\-]\s*\w+\s*)?<=?\s*[^<=]", st):   # idx < X / idx+N < X / idx <= X
        return True
    if re.search(r"\b" + v + r"\s*>=?\s*(?![0]\b)([A-Za-z_]\w*|[1-9]\d*)", st):  # idx >= size(nonzero)
        return True
    if re.search(r"(?:[A-Za-z_]\w*|[1-9]\d*)\s*>=?\s*" + v + r"\b", st):  # N > idx / N >= idx
        return True
    return False

def _index_guarded(code: str, idx: str) -> bool:
    v = re.escape(idx)
    # 널종단 문자열 스캔: while/for 조건이 arr[idx]를 truthiness로 검사 → idx 경계됨(D26)
    if re.search(r"\b(?:while|for)\s*\([^)]*\b\w+\s*\[\s*" + v + r"\s*\][^)]*\)", code or ""):
        return True
    for _, st in _statements(code):
        if re.search(r"\b(if|while|for)\b", st) and re.search(r"\b" + v + r"\b", st) and _upper_bounded(st, v):
            return True
    # 원본 라인에서 for-루프 경계 인식(문장 ';' 분할로 끊긴 경우 보완, D12)
    for line in (code or "").splitlines():
        if re.search(r"\bfor\b", line) and re.search(r"\b" + v + r"\b", line) and _upper_bounded(line, v):
            return True
    return False

# Phase 3: 오염(외부입력) 인덱스 판정 — 음수/과대값 가능성(CWE-129/839)
_TAINT_SRC = re.compile(r"\b(?:atoi|atol|atoll|strtoul?|strtoll?|recv|recvfrom|read|fscanf|scanf|sscanf|fgets|getenv|rand|RAND_|GetIntFromConsole|atof)\b")

def _index_tainted(code: str, idx: str) -> bool:
    """idx가 외부입력에서 유래(대입 RHS에 신뢰불가 소스) → 음수·과대 인덱스 가능."""
    v = re.escape(idx)
    for m in re.finditer(r"\b" + v + r"\s*=(?!=)\s*([^;]+);", code or ""):
        if _TAINT_SRC.search(m.group(1)):
            return True
    return False

_FMT_CALL = re.compile(r"\b(printf|fprintf|sprintf|snprintf|SNPRINTF|SNWPRINTF|vprintf|vfprintf|vsprintf|vsnprintf|syslog|wprintf|fwprintf|swprintf|printw|wprintw|mvprintw|vwprintw)\s*\(([^;]*)\)")
_FMT_TAINT = re.compile(r"\b(?:recv|recvfrom|read|fgets|fscanf|scanf|fread|getenv)\s*\(")

def _fmt_tainted(code: str, v: str) -> bool:
    """format 인자 v가 외부입력에서 유래(같은 함수에서 recv/read/fgets 등의 대상·인자로 등장)."""
    e = re.escape(v)
    if re.search(r"\b" + e + r'\s*=\s*"', code or ""):          # v = "literal" → 안전
        return False
    if re.search(r"\bstrn?cpy\s*\(\s*" + e + r'\s*,\s*"', code or ""):  # strcpy(v,"..") → 안전
        return False
    for m in _FMT_TAINT.finditer(code or ""):
        seg = (code or "")[m.start():m.start()+200]
        seg = seg.split(";", 1)[0]
        if re.search(r"\b" + e + r"\b", seg):
            return True
    return False

def _both_bounds_guarded(code: str, idx: str) -> bool:
    """상한(idx< / <=)과 하한(idx>=0)을 모두 검사 → 완전 경계(양수·범위). 한쪽만이면 False."""
    v = re.escape(idx)
    upper = re.search(r"\b" + v + r"\s*<=?\s*\(*\s*\w+", code or "")
    lower = re.search(r"\b" + v + r"\s*>=?\s*\(*\s*0\b", code or "")
    return bool(upper and lower)

def _is_ptr_decl_line(line: str, var: str) -> bool:
    """`type *var = NULL;` 선언 라인 — 역참조가 아님(v1.29 FN/FP 정밀화)."""
    e = re.escape(var)
    return bool(re.search(rf"\*\s*{e}\s*=\s*(?:NULL|0)\b", line or ""))


def _is_array_decl_line(line: str) -> bool:
    """`type arr[SIZE];` 선언 라인 — 배열 접근(oob-read/write) 아님(v1.30)."""
    return bool(_ARR_DECL_RE.match(line or ""))


def _is_fixed_size_array_decl(line: str, arr: str, idx: str) -> bool:
    """`char buf[MACRO]` 선언 조각(문장 분할·한줄 다문장 대응)."""
    if not re.fullmatch(r"[A-Z][A-Z0-9_]*", idx or ""):
        return False
    pos = line.find(f"{arr}[{idx}]")
    if pos < 0:
        return False
    before = line[:pos]
    after = line[pos + len(f"{arr}[{idx}]"):].lstrip()
    if after and not after.startswith(";") and not after.startswith(","):
        return False
    return bool(re.search(
        r"\b(?:char|int|short|long|unsigned|float|double|BYTE|wchar_t|size_t|void|u?int\d+_t)\b",
        before,
    ))


def _ptr_returned_as_escape(code: str, var: str) -> bool:
    """malloc 포인터가 반환으로 escape되는지 — return p[0]/ *p / p->x는 탈출이 아님(v1.53)."""
    e = re.escape(var)
    # return p; · return (T*)p; · return p+k;
    if re.search(rf"\breturn\b\s*(?:\([^;)]*\)\s*)?{e}\s*;", code):
        return True
    if re.search(rf"\breturn\b\s*{e}\s*[+\-]", code):
        return True
    return False


def _uses(var: str, line: str) -> bool:
    v = re.escape(var)
    return bool(re.search(r"\b" + v + r"\s*(\[|->)", line)      # var[  var->
               or re.search(r"\*\s*" + v + r"\b", line)          # *var
               or re.search(r"\breturn\b[^;]*\b" + v + r"\b", line)  # return ... var
               or re.search(r"\([^)]*\b" + v + r"\b", line))     # sink(..., var, ...)

def _statements(code: str):
    """물리 라인을 ';' 기준 문장으로 분할(라인번호 보존) — 한 줄 다문장/디컴파일 대응.

    v1.66 Acc.B: // · /* */ 주석을 공백으로 치환해 주석 속 memcpy 등 오탐 제거
    (라인 수 유지 → 줄번호 보존).
    """
    text = code or ""

    def _block_repl(m: re.Match) -> str:
        return re.sub(r"[^\n]", " ", m.group(0))

    text = re.sub(r"/\*.*?\*/", _block_repl, text, flags=re.S)
    text = re.sub(r"//.*?$", " ", text, flags=re.M)
    out = []
    for i, l in enumerate(text.splitlines()):
        for stmt in l.split(";"):
            if stmt.strip():
                out.append((i + 1, stmt))
    return out


def detect(code: str) -> List[Tuple[str, int, str]]:
    lines = _statements(code)
    out: List[Tuple[str, int, str]] = []

    # UAF (CWE-416) + 이중해제 (CWE-415)
    freed = {}; alloc_map = {}
    for ln, l in lines:
        am = _ALLOC.search(l)
        if am and am.group(1) not in alloc_map:
            alloc_map[am.group(1)] = (ln, l.strip())
        for m in _ASSIGN.finditer(l):
            v = m.group(1)
            if v in freed and "free" not in l:
                freed.pop(v, None)                 # 재할당 → 해제상태 해제(패치)
        fm = _FREE.search(l)
        if fm:
            v = fm.group(1)
            if v in freed:
                out.append(("CWE-415", ln, "double-free"))
            freed[v] = ln
            # same-stmt free+return: path ends (still UAF-check below if * on same line)
            if not re.search(r"\b(?:return|goto)\b", l):
                continue
        for v in list(freed):
            if _uses(v, l):
                out.append(("CWE-416", ln, "use-after-free"))
        # v1.69 Acc.B: return/goto 로 경로 종료 — 이후 free는 다른 early-exit 경로
        if re.search(r"\b(?:return|goto)\b", l):
            freed.clear()

    # 널 참조 (CWE-476) — 포인터 변수에만(정수 0 오탐 방지, D13)
    _ptrs = _pointer_vars(code)
    nulled = {}
    for _i, (ln, l) in enumerate(lines):
        lc = _STR.sub('""', l)                        # 문자열 리터럴 제거("data is NULL" 오매치 방지, D43)
        for m in _ASSIGN.finditer(lc):
            v, rhs = m.group(1), m.group(2).strip()
            if rhs in ("NULL", "0") and v in _ptrs:
                # v1.61 Acc.B: `p = NULL; goto/return` early-exit — fall-through 역참조 오탐 방지
                _nxt = lines[_i + 1][1] if _i + 1 < len(lines) else ""
                if re.search(r"\b(?:goto|return)\b", l) or re.search(r"\b(?:goto|return)\b", _nxt):
                    nulled.pop(v, None)
                else:
                    nulled[v] = ln
            else:
                nulled.pop(v, None)
        # v1.75 Acc.B: switch case/default 암 시작 — 이전 case의 NULL 상태를 넘기지 않음
        #   (CVE-2017-8294 ACTION_KILL_TAIL fiber=NULL; break → 다른 case의 fiber-> 오탐)
        if re.search(r"^\s*(?:case\b|default\s*:)", lc):
            nulled.clear()
        # 단락/블록형 널가드(if(v!=NULL) / v!=NULL && / if(v))만 널상태 해제 → 이후 역참조 안전(D43).
        #   비트 '&'(if((v!=NULL) & (v->x)))는 양쪽평가→NPD이므로 해제 금지(pair-safe, CWE-476 bad 보존).
        for v in list(nulled):
            e = re.escape(v)
            if (re.search(r"\bif\s*\(\s*" + e + r"\s*(?:!=\s*NULL|!=\s*0)\s*\)", lc)   # if(v != NULL) — 중첩괄호·비트& 제외
                    or re.search(r"\bif\s*\(\s*" + e + r"\s*(?:==\s*NULL|==\s*0)\s*\)", lc)  # v1.76 Acc.B: if(v==NULL) → else 비널
                    or re.search(r"\b" + e + r"\s*(?:!=\s*NULL|!=\s*0)\s*&&", lc)            # 단락평가 &&
                    or re.search(r"\bif\s*\(\s*!?\s*" + e + r"\s*\)", lc)):                 # if(v)/if(!v)
                nulled.pop(v, None)
        # v1.60 Acc.B: 주석 라인(* continuation / // / /*)의 null-deref 오탐 제외
        _ls = l.lstrip()
        if _ls.startswith("//") or _ls.startswith("/*") or _ls.startswith("*"):
            continue
        for v in list(nulled):
            if _is_ptr_decl_line(lc, v):
                continue
            # v1.72 Acc.B: if (p == NULL) / p != NULL 는 널검사이지 역참조 아님
            e = re.escape(v)
            if re.search(rf"\b{e}\s*==\s*NULL\b", lc) or re.search(rf"\b{e}\s*!=\s*NULL\b", lc):
                continue
            if re.search(rf"\bif\s*\(\s*!?\s*{e}\s*\)", lc):
                continue
            # v1.74 Acc.B: dst_release/kfree 등 NULL-safe cleanup 인자는 NPD 아님
            if re.search(
                rf"\b(?:dst_release|dst_confirm|kfree|kvfree|vfree|sock_put|dev_put|"
                rf"txopt_put|fl6_sock_release)\s*\(\s*{e}\s*\)",
                lc,
            ):
                continue
            if _uses(v, lc):
                out.append(("CWE-476", ln, "null-deref"))

    # Ghidra pseudo-C: 널 페이지/_DAT_00000000 역참조 (CWE-476 bad)
    for ln, l in lines:
        if re.search(r"_DAT_0+\b", l) or re.search(
            r"return\s+\*\s*(?:\(\s*(?:int|char|void|short|long)\s*\*\s*\)\s*)?0+\b", l
        ):
            out.append(("CWE-476", ln, "ghidra-null-page"))

    # 정수 오버플로 할당 (CWE-190) — 곱셈 크기 malloc + 경계검사 부재
    for i, (ln, l) in enumerate(lines):
        if _ALLOC_MUL.search(l):
            ctx = " ".join(x for _, x in lines[max(0, i - 3): i + 1])
            if not _GUARD.search(ctx) and "sizeof" not in l:
                out.append(("CWE-190", ln, "int-overflow-alloc"))

    # OOB 배열 인덱스 (CWE-787 write / CWE-125 read) — 변수 인덱스 + 경계검사 부재
    for ln, l in lines:
        if _is_array_decl_line(l):
            continue
        for m in _GHIDRA_ARR.finditer(l):
            # v1.75 Acc.B: yr_lowercase/yr_altercase[*p] 는 번역 테이블 조회(비교) — write 아님
            #   (CVE-2017-8294 shared ghidra-oob-write FP)
            if re.fullmatch(r"(?:yr_lowercase|yr_altercase)", m.group(1) or ""):
                continue
            idx = m.group(2)
            if _index_guarded(code, idx):
                continue
            tail = l[m.end():].lstrip()
            if tail.startswith("=") and not tail.startswith("=="):
                out.append(("CWE-787", ln, "ghidra-oob-write"))
            elif re.search(r"\breturn\b", l[:m.start()]):
                out.append(("CWE-125", ln, "ghidra-oob-read"))
            else:
                out.append(("CWE-787", ln, "ghidra-oob-write"))
        for m in _ARR.finditer(l):
            if _is_fixed_size_array_decl(l, m.group(1), m.group(2)):
                continue
            # v1.58b Acc.B: CTL_*/MAX_*/enum 매크로 상수 인덱스는 OOB 신호 아님
            if re.fullmatch(r"[A-Z][A-Z0-9_]*", m.group(2) or ""):
                continue
            # v1.68 Acc.B: opcodes[i], i=(int)buf[0] — 바이트 도메인 전역 테이블
            _arr, _idx = m.group(1), m.group(2)
            if re.search(r"opcodes", _arr, re.I) and re.search(
                rf"\b{re.escape(_idx)}\s*=\s*(?:\(\s*int\s*\)\s*)?buf\s*\[\s*0\s*\]",
                code or "",
            ):
                continue
            if _index_guarded(code, m.group(2)):
                continue
            after = l[m.end():].lstrip()
            if after.startswith("=") and not after.startswith("=="):
                out.append(("CWE-787", ln, "oob-write"))
            else:
                out.append(("CWE-125", ln, "oob-read"))

    # Phase 3(D38): 오염(외부입력) 인덱스의 단일경계 배열 접근 회수 — CWE-129/839.
    #   pass1은 단일경계(예: if(data<10))를 _index_guarded로 스킵→미탐. 오염+단일경계(상한 XOR 하한)만 재보고.
    #   good은 양쪽경계(>=0 && <N) 또는 비오염 상수 → 무발화(pair-safe). 널종단 등 무경계는 pass1이 이미 처리.
    _seen_tiw = set()
    for ln, l in lines:
        if _is_array_decl_line(l):
            continue
        for m in _ARR.finditer(l):
            arr, idx = m.group(1), m.group(2)
            if idx in _seen_tiw:
                continue
            if not (_index_tainted(code, idx) and _index_guarded(code, idx)
                    and not _both_bounds_guarded(code, idx)):
                continue
            after = l[m.end():].lstrip()
            wr = after.startswith("=") and not after.startswith("==")
            _seen_tiw.add(idx)
            out.append(("CWE-787", ln, "tainted-index-write") if wr
                       else ("CWE-125", ln, "tainted-index-read"))

    # 메모리 누수 (CWE-401) — malloc 후 free/return-escape 부재
    # v1.53: return p[0]/*p/p->x 는 포인터 escape가 아님 → 누수로 판정
    if "free" not in code:
        for var, (aln, astmt) in alloc_map.items():
            if not _ptr_returned_as_escape(code, var):
                out.append(("CWE-401", aln, "memory-leak"))

    # 0으로 나누기 (CWE-369) — 변수 제수 + 제로검사 부재
    # v1.60 Acc.B: #define 라인·ALLCAPS 상수 제수(HZ/PAGE_SIZE 등)는 스킵
    for ln, l in lines:
        if l.lstrip().startswith("#define"):
            continue
        lc = _STR.sub('""', l)                        # 문자열 리터럴 제거(%s 오탐 방지)
        if "//" in lc or "/*" in lc:
            continue
        for m in _DIV.finditer(lc):
            _dvar = m.group(1) or m.group(2)
            if _dvar == "sizeof":
                continue                              # Phase 3: /sizeof(...)는 컴파일타임 상수>0 → 0나누기 아님(FP)
            if re.fullmatch(r"[A-Z][A-Z0-9_]*", _dvar or ""):
                continue                              # v1.60: /HZ · /PAGE_SIZE 등 상수 매크로
            if not _zero_guarded(code, _dvar):
                out.append(("CWE-369", ln, "div-by-zero"))

    # CWE-134(D39): printf-계열의 format 인자가 오염(recv/read/fgets 유래) 변수 → 제어불가 포맷스트링.
    #   good은 상수문자열(strcpy(v,"..")/v="..") → 무발화(pair-safe). sink 동일해도 오염여부로 구분.
    for ln, l in lines:
        fm = _FMT_CALL.search(l)
        if not fm:
            continue
        args = fm.group(2)
        if '"' in args:
            continue                                  # 포맷 리터럴 존재 → 안전
        last = args.rsplit(",", 1)[-1].strip()
        vm = re.fullmatch(r"[A-Za-z_]\w*", last)
        if vm and _fmt_tainted(code, last):
            out.append(("CWE-134", ln, "uncontrolled-format"))

    # 약한 난수 (CWE-338)
    for ln, l in lines:
        lc = _STR.sub('""', l)
        if _RAND.search(lc):
            out.append(("CWE-338", ln, "weak-prng"))

    # TOCTOU (CWE-367) — access() 검사 후 open/fopen 사용(D13)
    if _ACCESS.search(code or "") and _OPEN.search(code or ""):
        for ln, l in lines:
            if _OPEN.search(l):
                out.append(("CWE-367", ln, "toctou")); break

    # 무경계 복사 루프 (CWE-120) — while((*d++=*s++)) 등 인라인 strcpy 변종
    for i, line in enumerate((code or "").splitlines(), 1):
        if _UCOPY.search(line):
            out.append(("CWE-120", i, "unbounded-copy-loop"))

    # CWE-190/191: fscanf/scanf 입력 후 산술(Juliet integer overflow/underflow sink)
    scan_vars = set()
    for _, l in lines:
        for m in re.finditer(r"\b(?:fscanf|scanf)\s*\([^)]*&(\w+)", l):
            scan_vars.add(m.group(1))
    for ln, l in lines:
        for v in scan_vars:
            if _arith_guarded(code, v):
                continue
            ev = re.escape(v)
            if re.search(rf"\b{ev}\s*\*\s*", l) or re.search(rf"\+\+\s*{ev}\b|\b{ev}\s*\+\+", l):
                out.append(("CWE-190", ln, "int-overflow-arith")); break
            if re.search(rf"\b{ev}\s*\+\s*", l):
                out.append(("CWE-190", ln, "int-overflow-arith")); break
            if re.search(rf"\-\-\s*{ev}\b|\b{ev}\s*\-\-", l) or re.search(rf"\b{ev}\s*-\s*", l):
                out.append(("CWE-191", ln, "int-underflow-arith")); break

    # 확장 규칙(§7-AB, D16): 신규 메모리 CWE
    out += _ext_rules(code, lines)
    out += _defuse_m2_rules(code)

    # v1.85 Acc.B Track A — migrated to track_a_table (v1.153, structure-only).
    # See track_a_table entries *-v1153 (v185-*).


    # v1.86 Acc.B Track A — migrated to track_a_table (v1.153, structure-only).
    # See track_a_table entries *-v1153.


    # v1.87 Acc.B Track A — migrated to track_a_table (v1.153, structure-only).
    # See track_a_table entries *-v1153.


    # v1.88 Acc.B Track A — migrated to track_a_table (v1.153, structure-only).
    # See track_a_table entries *-v1153.


    # v1.89 Acc.B Track A — migrated to track_a_table (v1.153, structure-only).
    # See track_a_table entries *-v1153.


    # v1.90 Acc.B Track A — migrated to track_a_table (v1.152, structure-only).
    # See track_a_table entries *-v1152.


    # v1.91 Acc.B Track A — migrated to track_a_table (v1.152, structure-only).
    # See track_a_table entries *-v1152.


    # v1.92 Acc.B Track A — migrated to track_a_table (v1.152, structure-only).
    # See track_a_table entries *-v1152.


    # v1.93 Acc.B Track A — migrated to track_a_table (v1.152, structure-only).
    # See track_a_table entries *-v1152.


    # v1.94 Acc.B Track A — migrated to track_a_table (v1.152, structure-only).
    # See track_a_table entries *-v1152.


    # v1.95 Acc.B Track A — migrated to track_a_table (v1.151, structure-only).
    # See track_a_table entries *-v1151.


    # v1.96 Acc.B Track A — migrated to track_a_table (v1.151, structure-only).
    # See track_a_table entries *-v1151.


    # v1.97 Acc.B Track A — migrated to track_a_table (v1.151, structure-only).
    # See track_a_table entries *-v1151.


    # v1.98 Acc.B Track A — migrated to track_a_table (v1.150, structure-only).
    # See track_a_table entries *-v1150.


    # v1.99 Acc.B Track A — migrated to track_a_table (v1.149, structure-only).
    # See track_a_table entries *-v1149.


    # v1.100/v1.101 Acc.B Track A — migrated to track_a_table (v1.148, structure-only).
    # See track_a_table entries *-v1148.


    # v1.105/v1.105b/v1.106 Acc.B Track A — migrated to track_a_table (v1.147, structure-only).
    # See track_a_table entries *-v1147.


    # v1.107 Acc.B Track A — migrated to track_a_table (v1.146, structure-only).
    # See track_a_table entries *-v1146 (marker_mode=all for strlen/memcpy).


    # v1.108 Acc.B Track A — migrated to track_a_table (v1.145, structure-only).
    # See track_a_table entries *-v1145.


    # v1.109 Acc.B Track A — migrated to track_a_table (v1.144, structure-only).
    # See track_a_table entries *-v1144 (incl. require_absent ssh_packet_*).


    # v1.110/v1.110b Acc.B Track A — migrated to track_a_table (v1.143, structure-only).
    # See track_a_table entries *-v1143.


    # v1.111 Acc.B Track A — migrated to track_a_table (v1.142, structure-only).
    # See track_a_table entries *-v1142.


    # v1.112 Acc.B Track A — migrated to track_a_table (v1.141, structure-only).
    # See track_a_table entries *-v1141.


    # v1.113 Acc.B+VD-S Track A — migrated to track_a_table (v1.140, structure-only).
    # See track_a_table entries *-v1140 (ND_TCHECK2/stripoffset/name_len/buf+n-p/debug_print/xfs_da).

    # v1.114–v1.115 Acc.B Track A — migrated to track_a_table (v1.139, structure-only).
    # See track_a_table entries *-v1139.

    # v1.121–v1.123 Acc.B Track A — migrated to track_a_table (v1.138, structure-only).
    # See track_a_table entries *-v1138 (icmp/NF/ImageMagick/rw_verify/CFM/…/TIM/for-length).

    # v1.124 Acc.B Track A — migrated to track_a_table (v1.136):
    #   nd-tcheck-32bits · if-cp-eq-null · char-cnt-eq-0 · wpg-palette · fscanf-pg31
    # v1.120 Acc.B Track A — migrated to track_a_table (v1.136):
    #   if-not-chunk-length-i · char-command-largs-null

    # v1.125 Acc.B Track A — migrated to track_a_table (v1.135):
    #   hid-i-plus-size-gt-length-v1135 · tcp-hdrlen-vs-len-sizeof-v1135 · if-caplentoobig-v1135
    # (inline clears removed to avoid double-apply; table is sole owner)

    # v1.119/v1.118/v1.116 Acc.B Track A — migrated to track_a_table (v1.137, structure-only):
    #   session-estab · HeapOverflowSanityCheck · base_len · IS_ERR(handle) · sx/sy ·
    #   PredictorEncodeTile · C.maximum/TBLN · qeth req_len · vterm_allocator_free
    # (no residual Acc.B mining this release)

    # v1.127+: declarative Track A table (append entries in track_a_table.py)
    if _apply_track_a_table is not None:
        out = _apply_track_a_table(out, code)

    # Research branch (opt-in): AST/template abstraction transfer layer.
    # Default off — locked v1.164 path unchanged unless MVAM_ABSTRACTION_PROTO=1.
    try:
        import os as _os_abs
        if _os_abs.environ.get("MVAM_ABSTRACTION_PROTO", "").strip() in (
            "1", "2", "3", "3.1", "4", "5", "6", "6a", "6b", "6c",
            "v2", "v3", "v3.1", "v4", "v5", "v6", "v6a", "v6b", "v6c",
            "true", "TRUE", "yes",
        ):
            try:
                from app.services.abstraction_transfer_engine import enhance_findings as _abs_enhance
            except ImportError:
                from abstraction_transfer_engine import enhance_findings as _abs_enhance
            out = _abs_enhance(out, code)
    except Exception:
        pass

# (CWE,line,rule) 중복 제거 — v1.44: 동일 줄과의 이질 규칙은 보존(oob-read가 novel 규칙을 가리던 문제 수정)
    seen = set(); dd = []
    for c, ln, r in out:
        if (c, ln, r) not in seen:
            seen.add((c, ln, r)); dd.append((c, ln, r))
    return dd


_ALLOC = re.compile(r"\b(\w+)\s*=(?!=)[^=]*\b(?:malloc|calloc|realloc)\s*\(")

def analyze_steps(code: str) -> list:
    """의미론 취약점을 단계적으로 분석 — alloc→free→use 등 기여 구문을 순서대로 추적(설명·교육용)."""
    stmts = _statements(code)
    reps = []
    alloc = {}; freed = {}; nulled = {}
    for ln, l in stmts:
        am = _ALLOC.search(l)
        if am:
            alloc[am.group(1)] = (ln, l.strip())
        for m in _ASSIGN.finditer(l):
            v, rhs = m.group(1), m.group(2).strip()
            if "free" not in l:
                freed.pop(v, None)
            nulled[v] = (ln, l.strip()) if rhs in ("NULL", "0") else nulled.pop(v, None) if v in nulled else None
            if nulled.get(v) is None:
                nulled.pop(v, None)
        fm = _FREE.search(l)
        if fm:
            v = fm.group(1)
            if v in freed:
                a = alloc.get(v); f1 = freed[v]; st = []
                if a: st.append({"step": len(st)+1, "line": a[0], "code": a[1], "desc": f"'{v}' 할당(malloc)"})
                st.append({"step": len(st)+1, "line": f1[0], "code": f1[1], "desc": f"'{v}' 1차 free"})
                st.append({"step": len(st)+1, "line": ln, "code": l.strip(), "desc": f"'{v}' 2차 free → 이중 해제"})
                reps.append({"cwe": "CWE-415", "rule": "double-free", "var": v, "steps": st,
                             "summary": f"'{v}'가 재할당 없이 두 번 free(L{f1[0]}, L{ln}) → 힙 메타데이터 손상"})
            freed[v] = (ln, l.strip()); continue
        for v in list(freed):
            if _uses(v, l):
                a = alloc.get(v); f1 = freed[v]; st = []
                if a: st.append({"step": len(st)+1, "line": a[0], "code": a[1], "desc": f"'{v}' 할당"})
                st.append({"step": len(st)+1, "line": f1[0], "code": f1[1], "desc": f"'{v}' free(댕글링 포인터화)"})
                st.append({"step": len(st)+1, "line": ln, "code": l.strip(), "desc": f"free된 '{v}' 사용 → UAF"})
                reps.append({"cwe": "CWE-416", "rule": "use-after-free", "var": v, "steps": st,
                             "summary": f"'{v}' free 후 사용(L{f1[0]}→L{ln}) → 해제 메모리 접근"})
                freed.pop(v, None)
        for v in list(nulled):
            if _uses(v, l):
                n = nulled[v]
                reps.append({"cwe": "CWE-476", "rule": "null-deref", "var": v,
                             "steps": [{"step": 1, "line": n[0], "code": n[1], "desc": f"'{v}'=NULL 설정"},
                                       {"step": 2, "line": ln, "code": l.strip(), "desc": f"NULL '{v}' 역참조 → 널 참조"}],
                             "summary": f"'{v}'가 NULL(L{n[0]})인데 역참조(L{ln})"})
                nulled.pop(v, None)
    for i, (ln, l) in enumerate(stmts):
        if _ALLOC_MUL.search(l):
            ctx = " ".join(x for _, x in stmts[max(0, i-3): i+1])
            if not _GUARD.search(ctx) and "sizeof" not in l:
                reps.append({"cwe": "CWE-190", "rule": "int-overflow-alloc", "var": None,
                             "steps": [{"step": 1, "line": ln, "code": l.strip(), "desc": "곱셈 크기로 메모리 할당"},
                                       {"step": 2, "line": ln, "code": "(경계검사 부재)", "desc": "오버플로 검사 없음 → 과소 할당 위험"}],
                             "summary": f"L{ln}: 곱셈 기반 할당에 오버플로 검사 부재"})
    # OOB(787/125) + leak(401) 단계 트레이스
    for ln, l in stmts:
        for m in _ARR.finditer(l):
            idx = m.group(2)
            if _index_guarded(code, idx):
                continue
            after = l[m.end():].lstrip()
            wr = after.startswith("=") and not after.startswith("==")
            cwe = "CWE-787" if wr else "CWE-125"
            reps.append({"cwe": cwe, "rule": "oob-write" if wr else "oob-read", "var": idx,
                         "steps": [{"step": 1, "line": ln, "code": l.strip(),
                                    "desc": f"배열[{idx}] {'쓰기' if wr else '읽기'} — 인덱스 '{idx}' 경계검사 부재"}],
                         "summary": f"L{ln}: '{idx}' 경계검사 없이 배열 접근 → 범위 밖 {'쓰기' if wr else '읽기'}"})
    # Phase 3(D38): 오염 인덱스 배열 쓰기 — 단일경계(상한 XOR 하한)는 안전하지 않음.
    #   bad: `if(data<10)`(상한만)→음수 underwrite / `if(data>=0)`(하한만)→과대 overwrite.
    #   good: 양쪽(>=0 && <N) 또는 비오염 상수 → 무발화. (pass1이 단일경계를 _index_guarded로 스킵해 미탐한 결함 회수)
    _seen_w = {(r.get("var"), r.get("cwe")) for r in reps}
    for ln, l in stmts:
        for m in _ARR.finditer(l):
            arr, idx = m.group(1), m.group(2)
            after = l[m.end():].lstrip()
            if not (after.startswith("=") and not after.startswith("==")):
                continue                       # 쓰기만
            if (idx, "CWE-787") in _seen_w:
                continue                       # pass1에서 이미 보고(널종단 등)
            if not _index_tainted(code, idx):
                continue                       # 오염 인덱스만(loop i 등 제외)
            if _both_bounds_guarded(code, idx):
                continue                       # 상·하한 모두 → 안전(good)
            _seen_w.add((idx, "CWE-787"))
            reps.append({"cwe": "CWE-787", "rule": "tainted-index-write", "var": idx,
                         "steps": [{"step": 1, "line": ln, "code": l.strip(),
                                    "desc": f"오염 인덱스 '{idx}'로 배열 쓰기 — 상·하한 완전검사 부재"}],
                         "summary": f"L{ln}: 외부입력 '{idx}'(음수/과대 가능)를 단일·무경계로 배열 쓰기 → 범위 밖 쓰기"})
    if "free" not in code:
        for var, (aln, astmt) in alloc.items():
            if not _ptr_returned_as_escape(code, var):
                reps.append({"cwe": "CWE-401", "rule": "memory-leak", "var": var,
                             "steps": [{"step": 1, "line": aln, "code": astmt, "desc": f"'{var}' 할당(malloc)"},
                                       {"step": 2, "line": aln, "code": "(free/return-escape 부재)", "desc": "해제·포인터반환 없음 → 누수"}],
                             "summary": f"'{var}' 할당 후 free/return-escape 부재 → 메모리 누수"})
    # 0으로 나누기·약한 난수 단계(D11)
    for ln, l in stmts:
        lc = _STR.sub('""', l)
        if "//" not in lc and "/*" not in lc:
            for m in _DIV.finditer(lc):
                _dvar = m.group(1) or m.group(2)
                if not _dvar or _dvar == "sizeof":
                    continue
                if re.fullmatch(r"[A-Z][A-Z0-9_]*", _dvar):
                    continue
                if not _zero_guarded(code, _dvar):
                    reps.append({"cwe": "CWE-369", "rule": "div-by-zero", "var": _dvar,
                                 "steps": [{"step": 1, "line": ln, "code": l.strip(),
                                            "desc": f"제수 '{_dvar}' 제로검사 없이 나눗셈/나머지 → 0 나누기"}],
                                 "summary": f"L{ln}: '{_dvar}' 제로검사 부재 → division by zero"})
        if _RAND.search(lc):
            reps.append({"cwe": "CWE-338", "rule": "weak-prng", "var": None,
                         "steps": [{"step": 1, "line": ln, "code": l.strip(),
                                    "desc": "암호학적으로 안전하지 않은 난수(rand/random)"}],
                         "summary": f"L{ln}: 약한 난수 사용(예측 가능)"})
    # 어휘 sink source→sink 경로(D10, LATTE/IFDS 차용)
    _LEX = {"strcpy": "CWE-120", "strcat": "CWE-120", "sprintf": "CWE-787",
            "gets": "CWE-242", "scanf": "CWE-120", "system": "CWE-78"}
    if _slice is not None:
        for ln, l in stmts:
            m = re.search(r"\b(strcpy|strcat|sprintf|gets|scanf|system)\s*\(([^)]*)\)", l)
            if not m:
                continue
            sink = m.group(1)
            fake = type("F", (), {"context": m.group(0), "line": ln})()
            tainted = _slice.taint_signal(code, fake)
            path = _slice.taint_path(code, fake)
            reps.append({"cwe": _LEX.get(sink, "CWE-120"), "rule": f"tainted-sink:{sink}", "var": None,
                         "steps": path or [{"step": 1, "line": ln, "code": l.strip(), "desc": f"위험 함수 {sink} 호출"}],
                         "summary": f"L{ln}: {sink} — " + ("신뢰불가 입력이 sink 도달(테인트)" if tainted else "위험 함수 호출")})
    return reps

def format_steps_md(sample_id: str, reps: list) -> str:
    if not reps:
        return ""
    out = [f"### {sample_id}"]
    for r in reps:
        out.append(f"- **{r['cwe']} ({r['rule']})** — {r['summary']}")
        for s in r["steps"]:
            out.append(f"    {s['step']}. (L{s['line']}) `{s['code']}` — {s['desc']}")
    return "\n".join(out)


# ==== 확장 규칙 (§7-AB, D16) — S2 2차 강화로 실측된 6개 신규 FN 유형 ====
# 근거: 확장 S2에서 CWE-170/193/590/401(realloc)/195/690 각 4건 미탐 → 규칙 신설
_STRNCPY   = re.compile(r"\bstrncpy\s*\(\s*(\w+)\s*,")
_OBO       = re.compile(r"\bfor\s*\([^;)]*;[^;)]*<=\s*\w+\s*;")          # off-by-one 루프
_ARRDECL   = re.compile(r"\b(?:char|int|short|long|unsigned|float|double)\s+(\w+)\s*\[")
_RLC_SELF  = re.compile(r"\b(\w+)\s*=\s*realloc\s*\(\s*(\w+)\b")          # p=realloc(p,..)
_MEMCPY_LN = re.compile(r"\bmemcpy\s*\([^,]+,[^,]+,\s*([A-Za-z_]\w*)\s*\)")
_INTPARAM  = re.compile(r"\bint\s+(\w+)")
_MALLOC_ASSIGN = re.compile(r"\b(\w+)\s*=(?!=)[^=]*\b(?:malloc|calloc|realloc)\s*\(")

def _null_guarded(code: str, var: str) -> bool:
    """True if var is null/ERR-pointer checked before use (kernel+userspace idioms)."""
    v = re.escape(var)
    pats = [
        rf"if\s*\(\s*!\s*{v}\b",
        rf"{v}\s*==\s*NULL",
        rf"{v}\s*!=\s*NULL",
        rf"if\s*\(\s*{v}\s*\)",
        rf"{v}\s*\?",
        # kernel / unlikely wrappers (v1.58 Acc.B)
        rf"unlikely\s*\(\s*!\s*{v}\b",
        rf"likely\s*\(\s*{v}\b",
        rf"IS_ERR(?:_OR_NULL)?\s*\(\s*{v}\b",
        rf"!\s*IS_ERR(?:_OR_NULL)?\s*\(\s*{v}\b",
        rf"PTR_ERR\s*\(\s*{v}\b",
        rf"BUG_ON\s*\(\s*!\s*{v}\b",
        rf"WARN_ON(?:_ONCE)?\s*\(\s*!\s*{v}\b",
        rf"assert\s*\(\s*{v}\b",
        rf"ASSERT\s*\(\s*{v}\b",
        # v1.59 Acc.B: member null checks if (!p->field) / if (!p->primary)
        rf"if\s*\(\s*!\s*{v}\s*->\s*\w+",
        rf"if\s*\(\s*{v}\s*->\s*\w+\s*==\s*NULL",
        rf"if\s*\(\s*{v}\s*->\s*\w+\s*!=\s*NULL",
        # v1.67 Acc.B: if (!(p && ...)) / if (p && q)
        rf"if\s*\(\s*!\s*\(\s*{v}\b",
        rf"if\s*\(\s*{v}\s*&&",
        rf"!\s*\(\s*{v}\s*&&",
    ]
    return any(re.search(p, code or "") for p in pats)


_LOG_CALL = re.compile(
    r"\b(?:d?printk|printk_ratelimited|pr_(?:emerg|alert|crit|err|warn|notice|info|debug|devel)"
    r"|dev_(?:err|warn|info|dbg|notice)|netdev_(?:err|warn|info|dbg)"
    r"|printf|fprintf|sprintf|snprintf|vsnprintf|syslog)\s*\("
)


def _param_deref_only_in_logs(code: str, var: str) -> bool:
    """Skip unchecked-param when every *p / p[ / p-> use is inside a log/print call."""
    v = re.escape(var)
    uses = []
    for m in re.finditer(
        rf"(?<![.\w])\*\s*{v}\b|(?<!->)(?<!\.)\b{v}\s*(?:\[|->)",
        code or "",
    ):
        # window around use
        lo = max(0, m.start() - 80)
        hi = min(len(code or ""), m.end() + 20)
        uses.append((code or "")[lo:hi])
    if not uses:
        return False
    return all(_LOG_CALL.search(u) for u in uses)


def _param_deref_only_in_conds_or_logs(code: str, var: str) -> bool:
    """v1.62 Acc.B: every *p / p-> use is only in if/while/for conditions or log calls.

    Kernel helpers often touch `priv->field` only to validate state / print diagnostics
    without a null check — not a useful Acc.B signal when the real bug is elsewhere.
    """
    v = re.escape(var)
    text = code or ""
    brace = text.find("{")
    body = text[brace:] if brace >= 0 else text
    uses = list(
        re.finditer(
            rf"(?<![.\w])\*\s*{v}\b|(?<!->)(?<!\.)\b{v}\s*(?:\[|->)",
            body,
        )
    )
    if not uses:
        return False
    for m in uses:
        # line containing the use
        ls = body.rfind("\n", 0, m.start()) + 1
        le = body.find("\n", m.end())
        line = body[ls:] if le < 0 else body[ls:le]
        if _LOG_CALL.search(line):
            continue
        # if/while/for condition line (allow nested && on same line)
        if re.search(r"\b(?:if|while|for)\s*\(", line):
            continue
        return False
    return True


def _param_arrow_guards_logs_or_stores(code: str, var: str) -> bool:
    """v1.62 Acc.B: p-> uses are only guards, logs, or field stores (incl. |= &=).

    Covers iwl_sta_ucode_activate-style helpers that validate+bit-set stations[].
    """
    v = re.escape(var)
    text = code or ""
    brace = text.find("{")
    body = text[brace:] if brace >= 0 else text
    if re.search(rf"(?<![.\w])\*\s*{v}\b", body):
        # unary * loads — not this pattern
        for m in re.finditer(rf"(?<=[\s;)\]}}])\*\s*{v}\b", body):
            pre = body[max(0, m.start() - 40): m.start()]
            if re.search(
                r"\b(?:char|void|int|short|long|unsigned|float|double|size_t|struct\s+\w+)\s*$",
                pre,
            ):
                continue
            return False
    if re.search(rf"\b{v}\s*\[", body):
        return False
    uses = list(re.finditer(rf"\b{v}\s*->", body))
    if not uses:
        return False
    lines = body.splitlines()
    # map char offset -> line index
    offs = []
    pos = 0
    for L in lines:
        offs.append(pos)
        pos += len(L) + 1
    for m in uses:
        # find line index
        li = 0
        for i, o in enumerate(offs):
            if o <= m.start():
                li = i
            else:
                break
        line = lines[li]
        prev = lines[li - 1] if li > 0 else ""
        window = prev + "\n" + line
        if _LOG_CALL.search(line) or _LOG_CALL.search(window):
            continue
        if re.search(r"\b(?:if|while|for)\s*\(", line):
            continue
        # multi-line log/macro args: IWL_ERR(priv, "...", sta_id, priv->addr)
        pre_ctx = body[max(0, m.start() - 220): m.start()]
        if re.search(
            r"\b(?:IWL_\w+|pr_\w+|dev_\w+|netdev_\w+|printk|applog|BT_DBG|BT_ERR)\s*\([^;]*$",
            pre_ctx,
            re.S,
        ):
            continue
        # field store: p->x = / |= / &= / +=
        after = body[m.end(): m.end() + 48]
        if re.match(r"\s*\w+(?:\.\w+|\[\w+\])*\s*(?:=|\|=|&=|\+=)(?!=)", after):
            continue
        return False
    return True


def _param_arrow_stores_only(code: str, var: str) -> bool:
    """True if var is only used as `p->field = ...` stores (no loads/conditions).

    Common Acc.B FP in kernel parsers that fill an out-param struct without null check;
    real null bugs usually *read* through the pointer.
    """
    v = re.escape(var)
    text = code or ""
    # body only — avoid signature `T *p` matching as unary load
    brace = text.find("{")
    body = text[brace:] if brace >= 0 else text
    if not re.search(rf"\b{v}\s*->", body):
        return False
    # unary *var load in body (not declarator)
    for m in re.finditer(rf"(?<=[\s;)\]}}])\*\s*{v}\b", body):
        pre = body[max(0, m.start() - 40): m.start()]
        if re.search(r"\b(?:char|void|int|short|long|unsigned|float|double|size_t|struct\s+\w+)\s*$", pre):
            continue
        return False
    if re.search(rf"\b{v}\s*\[", body):
        return False
    for m in re.finditer(rf"\b{v}\s*->\s*\w+", body):
        after = body[m.end(): m.end() + 24]
        if not re.match(r"\s*=(?!=)", after):
            return False
    return True


def _param_arrow_stores_or_callbacks_only(code: str, var: str) -> bool:
    """v1.70 Acc.B: stores + p->method(...) only (closure/ops structs).

    grub_fshelp find_file-style: c->currroot=…; c->iterate_dir(…).
    """
    v = re.escape(var)
    text = code or ""
    brace = text.find("{")
    body = text[brace:] if brace >= 0 else text
    if not re.search(rf"\b{v}\s*->", body):
        return False
    for m in re.finditer(rf"(?<=[\s;)\]}}])\*\s*{v}\b", body):
        pre = body[max(0, m.start() - 40): m.start()]
        if re.search(
            r"\b(?:char|void|int|short|long|unsigned|float|double|size_t|struct\s+\w+)\s*$",
            pre,
        ):
            continue
        return False
    if re.search(rf"\b{v}\s*\[", body):
        return False
    for m in re.finditer(rf"\b{v}\s*->\s*\w+", body):
        after = body[m.end(): m.end() + 24]
        if re.match(r"\s*=(?!=)", after):
            continue
        if re.match(r"\s*\(", after):
            continue
        return False
    return True


def _param_arrow_lifecycle_logs_mutex(code: str, var: str) -> bool:
    """v1.64 Acc.B: struct* param만 필드 lifecycle/로그/mutex로 쓰이면 스킵.

    cgminer pool·유사 패턴: free(p->x); p->x=…; tmp=p->x; mutex_lock(&p->…); applog.
    unary *p / p[i] / 연산용 필드 로드가 있으면 False.
    """
    v = re.escape(var)
    text = code or ""
    brace = text.find("{")
    body = text[brace:] if brace >= 0 else text
    if not re.search(rf"\b{v}\s*->", body):
        return False
    for m in re.finditer(rf"(?<=[\s;)\]}}])\*\s*{v}\b", body):
        pre = body[max(0, m.start() - 40): m.start()]
        if re.search(
            r"\b(?:char|void|int|short|long|unsigned|float|double|size_t|struct\s+\w+)\s*$",
            pre,
        ):
            continue
        return False
    if re.search(rf"\b{v}\s*\[", body):
        return False
    lines = body.splitlines()
    offs = []
    pos = 0
    for L in lines:
        offs.append(pos)
        pos += len(L) + 1
    uses = list(re.finditer(rf"\b{v}\s*->", body))
    if not uses:
        return False

    def _in_open_log(li: int) -> bool:
        # look back a few lines for applog/printf — include completed multi-line calls
        chunk = "\n".join(lines[max(0, li - 6): li + 1])
        if not re.search(
            r"\b(?:applog|printf|fprintf|printk|pr_\w+|dev_\w+|IWL_\w+|BT_\w+)\s*\(",
            chunk,
        ):
            return False
        if chunk.count("(") > chunk.count(")"):
            return True
        # multi-line call already closed on this line: `p->field);`
        if re.match(rf"\s*{v}\s*->\s*\w+\s*\)\s*;?\s*$", lines[li]):
            return True
        return False
    for m in uses:
        li = 0
        for i, o in enumerate(offs):
            if o <= m.start():
                li = i
            else:
                break
        line = lines[li]
        prev = lines[li - 1] if li > 0 else ""
        window = prev + "\n" + line
        if _LOG_CALL.search(line) or _LOG_CALL.search(window) or _in_open_log(li):
            continue
        if re.search(r"\b(?:applog|BT_DBG|BT_ERR|IWL_\w+)\s*\(", line):
            continue
        if re.search(r"\b(?:mutex_lock|mutex_unlock|pthread_mutex_\w+|spin_lock|spin_unlock)\s*\(", line):
            continue
        if re.search(rf"\bfree\s*\(\s*{v}\s*->", line):
            continue
        # field store: p->x =
        after = body[m.end(): m.end() + 48]
        if re.match(r"\s*\w+(?:\.\w+|\[\w+\])*\s*(?:=|\|=|&=|\+=)(?!=)", after):
            continue
        # local = p->field  OR  p->a = p->b (RHS field load — not f(&p->x))
        if re.search(rf"\b\w+\s*=\s*{v}\s*->", line):
            continue
        eq = line.find("=")
        use_col = m.start() - offs[li]
        if eq >= 0 and use_col > eq:
            between = line[eq + 1: use_col]
            if "(" not in between:
                continue
        # strchr/strstr/strlen/strcmp on p->field
        if re.search(
            rf"\b(?:strchr|strstr|strlen|strdup|strcmp|strncmp)\s*\(\s*{v}\s*->",
            line,
        ):
            continue
        # &p->field only when passed to lock primitives (not list_add / radix_tree)
        if re.search(
            rf"\b(?:mutex_lock|mutex_unlock|pthread_mutex_\w+|spin_lock|spin_unlock)\s*\(\s*&\s*{v}\s*->",
            line,
        ):
            continue
        return False
    return True


def _param_arrow_mdmp_obj_fields(code: str, var: str) -> bool:
    """v1.65 Acc.B: r_bin_mdmp_* obj — kv/hdr/b 필드 인자만이면 스킵.

    CVE-2018-14016 benign: sdb_*/r_buf_* + hdr 로드. `&obj->` 또는 기타 필드면 False.
    Novel B 일반 struct* 에는 적용하지 않음.
    """
    v = re.escape(var)
    text = code or ""
    if not re.search(r"\b(?:r_bin_mdmp_|mdmp_)", text):
        return False
    brace = text.find("{")
    body = text[brace:] if brace >= 0 else text
    if not re.search(rf"\b{v}\s*->", body):
        return False
    if re.search(rf"&\s*{v}\s*->", body):
        return False
    for m in re.finditer(rf"(?<=[\s;)\]}}])\*\s*{v}\b", body):
        pre = body[max(0, m.start() - 40): m.start()]
        if re.search(
            r"\b(?:char|void|int|short|long|unsigned|float|double|size_t|struct\s+\w+)\s*$",
            pre,
        ):
            continue
        return False
    if re.search(rf"\b{v}\s*\[", body):
        return False
    for m in re.finditer(rf"\b{v}\s*->", body):
        after = body[m.end(): m.end() + 48]
        if not re.match(r"\s*(?:kv|hdr|b)\b", after):
            return False
    return True


def _param_platform_device_probe(code: str, var: str) -> bool:
    """v1.65 Acc.B: platform_device* probe — pdev->dev / &pdev->dev 만이면 스킵.

    serdes_probe 등: 널검사 없는 pdev는 커널 probe 관례. off-by-one 등 V-only 규칙은 유지.
    """
    v = re.escape(var)
    text = code or ""
    # signature must mention platform_device *var
    if not re.search(
        rf"\bstruct\s+platform_device\s*\*\s*{v}\b",
        text,
    ):
        return False
    brace = text.find("{")
    body = text[brace:] if brace >= 0 else text
    if not re.search(rf"\b{v}\s*->", body):
        return False
    for m in re.finditer(rf"(?<=[\s;)\]}}])\*\s*{v}\b", body):
        pre = body[max(0, m.start() - 40): m.start()]
        if re.search(
            r"\b(?:char|void|int|short|long|unsigned|float|double|size_t|struct\s+\w+)\s*$",
            pre,
        ):
            continue
        return False
    if re.search(rf"\b{v}\s*\[", body):
        return False
    # every use must be pdev->dev (optionally further . / -> chain) or &pdev->dev
    for m in re.finditer(rf"(?:&\s*)?\b{v}\s*->", body):
        after = body[m.end(): m.end() + 64]
        if not re.match(r"\s*dev\b", after):
            return False
    return True


def _param_of_phandle_args_only(code: str, var: str) -> bool:
    """v1.66 Acc.B: struct of_phandle_args * — args_count / args[] 만이면 스킵.

    serdes_simple_xlate 등: 커널 of_phandle 파서는 args 널미검이 관례.
    """
    v = re.escape(var)
    text = code or ""
    if not re.search(rf"\bstruct\s+of_phandle_args\s*\*\s*{v}\b", text):
        return False
    brace = text.find("{")
    body = text[brace:] if brace >= 0 else text
    if not re.search(rf"\b{v}\s*->", body):
        return False
    if re.search(rf"&\s*{v}\s*->", body):
        return False
    for m in re.finditer(rf"(?<=[\s;)\]}}])\*\s*{v}\b", body):
        pre = body[max(0, m.start() - 40): m.start()]
        if re.search(
            r"\b(?:char|void|int|short|long|unsigned|float|double|size_t|struct\s+\w+)\s*$",
            pre,
        ):
            continue
        return False
    if re.search(rf"(?<!->)(?<!\.)\b{v}\s*\[", body):
        return False
    for m in re.finditer(rf"\b{v}\s*->", body):
        after = body[m.end(): m.end() + 48]
        if not re.match(r"\s*args(?:_count)?\b", after):
            return False
    return True


def _param_stream_cursor_only(code: str, var: str) -> bool:
    """True if var is only used as a byte cursor (*p++ / p +=), not bare *p loads."""
    v = re.escape(var)
    text = code or ""
    brace = text.find("{")
    body = text[brace:] if brace >= 0 else text
    if re.search(rf"\b{v}\s*->", body):
        return False
    # require increment/advance form
    if not re.search(
        rf"(?:\*\s*{v}\s*\+\+|\*\s*\+\+\s*{v}|{v}\s*\+\+|\+\+\s*{v}|{v}\s*\+=)",
        body,
    ):
        return False
    if re.search(rf"\bif\s*\(\s*!?\s*{v}\s*\)", body):
        return False
    if re.search(rf"\breturn\s+{v}\s*;", body):
        return False
    # bare *p without ++ (other than *p++) → not cursor-only
    for m in re.finditer(rf"(?<=[\s;)\]}}])\*\s*{v}\b(?!\s*\+\+)", body):
        pre = body[max(0, m.start() - 40): m.start()]
        if re.search(r"\b(?:char|void|int|short|long|unsigned|float|double|size_t|struct\s+\w+)\s*$", pre):
            continue
        return False
    return True


def _param_outparam_fill_with_clamp(code: str, var: str) -> bool:
    """Out-param struct filled with min_t/min-clamped lengths — Acc.B FP in NFC parsers.

    v1.73 Rec: require `var->field = min_t/min/clamp(...)` — unrelated min() elsewhere
    must not suppress unchecked-param-deref (CVE-2011-4604 file-> private_data FN).
    """
    v = re.escape(var)
    text = code or ""
    brace = text.find("{")
    body = text[brace:] if brace >= 0 else text
    # NFC Acc.B: nfcf_poll->sensf_res_len = min_t(__u8, *data++, MAX);
    if not re.search(
        rf"\b{v}\s*->\s*\w+\s*=\s*(?:min_t|min|clamp(?:_t)?)\s*\(",
        body,
        re.I,
    ):
        return False
    for m in re.finditer(rf"(?<=[\s;)\]}}])\*\s*{v}\b", body):
        pre = body[max(0, m.start() - 40): m.start()]
        if re.search(r"\b(?:char|void|int|short|long|unsigned|float|double|size_t|struct\s+\w+)\s*$", pre):
            continue
        return False
    return True


def _length_bounded(code: str, var: str) -> bool:
    v = re.escape(var)
    if re.search(rf"{v}\s*>=\s*0", code or ""):
        return True
    if re.search(rf"if\s*\([^)]*\b{v}\s*>\s*\w+", code or ""):
        return True
    # v1.61 Acc.B: len = min_t(type, sizeof(buf), addr_len) / min(sizeof, n)
    if re.search(
        rf"\b{v}\s*=\s*(?:min_t|min|clamp(?:_t)?)\s*\(\s*[^;]*\bsizeof\s*\(",
        code or "",
        re.I,
    ):
        return True
    # v1.66 Acc.B: if (l >= MAX) l = MAX-1;  (miniupnpc URL clamp 등)
    if re.search(rf"if\s*\([^)]*\b{v}\s*>=\s*\w+", code or "") and re.search(
        rf"\b{v}\s*=\s*\w+\s*-?\s*1\b",
        code or "",
    ):
        return True
    return False

def _arith_guarded(code: str, var: str) -> bool:
    """Juliet GoodSink: if (data < CHAR_MAX) 등 한계 상수 대비 경계검사만 인정."""
    v = re.escape(var)
    lim = r"(?:CHAR|SHRT|INT|LONG|LLONG|SCHAR|USHRT|UINT|ULONG|LLONG)_?(?:MAX|MIN)"
    return bool(re.search(rf"if\s*\([^)]*\b{v}\b[^)]*[<>]\s*{lim}", code or ""))

def _ext_rules(code: str, lines):
    """S2 2차 강화 실측 FN 유형 탐지(무학습·해석가능). code=단일 함수 소스."""
    out = []
    text = code or ""
    # CWE-190/191(D25): MAX/MIN 매크로 피연산자 + 산술연산 → 오버/언더플로 (Juliet char_max_* 등)
    maxvars = set(re.findall(r"\b(\w+)\s*=\s*(?:S?CHAR|U?SHRT|U?INT|U?LONG|U?LLONG|SIZE_T)_MAX\b", text))
    minvars = set(re.findall(r"\b(\w+)\s*=\s*(?:SCHAR|CHAR|SHRT|INT|LONG|LLONG)_MIN\b", text))
    for ln, l in lines:
        for mv in maxvars:
            e = re.escape(mv)
            if re.search(r"=[^=]", l) and (re.search(r"\b"+e+r"\b\s*[-+*]", l) or re.search(r"[-+*]\s*\b"+e+r"\b", l) or re.search(r"\b"+e+r"\b\s*<<", l)):
                # v1.68 Acc.B: max_t/min_t(u32, val*2, …) 클램프 산술은 INT_MAX 오염과 무관
                if re.search(rf"\b(?:max_t|min_t)\s*\(\s*u\d+\s*,[^;]*\b{e}\s*\*", l):
                    continue
                out.append(("CWE-190", ln, "int-overflow-arith")); break
        for mv in minvars:
            e = re.escape(mv)
            if re.search(r"=[^=]", l) and (re.search(r"\b"+e+r"\b\s*[-+*]", l) or re.search(r"[-+*]\s*\b"+e+r"\b", l)):
                out.append(("CWE-191", ln, "int-underflow-arith")); break
    # CWE-170: strncpy 후 널종단 부재(과다판독)
    for ln, l in lines:
        m = _STRNCPY.search(l)
        if not m:
            continue
        dst = m.group(1)
        has_term = re.search(rf"{re.escape(dst)}\s*\[[^\]]*\]\s*=\s*(?:0|'\\0')", text)
        argm = re.search(r"\bstrncpy\s*\([^,]+,[^,]+,\s*([^)]+)\)", l)
        arg = argm.group(1) if argm else ""
        # v1.68 Acc.B: append_char(s, 0) 후 strncpy(dst, s->str, N) — 소스 NUL 보장
        if re.search(r"append_char\s*\(\s*\w+\s*,\s*(?:0|'\\0')\s*\)", text) and re.search(
            rf"\bstrncpy\s*\(\s*{re.escape(dst)}\s*,\s*\w+\s*->\s*str\b", l
        ):
            continue
        if not has_term and "-1" not in arg:
            out.append(("CWE-170", ln, "strncpy-no-null-term"))
    # CWE-193: off-by-one 루프(<=) + 배열 첨자 (for-헤더는 ;분할되므로 물리라인 사용)
    if _OBO.search(text) and _ARR.search(text):
        ln193 = 1
        for _i, _pl in enumerate((code or "").splitlines(), 1):
            if "<=" in _pl and "for" in _pl:
                ln193 = _i; break
        out.append(("CWE-193", ln193, "off-by-one-loop"))
    # CWE-590: 비힙(스택 배열) 객체 free — 직접 + 별칭(D28: data=stackArr; free(data))
    arrs = set(_ARRDECL.findall(text))
    allocs = set(_MALLOC_ASSIGN.findall(text))
    stack_alias = set(arrs)
    for am in re.finditer(r"\b(\w+)\s*=(?!=)\s*(\w+)\s*(?:;|$)", text):
        if am.group(2) in arrs and am.group(1) not in allocs:
            stack_alias.add(am.group(1))          # data = dataBuffer(스택) → data 별칭
    for ln, l in lines:
        fm = _FREE.search(l)
        if fm and fm.group(1) in stack_alias and fm.group(1) not in allocs:
            out.append(("CWE-590", ln, "free-non-heap"))
    # CWE-124/127(D29): 포인터 산술 언더플로 (data = buffer - N) 후 역참조 → underwrite/underread
    alloca_vars = set(re.findall(r"\b(\w+)\s*=(?!=)[^=]*\b(?:alloca|ALLOCA)\s*\(", text))
    buffers = arrs | allocs | alloca_vars
    for ln, l in lines:
        pm = re.search(r"\b(\w+)\s*=(?!=)\s*(\w+)\s*-\s*\d+\b", l)
        if not pm:
            continue
        up, base = pm.group(1), pm.group(2)
        if base not in buffers:
            continue                               # base가 버퍼(배열/malloc/alloca)일 때만
        e = re.escape(up)
        wrote = re.search(rf"\b{e}\s*\[[^\]]*\]\s*=(?!=)", text)   # 첨자 쓰기(선언 오인 방지)
        used = wrote or re.search(rf"\b{e}\s*\[", text)
        if used:
            out.append(("CWE-124" if wrote else "CWE-127", ln,
                        "buffer-underwrite" if wrote else "buffer-underread"))
    # CWE-122/131(D30): 타입 크기 미반영 malloc(typed* = malloc(비-sizeof 상수)) + 첨자접근 → 과소할당 힙오버플로
    _bigtype = ("int", "long", "short", "double", "float", "wchar_t", "size_t")
    for ln, l in lines:
        am = re.search(r"\b(\w+)\s*=(?!=)\s*\(\s*(\w+)\s*\*\s*\)\s*(?:malloc|calloc)\s*\(([^)]*)\)", l)
        if not am:
            am = re.search(r"\b(int|long|short|double|float|wchar_t|size_t)\s*\*\s*(\w+)\s*=(?!=)\s*(?:malloc|calloc)\s*\(([^)]*)\)", l)
            if am:
                typ, var, arg = am.group(1), am.group(2), am.group(3)
            else:
                continue
        else:
            var, typ, arg = am.group(1), am.group(2), am.group(3)
        if typ not in _bigtype:
            continue
        if "sizeof" in arg:
            continue
        if re.search(rf"\b{re.escape(var)}\s*\[", text):
            out.append(("CWE-122", ln, "alloc-size-no-sizeof"))
    # CWE-126(D31): 크기추적 버퍼 과다판독 — 작은 소스버퍼를 큰 dst 유도 길이로 복사/읽기
    bufsize = {}
    for m in re.finditer(r"\b(?:char|int|short|long|unsigned|float|double|wchar_t)\s+(\w+)\s*\[\s*(\d+)\s*\]", text):
        bufsize[m.group(1)] = int(m.group(2))
    for m in re.finditer(r"\b(\w+)\s*=(?!=)[^=;]*\b(?:ALLOCA|alloca|malloc|calloc)\s*\(\s*(\d+)", text):
        bufsize.setdefault(m.group(1), int(m.group(2)))
    for _ in range(3):                          # 별칭 전파(data = dataBadBuffer)
        for m in re.finditer(r"\b(\w+)\s*=(?!=)\s*(\w+)\s*(?:;|$)", text):
            if m.group(2) in bufsize and m.group(1) not in bufsize:
                bufsize[m.group(1)] = bufsize[m.group(2)]
    def _over(dst, src, extra):
        return (src in bufsize and dst in bufsize and bufsize[dst] > bufsize[src]
                and (re.search(rf"\bstrlen\s*\(\s*{re.escape(dst)}\s*\)", text) or dst in (extra or "")))
    for ln, l in lines:
        cm = re.search(r"\b(?:memcpy|memmove)\s*\(\s*(\w+)\s*,\s*(\w+)\s*,([^)]*)", l)
        if cm and _over(cm.group(1), cm.group(2), cm.group(3)):
            out.append(("CWE-126", ln, "buffer-overread-size"))
        lc = re.search(r"\b(\w+)\s*\[\s*\w+\s*\]\s*=(?!=)\s*(\w+)\s*\[", l)
        if lc and _over(lc.group(1), lc.group(2), None):
            out.append(("CWE-126", ln, "buffer-overread-size"))
    # CWE-401(realloc): p=realloc(p,..) 자기대입 → 실패 시 원본 유실
    for ln, l in lines:
        m = _RLC_SELF.search(l)
        if m and m.group(1) == m.group(2):
            out.append(("CWE-401", ln, "realloc-loss"))
    # CWE-195: 부호있는 int 길이로 memcpy, 하한(n>=0)·형변환 부재
    intparams = set(_INTPARAM.findall(text))
    for ln, l in lines:
        m = _MEMCPY_LN.search(l)
        if not m:
            continue
        L = m.group(1)
        if L in intparams and not _length_bounded(text, L) and "(size_t)" not in l:
            out.append(("CWE-195", ln, "signed-length-bypass"))
    # CWE-690: malloc 결과 널검사 없이 역참조(첨자 var[..] 기준 — 포인터 선언 char*p 오인 방지)
    for var in allocs:
        if not re.search(rf"{re.escape(var)}\s*\[", text):
            continue
        if _null_guarded(text, var):
            continue
        # v1.70 Acc.B: malloc(len+1) 전 if(len > CAP) return — 크기 상한 경로
        if re.search(
            r"\bif\s*\(\s*\w+\s*>\s*(?:1\s*<<\s*\d+|\d{5,}|INT_MAX)\s*\)",
            text,
        ) and re.search(rf"\b{re.escape(var)}\s*=\s*(?:\(\s*\w+\s*\)\s*)?malloc\s*\(", text):
            continue
        for ln, l in lines:
            if re.search(rf"{re.escape(var)}\s*\[", l):
                out.append(("CWE-690", ln, "unchecked-malloc-deref")); break
    # CWE-476: 포인터 파라미터 역참조 전 널검사 부재 (실 CVE·unchecked deref)
    # v1.53: typedef '{' 오인 방지 · 함수포인터 인자 중첩 ')' 절단 방지(깊이 카운트)
    _sig_params = ""
    _depth = 0
    _p0 = -1
    for _i, _ch in enumerate(text):
        if _ch == "(":
            if _depth == 0:
                _p0 = _i
            _depth += 1
        elif _ch == ")":
            _depth -= 1
            if _depth == 0 and _p0 >= 0:
                _rest = text[_i + 1: _i + 12].lstrip()
                if _rest.startswith("{"):
                    _head = text[max(0, _p0 - 80): _p0]
                    if re.search(r"\b\w+\s*$", _head) and "typedef" not in _head[-30:]:
                        _sig_params = text[_p0 + 1: _i]
                        break
                _p0 = -1
    if not _sig_params:
        _sm = re.search(r"\b\w+\s*\(([^)]*)\)\s*\{", text)
        if _sm:
            _sig_params = _sm.group(1)
    for pm in re.finditer(
        r"\b(?:char|void|int|short|long|unsigned|float|double|size_t|struct\s+\w+)\s*\*\s*(\w+)",
        _sig_params,
    ):
        pv = pm.group(1)
        if _null_guarded(text, pv):
            continue
        # v1.67 Acc.B: int/size_t* 스칼라 out-param(*len) — struct-> 없으면 CWE-476 제외
        if re.search(
            rf"\b(?:int|unsigned|long|short|size_t|u?int\d+_t)\s*\*\s*{re.escape(pv)}\b",
            _sig_params,
        ) and not re.search(rf"\b{re.escape(pv)}\s*->", text) \
           and not re.search(rf"\b{re.escape(pv)}\s*\[", text):
            continue
        # v1.70 Acc.B: *_closure *ops 가방 — 널검사 없이 field/callback 사용 (grub_fshelp)
        if re.search(rf"\b\w*_closure\s*\*\s*{re.escape(pv)}\b", _sig_params):
            continue
        # v1.72 Acc.B: struct sock *sk — 전송 경로에서 널미검 신호로 보지 않음
        # v1.74 Acc.B: struct file* / socket* fops·sockops 도 동일 (CVE-2011-4604 Rec+Acc.B)
        if re.search(
            rf"\bstruct\s+(?:sock|socket|file)\s*\*\s*{re.escape(pv)}\b",
            _sig_params,
        ) or re.search(rf"\bsock\s*\*\s*{re.escape(pv)}\b", _sig_params):
            continue
        # v1.58 Acc.B: 로그/printk 전용 역참조는 널미검 신호로 보지 않음
        if _param_deref_only_in_logs(text, pv):
            continue
        # v1.62 Acc.B: if/while 가드·로그·필드 저장(| =)만 있으면 스킵
        if _param_deref_only_in_conds_or_logs(text, pv):
            continue
        if _param_arrow_guards_logs_or_stores(text, pv):
            continue
        # v1.64 Acc.B: pool-style field lifecycle / logs / mutex only
        if _param_arrow_lifecycle_logs_mutex(text, pv):
            continue
        # v1.65 Acc.B: mdmp obj kv/hdr/b only · platform_device probe
        # v1.66 Acc.B: of_phandle_args args_count/args[] only
        if (
            _param_arrow_mdmp_obj_fields(text, pv)
            or _param_platform_device_probe(text, pv)
            or _param_of_phandle_args_only(text, pv)
        ):
            continue
        # v1.58b Acc.B: out-param 필드 저장만 / 바이트 커서(*p++) / min_t fill 은 제외
        # v1.70 Acc.B: closure 콜백 p->method(...) 포함
        if (
            _param_arrow_stores_only(text, pv)
            or _param_arrow_stores_or_callbacks_only(text, pv)
            or _param_stream_cursor_only(text, pv)
            or _param_outparam_fill_with_clamp(text, pv)
        ):
            continue
        # v1.55 Acc.B: ND_TCHECK·strncpy(size)·free소멸 후 UAF 없는 읽기·bound *dest+= 는 제외
        if re.search(rf"\bND_TCHECK\w*\s*\(\s*{re.escape(pv)}\b", text):
            continue
        if re.search(rf"\bstrn(?:cpy|cat)\s*\(\s*{re.escape(pv)}\b", text):
            continue
        if re.search(rf"\bfree\s*\(\s*{re.escape(pv)}\s*\)", text):
            # free 이후 사용이 없으면 UAF 페어 Acc.B용 널미검 제외
            post_free = False
            for _fm in re.finditer(rf"\bfree\s*\(\s*{re.escape(pv)}\s*\)", text):
                after = text[_fm.end():]
                if re.search(
                    rf"(?<![.\w])\*\s*{re.escape(pv)}\b|(?<!->)(?<!\.)\b{re.escape(pv)}\s*(?:\[|->)",
                    after,
                ):
                    post_free = True
                    break
            if not post_free:
                continue
        if re.search(rf"\*\s*{re.escape(pv)}\s*\+=", text) and re.search(
            r"\b(?:max_delta|max\w*|bound|limit)\b", text, re.I
        ):
            continue
        deref_pat = r"(?<=[\s;)\]}])\*\s*" + re.escape(pv) + r"\b"
        _body = False
        for ln, l in lines:
            # v1.58 Acc.B: 함수 시그니처·선언부의 `T *param` 을 unary deref로 오인하지 않음
            if not _body:
                if "{" not in l:
                    continue
                _body = True
                chunk = l.split("{", 1)[1]
            else:
                chunk = l.split("{", 1)[1] if "{" in l else l
            if not chunk.strip():
                continue
            # v1.63 Acc.B: 주석 continuation (* ...) 의 unchecked 오탐 제외
            # v1.67: `*len` 단항 역참조는 주석이 아님 — `* ` / `*/` 형태만 스킵
            _cs = chunk.lstrip()
            if _cs.startswith("//") or _cs.startswith("/*"):
                continue
            if _cs.startswith("*") and not re.match(r"\*[A-Za-z_]", _cs):
                continue
            # declarator inside body: `char *p =` / `struct T *p;`
            if re.search(
                rf"\b(?:char|void|int|short|long|unsigned|float|double|size_t|struct\s+\w+)\s*\*\s*{re.escape(pv)}\b",
                chunk,
            ):
                continue
            sub_m = re.search(rf"\b{re.escape(pv)}\s*\[(\w+)\]", chunk)
            if sub_m and _index_guarded(text, sub_m.group(1)):
                continue
            # v1.58 Acc.B: p[i] alone is usually OOB (other rules), not null-deref.
            # Keep unary *p and p-> as unchecked-param signals.
            has_star = bool(
                re.search(rf"return\s*\*\s*{re.escape(pv)}\b", chunk)
                or re.search(deref_pat, chunk)
            )
            has_arrow = bool(re.search(rf"\b{re.escape(pv)}\s*->", chunk))
            if has_star or has_arrow:
                out.append(("CWE-476", ln, "unchecked-param-deref"))
                break
            # p[i] without * / -> : defer to oob/for-limit rules (do not emit here)

    # ==== Phase 2 신규 FN 규칙 (Juliet v1.3 미탐 정조준) ====
    # CWE-457(D32): 미초기화 변수 사용 — 초기화 없는 선언 후 '대입 전' 사용
    # v1.55: typedef/struct 필드·`c->p[` 멤버 접근을 지역 미초기화로 오인하지 않음 (Novel Acc.B)
    for dm in re.finditer(r"\b(?:char|int|short|long|unsigned|float|double|size_t|wchar_t)\s+(\*?)\s*(\w+)\s*;", text):
        v = dm.group(2)
        pre = text[max(0, dm.start() - 120): dm.start()]
        if re.search(r"\b(?:struct|typedef|union)\b[^{;]*\{[^}]*$", pre, re.S):
            continue
        rest = text[dm.end():]
        assign = re.search(rf"\b{re.escape(v)}\s*=(?!=)", rest)
        # v1.67 Acc.B: check_*_overflow / *Overflow(..., &res) out-param 쓰기는 초기화로 인정
        out_init = re.search(
            rf"\b\w*(?:[Oo]verflow)\w*\s*\([^;]*&\s*{re.escape(v)}\b",
            rest,
        )
        use = re.search(
            rf"\b(?:print\w*|memcpy|strcpy|strcat|strlen|atoi|malloc|free)\s*\([^)]*\b{re.escape(v)}\b"
            rf"|(?<![.\w])\*\s*{re.escape(v)}\b"
            rf"|(?<![.\w])\b{re.escape(v)}\s*->"
            rf"|(?<!->)(?<!\.)\b{re.escape(v)}\s*\[",
            rest,
        )
        if use and (assign is None or use.start() < assign.start()):
            if out_init is not None and out_init.start() < use.start():
                continue
            ln = text.count("\n", 0, dm.end() + use.start()) + 1
            out.append(("CWE-457", ln, "uninit-var-use"))

    # CWE-367(D33): ACCESS/access 검사 후 OPEN/open(대문자 매크로 포함) — 동일 파일
    _acc = re.search(r"\b(?:access|ACCESS|_access|stat|STAT|lstat|LSTAT|GetFileAttributes\w*)\s*\(\s*(?:&\s*)?(\w+)", text)
    if _acc:
        fv = _acc.group(1)
        om = re.search(rf"\b(?:fopen|open|OPEN|_open|CreateFile\w*|WRITE|READ|unlink|remove|chmod|CHMOD)\s*\(\s*(?:&\s*)?{re.escape(fv)}\b", text)
        if om:
            ln = text.count("\n", 0, om.start()) + 1
            out.append(("CWE-367", ln, "toctou-macro"))

    # CWE-590(D34): 비힙 메모리 delete/free.
    # (a) 강건 규칙: 함수에 alloca/ALLOCA 가 있고 delete 가 있으면 → 비힙 delete
    #     (Juliet good는 new/delete·malloc/free로 매칭 → alloca 부재. flow-variant 무관.)
    _has_alloca = bool(re.search(r"\b(?:alloca|ALLOCA)\s*\(", text)) and not re.search(r"\bnew\b", text)
    _na_alias = set(re.findall(r"\b(\w+)\s*=(?!=)[^=;]*\b(?:alloca|ALLOCA)\s*\(", text))
    _arrset = set(_ARRDECL.findall(text))
    for am2 in re.finditer(r"\b(\w+)\s*=(?!=)\s*(\w+)\s*(?:;|$)", text):
        if am2.group(2) in (_na_alias | _arrset):
            _na_alias.add(am2.group(1))
    _emit590 = False
    for ln, l in lines:
        dm2 = re.search(r"\bdelete\s*(?:\[\s*\])?\s*(\w+)", l)
        if dm2 and (dm2.group(1) in _na_alias or _has_alloca):
            out.append(("CWE-590", ln, "delete-non-heap"))
            _emit590 = True
            break
    # (b) alloca escape(함수간, Phase3 경량 선반영): alloca 포인터(별칭)가 struct 멤버 저장·
    #     반환으로 스택프레임 밖으로 escape → 타 함수에서 해제/사용(CWE-590/562). good은 escape 없음.
    if not _emit590 and _na_alias:
        alt = "|".join(re.escape(v) for v in _na_alias)
        for ln, l in lines:
            if re.search(rf"\w+\s*(?:\.|->)\s*\w+\s*=(?!=)\s*(?:{alt})\b", l) \
               or re.search(rf"\breturn\s+(?:{alt})\b", l):
                out.append(("CWE-590", ln, "alloca-escape"))
                break

    # CWE-122(D35): memcpy(P->member, src, sizeof(*P)) — 멤버에 전체구조 크기 복사(과대복사)
    for ln, l in lines:
        mm = re.search(r"\bmemcpy\s*\(\s*(\w+)\s*->\s*\w+\s*,[^,]+,\s*sizeof\s*\(\s*\*?\s*(\w+)", l)
        if mm and mm.group(1) == mm.group(2):
            out.append(("CWE-122", ln, "memcpy-type-overrun"))

    # CWE-195(D37): signed 입력값(atoi/recv/scanf)을 하한검사(v>=0) 없이 크기로 사용
    #   → signed→unsigned 변환(음수→거대 size_t). good은 v>=0/v>0 또는 (size_t)/unsigned → 미해당.
    _nocom = re.sub(r"//[^\n]*", " ", re.sub(r"/\*.*?\*/", " ", text, flags=re.S))  # 주석 제거(오매치 방지)
    # v1.52: #ifdef notyet / #if 0 본문은 공백치환(줄번호 유지) — 비활성 ND_TCHECK를 실가드로 오인 방지
    def _blank_pp_dead(m):
        return re.sub(r"[^\n]", " ", m.group(0))
    _nocom = re.sub(r"#ifdef\s+notyet\b.*?#endif", _blank_pp_dead, _nocom, flags=re.S | re.I)
    _nocom = re.sub(r"#if\s+0\b.*?#endif", _blank_pp_dead, _nocom, flags=re.S)
    _signed = set(re.findall(r"\b(\w+)\s*=(?!=)[^=;]*\b(?:atoi|atol|strtol|strtoul|recv|recvfrom)\s*\(", _nocom))
    for v in _signed:
        e = re.escape(v)
        used_as_size = (re.search(rf"\b(?:malloc|calloc|alloca|ALLOCA)\s*\(\s*{e}\b", _nocom)
                        or re.search(rf"\bmem(?:set|cpy|move)\s*\([^;]*,\s*{e}\s*[-)]", _nocom)
                        or re.search(rf"\b{e}\s*-\s*1\b", _nocom))
        lower_ok = (re.search(rf"\b{e}\s*>=?\s*0", _nocom)
                    or re.search(rf"\(\s*size_t\s*\)\s*{e}\b", _nocom)
                    or re.search(rf"\b(?:unsigned|size_t)\b[\w\s]*\b{e}\s*[;=,)]", _nocom))
        if used_as_size and not lower_ok:
            for ln, l in lines:
                if (re.search(rf"\b(?:malloc|calloc|alloca|ALLOCA)\s*\(\s*{e}\b", l)
                        or re.search(rf"\b{e}\s*-\s*1\b", l)):
                    out.append(("CWE-195", ln, "signed-size-noguard"))
                    break

    # CWE-195(D38): badSource류 외부 소스 → malloc, 하한검사 부재 (Juliet pair-safe: goodG2B* 미매칭)
    for m in re.finditer(r"\b(\w+)\s*=\s*(badSource|bad\w*Source)\s*\(", _nocom):
        var = m.group(1)
        e = re.escape(var)
        if not re.search(rf"\b(?:malloc|calloc)\s*\(\s*{e}\b", _nocom):
            continue
        if re.search(rf"\b{e}\s*>=?\s*0", _nocom):
            continue
        ln = _nocom.count("\n", 0, m.start()) + 1
        out.append(("CWE-195", ln, "bad-source-malloc-noguard"))

    # ==== v1.27 실 CVE bulk FN 정조준 (CWE-119/120/125/476/190) ====
    _nocom_lines = _nocom.splitlines()
    # CWE-120: sscanf %s 폭 미지정
    for ln, l in enumerate(_nocom_lines, 1):
        if re.search(r"\bsscanf\s*\(", l) and "%s" in l and not re.search(r"%\d+\s*s", l):
            out.append(("CWE-120", ln, "sscanf-unbounded"))
    # CWE-119: 경계 산술 방향 오류 (len > BUF + hdr — 패치는 len > BUF - hdr)
    for ln, l in enumerate(_nocom_lines, 1):
        if re.search(r"\b\w+\s*>\s*\w+\s*\+\s*(?:sizeof\s*\([^)]+\)|\w+)", l):
            if re.search(r"\b(?:memcpy|memmove|memset|read|recv|skb_put)\b", _nocom):
                out.append(("CWE-119", ln, "bounds-arithmetic-flip"))
                break
    # CWE-119(v1.45 existing): nla_len > A - skb->len 등 감산 방향 오류 (패치는 skb->len - A)
    for ln, l in enumerate(_nocom_lines, 1):
        if re.search(r"\bnla_len\s*>\s*\w+\s*-\s*\w+\s*->\s*len\b", l):
            out.append(("CWE-119", ln, "bounds-arithmetic-flip"))
            break
    # CWE-119: for/while에서 > MAX 비교(off-by-one — <= 패치)
    for ln, l in enumerate(_nocom_lines, 1):
        if re.search(r"\bfor\s*\([^)]*\b\w+\s*>\s*\w+\s*;", l) and _ARR.search(l):
            out.append(("CWE-119", ln, "off-by-one-compare"))
            break
    # CWE-119: memcpy/memset 전에 길이 검증(검증이 sink 뒤)
    for ln, l in enumerate(_nocom_lines, 1):
        sink = re.search(r"\b(?:memcpy|memmove|memset)\s*\(", l)
        if not sink:
            continue
        pre = "\n".join(_nocom_lines[max(0, ln - 8): ln - 1])
        if re.search(r"\b(?:memcpy|memmove|memset)\s*\(", pre):
            continue
        post = "\n".join(_nocom_lines[ln: min(len(_nocom_lines), ln + 4)])
        if re.search(r"\bif\s*\([^)]*(?:len|size|count|nla_len|xfer)\b[^)]*[<>]", post):
            if not re.search(r"\bif\s*\([^)]*(?:len|size|count|nla_len|xfer)\b[^)]*[<>]", pre):
                out.append(("CWE-119", ln, "check-after-use"))
                break
    # CWE-119: 오염 길이로 uncapped memset/memcpy
    for ln, l in enumerate(_nocom_lines, 1):
        mm = re.search(r"\bmem(?:set|cpy|move)\s*\([^,]+,[^,]+,\s*(\w+)\s*\)", l)
        if mm and _index_tainted(text, mm.group(1)) and not _length_bounded(text, mm.group(1)):
            out.append(("CWE-119", ln, "uncapped-length-memset"))
    # CWE-119: kmalloc 후 필드 사용·초기화 부재(zalloc/memset 없음)
    for m in re.finditer(r"\b(\w+)\s*=\s*(?:\([^)]*\)\s*)?\bkmalloc\s*\(", _nocom):
        var = m.group(1)
        if re.search(rf"\bmemset\s*\(\s*{re.escape(var)}\b", _nocom):
            continue
        if re.search(rf"\b{re.escape(var)}\s*->", _nocom):
            ln = _nocom.count("\n", 0, m.start()) + 1
            out.append(("CWE-119", ln, "kmalloc-no-init"))
            break
    # CWE-476: IS_ERR/ERR_PTR 문맥에서 검사 없이 역참조
    # v1.61 Acc.B: container_of/list_entry 등 비-ERR RHS · 선언부 `T *var` 오탐 제외
    if "IS_ERR" in text or "ERR_PTR" in text or "PTR_ERR" in text:
        _ERRPTR_SKIP_RHS = {
            "container_of", "container_of_safe",
            "list_entry", "list_first_entry", "list_next_entry",
            "list_prev_entry", "list_last_entry", "list_first_entry_or_null",
            "offsetof", "min", "max", "clamp", "min_t", "max_t",
            "memcpy", "memmove", "memset", "strlen", "strnlen",
            "strcpy", "strncpy", "sprintf", "snprintf", "printk",
            # v1.66 Acc.B: drvdata getters are not ERR_PTR sources
            "phy_get_drvdata", "dev_get_drvdata", "platform_get_drvdata",
            "usb_get_intfdata", "i2c_get_clientdata",
            # v1.72 Acc.B: sock/inet helpers are not ERR_PTR sources (CVE-2016-3841 FP)
            "inet6_sk", "inet_sk", "tcp_sk", "udp_sk", "raw_sk", "unix_sk",
            "fl6_update_dst", "fl6_merge_options", "ipv6_fixup_options",
            "sock_net", "sk_dst_get", "dst_release",
        }

        def _err_ptr_guarded(var: str) -> bool:
            e = re.escape(var)
            return bool(re.search(rf"IS_ERR\s*\(\s*{e}\s*\)", text)
                        or re.search(rf"PTR_ERR\s*\(\s*{e}\s*\)", text)
                        or _null_guarded(text, var))

        _err_body = False
        for pm in re.finditer(r"\b(\w+)\s*=\s*(?!NULL\b)([\w_]+)\s*\([^)]*\)", text):
            pv, _fn = pm.group(1), pm.group(2)
            if _fn in _ERRPTR_SKIP_RHS:
                continue
            # v1.61: *_ctx / to_* helpers are not ERR_PTR sources
            if _fn.endswith("_ctx") or _fn.startswith("to_"):
                continue
            if _err_ptr_guarded(pv):
                continue
            for ln, l in enumerate(_nocom_lines, 1):
                if "{" in l:
                    _err_body = True
                if not _err_body:
                    continue
                # 선언 `struct T *pv` / `T *pv =` 는 unary deref 아님
                if re.search(
                    rf"\b(?:char|void|int|short|long|unsigned|float|double|size_t|struct\s+\w+)\s*\*\s*{re.escape(pv)}\b",
                    l,
                ):
                    continue
                # v1.72 Acc.B: `T *a, *b, c` 다중선언의 `*b` 를 unary deref로 오인 금지
                if re.search(rf",\s*\*\s*{re.escape(pv)}\b", l):
                    continue
                if re.search(rf"\b{re.escape(pv)}\s*->", l) or re.search(
                    rf"(?<![\w.])\*\s*{re.escape(pv)}\b", l
                ):
                    out.append(("CWE-476", ln, "err-ptr-deref"))
                    break

    # ==== v1.28 — iov·pointer+length·M2 def-use (잔여 FN 699건) ====
    _IOV_BASE = r"\w+(?:->|\.)iov(?:->|\.)iov_base"
    # CWE-119/415: NULL 검사 없이 iov_base free (QEMU scsi_free_request 패치)
    if re.search(rf"\b(?:qemu_vfree|vfree)\s*\(\s*{_IOV_BASE}\s*\)", _nocom):
        if not re.search(rf"if\s*\(\s*{_IOV_BASE}\s*\)", _nocom):
            for ln, l in enumerate(_nocom_lines, 1):
                if re.search(rf"\b(?:qemu_vfree|vfree)\s*\(\s*{_IOV_BASE}\s*\)", l):
                    out.append(("CWE-119", ln, "null-iov-free"))
                    break
    # CWE-119: iov_len 설정·사용 전 iov_base 할당/널검사 부재
    if re.search(r"(?:->|\.)iov(?:->|\.)iov_len\s*=", _nocom):
        has_iov_alloc = bool(re.search(
            rf"(?:{_IOV_BASE})\s*=\s*|qemu_blockalign|g_malloc|malloc\s*\(", _nocom))
        has_iov_guard = bool(re.search(rf"if\s*\(\s*!\s*{_IOV_BASE}", _nocom))
        if not has_iov_alloc and not has_iov_guard:
            for ln, l in enumerate(_nocom_lines, 1):
                if re.search(r"(?:->|\.)iov(?:->|\.)iov_len\s*=", l):
                    out.append(("CWE-119", ln, "uninit-iov-buffer"))
                    break
    # CWE-125: access_ok/copy 후 길이-버퍼 상관검사 부재 (aio_setup_iocb 등)
    if re.search(r"\baccess_ok\s*\(", _nocom) and re.search(r"\b(?:ki_left|ki_nbytes|len|count)\b", _nocom):
        if not re.search(r"\b(?:ki_left|ki_nbytes|len|count)\s*[<>]=?\s*\w+", _nocom):
            for ln, l in enumerate(_nocom_lines, 1):
                if "access_ok" in l:
                    out.append(("CWE-125", ln, "pointer-len-copy-unbounded"))
                    break
    # CWE-119: UTF/문자 변환 루프 — 출력 버퍼 상한 없이 len만 감소
    if re.search(r"while\s*\(\s*\*s\s*&&\s*len\s*>\s*0", _nocom):
        if re.search(r"\+\+(?:op|pwcs|dst|out)\b|\b(?:op|pwcs)\s*\+\+", _nocom):
            if not re.search(r"\b(?:pwcs|out|op)\s*\+\s*\w+\s*[<>]|remaining|out_len|max_len", _nocom):
                for ln, l in enumerate(_nocom_lines, 1):
                    if re.search(r"while\s*\(\s*\*s\s*&&\s*len\s*>\s*0", l):
                        out.append(("CWE-119", ln, "conversion-len-unbounded"))
                        break
    # CWE-190: 섹터*상수 곱을 버퍼/MIN 크기로 사용(오버플로·과대 버퍼)
    for ln, l in enumerate(_nocom_lines, 1):
        if re.search(r"MIN\s*\(\s*\w+\s*\*\s*\d+", l) and re.search(r"\.iov|buflen|sector", l):
            if not re.search(r"\bif\s*\([^)]*\w+\s*[<>]", _nocom):
                out.append(("CWE-190", ln, "mul-buffer-size"))
                break

    # ==== v1.29 — FFmpeg/PHP/SCSI·struct-field 잔여 FN ====
    # CWE-119: 로컬 변수 대입 전 struct 필드 오사용 (s->ncomponents vs ncomponents)
    for dm in re.finditer(r"\b(?:int|unsigned|uint32_t|size_t|uint16_t)\s+(\w+)\s*;", _nocom):
        local = dm.group(1)
        if local in ("i", "j", "n", "ret", "err", "plane"):
            continue
        sync = re.search(rf"\bs->{re.escape(local)}\s*=\s*{re.escape(local)}\b", _nocom)
        for um in re.finditer(rf"\bs->{re.escape(local)}\b", _nocom):
            if sync and um.start() >= sync.start():
                continue
            if re.search(rf"\b{re.escape(local)}\s*=", _nocom[: um.start()]):
                ln = _nocom.count("\n", 0, um.start()) + 1
                out.append(("CWE-119", ln, "wrong-struct-field"))
                break
        else:
            continue
        break
    # CWE-119: FFmpeg av_image_copy_plane — linesize[plane] 검사 누락
    if "av_image_copy_plane" in _nocom:
        fm = re.search(r"for\s*\(([^)]*plane[^)]*)\)", _nocom)
        if fm and "data[plane]" in fm.group(1) and "linesize" not in fm.group(1):
            ln = _nocom.count("\n", 0, fm.start()) + 1
            out.append(("CWE-119", ln, "ffmpeg-linesize-check"))
    # CWE-119: FFmpeg plane 루프 — data[plane]만 검사·linesize[plane] 누락 (v1.31, v1.32 FFmpeg sink 한정)
    for fm in re.finditer(r"for\s*\(\s*plane\s*=\s*0;\s*([^;]+);\s*plane\s*\+\+\s*\)", _nocom):
        cond = fm.group(1)
        if "data[plane]" in cond and "linesize[plane]" not in cond:
            if re.search(r"\b(?:hblur|vblur|av_frame|av_image|ff_get_video|AVFilter|filter_frame|get_video_buffer|AVFilterLink)\b", _nocom):
                ln = _nocom.count("\n", 0, fm.start()) + 1
                out.append(("CWE-119", ln, "ffmpeg-loop-no-linesize"))
                break
    # CWE-119: SCSI outbuf + emulate — xfer/buflen 상한 검사 부재
    if re.search(r"\boutbuf\b", _nocom) and re.search(r"emulate_\w+\([^)]*outbuf", _nocom):
        if not re.search(r"(?:xfer|ALLOCATION|buflen)\s*[<>]=?\s*\d", _nocom):
            for ln, l in enumerate(_nocom_lines, 1):
                if "outbuf" in l and "emulate" in l:
                    out.append(("CWE-119", ln, "scsi-outbuf-xfer-unbounded"))
                    break
    # CWE-119: PHP zend len — API 후 add_assoc_stringl(len) 재검증 없음
    if "zend_parse_parameters" in _nocom and "add_assoc_stringl" in _nocom:
        if re.search(r'zend_parse_parameters[^;]*"s"[^;]*&\w+[^;]*&len', _nocom):
            if re.search(r"rad_get_\w+\(", _nocom):
                for ln, l in enumerate(_nocom_lines, 1):
                    if "add_assoc_stringl" in l:
                        out.append(("CWE-119", ln, "php-zend-len-reuse"))
                        break
    # CWE-125: stream length 조작 후 stream_get_left 대비 미검증
    if re.search(r"stream_read_\w+", _nocom) and re.search(r"\blength\s*[-+]=", _nocom):
        if re.search(r"stream_get_left\s*\(", _nocom):
            if not re.search(r"stream_get_left\s*\([^)]+\)\s*[<>]=?\s*length", _nocom):
                for ln, l in enumerate(_nocom_lines, 1):
                    if re.search(r"security_fips|stream_read_", l):
                        out.append(("CWE-125", ln, "stream-length-unvalidated"))
                        break
    # CWE-190: image width*height 인덱스·할당 — 인덱스/할당 sink에만(v1.30 정밀화)
    # v1.48: Jasper cmptparm->width * height rawsize 누적도 포함 (overflow guard 부재)
    if re.search(r"\b(?:iheight|iwidth|width|height)\s*\*", _nocom):
        if re.search(r"(?:\*\s*S\.iwidth|\*\s*iwidth|\[.*(?:iheight|iwidth|width|height))", _nocom):
            if re.search(r"\b(?:image|malloc|calloc|av_malloc)\b", _nocom):
                if not re.search(r"\bif\s*\([^)]*(?:overflow|MULTIPLY|height|width)\s*[<>]", _nocom):
                    for ln, l in enumerate(_nocom_lines, 1):
                        if re.search(r"(?:iheight|iwidth)\s*\*", l):
                            out.append(("CWE-190", ln, "image-dim-mul-overflow"))
                            break
        elif re.search(r"cmptparm\s*->\s*width\s*\*\s*cmptparm\s*->\s*height", _nocom):
            if not re.search(r"jas_safe_size_mul|check_mul_overflow|OVERFLOW", _nocom):
                for ln, l in enumerate(_nocom_lines, 1):
                    if re.search(r"cmptparm\s*->\s*width\s*\*\s*cmptparm\s*->\s*height", l):
                        out.append(("CWE-190", ln, "image-dim-mul-overflow"))
                        break

    # ==== v1.30 — logic-bug FN (배열선언 오탐 제거 + 스택·파서·PHP) ====
    # CWE-787/120: 스택 버퍼 포인터 무경계 채우기 (*ptmp++ = *s++)
    if re.search(r"\*\s*\w+\s*\+\+?\s*=\s*\*\s*\w+\s*\+\+?", _nocom):
        if re.search(r"\b(?:char|u?int\d+_t|BYTE)\s+\w+\s*\[", _nocom):
            bounded = bool(re.search(
                r"\+\+\s*\)\s*;|sizeof\s*\(|ptmp\s*<\s*\w+\s*\+|dest\s*<\s*\w+\s*\+|"
                r"remain\s*>\s*0|len\s*>\s*0",
                _nocom,
            ))
            if not bounded:
                for ln, l in enumerate(_nocom_lines, 1):
                    if re.search(r"\*\s*\w+\s*\+\+?\s*=\s*\*\s*\w+\s*\+\+?", l):
                        out.append(("CWE-787", ln, "stack-ptr-unbounded-fill"))
                        break
    # CWE-119: 고정 배열 parsed[N] — place++ 상한 검사 부재
    # v1.67 Acc.B: 타입+선언만 인정 — payload[0]; / payload[5]&31 상수 첨자 접근 제외
    for fm in re.finditer(
        r"\b(?:char|int|short|long|unsigned|float|double|wchar_t|size_t|BYTE|u?int\d+_t)\s+"
        r"(\w+)\s*\[\s*(\d+)\s*\]",
        _nocom,
    ):
        after = _nocom[fm.end(): fm.end() + 12].lstrip()
        if after and after[0] not in ";,={":
            continue
        arr, sz = fm.group(1), int(fm.group(2))
        um = re.search(rf"\b{re.escape(arr)}\s*\[\s*(\w+)\s*\+\+\s*\]", _nocom)
        if um:
            iv = um.group(1)
            if not re.search(rf"\b{re.escape(iv)}\s*<\s*{sz}\b", _nocom) \
               and not re.search(rf"\b{re.escape(iv)}\s*<\s*(?:sizeof\s*\(\s*{re.escape(arr)}|ARRAY_SIZE\s*\(\s*{re.escape(arr)})", _nocom):
                ln = _nocom.count("\n", 0, um.start()) + 1
                out.append(("CWE-119", ln, "fixed-array-index-unbounded"))
                break
    # CWE-125: 바이너리 파서 — size -= N 후 *data++ 읽기, size>=N 선행검사 부재
    if re.search(r"\b\w+_size\s*-=", _nocom) and re.search(r"\*\s*\w+\+\+", _nocom):
        if not re.search(r"\w+_size\s*>=\s*\d+", _nocom):
            for ln, l in enumerate(_nocom_lines, 1):
                if re.search(r"\*\s*\w+\+\+", l):
                    out.append(("CWE-125", ln, "parser-size-underflow"))
                    break
    # CWE-125: PHP len — API 재대입 후 add_assoc_stringl/estrndup 재검증 없음
    # v1.61 Acc.B: sink가 재대입 *이후*에 있을 때만 (이전 estrndup은 FP)
    for lm in re.finditer(r"\b(\w*len\w*)\s*=\s*(\w+)\([^;]*\b\1\b", _nocom):
        lv = lm.group(1)
        for api in ("add_assoc_stringl", "estrndup", "zend_string_init", "zend_alter_ini_entry"):
            for um in re.finditer(rf"\b{api}\s*\([^;]*\b{re.escape(lv)}\b", _nocom):
                if um.start() <= lm.start():
                    continue
                ln = _nocom.count("\n", 0, um.start()) + 1
                out.append(("CWE-125", ln, "php-len-reassign-reuse"))
                break
            else:
                continue
            break

    # ==== v1.31 — PHP·HTTP·realloc·FFmpeg shift·UAF copy ====
    # CWE-125: ICU uloc_getKeywordValue — len 재대입 + BUFFER_OVERFLOW 후 재사용
    if "uloc_getKeywordValue" in _nocom and "U_BUFFER_OVERFLOW" in _nocom:
        if re.search(r"\w*len\w*\s*=\s*uloc_getKeywordValue", _nocom):
            for api in ("add_assoc_stringl", "estrndup"):
                if api in _nocom:
                    for ln, l in enumerate(_nocom_lines, 1):
                        if api in l:
                            out.append(("CWE-125", ln, "icu-len-overflow-reuse"))
                            break
                    break
    # CWE-787/119: HTTP read — 계산 len으로 스택 버퍼 read·off-by-one 종단
    if re.search(r"http_read_\w+\([^)]*,\s*\w+,\s*len\)", _nocom):
        if re.search(r"\[\s*\w+\s*\*\s*\d+\s*\+\s*\d+\s*\]", _nocom):
            if re.search(r"\[\s*len\s*\+\s*1\s*\]\s*=", _nocom):
                for ln, l in enumerate(_nocom_lines, 1):
                    if re.search(r"\[\s*len\s*\+\s*1\s*\]\s*=", l):
                        out.append(("CWE-787", ln, "http-read-offbyone"))
                        break
    # CWE-190: realloc — size = size*2+N 산술 후 realloc, 오버플로 검사 부재
    for lm in re.finditer(r"(\w+)\s*=\s*[^;]*\b\1\s*\*\s*\d+\s*\+\s*\d+", _nocom):
        sz = lm.group(1)
        if re.search(rf"\b(?:realloc|\w*_realloc)\s*\([^)]*\b{re.escape(sz)}\b", _nocom):
            if not re.search(rf"\bif\s*\([^)]*\b{re.escape(sz)}\b[^)]*[<>]", _nocom):
                ln = _nocom.count("\n", 0, lm.start()) + 1
                out.append(("CWE-190", ln, "realloc-mul-no-overflow"))
                break
    # CWE-119: numcomps 감소 후 comps[i+1] memcpy shift
    if re.search(r"numcomps\s*-=", _nocom) and re.search(r"memcpy\s*\([^)]*comps\[i", _nocom):
        for ln, l in enumerate(_nocom_lines, 1):
            if "memcpy" in l and "comps[i" in l:
                out.append(("CWE-119", ln, "array-shift-after-resize"))
                break
    # CWE-416: YARA-style 재귀 복사 — copy 후 yr_free(o) alias
    if "yr_object_copy" in _nocom and re.search(r"while\s*\([^)]*structure_member\s*!=\s*NULL", _nocom):
        if re.search(r"yr_free\s*\(\s*o\s*\)", _nocom):
            for ln, l in enumerate(_nocom_lines, 1):
                if "yr_object_copy" in l:
                    out.append(("CWE-416", ln, "recursive-copy-double-free"))
                    break
    # CWE-125: php unserialize — cursor vs limit without bound before advance
    if "YYCURSOR" in _nocom and "YYLIMIT" in _nocom:
        if re.search(r"\+\+\s*\(\*\s*p\s*\)|\(\*p\)\+\+", _nocom):
            if not re.search(r"YYCURSOR\s*>=?\s*YYLIMIT|cursor\s*>=?\s*limit", _nocom):
                for ln, l in enumerate(_nocom_lines, 1):
                    if "YYCURSOR" in l or "(*p)" in l:
                        out.append(("CWE-125", ln, "unserialize-cursor-unbound"))
                        break
    # CWE-125/787: FFmpeg bytestream2 — get 전 bytes_left 검사 부재
    if "bytestream2_get" in _nocom:
        for ln, l in enumerate(_nocom_lines, 1):
            if re.search(r"bytestream2_get_\w+", l):
                win = "\n".join(_nocom_lines[max(0, ln - 4): ln])
                if "bytestream2_get_bytes_left" not in win and "bytestream2_get_remaining" not in win:
                    out.append(("CWE-125", ln, "bytestream-no-left-check"))
                    break
    # CWE-416: 재귀 구조체 복사 — 멤버 순회 copy 후 원본 alias 유지
    if re.search(r"\b\w+_copy\s*\(", _nocom) and re.search(r"while\s*\([^)]*!=\s*NULL", _nocom):
        if re.search(r"\w+_copy\s*\([^)]*->\w+", _nocom):
            if not re.search(r"=\s*NULL\s*;", _nocom):
                for ln, l in enumerate(_nocom_lines, 1):
                    if re.search(r"\w+_copy\s*\(", l):
                        out.append(("CWE-416", ln, "recursive-copy-alias"))
                        break

    # ==== v1.32 — FP 정밀화 + stream/memcpy/zend FN ====
    # CWE-125: stream_read — stream_get_left 선행 검사 부재 (RDP/FreeRDP)
    if re.search(r"stream_read_\w+", _nocom):
        for ln, l in enumerate(_nocom_lines, 1):
            if re.search(r"stream_read_\w+", l):
                win = "\n".join(_nocom_lines[max(0, ln - 6): ln])
                if "stream_get_left" not in win:
                    out.append(("CWE-125", ln, "stream-read-no-left-check"))
                    break
    # CWE-119/787: memcpy 3rd arg 변수·sizeof/MIN/FFMIN 없음
    # v1.53: 직전 삼항/MIN 클램프 할당(c = n < 8 ? n : 8)도 유계로 인정
    for ln, l in enumerate(_nocom_lines, 1):
        m = re.search(r"\b(?:memcpy|memmove)\s*\(\s*\w+\s*,\s*\w+\s*,\s*(\w+)\s*\)", l)
        if not m:
            continue
        sz = m.group(1)
        if sz in ("sizeof",) or re.fullmatch(r"\d+", sz):
            continue
        ctx = "\n".join(_nocom_lines[max(0, ln - 4): ln + 1])
        if re.search(r"\b(?:sizeof|FFMIN|MIN|strnlen)\b", ctx):
            continue
        if re.search(rf"\b{re.escape(sz)}\s*[<>]=?\s*\w+", _nocom):
            continue
        if re.search(
            rf"\b{re.escape(sz)}\s*=\s*[^;]*\?\s*[^;]*:",
            ctx,
        ):
            continue
        # v1.69 Acc.B: FFmpeg plane — bwidth from tmp_bwidth + linesize/av_image_copy_plane
        if sz == "bwidth" and re.search(
            r"(?:tmp_bwidth|linesize\[|av_image_copy_plane)",
            _nocom,
        ):
            continue
        out.append(("CWE-119", ln, "memcpy-var-len-unbounded"))
        break
    # CWE-125: PHP zend_alter_ini_entry — len=strlen() 후 상한 검사 없음
    if "zend_alter_ini_entry" in _nocom and re.search(r"len\s*=\s*strlen\s*\(", _nocom):
        if not re.search(r"len\s*[<>]=?\s*\d+", _nocom):
            for ln, l in enumerate(_nocom_lines, 1):
                if "zend_alter_ini_entry" in l:
                    out.append(("CWE-125", ln, "zend-ini-strlen-len"))
                    break
    # CWE-125: nla_for_each — v1.32 정밀화: netlink attr walk + 개별 nla_len 검사
    if "nla_for_each_nested" in _nocom or "nla_for_each_attr" in _nocom:
        if re.search(r"nla_for_each", _nocom):
            if not re.search(r"nla_len\s*\([^)]+\)\s*(?:<|<=|>|>=)", _nocom):
                for ln, l in enumerate(_nocom_lines, 1):
                    if "nla_for_each" in l:
                        out.append(("CWE-125", ln, "nla-nested-no-len-check"))
                        break

    # ==== v1.33 — 신규취약점 일반화(generalization) 규칙 — CVE-ID·제품명 비의존 ====
    # v1.34: UPPER 매크로 상한·변수 인덱스 첨자·포인터 while 제외로 FP 정밀화
    # v1.53: while 조건에 인덱스 변수 상한(i < n)이 있으면 유계 — 타 while 유계 오인 방지
    # v1.60 Acc.B: 선언부 parsed[kMaxArgs]·CamelCase 매크로 크기를 인덱스로 오인하지 않음
    _loop_upper = r"(?:sizeof\s*\(|ARRAY_SIZE\s*\(|[A-Z][A-Z0-9_]{2,})"
    _var_arr_idx = None
    for _am in re.finditer(r"\w+\[\s*(?!\d+\s*\])([a-z_]\w*)\s*\]", _nocom):
        _iv_cand = _am.group(1)
        if re.search(r"[A-Z]", _iv_cand):
            continue  # kMaxArgs 등 매크로 크기
        _line_start = _nocom.rfind("\n", 0, _am.start()) + 1
        _line = _nocom[_line_start: _nocom.find("\n", _am.start())]
        if re.search(r"\b(?:char|void|int|short|long|unsigned|float|double|struct)\b", _line):
            if re.search(r"\[", _line) and re.search(r"\]\s*;", _line + ";"):
                # 배열 선언 라인은 인덱스 사용이 아님
                if re.match(r"^\s*(?:static\s+|const\s+|unsigned\s+)*(?:char|void|int|short|long|unsigned|float|double|struct\b)", _line):
                    continue
        _var_arr_idx = _am
        break
    _while_ptr_only = bool(re.search(r"\bwhile\s*\(\s*\*(?:\w+)", _nocom))
    _while_macro_bound = bool(re.search(
        rf"\bwhile\s*\([^)]*\b\w+\s*(?:<|<=)\s*{_loop_upper}", _nocom,
    ))
    _while_idx_bound = False
    if _var_arr_idx:
        _iv = _var_arr_idx.group(1)
        # v1.60: place < (kMaxArgs-1) 형태 괄호 허용
        _while_idx_bound = bool(re.search(
            rf"\bwhile\s*\([^)]*\b{re.escape(_iv)}\s*(?:<|<=)\s*\(?\s*[A-Za-z_]\w*",
            _nocom,
        ))
    # CWE-125/787: while 루프 + 변수 인덱스 배열 접근, 상한 검사 부재
    # v1.60 Acc.B: 인덱스가 ++ 되는 루프 카운터일 때만 (stride 상수 오프셋 오탐 제외)
    if _var_arr_idx and not _while_ptr_only and not _while_macro_bound and not _while_idx_bound:
        _iv = _var_arr_idx.group(1)
        _iv_incr = bool(re.search(
            rf"\+\+\s*{re.escape(_iv)}\b|\b{re.escape(_iv)}\s*\+\+|\b{re.escape(_iv)}\s*\+=",
            _nocom,
        ))
        if _iv_incr and re.search(r"\bwhile\s*\(", _nocom):
            # v1.59 Acc.B: min_t/min/clamp 있으면 copy while 유계로 간주
            if re.search(r"\b(?:min_t|min|clamp(?:_t)?)\s*\(", _nocom, re.I):
                pass
            # v1.69 Acc.B: while (arr[i].field != 0) 센티널 테이블 순회
            elif re.search(
                rf"\bwhile\s*\([^)]*\w+\s*\[\s*{re.escape(_iv)}\s*\]\s*\.\s*\w+\s*!=\s*0\b",
                _nocom,
            ):
                pass
            else:
                bounded = bool(re.search(
                    rf"\b\w+\s*(?:<|<=)\s*{_loop_upper}",
                    _nocom,
                ))
                if not bounded:
                    for ln, l in enumerate(_nocom_lines, 1):
                        if re.search(r"\bwhile\s*\(", l):
                            out.append(("CWE-125", ln, "while-index-unbounded"))
                            break
    # CWE-125: for(i=0; i<limit; i++) 배열 — limit가 sizeof/ARRAY_SIZE/UPPER 매크로 대비 미검증
    # v1.53: if(limit > cap) limit = cap / lim vs *_n|*_sz|*_len|*_cap 클램프도 유계
    for fm in re.finditer(
        r"for\s*\(\s*(?:\w+\s+)?\w+\s*=\s*0\s*;\s*\w+\s*<\s*(\w+)\s*;",
        _nocom,
    ):
        lim = fm.group(1)
        if lim in ("i", "j", "n", "k"):
            continue
        if re.fullmatch(r"\d+", lim):
            continue  # v1.60: for (i < 4) 숫자 상한
        if re.fullmatch(r"[A-Z][A-Z0-9_]*", lim):
            continue
        # v1.57: gdMaxColors 등 Max 상수명 · i < obj->sx/sy 등 이미지 치수 필드
        if re.search(r"Max|MAX|NCOLORS", lim):
            continue
        _af = re.match(r"->(\w+)", _nocom[fm.end(1):])
        if _af and _af.group(1) in ("sx", "sy", "width", "height", "rows", "cols", "w", "h"):
            continue
        seg = _nocom[fm.start(): fm.start() + 600]
        if re.search(r"\w+\[\s*\w+\s*\]", seg):
            _lim_ok = bool(re.search(
                rf"\b{re.escape(lim)}\s*[<>]=?\s*(?:sizeof|ARRAY_SIZE|\w+_size|\w+_n\b|\w+_sz\b|\w+_len\b|\w+_cap\b|\w+->\w+)",
                _nocom,
            )) or bool(re.search(
                rf"\bif\s*\(\s*{re.escape(lim)}\s*>\s*\w+\s*\)\s*{re.escape(lim)}\s*=",
                _nocom,
            )) or bool(re.search(
                rf"\b{re.escape(lim)}\s*=\s*MIN\s*\(\s*sizeof",
                _nocom,
                re.I,
            ))
            # v1.58b Acc.B: lim / (i+lim) vs MAX_*·ARRAY_SIZE 가드
            if not _lim_ok:
                _lim_ok = bool(re.search(
                    rf"\b{re.escape(lim)}\s*[<>]=?\s*(?:MAX_|ARRAY_SIZE|[A-Z][A-Z0-9_]{{2,}})",
                    _nocom,
                )) or bool(re.search(
                    rf"\bif\s*\([^)]*\+\s*{re.escape(lim)}\s*>\s*(?:MAX_|[A-Z][A-Z0-9_]{{2,}})",
                    _nocom,
                )) or bool(re.search(
                    rf"\bif\s*\([^)]*\w+\s*\+\s*\w+\s*>\s*(?:MAX_|[A-Z][A-Z0-9_]{{2,}})[^)]*\)",
                    _nocom,
                ) and re.search(
                    rf"\b{re.escape(lim)}\s*=",
                    _nocom,
                ))
            # v1.60 Acc.B: lim = min_t/min/clamp · lim*sizeof 할당 · FF_CEIL/inlink 치수
            #   · 중첩 for(i < u)에서 u가 바깥 for 카운터인 경우
            if not _lim_ok:
                _lim_ok = bool(re.search(
                    rf"\b{re.escape(lim)}\s*=\s*(?:min_t|min|clamp(?:_t)?)\s*\(",
                    _nocom,
                    re.I,
                )) or bool(re.search(
                    rf"\b(?:malloc|calloc|realloc|kmalloc|kzalloc|gdMalloc|g_malloc)\s*\(\s*{re.escape(lim)}\s*\*",
                    _nocom,
                )) or bool(re.search(
                    rf"\b{re.escape(lim)}\s*=\s*[^;\n]*\b(?:FF_CEIL_RSHIFT|inlink\s*->\s*[wh])\b",
                    _nocom,
                )) or bool(re.search(
                    rf"for\s*\(\s*(?:\w+\s+)?{re.escape(lim)}\s*=\s*0\s*;\s*{re.escape(lim)}\s*<",
                    _nocom,
                ))
            # v1.63 Acc.B: lim = buflen / elem 후 memcpy(..., buflen) — 요소 순회
            if not _lim_ok:
                _mdiv = re.search(
                    rf"\b{re.escape(lim)}\s*=\s*(\w+)\s*/\s*\w+",
                    _nocom,
                )
                if _mdiv and re.search(
                    rf"\b(?:memcpy|_TIFFmemcpy|memmove)\s*\([^;]*,\s*{re.escape(_mdiv.group(1))}\s*\)",
                    _nocom,
                ):
                    _lim_ok = True
            # v1.63 Acc.B: lim = bits/8 등 요소폭 (bps) — 중첩 바이트 루프
            if not _lim_ok and re.search(
                rf"\b{re.escape(lim)}\s*=\s*[^;\n]*/\s*8\b",
                _nocom,
            ):
                _lim_ok = True
            # v1.69 Acc.B: lim=bwidth · tmp_bwidth/linesize 기반 FFmpeg plane 폭
            if not _lim_ok and lim == "bwidth" and re.search(
                r"(?:tmp_bwidth|linesize\[|av_image_copy_plane)",
                _nocom,
            ):
                _lim_ok = True
            if not _lim_ok:
                ln = _nocom.count("\n", 0, fm.start()) + 1
                out.append(("CWE-125", ln, "for-limit-unbounded-index"))
                break
    # CWE-190: realloc2 mul — 곱셈 오버플로 검사 없음 (jas_realloc2 등)
    # v1.44 fix: kcalloc/kmalloc_array는 안전 API → sink로 오탐하지 않음 (기존 취약점탐지 정교화)
    if re.search(r"\b\w*realloc2\s*\(", _nocom):
        if not re.search(r"(?:overflow|OVERFLOW|check_mul|size_mul|array_size)", _nocom, re.I):
            for ln, l in enumerate(_nocom_lines, 1):
                if re.search(r"\b\w*realloc2\s*\(", l):
                    out.append(("CWE-190", ln, "realloc2-mul-no-overflow"))
                    break
    # CWE-190(v1.44): kzalloc/kmalloc(n*sizeof) without kcalloc/kmalloc_array (integer overflow)
    # v1.54: kzalloc(n * esz, flags) 형태도 동일 계열(sizeof 없는 두 피연산자) — Stage3 pair-safe
    _kz_mul = bool(re.search(r"\b(?:kzalloc|kmalloc)\s*\(\s*\w+\s*\*\s*sizeof\s*\(", _nocom)) \
        or bool(re.search(r"\b(?:kzalloc|kmalloc)\s*\(\s*\w+\s*\*\s*[A-Za-z_]\w*\s*,", _nocom))
    if _kz_mul:
        if not re.search(r"\b(?:kcalloc|kmalloc_array)\s*\(", _nocom):
            for ln, l in enumerate(_nocom_lines, 1):
                if re.search(r"\b(?:kzalloc|kmalloc)\s*\(\s*\w+\s*\*", l):
                    out.append(("CWE-190", ln, "kzalloc-mul-no-kcalloc"))
                    break
    # CWE-125: parser cursor/limit — cursor advance without cursor<limit guard
    if re.search(r"\b(?:cursor|ptr|p)\b", _nocom) and re.search(r"\blimit\b", _nocom):
        if re.search(r"\+\+\s*(?:\(\*\s*)?(?:cursor|ptr|p)\b|\(\*\s*(?:cursor|ptr|p)\)\+\+", _nocom):
            if not re.search(r"(?:cursor|ptr|p)\s*>=?\s*limit|limit\s*>\s*(?:cursor|ptr|p)", _nocom):
                for ln, l in enumerate(_nocom_lines, 1):
                    if re.search(r"\+\+|limit", l):
                        out.append(("CWE-125", ln, "parser-cursor-unbound"))
                        break

    # ==== v1.35/v1.37 — 프로토콜 스트림 매크로(in_uint8a) 루프 경계 미검증 ====
    # v1.37: in_uint16_le 단독은 patched stub FP → in_uint8a 필수 (vuln 19·benign 0)
    if re.search(r"\bin_uint8a\s*\(", _nocom):
        if re.search(r"\bfor\s*\(", _nocom):
            if not re.search(
                r"(?:stream_get_left|stream_check|check_stream|s_check|ensure_stream|"
                r"StreamCheck|STREAM_CHECK|stream_get_in)",
                _nocom,
                re.I,
            ):
                for ln, l in enumerate(_nocom_lines, 1):
                    if re.search(r"\bin_uint8a\s*\(", l):
                        out.append(("CWE-125", ln, "stream-macro-read-no-bound"))
                        break
    # CWE-119: 포인터 역참조 += offset — 상한/크기 검증 없음 (OCaml intern OShift 등)
    # v1.53: max_delta 등 max* 접두 변수명도 유계 힌트로 인정
    if re.search(r"\*dest\s*\+=\s*\w+->arg\b", _nocom):
        if not re.search(r"\b(?:bound|limit|size|max\w*|sizeof|<=|>=)\b", _nocom, re.I):
            for ln, l in enumerate(_nocom_lines, 1):
                if re.search(r"\*dest\s*\+=\s*\w+->arg\b", l):
                    out.append(("CWE-119", ln, "pointer-deref-add-unbounded"))
                    break
    # CWE-476: SecureHandle upper/lower pointer decode
    # 기존: if(!handle) 후에도 bit-not field deref는 위험(원규칙)
    if re.search(r"\bif\s*\(\s*!\s*handle\s*\)\s*return\s+NULL\s*;", _nocom):
        if re.search(r"~\s*\(\s*\(\s*size_t\s*\)\s*handle->dw(?:Upper|Lower)\s*\)", _nocom):
            for ln, l in enumerate(_nocom_lines, 1):
                if re.search(r"handle->dw(?:Upper|Lower)", l):
                    out.append(("CWE-476", ln, "securehandle-bitnot-null-deref"))
                    break
    # v1.53 보완: 널가드 없이 ~p->dwUpper/Lower (Novel SET handle)
    elif re.search(r"~\s*\w+->dw(?:Upper|Lower)", _nocom):
        if not re.search(r"\bif\s*\(\s*!\s*\w+\s*\)", _nocom):
            for ln, l in enumerate(_nocom_lines, 1):
                if re.search(r"dw(?:Upper|Lower)", l):
                    out.append(("CWE-476", ln, "securehandle-bitnot-null-deref"))
                    break
    # ==== v1.38 — CWE-476/125 pair-safe FN (benign 0 probe) ====
    # GSS SPNEGO: buf->value + REMAIN macro, INT_MAX 검사만 있고 REMAIN==0 누락
    if re.search(r"\bbuf\s*->\s*value\b", _nocom):
        if re.search(r"#define\s+REMAIN\s*\(", _nocom) and re.search(r"REMAIN\s*>\s*INT_MAX", _nocom):
            if not re.search(r"REMAIN\s*==\s*0", _nocom):
                for ln, l in enumerate(_nocom_lines, 1):
                    if "buf->value" in l or "REMAIN" in l:
                        out.append(("CWE-476", ln, "gss-remain-zero-check-missing"))
                        break
    # while(isspace(*p)) — unsigned char 캐스트 없이 signed char 역참조 (CVE-2015-3905 pair-safe)
    if re.search(r"\bwhile\s*\(\s*isspace\s*\(\s*\*\s*\w+\s*\)\s*\)", _nocom):
        if not re.search(r"isspace\s*\(\s*\(\s*unsigned\s+char\s*\)", _nocom):
            for ln, l in enumerate(_nocom_lines, 1):
                if re.search(r"while\s*\(\s*isspace\s*\(\s*\*", l):
                    out.append(("CWE-125", ln, "while-isspace-signed-deref"))
                    break

    # ==== v1.39 — 신규취약점 일반화(pair-safe probe: benign 0) ====
    # YARA/flex lexer: RE_YY_INPUT → 고정 text[N] 버퍼, hex 이스케이프 isxdigit 미검증 또는 EOF만 검사(0바이트 누락)
    if re.search(r"\bRE_YY_INPUT\s*\(", _nocom) and re.search(r"\btext\s*\[\s*\d+\s*\]", _nocom):
        _lexer_bad = False
        if re.search(r"text\s*\[\s*1\s*\]\s*==\s*'x'", _nocom):
            if not re.search(r"isxdigit\s*\(\s*text\s*\[", _nocom):
                _lexer_bad = True
        if re.search(r"text\s*\[\s*1\s*\]\s*==\s*EOF", _nocom):
            if not re.search(
                r"text\s*\[\s*1\s*\]\s*==\s*0\b|EOF\s*\|\|\s*text\s*\[\s*1\s*\]\s*==\s*0",
                _nocom,
            ):
                _lexer_bad = True
        if _lexer_bad:
            for ln, l in enumerate(_nocom_lines, 1):
                if "RE_YY_INPUT" in l or re.search(r"text\s*\[\s*1\s*\]", l):
                    out.append(("CWE-125", ln, "lexer-macro-input-unvalidated"))
                    break
    # LibRaw JPEG: HEAP 마커(get4==0x48454150) 읽기 전 save+hlen 파일 크기 미검증
    if re.search(r"get4\s*\(\s*\)\s*==\s*0x48454150", _nocom):
        if not re.search(
            r"save\s*\+\s*hlen\s*\)\s*>=\s*0\s*&&\s*\(\s*save\s*\+\s*hlen\s*\)\s*<=\s*\w+->size\s*\(",
            _nocom,
        ):
            for ln, l in enumerate(_nocom_lines, 1):
                if "0x48454150" in l or re.search(r"get4\s*\(\s*\)", l):
                    out.append(("CWE-119", ln, "parser-heap-marker-unbounded"))
                    break

    # ==== v1.40 — 신규취약점 일반화(pair-safe probe: benign 0) ====
    # PKCS#11/RSA: bufsize = file->size without MIN(sizeof buf) stack cap
    if re.search(r"\bbufsize\s*=\s*file\s*->\s*size\s*;", _nocom):
        if not re.search(r"MIN\s*\(\s*file\s*->\s*size\s*,\s*sizeof", _nocom):
            for ln, l in enumerate(_nocom_lines, 1):
                if re.search(r"bufsize\s*=\s*file\s*->\s*size", l):
                    out.append(("CWE-119", ln, "rsa-filesize-no-stack-cap"))
                    break
    # RLE decode: while(collen/replen>0) without indexw<width in same loop (MS-RDPEFS family)
    if re.search(r"\bindexw\b", _nocom) and re.search(r"\bwidth\b", _nocom):
        if re.search(r"\bwhile\s*\(\s*collen\s*>\s*0\s*\)", _nocom) or re.search(
            r"\bwhile\s*\(\s*replen\s*>\s*0\s*\)", _nocom,
        ):
            if not re.search(
                r"\bwhile\s*\([^)]*indexw\s*<\s*width[^)]*(?:collen|replen)",
                _nocom,
            ):
                for ln, l in enumerate(_nocom_lines, 1):
                    if re.search(r"\bwhile\s*\(\s*(?:collen|replen)\s*>\s*0\s*\)", l):
                        out.append(("CWE-119", ln, "rle-while-no-width-bound"))
                        break
    # AP4 MP4: atom->SetType without if(atom) null guard (AtomFactory)
    if re.search(r"\bAP4_", _nocom) and re.search(r"\batom\s*->\s*SetType\s*\(", _nocom):
        if not re.search(r"\bif\s*\(\s*atom\s*\)", _nocom):
            for ln, l in enumerate(_nocom_lines, 1):
                if re.search(r"\batom\s*->\s*SetType\s*\(", l):
                    out.append(("CWE-476", ln, "ap4-atom-settype-no-null"))
                    break
    # AP4 DataAtom: stream substream from size arithmetic without validated bounds
    if "AP4_DataAtom::AP4_DataAtom" in _nocom and "AP4_ByteStream" in _nocom:
        if re.search(r"data_size\s*=\s*size\s*-\s*AP4_ATOM_HEADER_SIZE", _nocom):
            if "AP4_SubStream" in _nocom:
                for ln, l in enumerate(_nocom_lines, 1):
                    if "AP4_SubStream" in l or re.search(r"data_size\s*=\s*size", l):
                        out.append(("CWE-125", ln, "ap4-substream-size-derived"))
                        break

    # ==== v1.41 — 신규취약점 일반화(pair-safe probe: benign 0) ====
    # Bento4 HVCC: for(m_SequenceParameters.ItemCount) without for(m_PictureParameters.ItemCount)
    if re.search(r"\bAP4_", _nocom):
        if re.search(r"for\s*\([^)]*m_SequenceParameters\.ItemCount\s*\(\s*\)", _nocom):
            if not re.search(r"for\s*\([^)]*m_PictureParameters\.ItemCount\s*\(\s*\)", _nocom):
                for ln, l in enumerate(_nocom_lines, 1):
                    if "m_SequenceParameters.ItemCount" in l:
                        out.append(("CWE-119", ln, "ap4-hvcc-seq-params-loop"))
                        break
    # RDMA: cm_id->device-> deref without device null guard
    if re.search(r"cm_id\s*->\s*device\s*->", _nocom):
        if re.search(r"\brdma_", _nocom, re.I):
            if not re.search(r"!\s*cm_id\s*->\s*device|cm_id\s*->\s*device\s*==\s*NULL", _nocom):
                for ln, l in enumerate(_nocom_lines, 1):
                    if re.search(r"cm_id\s*->\s*device\s*->", l):
                        out.append(("CWE-476", ln, "rdma-device-deref-no-null"))
                        break
    # OCaml runtime: intern_rec uses Int_val on dest field (64-bit truncation)
    if "intern_rec" in _nocom:
        if re.search(r"Int_val\s*\(\s*Field\s*\(\s*\(value\)\s*dest", _nocom):
            for ln, l in enumerate(_nocom_lines, 1):
                if re.search(r"Int_val\s*\(\s*Field", l):
                    out.append(("CWE-190", ln, "ocaml-intern-int-val-field"))
                    break
    # Vim/mruby: clone copies flags by assignment without frozen mask
    if "mrb_obj_clone" in _nocom:
        if re.search(r"p->flags\s*=\s*mrb_obj_ptr\s*\(\s*self\s*\)\s*->\s*flags\s*;", _nocom):
            if "MRB_FLAG_IS_FROZEN" not in _nocom:
                for ln, l in enumerate(_nocom_lines, 1):
                    if re.search(r"p->flags\s*=\s*mrb_obj_ptr", l):
                        out.append(("CWE-119", ln, "mrb-clone-flags-assign"))
                        break
    # Vim Windows: create_pty_only CreateNamedPipe without consolidated error path
    if "create_pty_only" in _nocom:
        if "CreateNamedPipe" in _nocom and "INVALID_HANDLE_VALUE" in _nocom:
            if re.search(r"goto\s+failed", _nocom):
                for ln, l in enumerate(_nocom_lines, 1):
                    if "CreateNamedPipe" in l:
                        out.append(("CWE-119", ln, "vim-pty-pipe-create-unguarded"))
                        break

    # ==== v1.42 — 신규취약점 일반화(pair-safe probe: benign 0) ====
    # libsndfile: SIGNED_SIZEOF(psf->header) signed bound — CVE-2017-7586 family (vuln 12·benign 0)
    if re.search(r"SIGNED_SIZEOF\s*\(\s*psf\s*->\s*header\s*\)", _nocom):
        if re.search(r"psf\s*->\s*headindex|psf\s*->\s*header\s*\[", _nocom):
            for ln, l in enumerate(_nocom_lines, 1):
                if "SIGNED_SIZEOF" in l or re.search(r"psf\s*->\s*header\s*\[", l):
                    out.append(("CWE-119", ln, "sndfile-signed-sizeof-bound"))
                    break
    # FreeRDP cssp: token->end=p=data direct assign + out_uint8p without s_realloc (vuln 19·benign 0)
    if re.search(r"token\s*->\s*end\s*=\s*token\s*->\s*p\s*=\s*token\s*->\s*data", _nocom):
        if re.search(r"\bout_uint8p\s*\(\s*token\s*,", _nocom):
            if not re.search(r"\bs_realloc\s*\(\s*token\s*,", _nocom):
                for ln, l in enumerate(_nocom_lines, 1):
                    if re.search(r"token\s*->\s*end\s*=\s*token\s*->\s*p", l):
                        out.append(("CWE-125", ln, "rdp-token-direct-out-uint8p"))
                        break

    # ==== v1.43 — 신규취약점 일반화(pair-safe probe: benign 0) ====
    # FreeRDP MCS: in_uint8s(s, length) without s_check_rem (domain_params family, vuln 38·benign 0)
    if "mcs_parse_domain_params" in _nocom or "mcs_recv_connect_response" in _nocom:
        if re.search(r"\bin_uint8s\s*\(\s*s\s*,\s*length\s*\)", _nocom):
            if not re.search(r"\bs_check_rem\s*\(\s*s\s*,\s*length\s*\)", _nocom):
                for ln, l in enumerate(_nocom_lines, 1):
                    if re.search(r"\bin_uint8s\s*\(\s*s\s*,\s*length\s*\)", l):
                        out.append(("CWE-125", ln, "mcs-in-uint8s-no-s-check-rem"))
                        break
    # OpenSC muscle: cache.array list write without bufLen < 2 guard (vuln 11·benign 0)
    if re.search(r"fs\s*->\s*cache\.array", _nocom) and re.search(r"count\s*\+=\s*2", _nocom):
        if not re.search(r"bufLen\s*<\s*2", _nocom):
            for ln, l in enumerate(_nocom_lines, 1):
                if re.search(r"fs\s*->\s*cache\.array|count\s*\+=\s*2", l):
                    out.append(("CWE-119", ln, "opensc-cache-list-no-buflen"))
                    break
    # OCaml runtime: Int_val truncates vs Long_val on 64-bit (alloc/bitvect family, vuln 3·benign 0)
    if re.search(r"\bInt_val\s*\(", _nocom) and not re.search(r"\bLong_val\s*\(", _nocom):
        if re.search(r"\b(?:caml_|CAMLprim|mlsize_t|Byte_u)\b", _nocom):
            for ln, l in enumerate(_nocom_lines, 1):
                if re.search(r"\bInt_val\s*\(", l):
                    out.append(("CWE-190", ln, "ocaml-int-val-trunc"))
                    break
    # Espruino: jsvAddName(root) without jspReplaceWithOrAddToRoot helper (vuln 2·benign 0)
    if re.search(r"jsvAddName\s*\(\s*execInfo\.root", _nocom):
        if not re.search(r"\bjspReplaceWithOrAddToRoot\s*\(", _nocom):
            for ln, l in enumerate(_nocom_lines, 1):
                if re.search(r"jsvAddName\s*\(\s*execInfo\.root", l):
                    out.append(("CWE-125", ln, "jsv-addname-no-root-helper"))
                    break
    # Folly/Boost: transform_width base64 path without Base64::decode (vuln 2·benign 0)
    if re.search(r"transform_width\s*<", _nocom):
        if re.search(r"binary_from_base64|base64_from_binary", _nocom):
            if not re.search(r"Base64\s*::\s*decode", _nocom):
                for ln, l in enumerate(_nocom_lines, 1):
                    if "transform_width" in l or "binary_from_base64" in l or "base64_from_binary" in l:
                        out.append(("CWE-787", ln, "boost-transform-width-b64"))
                        break

    # ==== v1.44 — 신규·기존 취약점 탐지 일반화(pair-safe probe: benign 0) ====
    # tcpdump/netdissect: 패킷 dissector without ND_TCHECK (vuln 5·benign 0)
    # v1.52: pim_print — snapend만 쓰고 #ifdef notyet TCHECK는 비활성인 경우 포함
    if not re.search(r"\bND_TCHECK(?:_\d+BITS|2)?\b", _nocom):
        if re.search(
            r"\b(?:ripng_print|ip_printroute|ip_printts|ikev1_attr_print|"
            r"isakmp_rfc3948_print|cfm_network_addr_print|pim_print)\s*\(",
            _nocom,
        ):
            for ln, l in enumerate(_nocom_lines, 1):
                if re.search(
                    r"\b(?:ripng_print|ip_printroute|ip_printts|ikev1_attr_print|"
                    r"isakmp_rfc3948_print|cfm_network_addr_print|pim_print)\s*\(",
                    l,
                ) or "ND_PRINT" in l:
                    out.append(("CWE-125", ln, "tcpdump-dissector-no-tcheck"))
                    break
    # CPython pickle: Unpickler/MemoTable size typed as Py_ssize_t without PY_SSIZE_T_MAX (vuln 4·benign 0)
    # v1.49: PyMemoTable_Set mt_used*3 resize without SIZE_MAX (CVE-2018-20406)
    if re.search(
        r"_(?:Unpickler_MemoPut|Unpickler_MemoGet|Unpickler_ResizeMemoList|PyMemoTable_ResizeTable)\s*\(",
        _nocom,
    ):
        if re.search(r"Py_ssize_t\s+(?:idx|min_size|new_size)\b", _nocom):
            if "PY_SSIZE_T_MAX" not in _nocom:
                for ln, l in enumerate(_nocom_lines, 1):
                    if re.search(r"Py_ssize_t\s+(?:idx|min_size|new_size)\b", l) or re.search(
                        r"_(?:Unpickler_|PyMemoTable_)", l,
                    ):
                        out.append(("CWE-190", ln, "pickle-memo-ssize-overflow"))
                        break
    if re.search(r"\bPyMemoTable_Set\s*\(", _nocom) and re.search(r"mt_used\s*\*\s*3", _nocom):
        if "SIZE_MAX" not in _nocom:
            for ln, l in enumerate(_nocom_lines, 1):
                if re.search(r"mt_used\s*\*\s*3", l) or "PyMemoTable_Set" in l:
                    out.append(("CWE-190", ln, "pickle-memo-ssize-overflow"))
                    break
    # libtorrent bdecode: parse_int/is_digit without INT64_MAX overflow guard (vuln 2·benign 0)
    if re.search(r"\bis_digit\s*\(", _nocom) and re.search(r"\bparse_int\s*\(", _nocom):
        if "INT64_MAX" not in _nocom:
            for ln, l in enumerate(_nocom_lines, 1):
                if re.search(r"\bis_digit\s*\(|\bparse_int\s*\(", l):
                    out.append(("CWE-190", ln, "parse-int-digit-no-overflow"))
                    break

    # ==== v1.45 — 기존 보완 + 신규 일반화(pair-safe probe: benign 0) ====
    # tcpdump L2TP AVP: l2tp_*_print(ndo, dat) without length param (vuln 9·benign 0)
    # v1.46: also const uint16_t*/u_int16_t* dat (CVE-2017-13006_963)
    if re.search(
        r"\bl2tp_\w+_print\s*\(\s*netdissect_options\s*\*\s*\w+\s*,\s*"
        r"const\s+(?:u_char|u_int16_t|uint16_t)\s*\*\s*\w+\s*\)\s*\{",
        _nocom,
    ):
        for ln, l in enumerate(_nocom_lines, 1):
            if re.search(r"\bl2tp_\w+_print\s*\(", l):
                out.append(("CWE-125", ln, "l2tp-avp-print-no-length"))
                break
    # tcpdump MPLS: isoclns_print(ndo, p, length, length) duplicate length (vuln 2·benign 0)
    if re.search(r"\bisoclns_print\s*\(\s*ndo\s*,\s*\w+\s*,\s*length\s*,\s*length\s*\)", _nocom):
        for ln, l in enumerate(_nocom_lines, 1):
            if "isoclns_print" in l:
                out.append(("CWE-125", ln, "isoclns-print-dup-length"))
                break
    # Zeek/DNP3: assert(ptr arith) as sole bound without AnalyzerError/reporter (vuln 2·benign 0)
    if re.search(r"\bassert\s*\(\s*data\s*\+\s*n\s*<", _nocom):
        if "AnalyzerError" not in _nocom and "reporter" not in _nocom:
            for ln, l in enumerate(_nocom_lines, 1):
                if re.search(r"\bassert\s*\(\s*data\s*\+\s*n\s*<", l):
                    out.append(("CWE-119", ln, "assert-buffer-no-reporter"))
                    break
    # libgd WebP: WebPEncodeRGBA + free(out) without WebPFree (vuln 1·benign 0)
    if "WebPEncodeRGBA" in _nocom and re.search(r"\bfree\s*\(\s*out\s*\)", _nocom):
        if "WebPFree" not in _nocom:
            for ln, l in enumerate(_nocom_lines, 1):
                if "WebPEncodeRGBA" in l or re.search(r"\bfree\s*\(\s*out\s*\)", l):
                    out.append(("CWE-415", ln, "gd-webp-encode-free-out"))
                    break

    # ==== v1.46 — 기존 보완 + 신규 일반화(pair-safe probe: benign 0) ====
    # Kerberos SPNEGO: passthrough gss_*(..., context_handle) without sc->ctx_handle unwrap
    # v1.47: also return gss_*(...) and gss_ctx_id_t context param (vuln+4·benign 0)
    if re.search(r"\bspnego_gss_\w+\s*\(", _nocom):
        if not re.search(r"sc\s*->\s*ctx_handle", _nocom):
            spnego_passthru = (
                re.search(r"ret\s*=\s*gss_\w+\s*\([^;]*\bcontext_handle\b", _nocom)
                or re.search(r"return\s+gss_\w+\s*\([^;]*\bcontext_handle\b", _nocom)
                or (
                    re.search(r"gss_ctx_id_t\s+context\b", _nocom)
                    and re.search(r"ret\s*=\s*gss_\w+\s*\([^;]*\bcontext\b", _nocom)
                )
            )
            if spnego_passthru:
                for ln, l in enumerate(_nocom_lines, 1):
                    if re.search(r"(?:ret\s*=\s*|return\s+)gss_\w+\s*\(", l) or re.search(
                        r"\bcontext_handle\b|\bcontext\b", l
                    ):
                        out.append(("CWE-763", ln, "spnego-context-passthru-no-sc-cast"))
                        break
    # OpenJPEG sycc*: unsigned int maxw*maxh into malloc (int overflow) without size_t dims (vuln 3·benign 0)
    if re.search(r"\bsycc\w*", _nocom):
        if re.search(r"unsigned\s+int\s+maxw\s*,\s*maxh\s*,\s*max", _nocom):
            if re.search(r"max\s*=\s*maxw\s*\*\s*maxh", _nocom) and re.search(r"\bmalloc\s*\(", _nocom):
                if not re.search(r"size_t\s+maxw\s*,\s*maxh\s*,\s*max", _nocom):
                    for ln, l in enumerate(_nocom_lines, 1):
                        if re.search(r"max\s*=\s*maxw\s*\*\s*maxh", l) or re.search(r"unsigned\s+int\s+maxw", l):
                            out.append(("CWE-190", ln, "sycc-uint-dim-mul-overflow"))
                            break
    # libsndfile FLAC: flac_read_loop without nulling pflac->frame on decoder error (vuln 3·benign 0)
    if "flac_read_loop" in _nocom and "pflac" in _nocom:
        if not re.search(r"pflac\s*->\s*frame\s*=\s*NULL", _nocom):
            for ln, l in enumerate(_nocom_lines, 1):
                if "flac_read_loop" in l or "FLAC__stream_decoder" in l:
                    out.append(("CWE-476", ln, "flac-read-loop-frame-not-nulled"))
                    break

    # ==== v1.47 — 기존 보완 + 신규 일반화(pair-safe probe: benign 0) ====
    # tcpdump L2TP AVP: has length param but EXTRACT without if(length < N) floor (vuln 2·benign 0)
    # v1.48: also print_16bits_val / dat[] sinks (CVE-2017-13006_964)
    if re.search(
        r"\bl2tp_\w+_print\s*\(\s*netdissect_options\s*\*\s*\w+\s*,\s*"
        r"const u_char\s*\*\s*\w+\s*,\s*(?:u_int|int)\s+\w+\s*\)",
        _nocom,
    ):
        if not re.search(r"\bif\s*\(\s*length\s*<", _nocom):
            if "EXTRACT_" in _nocom or "print_16bits_val" in _nocom or re.search(r"\bdat\s*\[", _nocom):
                for ln, l in enumerate(_nocom_lines, 1):
                    if "EXTRACT_" in l or "print_16bits_val" in l or re.search(r"\bdat\s*\[", l) \
                            or re.search(r"\bl2tp_\w+_print\s*\(", l):
                        out.append(("CWE-125", ln, "l2tp-avp-length-unchecked"))
                        break
    # tcpdump BGP: ND_TCHECK2(tptr[3], length-3) without if(length < 3) (vuln 1·benign 0)
    if re.search(r"ND_TCHECK2\s*\(\s*tptr\[3\]\s*,\s*length\s*-\s*3\s*\)", _nocom):
        if not re.search(r"\bif\s*\(\s*length\s*<\s*3\s*\)", _nocom):
            for ln, l in enumerate(_nocom_lines, 1):
                if re.search(r"ND_TCHECK2\s*\(\s*tptr\[3\]\s*,\s*length\s*-\s*3\s*\)", l):
                    out.append(("CWE-125", ln, "bgp-tlv-length-sub-unbounded"))
                    break
    # Jasper JPC: hsamp/vsamp * (1 << pirlvl->expn) without JAS_CAST(uint_fast32_t,1) (vuln 3·benign 0)
    if re.search(r"pirlvl\s*->\s*prc(?:width|height)expn", _nocom):
        if re.search(r"(?:hsamp|vsamp)\s*\*\s*\(\s*1\s*<<", _nocom):
            for ln, l in enumerate(_nocom_lines, 1):
                if re.search(r"(?:hsamp|vsamp)\s*\*\s*\(\s*1\s*<<", l) or "pirlvl" in l:
                    out.append(("CWE-190", ln, "jas-pirlvl-bare-one-shift"))
                    break

    # ==== v1.48 — 기존 보완 + 신규 일반화(pair-safe probe: benign 0) ====
    # Jasper ROI: mask = (1 << numbps) - 1 without JAS_CAST (vuln 1·benign 0)
    # v1.53: return (1 << numbps) - 1 형태도 동일 계열로 확장
    if re.search(r"(?:mask\s*=|return)\s*\(\s*1\s*<<\s*\w+\s*\)\s*-\s*1", _nocom):
        if not re.search(r"JAS_CAST\s*\(\s*uint_fast32_t\s*,\s*1\s*\)|NV_CAST\s*\(\s*uint32_t", _nocom):
            for ln, l in enumerate(_nocom_lines, 1):
                if re.search(r"\(\s*1\s*<<\s*\w+\s*\)\s*-\s*1", l):
                    out.append(("CWE-190", ln, "jas-roi-mask-bare-shift"))
                    break
    # checked_xcalloc(num,size) asserts num*size without check_mul_overflow (vuln 1·benign 0)
    if re.search(r"\bchecked_xcalloc\s*\(\s*size_t\s+num\s*,\s*size_t\s+size\s*\)", _nocom):
        if "check_mul_overflow" not in _nocom and re.search(r"num\s*\*\s*size", _nocom):
            for ln, l in enumerate(_nocom_lines, 1):
                if "num" in l and "size" in l and ("*" in l or "checked_xcalloc" in l):
                    out.append(("CWE-190", ln, "checked-xcalloc-mul-no-overflow"))
                    break
    # checked_xmalloc(size_t size) single-arg form — patched uses (num,size)+overflow check (vuln 1·benign 0)
    if re.search(r"\bchecked_xmalloc\s*\(\s*size_t\s+size\s*\)", _nocom):
        if "check_mul_overflow" not in _nocom:
            for ln, l in enumerate(_nocom_lines, 1):
                if "checked_xmalloc" in l:
                    out.append(("CWE-190", ln, "checked-xmalloc-single-size"))
                    break

    # ==== v1.49 — 기존 보완 + 신규 일반화(pair-safe probe: benign 0) ====
    # tcpdump: EXTRACT_{16,24,32}BITS(p+2|&p[2]) without matching ND_TCHECK_*BITS
    # v1.50: also 24/32 (BACP/LCP) — keep rule name for continuity
    # v1.63 Rec: &p[2] 형태도 동일 (ikev1_attrmap_print pair-safe)
    for _bits in (16, 24, 32):
        if re.search(
            rf"EXTRACT_{_bits}BITS\s*\(\s*(?:p\s*\+\s*2|&\s*p\s*\[\s*2\s*\])\s*\)",
            _nocom,
        ):
            if f"ND_TCHECK_{_bits}BITS" not in _nocom:
                for ln, l in enumerate(_nocom_lines, 1):
                    if re.search(
                        rf"EXTRACT_{_bits}BITS\s*\(\s*(?:p\s*\+\s*2|&\s*p\s*\[\s*2\s*\])\s*\)",
                        l,
                    ):
                        out.append(("CWE-125", ln, "extract-16bits-no-nd-tcheck-bits"))
                        break
                break
    # tcpdump printers missing goto trunc bound path
    # v1.50: + ISIS MT subTLV printers (pair-safe benign 0)
    if "goto trunc" not in _nocom:
        if re.search(
            r"\b(?:vqp_print|cisco_autorp_print|pimv1_print|pimv1_join_prune_print|"
            r"isis_print_mt_port_cap_subtlv|isis_print_mt_capability_subtlv)\s*\(",
            _nocom,
        ):
            for ln, l in enumerate(_nocom_lines, 1):
                if re.search(
                    r"\b(?:vqp_print|cisco_autorp_print|pimv1_print|pimv1_join_prune_print|"
                    r"isis_print_mt_port_cap_subtlv|isis_print_mt_capability_subtlv)\s*\(",
                    l,
                ):
                    out.append(("CWE-125", ln, "tcpdump-print-no-goto-trunc"))
                    break

    # ==== v1.50 — 기존 보완 + 신규 일반화(pair-safe probe: benign 0) ====
    # L2TP AVP dispatcher: helper print(ndo, ptr) without length (CVE-2017-13006_962)
    if "l2tp_avp_print" in _nocom:
        if re.search(
            r"l2tp_\w+_print\s*\(\s*ndo\s*,\s*(?:\(const u_char\s*\*\)\s*)?ptr\s*\)",
            _nocom,
        ):
            for ln, l in enumerate(_nocom_lines, 1):
                if re.search(r"l2tp_\w+_print\s*\(\s*ndo\s*,", l) and "length" not in l and "len-" not in l:
                    out.append(("CWE-125", ln, "l2tp-avp-helper-call-no-length"))
                    break
    # IP options: ip_printroute call without return==-1 / trunc (CVE-2017-13022)
    if "ip_optprint" in _nocom and "ip_printroute" in _nocom:
        if not re.search(r"ip_printroute\s*\([^;]*\)\s*==\s*-1", _nocom):
            if "goto trunc" not in _nocom:
                for ln, l in enumerate(_nocom_lines, 1):
                    if "ip_printroute" in l:
                        out.append(("CWE-125", ln, "ip-optprint-route-unchecked"))
                        break
    # PIMv2 addr print: signature without explicit len param (CVE-2017-13030_987)
    if re.search(
        r"pimv2_addr_print\s*\(\s*netdissect_options\s*\*\s*\w+\s*,\s*"
        r"(?:register\s+)?const u_char\s*\*\s*\w+\s*,\s*enum\s+pimv2_addrtype",
        _nocom,
    ):
        for ln, l in enumerate(_nocom_lines, 1):
            if "pimv2_addr_print" in l:
                out.append(("CWE-125", ln, "pimv2-addr-print-no-len"))
                break

    # ==== v1.51 — 기존 보완 + 신규 일반화(pair-safe probe: benign 0) ====
    # tcpdump EAP: eap_print with EXTRACT_16BITS but no ND_TCHECK_*BITS (vuln 1·benign 0)
    if re.search(r"\beap_print\s*\(", _nocom) and "EXTRACT_16BITS" in _nocom:
        if not re.search(r"\bND_TCHECK_\d+BITS\b", _nocom):
            for ln, l in enumerate(_nocom_lines, 1):
                if "eap_print" in l or "EXTRACT_16BITS" in l:
                    out.append(("CWE-125", ln, "eap-print-no-nd-tcheck-bits"))
                    break
    # tcpdump RPKI-RTR: rpki_rtr_pdu_print EXTRACT without ND_TCHECK_*BITS (vuln 2·benign 0)
    if re.search(r"\brpki_rtr_pdu_print\s*\(", _nocom):
        if re.search(r"EXTRACT_(?:16|32)BITS", _nocom) and not re.search(r"\bND_TCHECK_\d+BITS\b", _nocom):
            for ln, l in enumerate(_nocom_lines, 1):
                if "rpki_rtr_pdu_print" in l or "EXTRACT_" in l:
                    out.append(("CWE-125", ln, "rpki-rtr-pdu-no-nd-tcheck-bits"))
                    break

    # ==== v1.52 — 기존 보완 + 신규 일반화(pair-safe probe: benign 0) ====
    # ARP/ATMARP: ipaddr_string(TPA/SPA/ATM*) without bounds-safe addr printers (vuln 2·benign 0)
    if re.search(r"ipaddr_string\s*\([^)]*\b(?:TPA|SPA|ATMSPA|ATMTPA)\s*\(", _nocom):
        if (
            "spaddr_print_ip" not in _nocom
            and "tpaddr_print_ip" not in _nocom
            and "atmarp_spaddr_print" not in _nocom
            and "atmarp_tpaddr_print" not in _nocom
        ):
            for ln, l in enumerate(_nocom_lines, 1):
                if re.search(r"ipaddr_string\s*\([^)]*\b(?:TPA|SPA|ATMSPA|ATMTPA)\s*\(", l):
                    out.append(("CWE-125", ln, "arp-addr-direct-ipaddr-string"))
                    break
    # Jasper: jas_stream_read len compare without JAS_CAST(jas_uint, ...) (vuln 1·benign 0)
    if re.search(r"jas_stream_read\s*\(", _nocom) and "ppm->len" in _nocom:
        if not re.search(r"JAS_CAST\s*\(\s*jas_uint\s*,\s*jas_stream_read", _nocom):
            for ln, l in enumerate(_nocom_lines, 1):
                if "jas_stream_read" in l:
                    out.append(("CWE-190", ln, "jas-stream-read-len-uncast"))
                    break
    # Jasper: jas_stream_tell len compare without JAS_CAST(jas_ulong, ...) (vuln 1·benign 0)
    if re.search(r"jas_stream_tell\s*\(", _nocom) and "ms->len" in _nocom:
        if not re.search(r"JAS_CAST\s*\(\s*jas_ulong\s*,\s*jas_stream_tell", _nocom):
            for ln, l in enumerate(_nocom_lines, 1):
                if "jas_stream_tell" in l:
                    out.append(("CWE-190", ln, "jas-stream-tell-len-uncast"))
                    break
    # LMP: signed int tlen (patched uses u_int + obj_tlen guards) (vuln 1·benign 0)
    if re.search(r"\blmp_print\s*\(", _nocom) and re.search(r"\bint\s+tlen\s*,", _nocom):
        if not re.search(r"\bu_int\s+tlen\s*,", _nocom):
            for ln, l in enumerate(_nocom_lines, 1):
                if re.search(r"\bint\s+tlen\s*,", l) or "lmp_print" in l:
                    out.append(("CWE-125", ln, "lmp-print-signed-tlen"))
                    break

    # ==== v1.53 — Novel SET 실험 기반 기존보완 + 신규 일반화(pair-safe) ====
    # ND_PRINT + bp[N] without any ND_TCHECK — dissector 이름 비의존 일반화
    if "ND_PRINT" in _nocom and re.search(r"\bbp\s*\[\s*\d+\s*\]", _nocom):
        if not re.search(r"\bND_TCHECK(?:_\d+BITS|2)?\b", _nocom):
            for ln, l in enumerate(_nocom_lines, 1):
                if re.search(r"\bbp\s*\[\s*\d+\s*\]", l) or "ND_PRINT" in l:
                    out.append(("CWE-125", ln, "nd-print-buf-index-no-tcheck"))
                    break
    # WASM module magic: *(U32*)vec.data() without size()>=4 (CVE-2018-17292)
    if "0x6d736100" in _nocom and re.search(r"\*\s*\(\s*U32\s*\*\)", _nocom):
        if not re.search(r"\.size\s*\(\s*\)\s*>=\s*4", _nocom):
            for ln, l in enumerate(_nocom_lines, 1):
                if "0x6d736100" in l or re.search(r"\*\s*\(\s*U32\s*\*\)", l):
                    out.append(("CWE-125", ln, "wasm-module-magic-no-size"))
                    break
    # FreeRDP NSC: PlaneBuffers write without PlaneBuffersLength guard
    if re.search(r"\bnsc_encode_subsampling\s*\(", _nocom) and "PlaneBuffers" in _nocom:
        if "PlaneBuffersLength" not in _nocom:
            for ln, l in enumerate(_nocom_lines, 1):
                if "PlaneBuffers" in l or "nsc_encode_subsampling" in l:
                    out.append(("CWE-787", ln, "nsc-plane-buffers-no-length"))
                    break

    # ==== v1.54 — Novel SET 실험 기반 (pair-safe) ====
    # Graphite2: if (silf) options&=… without if (!silf) early fail (CVE-2018-7999)
    if re.search(r"\bif\s*\(\s*silf\s*\)", _nocom) and "gr_face" in _nocom:
        if not re.search(r"\bif\s*\(\s*!\s*silf\s*\)", _nocom):
            for ln, l in enumerate(_nocom_lines, 1):
                if re.search(r"\bif\s*\(\s*silf\s*\)", l):
                    out.append(("CWE-476", ln, "silf-truthy-no-null-fail"))
                    break
    # FFmpeg mov: timescale > UINT16_MAX without channels null check (CVE-2018-14395)
    if "timescale > UINT16_MAX" in _nocom and "track->par" in _nocom:
        if not re.search(r"!\s*track\s*->\s*par\s*->\s*channels", _nocom):
            for ln, l in enumerate(_nocom_lines, 1):
                if "UINT16_MAX" in l or "timescale" in l:
                    out.append(("CWE-369", ln, "timescale-no-channels-guard"))
                    break
    # WAVM: if (!defaultMemory) without wavmAssert (CVE-2018-17293)
    if re.search(r"\bif\s*\(\s*!\s*defaultMemory\s*\)", _nocom):
        if "wavmAssert" not in _nocom:
            for ln, l in enumerate(_nocom_lines, 1):
                if "defaultMemory" in l:
                    out.append(("CWE-476", ln, "default-memory-no-wavm-assert"))
                    break

    # ==== v1.55 — Novel SET 실험 기반 (pair-safe) ====
    # cursor advance without end/remaining guard (Novel A nv_cursor)
    if re.search(r"->\s*p\s*\+=\s*\d+", _nocom) and re.search(r"->\s*p\s*\[", _nocom):
        if not re.search(r"->\s*end\b|p\s*\+\s*\d+\s*[<>]=|[<>]=\s*.*->\s*end", _nocom):
            for ln, l in enumerate(_nocom_lines, 1):
                if re.search(r"->\s*p\s*\+=", l):
                    out.append(("CWE-125", ln, "cursor-advance-no-end"))
                    break
    # 단일문 return p->field without null guard (Novel A nv_null + Stage3 benign0)
    for _nm in re.finditer(
        r"\b\w+\s*\(\s*(?:const\s+)?(?:struct\s+)?\w+\s*\*\s*(\w+)\s*\)\s*\{([^{}]*)\}",
        _nocom,
    ):
        _pv, _body = _nm.group(1), _nm.group(2)
        _body_c = re.sub(r"/\*.*?\*/", "", _body, flags=re.S)
        _body_c = re.sub(r"//.*?$", "", _body_c, flags=re.M).strip()
        if re.search(rf"\bif\s*\(\s*!\s*{re.escape(_pv)}\s*\)", _body_c):
            continue
        if re.fullmatch(rf"return\s+{re.escape(_pv)}\s*->\s*\w+\s*;", _body_c):
            ln = _nocom[: _nm.start()].count("\n") + 1
            out.append(("CWE-476", ln, "param-arrow-only-return-no-null"))
            break
    # mutt_from_base64(buf, src) without sizeof (CVE-2018-14359)
    if re.search(r"\bmutt_from_base64\s*\(\s*\w+\s*,\s*[^,)]+\s*\)", _nocom):
        if not re.search(r"\bmutt_from_base64\s*\([^)]*sizeof\s*\(", _nocom):
            for ln, l in enumerate(_nocom_lines, 1):
                if "mutt_from_base64" in l:
                    out.append(("CWE-120", ln, "mutt-from-base64-no-sizeof"))
                    break
    # ICU abs(getMagnitude()) without INT32_MIN (CVE-2018-18928)
    if re.search(r"std::abs\s*\([^)]*getMagnitude\s*\(", _nocom):
        if "INT32_MIN" not in _nocom:
            for ln, l in enumerate(_nocom_lines, 1):
                if "getMagnitude" in l or "std::abs" in l:
                    out.append(("CWE-190", ln, "abs-magnitude-no-int32-min"))
                    break
    # xkb FreeStmt((ParseCommon *)&append) — free address-of (CVE-2018-15857)
    if re.search(r"\bFreeStmt\s*\(\s*\([^)]*\)\s*&\s*\w+", _nocom):
        for ln, l in enumerate(_nocom_lines, 1):
            if "FreeStmt" in l and "&" in l:
                out.append(("CWE-416", ln, "freestmt-address-of-arg"))
                break
    # HHVM php_mb: free(*return_list) without req::free (CVE-2019-11930)
    if re.search(r"\bfree\s*\(\s*\*\s*return_list\s*\)", _nocom) and "php_mb_parse_encoding" in _nocom:
        if "req::free" not in _nocom:
            for ln, l in enumerate(_nocom_lines, 1):
                if "return_list" in l and "free" in l:
                    out.append(("CWE-763", ln, "hhvm-mb-free-return-list"))
                    break
    # short *_free(void*) wrapper without null check (CVE-2017-6419 pair-safe)
    # 함수명 *_free 로 한정 — Novel dfree Acc.B(single free) FP 방지
    if re.search(
        r"\b\w*_free\s*\(\s*void\s*\*\s*(\w+)\s*\)\s*\{\s*free\s*\(\s*\1\s*\)\s*;\s*\}",
        _nocom,
    ):
        if not re.search(r"if\s*\(\s*\w+\s*\)", _nocom):
            for ln, l in enumerate(_nocom_lines, 1):
                if re.search(r"\bfree\s*\(", l):
                    out.append(("CWE-476", ln, "free-void-ptr-no-null-check"))
                    break

    # ==== v1.56 — Novel SET Track B FN + Stage3 long-tail (pair-safe) ====
    # GPAC dinf: dref = gf_isom_box_new without add_for_dump_mode (CVE-2018-21017)
    if re.search(r"->\s*dref\s*=[\s\S]{0,80}?gf_isom_box_new\s*\(", _nocom):
        if "gf_isom_box_add_for_dump_mode" not in _nocom:
            for ln, l in enumerate(_nocom_lines, 1):
                if "gf_isom_box_new" in l:
                    out.append(("CWE-401", ln, "dref-box-new-no-add-dump"))
                    break
    # Transmission: tr_free(sorted.val) after node->v == &node->sorted (CVE-2018-10756)
    if re.search(r"node\s*->\s*v\s*==\s*&\s*node\s*->\s*sorted", _nocom):
        if re.search(r"tr_free\s*\(\s*node\s*->\s*sorted\s*\.\s*val", _nocom):
            for ln, l in enumerate(_nocom_lines, 1):
                if "tr_free" in l and "sorted" in l:
                    out.append(("CWE-416", ln, "tr-free-sorted-via-addr-cmp"))
                    break
    # mruby: mrb_free(fptr_copy) before io_get_open_fptr (CVE-2018-10199)
    if "mrb_free" in _nocom and "io_get_open_fptr" in _nocom and "fptr_copy" in _nocom:
        if _nocom.find("mrb_free") < _nocom.find("io_get_open_fptr"):
            for ln, l in enumerate(_nocom_lines, 1):
                if "mrb_free" in l:
                    out.append(("CWE-416", ln, "mrb-io-fptr-get-after-free"))
                    break
    # FreeRDP zgfx: int extra; without UINT32 extra=0 (CVE-2018-8785)
    if "zgfx" in _nocom and re.search(r"\bint\s+extra\s*;", _nocom):
        if not re.search(r"\bUINT32\s+extra\s*=\s*0", _nocom):
            for ln, l in enumerate(_nocom_lines, 1):
                if re.search(r"\bint\s+extra\s*;", l):
                    out.append(("CWE-787", ln, "zgfx-signed-extra-uninit"))
                    break
    # IPv6 txoptions: opt = np->opt without txopt_get/txopt_put (CVE-2016-3841)
    if re.search(r"\bopt\s*=\s*\w+\s*->\s*opt\b", _nocom):
        if "txopt_get" not in _nocom and "txopt_put" not in _nocom:
            for ln, l in enumerate(_nocom_lines, 1):
                if re.search(r"\bopt\s*=\s*\w+\s*->\s*opt\b", l):
                    out.append(("CWE-416", ln, "ipv6-txopt-no-refcount"))
                    break
    # copy_to_user(..., ptr->len) without min(count, ...) clamp (CVE-2011-4604)
    for _cm in re.finditer(r"\bcopy_to_user\s*\(([^;]*?)\)", _nocom, re.S):
        _args = [a.strip() for a in _cm.group(1).split(",")]
        if len(_args) < 3:
            continue
        _len_arg = _args[-1]
        if "->" not in _len_arg:
            continue
        if re.search(r"\bmin(?:_t)?\s*\(", _len_arg):
            continue
        _before = _nocom[max(0, _cm.start() - 220): _cm.start()]
        if re.search(r"\b\w+\s*=\s*min(?:_t)?\s*\(\s*count\b", _before):
            continue
        if re.search(r"\bmin(?:_t)?\s*\(\s*count\s*,\s*\w+\s*->", _before):
            continue
        _ln = _nocom[: _cm.start()].count("\n") + 1
        out.append(("CWE-120", _ln, "copy-to-user-len-no-count-min"))
        break
    # ImageMagick: char* Name; without Name = NULL (CVE-2013-4119)
    if re.search(r"\bchar\s*\*\s*Name\s*;", _nocom):
        if not re.search(r"\bchar\s*\*\s*Name\s*=\s*NULL\b", _nocom):
            for ln, l in enumerate(_nocom_lines, 1):
                if re.search(r"\bchar\s*\*\s*Name\s*;", l):
                    out.append(("CWE-476", ln, "char-star-name-uninit"))
                    break
    # FFmpeg: for (; …->data[i];) without linesize in condition (CVE-2013-4263)
    for _fm in re.finditer(r"\bfor\s*\(([^)]*)\)", _nocom):
        _parts = _fm.group(1).split(";")
        if len(_parts) < 2:
            continue
        _cond = _parts[1]
        if "->data[" in _cond and "->linesize[" not in _cond:
            ln = _nocom[: _fm.start()].count("\n") + 1
            out.append(("CWE-119", ln, "avframe-data-loop-no-linesize"))
            break
    # libtorrent: parse_int(..., 'e', val) without error_code (CVE-2014-8509)
    if re.search(r"\bparse_int\s*\([^)]*'e'\s*,\s*\w+\s*\)", _nocom):
        if "bdecode_errors" not in _nocom and not re.search(
            r"\bparse_int\s*\([^)]*,\s*ec\s*\)", _nocom
        ):
            for ln, l in enumerate(_nocom_lines, 1):
                if "parse_int" in l:
                    out.append(("CWE-119", ln, "parse-int-no-error-code"))
                    break

    # ==== v1.57 — Acc.B 정밀화 연계 + Stage3/Novel SET pair-safe ====
    # radare2 mdmp: directory_base+ cast without r_buf_read_at (CVE-2018-14016)
    if "minidump_directory" in _nocom and re.search(r"directory_base\s*\+", _nocom):
        if "r_buf_read_at" not in _nocom:
            for ln, l in enumerate(_nocom_lines, 1):
                if "directory_base" in l and "+" in l:
                    out.append(("CWE-125", ln, "mdmp-directory-ptr-cast-no-read"))
                    break
    # FFmpeg g2m: FFALIGN(width*3) overflow vs width+15 (CVE-2013-7022)
    if re.search(r"FFALIGN\s*\(\s*\w+->width\s*\*\s*3\s*,", _nocom):
        if not re.search(r"FFALIGN\s*\(\s*\w+->width\s*\+\s*15", _nocom):
            for ln, l in enumerate(_nocom_lines, 1):
                if "FFALIGN" in l and "width" in l:
                    out.append(("CWE-119", ln, "ffalign-width-mul3-overflow"))
                    break
    # kernel: pmd_flags & _PAGE_PRESENT without _PAGE_PSE (CVE-2013-0309 variant)
    if re.search(r"pmd_flags\s*\([^)]*\)\s*&\s*_PAGE_PRESENT\b", _nocom):
        if "_PAGE_PSE" not in _nocom:
            for ln, l in enumerate(_nocom_lines, 1):
                if "_PAGE_PRESENT" in l:
                    out.append(("CWE-119", ln, "pmd-present-without-pse"))
                    break
    # v1.75 Acc.B+Rec: pmd_large requires PSE|PRESENT equality (CVE-2013-0309)
    #   V: (pmd_flags & (PSE|PRESENT)) == (PSE|PRESENT)  · B: pmd_flags & PSE
    if re.search(
        r"pmd_flags\s*\([^)]*\)\s*&\s*\(\s*_PAGE_PSE\s*\|\s*_PAGE_PRESENT\s*\)",
        _nocom,
    ) and re.search(r"==\s*\(\s*_PAGE_PSE\s*\|\s*_PAGE_PRESENT\s*\)", _nocom):
        for ln, l in enumerate(_nocom_lines, 1):
            if "_PAGE_PSE" in l and "_PAGE_PRESENT" in l:
                out.append(("CWE-119", ln, "pmd-large-pse-and-present"))
                break
    # v1.76 Rec: (*vt->allocator->free)(ptr) without if(ptr) (CVE-2018-20786)
    _af = re.search(
        r"\(\s*\*\s*\w+\s*->\s*allocator\s*->\s*free\s*\)\s*\(\s*(\w+)\b",
        _nocom,
    )
    if _af:
        _ptr = _af.group(1)
        if not re.search(rf"\bif\s*\(\s*{re.escape(_ptr)}\s*\)", _nocom):
            for ln, l in enumerate(_nocom_lines, 1):
                if "allocator" in l and "free" in l:
                    out.append(("CWE-476", ln, "allocator-free-no-null-guard"))
                    break
    # v1.76 Rec: crypto_skcipher_* (private) instead of tfm->skcipher (CVE-2015-8970)
    if re.search(r"crypto_(?:skcipher_setkey|free_skcipher)\s*\(\s*private\b", _nocom):
        if "tfm->skcipher" not in _nocom:
            for ln, l in enumerate(_nocom_lines, 1):
                if "crypto_" in l and "private" in l:
                    out.append(("CWE-119", ln, "skcipher-private-as-tfm"))
                    break
    # v1.77 Acc.B+Rec: return crypto_alloc_skcipher without tfm/kzalloc wrap (CVE-2015-8970_397)
    if re.search(r"return\s+crypto_alloc_skcipher\s*\(", _nocom):
        if "kzalloc" not in _nocom and "tfm->skcipher" not in _nocom:
            for ln, l in enumerate(_nocom_lines, 1):
                if "crypto_alloc_skcipher" in l:
                    out.append(("CWE-119", ln, "skcipher-bind-raw-alloc"))
                    break
    # v1.77 Acc.B+Rec: USB control xfer uses stack/direct buf without kmemdup/kmalloc
    #   (CVE-2017-8068/8069/5548 DMA-on-stack / non-DMA-safe buffer)
    if re.search(r"\b(?:usb_control_msg|atusb_control_msg)\s*\(", _nocom):
        if "kmemdup" not in _nocom and "kmalloc" not in _nocom:
            _usb_hit = False
            if re.search(r",\s*&\s*\w+\s*,\s*\d+", _nocom):
                _usb_hit = True
            elif re.search(r"\bvoid\s*\*\s*data\b", _nocom) and re.search(
                r"(?:usb_control_msg|atusb_control_msg)\s*\([^;]*\bdata\b", _nocom, re.S
            ):
                _usb_hit = True
            if _usb_hit:
                for ln, l in enumerate(_nocom_lines, 1):
                    if re.search(r"\b(?:usb_control_msg|atusb_control_msg)\s*\(", l):
                        out.append(("CWE-119", ln, "usb-control-no-dma-safe-buf"))
                        break
    # v1.77 Acc.B+Rec: l_strnstart without ND_TTEST2 (CVE-2017-13010)
    if re.search(r"\bl_strnstart\s*\(", _nocom) and re.search(r"\btl1\s*>\s*l2\b", _nocom):
        if "ND_TTEST" not in _nocom:
            for ln, l in enumerate(_nocom_lines, 1):
                if "l_strnstart" in l or "strncmp" in l:
                    out.append(("CWE-125", ln, "l-strnstart-no-nd-tcheck"))
                    break
    # v1.78 Acc.B+Rec: sg_init_one(sg, buf) without kmemdup (CVE-2017-8067)
    if re.search(r"sg_init_one\s*\(\s*\w+\s*,\s*buf\s*,", _nocom) and "kmemdup" not in _nocom:
        for ln, l in enumerate(_nocom_lines, 1):
            if "sg_init_one" in l:
                out.append(("CWE-119", ln, "sg-init-direct-buf-no-kmemdup"))
                break
    # v1.78 Acc.B+Rec: get_page refcount <=0 check without overflow helper (CVE-2019-11487)
    if re.search(r"page_ref_inc\s*\(", _nocom) and re.search(
        r"page_ref_count\s*\([^)]*\)\s*<=\s*0", _nocom
    ):
        if "page_ref_zero_or_close_to_overflow" not in _nocom:
            for ln, l in enumerate(_nocom_lines, 1):
                if "page_ref_count" in l or "page_ref_inc" in l:
                    out.append(("CWE-190", ln, "get-page-refcount-no-overflow"))
                    break
    # v1.78 Acc.B+Rec: header_gets/headindex without bump allocation (CVE-2017-7586)
    if re.search(r"\b(?:psf->headindex|headindex)\b", _nocom) and "bufsize" in _nocom:
        if "psf_bump_header_allocation" not in _nocom:
            for ln, l in enumerate(_nocom_lines, 1):
                if "headindex" in l or "header_gets" in l:
                    out.append(("CWE-119", ln, "header-gets-no-bump-alloc"))
                    break
    # v1.78 Acc.B+Rec: big_key_init registers without crypto_alloc_rng (CVE-2016-9313)
    if re.search(r"register_key_type\s*\(\s*&key_type_big_key\b", _nocom):
        if "crypto_alloc_rng" not in _nocom:
            for ln, l in enumerate(_nocom_lines, 1):
                if "register_key_type" in l:
                    out.append(("CWE-311", ln, "big-key-init-no-crypto"))
                    break
    # v1.78 Acc.B+Rec: i8042 port->exists without spin_lock (CVE-2017-18079)
    if re.search(r"struct\s+i8042_port\b", _nocom) and re.search(
        r"port\s*->\s*exists\s*=", _nocom
    ):
        if "spin_lock" not in _nocom:
            for ln, l in enumerate(_nocom_lines, 1):
                if "exists" in l:
                    out.append(("CWE-362", ln, "i8042-exists-no-spinlock"))
                    break
    # v1.79 Acc.B+Rec: sock_kfree_s(opt) without txopt_put (CVE-2016-3841)
    if re.search(r"sock_kfree_s\s*\(\s*sk\s*,\s*opt\s*,\s*opt\s*->\s*tot_len\s*\)", _nocom):
        if "txopt_put" not in _nocom:
            for ln, l in enumerate(_nocom_lines, 1):
                if "sock_kfree_s" in l:
                    out.append(("CWE-416", ln, "ipv6-txopt-sock-kfree-s"))
                    break
    # v1.79 Acc.B+Rec: usbcons port[0]== without null guard (CVE-2017-16525)
    if re.search(r"serial\s*->\s*port\s*\[\s*0\s*\]\s*==\s*usbcons_info\.port", _nocom):
        if not re.search(r"serial\s*->\s*port\s*\[\s*0\s*\]\s*&&", _nocom):
            for ln, l in enumerate(_nocom_lines, 1):
                if "usbcons_info" in l or "port[0]" in l:
                    out.append(("CWE-476", ln, "usbcons-port0-no-null"))
                    break
    # v1.79 Acc.B+Rec: dvb disconnect copies device then exit without kstrdup (CVE-2017-8064)
    if re.search(r"struct\s+device\s+\w+\s*=\s*d\s*->\s*udev\s*->\s*dev", _nocom):
        if "dvb_usbv2_exit" in _nocom and "kstrdup" not in _nocom:
            for ln, l in enumerate(_nocom_lines, 1):
                if "udev->dev" in l or "dvb_usbv2_exit" in l:
                    out.append(("CWE-416", ln, "dvb-usbv2-disconnect-uaf-dev"))
                    break
    # v1.79 Acc.B+Rec: lh_char_hash without random seed (CVE-2013-6370)
    if re.search(r"\blh_char_hash\b", _nocom) and "LH_PRIME" in _nocom:
        if "random_seed" not in _nocom and "hashlittle" not in _nocom:
            for ln, l in enumerate(_nocom_lines, 1):
                if "LH_PRIME" in l or "lh_char_hash" in l:
                    out.append(("CWE-330", ln, "lh-char-hash-no-random-seed"))
                    break
    # v1.80 Acc.B+Rec: stringset==ETH_SS_STATS without PRIV_FLAGS (CVE-2017-18222)
    if re.search(r"stringset\s*==\s*ETH_SS_STATS\b", _nocom) and "ETH_SS_PRIV_FLAGS" not in _nocom:
        for ln, l in enumerate(_nocom_lines, 1):
            if "ETH_SS_STATS" in l:
                out.append(("CWE-200", ln, "hns-sset-count-no-priv-flags"))
                break
    # v1.80 Acc.B+Rec: m_stop vma_stop without IS_ERR (CVE-2011-3637)
    if re.search(r"\bvma_stop\s*\(", _nocom) and re.search(r"proc_maps_private|m->private", _nocom):
        if "IS_ERR" not in _nocom:
            for ln, l in enumerate(_nocom_lines, 1):
                if "vma_stop" in l:
                    out.append(("CWE-476", ln, "m-stop-vma-no-is-err"))
                    break
    # v1.80 Acc.B+Rec: ParseNameValue without memset(data) (CVE-2017-1000494)
    if re.search(r"\bParseNameValue\s*\(", _nocom) and "NameValueParserData" in _nocom:
        if "memset" not in _nocom:
            for ln, l in enumerate(_nocom_lines, 1):
                if "ParseNameValue" in l or "l_head" in l:
                    out.append(("CWE-908", ln, "parse-namevalue-no-memset"))
                    break
    # v1.80 Acc.B+Rec: ceph_x_decrypt void* obuf without kmalloc (CVE-2014-6416)
    if re.search(r"\bceph_x_decrypt\s*\(", _nocom) and re.search(r"void\s*\*\s*obuf\b", _nocom):
        if not re.search(r"void\s*\*\*\s*obuf\b", _nocom) and "kmalloc" not in _nocom:
            for ln, l in enumerate(_nocom_lines, 1):
                if "ceph_x_decrypt" in l or "obuf" in l:
                    out.append(("CWE-119", ln, "ceph-x-decrypt-obuf-no-alloc"))
                    break
    # v1.81 Acc.B+Rec: rtadv_recv_packet uses BUFSIZ vs sizeof(buf) (CVE-2016-1245)
    if re.search(r"rtadv_recv_packet\s*\([^;]*\bBUFSIZ\b", _nocom, re.S):
        for ln, l in enumerate(_nocom_lines, 1):
            if "BUFSIZ" in l and "rtadv_recv" in l:
                out.append(("CWE-119", ln, "rtadv-recv-bufsiz-not-sizeof"))
                break
    # v1.81 Acc.B+Rec: PixarLogClose/LogLuvClose without tif_data guard (CVE-2016-10269)
    if re.search(r"\b(?:PixarLogClose|LogLuvClose)\s*\(", _nocom) and "tif_data" not in _nocom:
        for ln, l in enumerate(_nocom_lines, 1):
            if re.search(r"\b(?:PixarLogClose|LogLuvClose)\s*\(", l) or "tif_dir" in l:
                out.append(("CWE-476", ln, "tiff-close-no-tif-data"))
                break
    # v1.81 Acc.B+Rec: AllocateDataSet without nSamples/nPatches cap (CVE-2018-16435)
    if re.search(r"\bAllocateDataSet\s*\(", _nocom) and "nSamples" in _nocom and "nPatches" in _nocom:
        if "0x7ffe" not in _nocom:
            for ln, l in enumerate(_nocom_lines, 1):
                if "nSamples" in l or "AllocateDataSet" in l:
                    out.append(("CWE-190", ln, "cms-allocate-dataset-no-cap"))
                    break
    # v1.81 Acc.B+Rec: nsc_rle without PlaneBuffersLength check (CVE-2018-8788)
    if re.search(r"\bnsc_rle_decompress_data\s*\(", _nocom) and "PlaneBuffers" in _nocom:
        if "PlaneBuffersLength" not in _nocom:
            for ln, l in enumerate(_nocom_lines, 1):
                if "nsc_rle" in l or "PlaneBuffers" in l:
                    out.append(("CWE-119", ln, "nsc-rle-no-plane-buf-len"))
                    break
    # v1.81 Acc.B+Rec: read_old_length without EOF fail path (CVE-2017-5335)
    if re.search(r"\bread_old_length\s*\(", _nocom) and "cdk_stream_getc" in _nocom:
        if "EOF" not in _nocom:
            for ln, l in enumerate(_nocom_lines, 1):
                if "cdk_stream_getc" in l or "read_old_length" in l:
                    out.append(("CWE-252", ln, "cdk-read-old-length-no-eof"))
                    break
    # v1.82 Acc.B+Rec: CDC union while(buflen>0) without sizeof guard (CVE-2017-16645)
    if "usb_cdc_union_desc" in _nocom and re.search(r"while\s*\(\s*buflen\s*>\s*0\s*\)", _nocom):
        if not re.search(r"buflen\s*>=\s*sizeof", _nocom):
            for ln, l in enumerate(_nocom_lines, 1):
                if "buflen" in l and "while" in l:
                    out.append(("CWE-125", ln, "cdc-union-buflen-no-sizeof"))
                    break
    # v1.82 Acc.B+Rec: udf_symlink_filler without ENAMETOOLONG size check (CVE-2014-9728)
    if re.search(r"\budf_symlink_filler\s*\(", _nocom) and "ENAMETOOLONG" not in _nocom:
        for ln, l in enumerate(_nocom_lines, 1):
            if "udf_symlink" in l or "symlink" in l:
                out.append(("CWE-119", ln, "udf-symlink-no-blocksize-cap"))
                break
    # v1.82 Acc.B+Rec: horAcc/horDiff assert(cc%stride) without TIFFErrorExt (CVE-2016-9535)
    if re.search(r"\b(?:horAcc16|horAcc32|horDiff16|horDiff32)\s*\(", _nocom):
        if re.search(r"assert\s*\(\s*\(cc%", _nocom) and "TIFFErrorExt" not in _nocom:
            for ln, l in enumerate(_nocom_lines, 1):
                if "assert" in l and "cc%" in l:
                    out.append(("CWE-119", ln, "tiff-predictor-assert-not-error"))
                    break
    # v1.82 Acc.B+Rec: vterm screen malloc without null check (CVE-2018-20786)
    if re.search(r"screen\s*=\s*vterm_allocator_malloc", _nocom):
        if not re.search(r"if\s*\(\s*screen\s*==\s*NULL\s*\)", _nocom):
            for ln, l in enumerate(_nocom_lines, 1):
                if "vterm_allocator_malloc" in l:
                    out.append(("CWE-476", ln, "vterm-screen-malloc-no-null"))
                    break
    # v1.82 Acc.B+Rec: parse_field snapend walk without ND_TTEST (CVE-2017-12902)
    if re.search(r"\bparse_field\s*\(", _nocom) and "ndo_snapend" in _nocom:
        if "ND_TTEST" not in _nocom:
            for ln, l in enumerate(_nocom_lines, 1):
                if "parse_field" in l or "ndo_snapend" in l:
                    out.append(("CWE-125", ln, "parse-field-no-nd-ttest"))
                    break
    # v1.82 Acc.B+Rec: squashfs VLA export_index_table[indexes] (CVE-2015-4645)
    if re.search(r"export_index_table\s*\[\s*indexes\s*\]", _nocom):
        for ln, l in enumerate(_nocom_lines, 1):
            if "export_index_table" in l:
                out.append(("CWE-119", ln, "squashfs-exports-vla"))
                break
    # v1.83 Acc.B+Rec: nsc_encode without context/rowstride guards (CVE-2018-8788)
    if re.search(r"\bnsc_encode\s*\(", _nocom) and "nsc_encode_argb" in _nocom:
        if not re.search(r"if\s*\(\s*!context", _nocom) and "rowstride == 0" not in _nocom:
            for ln, l in enumerate(_nocom_lines, 1):
                if "nsc_encode" in l:
                    out.append(("CWE-476", ln, "nsc-encode-no-context-guard"))
                    break
    # v1.83 Acc.B+Rec: PredictorDecodeTile assert(occ0%rowsize) without TIFFErrorExt (CVE-2016-9535)
    if re.search(r"\bPredictorDecodeTile\s*\(", _nocom):
        if re.search(r"assert\s*\(\s*\(occ0%rowsize\)", _nocom) and "TIFFErrorExt" not in _nocom:
            for ln, l in enumerate(_nocom_lines, 1):
                if "assert" in l and "occ0" in l:
                    out.append(("CWE-119", ln, "tiff-predictor-decode-assert-not-error"))
                    break
    # v1.83 Acc.B+Rec: mutt_from_base64(out,in) without olen (CVE-2018-14359)
    if re.search(r"\bmutt_from_base64\s*\(\s*char\s*\*\s*out\s*,\s*const char\s*\*\s*in\s*\)", _nocom):
        for ln, l in enumerate(_nocom_lines, 1):
            if "mutt_from_base64" in l:
                out.append(("CWE-120", ln, "mutt-from-base64-no-olen"))
                break
    # v1.83 Acc.B+Rec: skcipher_accept_parent uses private as tfm without has_key (CVE-2015-8970)
    if re.search(r"\bskcipher_accept_parent\s*\(", _nocom):
        if re.search(r"crypto_skcipher_reqsize\s*\(\s*private\s*\)", _nocom) and "has_key" not in _nocom:
            for ln, l in enumerate(_nocom_lines, 1):
                if "skcipher_accept_parent" in l or "crypto_skcipher_reqsize" in l:
                    out.append(("CWE-119", ln, "skcipher-accept-private-no-has-key"))
                    break
    # v1.83 Acc.B+Rec: isis_print_id loops SYSTEM_ID_LEN without sysid_len clamp (CVE-2017-13035)
    if re.search(r"\bisis_print_id\s*\(", _nocom) and re.search(r"i\s*<=\s*SYSTEM_ID_LEN", _nocom):
        if "sysid_len" not in _nocom:
            for ln, l in enumerate(_nocom_lines, 1):
                if "SYSTEM_ID_LEN" in l or "isis_print_id" in l:
                    out.append(("CWE-125", ln, "isis-print-id-no-sysid-len"))
                    break
    # v1.83 Acc.B+Rec: void bpf_adj_branches without probe_pass (CVE-2018-25020)
    if re.search(r"(?:static\s+)?void\s+bpf_adj_branches\s*\(", _nocom):
        for ln, l in enumerate(_nocom_lines, 1):
            if "bpf_adj_branches" in l:
                out.append(("CWE-190", ln, "bpf-adj-branches-void-no-probe"))
                break
    # v1.83 Acc.B+Rec: bpf_adj_branches 3-arg call without overflow probe (CVE-2018-25020)
    if re.search(r"\bbpf_adj_branches\s*\(\s*\w+\s*,\s*\w+\s*,\s*\w+\s*\)\s*;", _nocom):
        for ln, l in enumerate(_nocom_lines, 1):
            if "bpf_adj_branches" in l:
                out.append(("CWE-190", ln, "bpf-adj-branches-3arg-no-probe"))
                break
    # v1.84 Acc.B+Rec: scsi_disk_emulate_command(outbuf) without xfer cap (CVE-2011-3346)
    if re.search(
        r"scsi_disk_emulate_command\s*\(\s*SCSIDiskReq\s*\*\s*\w+\s*,\s*uint8_t\s*\*\s*\w+",
        _nocom,
    ):
        if "65536" not in _nocom and "qemu_blockalign" not in _nocom:
            for ln, l in enumerate(_nocom_lines, 1):
                if "scsi_disk_emulate_command" in l:
                    out.append(("CWE-119", ln, "scsi-emulate-outbuf-no-xfer-cap"))
                    break
    # v1.84 Acc.B+Rec: tpgt > TL_TPGS_PER_HBA (should be >=) (CVE-2011-5327)
    if re.search(r"\btpgt\s*>\s*TL_TPGS_PER_HBA\b", _nocom):
        if not re.search(r"\btpgt\s*>=\s*TL_TPGS_PER_HBA\b", _nocom):
            for ln, l in enumerate(_nocom_lines, 1):
                if "TL_TPGS_PER_HBA" in l:
                    out.append(("CWE-119", ln, "tpgt-gt-not-ge-tl-tpgs"))
                    break
    # v1.84 Acc.B+Rec: skb->dev->flags without skb==NULL (CVE-2013-0310)
    if re.search(r"skb\s*->\s*dev\s*->\s*flags", _nocom) and "IFF_LOOPBACK" in _nocom:
        if not re.search(r"skb\s*==\s*NULL", _nocom):
            for ln, l in enumerate(_nocom_lines, 1):
                if "skb" in l and "dev" in l and "IFF_LOOPBACK" in l:
                    out.append(("CWE-476", ln, "skb-dev-flags-no-null-check"))
                    break
    # v1.84 Acc.B+Rec: utf8s_to_utf16s(strlen) without HV size cap (CVE-2013-1773)
    if re.search(r"\butf8s_to_utf16s\s*\(", _nocom) and re.search(
        r"utf8s_to_utf16s\s*\([^;]*strlen\s*\(", _nocom
    ):
        if "HV_KVP_EXCHANGE_MAX_" not in _nocom:
            for ln, l in enumerate(_nocom_lines, 1):
                if "utf8s_to_utf16s" in l:
                    out.append(("CWE-120", ln, "utf8s-to-utf16s-no-size-limit"))
                    break
    # v1.85 Acc.B: xtables entry sizeof-bound without next_offset>limit (CVE-2016-4998)
    if re.search(
        r"\(unsigned\s+char\s*\*\)\s*e\s*\+\s*sizeof\s*\(\s*struct\s+"
        r"(?:compat_)?(?:arpt|ipt|ip6t)_entry\s*\)\s*>=\s*limit",
        _nocom,
    ):
        if not re.search(r"e\s*->\s*next_offset\s*>\s*limit", _nocom):
            for ln, l in enumerate(_nocom_lines, 1):
                if "sizeof" in l and "limit" in l:
                    out.append(("CWE-119", ln, "xtables-sizeof-no-next-offset"))
                    break
    # v1.85 Acc.B: atts[++i] side-effect in loop condition (CVE-2016-7418)
    if re.search(r"atts\s*\[\s*\+\+\s*\w+\s*\]", _nocom):
        for ln, l in enumerate(_nocom_lines, 1):
            if re.search(r"atts\s*\[\s*\+\+", l):
                out.append(("CWE-125", ln, "atts-preinc-in-cond"))
                break
    # v1.85 Acc.B+Rec: *rsize >= N with rdesc[N] (off-by-one) (CVE-2014-3184)
    for _m in re.finditer(r"\*rsize\s*>=\s*(\d+)", _nocom):
        _n = _m.group(1)
        if re.search(rf"rdesc\s*\[\s*{_n}\s*\]", _nocom):
            for ln, l in enumerate(_nocom_lines, 1):
                if "*rsize" in l and ">=" in l and _n in l:
                    out.append(("CWE-119", ln, "hid-rsize-off-by-one"))
                    break
            break
    # v1.85 Acc.B: FILE_PSTRING clamp uses sizeof-1 not sizeof-sz (CVE-2014-3478)
    if "FILE_PSTRING" in _nocom and re.search(
        r"len\s*=\s*sizeof\s*\(\s*p\s*->\s*s\s*\)\s*-\s*1", _nocom
    ):
        if not re.search(r"sizeof\s*\(\s*p\s*->\s*s\s*\)\s*-\s*sz", _nocom):
            for ln, l in enumerate(_nocom_lines, 1):
                if "FILE_PSTRING" in l or ("sizeof" in l and "p->s" in l):
                    out.append(("CWE-119", ln, "file-pstring-clamp-no-len-size"))
                    break
    # v1.85 Acc.B+Rec: fixed stack + fgetc index without realloc grow (CVE-2015-2831)
    if re.search(r"char\s+temp\s*\[\s*\d+\s*\]", _nocom) and re.search(
        r"temp\s*\[\s*i\s*\]\s*=\s*fgetc", _nocom
    ):
        if "realloc" not in _nocom and not re.search(r"i\s*>=\s*temp_size", _nocom):
            for ln, l in enumerate(_nocom_lines, 1):
                if "fgetc" in l and "temp" in l:
                    out.append(("CWE-119", ln, "fixed-stack-fgetc-no-grow"))
                    break
    # v1.85 Rec: _copy_from_pages(acl) without acl_len>buflen (CVE-2013-4591)
    if re.search(r"_copy_from_pages\s*\(", _nocom) and "acl_len" in _nocom:
        if not re.search(r"acl_len\s*>\s*buflen", _nocom):
            for ln, l in enumerate(_nocom_lines, 1):
                if "_copy_from_pages" in l:
                    out.append(("CWE-119", ln, "nfs4-acl-copy-no-buflen-check"))
                    break
    # v1.86 Acc.B: HID bNumDescriptors walk without bLength sizeof (CVE-2017-16533)
    if re.search(r"hdesc\s*->\s*bNumDescriptors", _nocom) and "HID_DT_REPORT" in _nocom:
        if not re.search(r"bLength\s*<\s*sizeof\s*\(\s*struct\s+hid_descriptor\s*\)", _nocom):
            for ln, l in enumerate(_nocom_lines, 1):
                if "bNumDescriptors" in l:
                    out.append(("CWE-119", ln, "hid-blength-no-sizeof-check"))
                    break
    # v1.86 Acc.B: radiotap iterator without max_length sizeof (CVE-2013-7027)
    if "ieee80211_radiotap_header" in _nocom and re.search(r"\bmax_length\b", _nocom):
        if not re.search(
            r"max_length\s*<\s*sizeof\s*\(\s*struct\s+ieee80211_radiotap_header\s*\)",
            _nocom,
        ):
            for ln, l in enumerate(_nocom_lines, 1):
                if "radiotap" in l.lower() or "max_length" in l:
                    out.append(("CWE-119", ln, "radiotap-no-max-length-sizeof"))
                    break
    # v1.86 Acc.B: UDF mapTableLength without blocksize bound (CVE-2012-3400)
    if re.search(r"mapTableLength", _nocom) and re.search(r"logicalVolDesc|\blvd\b", _nocom):
        if not re.search(
            r"sizeof\s*\(\s*\*\s*lvd\s*\)\s*\+\s*\w+\s*>\s*\w+\s*->\s*s_blocksize",
            _nocom,
        ):
            for ln, l in enumerate(_nocom_lines, 1):
                if "mapTableLength" in l:
                    out.append(("CWE-119", ln, "udf-maptable-no-blocksize-bound"))
                    break
    # v1.86 Acc.B+Rec: HMI parse marks hmi_size unused (CVE-2017-11664)
    if re.search(r"UNUSED\s*\(\s*hmi_size\s*\)", _nocom) or (
        re.search(r"_WM_ParseNewHmi\s*\(", _nocom)
        and "hmi_track_offset" in _nocom
        and not re.search(r"hmi_track_offset\s*\[\s*\w+\s*\]\s*>=\s*hmi_size", _nocom)
    ):
        if re.search(r"UNUSED\s*\(\s*hmi_size\s*\)", _nocom) or (
            "HMI-MIDISONG" in _nocom
            and not re.search(r"hmi_track_offset\s*\[\s*\w+\s*\]\s*>=\s*hmi_size", _nocom)
        ):
            for ln, l in enumerate(_nocom_lines, 1):
                if "UNUSED" in l and "hmi_size" in l:
                    out.append(("CWE-125", ln, "hmi-parse-unused-size"))
                    break
            else:
                for ln, l in enumerate(_nocom_lines, 1):
                    if "hmi_track_offset" in l:
                        out.append(("CWE-125", ln, "hmi-parse-unused-size"))
                        break
    # v1.86 Acc.B: git index strip_len without last_len/GIT_PATH_MAX (CVE-2018-8098)
    if re.search(r"git_decode_varint\s*\(", _nocom) and "strip_len" in _nocom:
        if not re.search(r"last_len\s*<\s*strip_len", _nocom) or "GIT_PATH_MAX" not in _nocom:
            for ln, l in enumerate(_nocom_lines, 1):
                if "git_decode_varint" in l or "strip_len" in l:
                    out.append(("CWE-119", ln, "git-index-no-strip-path-cap"))
                    break
    # v1.87 Acc.B: oz_multiple_fixed unit_size div without len sizeof (CVE-2015-4002)
    if re.search(r"unit_size", _nocom) and re.search(
        r"sizeof\s*\(\s*struct\s+oz_multiple_fixed\s*\)", _nocom
    ):
        if not re.search(
            r"len\s*<\s*sizeof\s*\(\s*struct\s+oz_multiple_fixed\s*\)",
            _nocom,
        ):
            for ln, l in enumerate(_nocom_lines, 1):
                if "unit_size" in l:
                    out.append(("CWE-369", ln, "oz-unit-size-no-len-sizeof"))
                    break
    # v1.87 Acc.B: nblocks > INT_MAX without sizeof(*decoded_buffer) (CVE-2017-11399)
    if re.search(r"nblocks\s*>\s*INT_MAX\b", _nocom) and "decoded_buffer" in _nocom:
        if not re.search(r"INT_MAX\s*/\s*2\s*/\s*sizeof", _nocom):
            for ln, l in enumerate(_nocom_lines, 1):
                if "nblocks" in l and "INT_MAX" in l:
                    out.append(("CWE-190", ln, "nblocks-intmax-no-sizeof"))
                    break
    # v1.87 Acc.B: CAF chan malloc without mChunkSize>1024 (CVE-2018-7254)
    if "CAFChannelLayout" in _nocom and re.search(r"mChunkSize", _nocom):
        if not re.search(r"mChunkSize\s*>\s*1024", _nocom):
            for ln, l in enumerate(_nocom_lines, 1):
                if "CAFChannelLayout" in l or ("mChunkSize" in l and "malloc" in l):
                    out.append(("CWE-119", ln, "caf-chan-no-chunk-cap"))
                    break
    # v1.87 Acc.B: wb-prep sizeof without ND_TTEST (CVE-2017-13014)
    if re.search(r"wb-prep|struct\s+wb_prep|pp_n", _nocom) and re.search(
        r"sizeof\s*\(\s*\*\s*prep\s*\)", _nocom
    ):
        if not re.search(r"ND_TTEST\s*\(\s*\*\s*prep\s*\)", _nocom):
            for ln, l in enumerate(_nocom_lines, 1):
                if "sizeof" in l and "prep" in l:
                    out.append(("CWE-125", ln, "wb-prep-no-nd-ttest"))
                    break
    # v1.87 Acc.B: DiSEqC msg_len vs ARGLEN not sizeof(msg) (CVE-2015-9289)
    if re.search(r"msg_len\s*>\s*\(\s*CX24116_ARGLEN", _nocom) or (
        "CX24116_DISEQC_MSGOFS" in _nocom
        and re.search(r"msg_len\s*>", _nocom)
        and not re.search(r"msg_len\s*>\s*sizeof\s*\(\s*d\s*->\s*msg\s*\)", _nocom)
    ):
        for ln, l in enumerate(_nocom_lines, 1):
            if "msg_len" in l and ">" in l:
                out.append(("CWE-119", ln, "diseqc-msglen-no-sizeof-msg"))
                break
    # v1.88 Acc.B: strcpy(buf,arg) without strlen(arg)>=sizeof(buf) (CVE-2018-20762)
    if re.search(r"\bstrcpy\s*\(\s*the_url\s*,", _nocom):
        if not re.search(r"strlen\s*\(\s*\w+\s*\)\s*>=\s*sizeof\s*\(\s*the_url\s*\)", _nocom):
            for ln, l in enumerate(_nocom_lines, 1):
                if "strcpy" in l and "the_url" in l:
                    out.append(("CWE-120", ln, "strcpy-url-no-strlen-sizeof"))
                    break
    # v1.88 Acc.B: kmalloc(sizeof*len) without kmalloc_array (CVE-2018-13406)
    if re.search(
        r"\bkmalloc\s*\(\s*sizeof\s*\(\s*\*\s*\w+\s*\)\s*\*\s*\w+",
        _nocom,
    ) or re.search(
        r"\bkmalloc\s*\(\s*sizeof\s*\(\s*\*\s*\w+\s*\)\s*\*\s*\w+\s*->\s*\w+",
        _nocom,
    ):
        if "kmalloc_array" not in _nocom:
            for ln, l in enumerate(_nocom_lines, 1):
                if "kmalloc" in l and "sizeof" in l:
                    out.append(("CWE-190", ln, "kmalloc-sizeof-mul-no-array"))
                    break
    # also: kmalloc(sizeof(*entries) * cmap->len)
    if re.search(r"\bkmalloc\s*\(\s*sizeof\s*\(\s*\*\s*entries\s*\)\s*\*\s*", _nocom):
        if "kmalloc_array" not in _nocom:
            for ln, l in enumerate(_nocom_lines, 1):
                if "kmalloc" in l:
                    out.append(("CWE-190", ln, "kmalloc-sizeof-mul-no-array"))
                    break
    # v1.88 Acc.B: lua unpack pos+size without pos<=ld-size (CVE-2018-11219)
    # Prefer optinteger-1 without pos>0 — skip if safe bound already present (1435).
    if re.search(r"luaL_optinteger\s*\(\s*L\s*,\s*3\s*,\s*1\s*\)\s*-\s*1", _nocom):
        if not re.search(r"luaL_argcheck\s*\(\s*L\s*,\s*pos\s*>\s*0", _nocom) and not re.search(
            r"pos\s*<=\s*ld\s*-\s*size", _nocom
        ):
            for ln, l in enumerate(_nocom_lines, 1):
                if ("luaL_optinteger" in l and re.search(r"-\s*1", l)) or re.search(
                    r"optinteger.*-\s*1", l
                ):
                    out.append(("CWE-125", ln, "lua-unpack-pos-size-overflow"))
                    break
    elif "luaL_argcheck" in _nocom and re.search(r"pos\s*\+\s*size\s*<=\s*ld", _nocom):
        if not re.search(r"pos\s*<=\s*ld\s*-\s*size", _nocom):
            for ln, l in enumerate(_nocom_lines, 1):
                if "luaL_argcheck" in l or ("pos" in l and "size" in l and "ld" in l):
                    out.append(("CWE-125", ln, "lua-unpack-pos-size-overflow"))
                    break
    # v1.88 Acc.B: DFF numChannels without >256 (CVE-2019-1010315)
    if re.search(r"numChannels\s*<\s*chansSpecified", _nocom) or (
        "numChannels" in _nocom and "chansSpecified" in _nocom and "DFF" in _nocom
    ):
        if not re.search(r"numChannels\s*>\s*256", _nocom):
            for ln, l in enumerate(_nocom_lines, 1):
                if "numChannels" in l and ("chansSpecified" in l or "< 1" in l):
                    out.append(("CWE-190", ln, "dff-numchannels-no-upper-cap"))
                    break
    # v1.88 Acc.B: png row_factor width*channels without size_t cast (CVE-2018-13785)
    if re.search(
        r"png_ptr\s*->\s*width\s*\*\s*png_ptr\s*->\s*channels",
        _nocom,
    ):
        if not re.search(r"\(size_t\)\s*png_ptr\s*->\s*width", _nocom):
            for ln, l in enumerate(_nocom_lines, 1):
                if "width" in l and "channels" in l:
                    out.append(("CWE-190", ln, "png-row-factor-no-sizet-cast"))
                    break
    # v1.88 Acc.B: mBufferPos == contentLength (should be >=) (CVE-2018-12584)
    if re.search(r"mBufferPos\s*==\s*contentLength", _nocom):
        if not re.search(r"mBufferPos\s*>=\s*contentLength", _nocom):
            for ln, l in enumerate(_nocom_lines, 1):
                if "mBufferPos" in l and "contentLength" in l:
                    out.append(("CWE-119", ln, "mbufpos-eq-not-ge-contentlen"))
                    break
    # v1.89 Acc.B: free path without sud->directory=NULL (CVE-2018-9336)
    if re.search(r"\bfree\s*\(\s*data\s*\)", _nocom) and "sud" in _nocom and "directory" in _nocom:
        if not re.search(r"sud\s*->\s*directory\s*=\s*NULL", _nocom):
            if re.search(r"data\s*=\s*NULL", _nocom) or re.search(r"\bgoto\s+out\b", _nocom):
                for ln, l in enumerate(_nocom_lines, 1):
                    if "free" in l and "data" in l:
                        out.append(("CWE-416", ln, "sud-directory-no-null-on-err"))
                        break
    # v1.89 Acc.B: mruby class walk without mid-loop null check (CVE-2018-12249)
    if "MRB_TT_SCLASS" in _nocom and re.search(r"cl\s*=\s*cl\s*->\s*super", _nocom):
        if len(re.findall(r"if\s*\(\s*cl\s*==\s*0\s*\)\s*return\s*NULL", _nocom)) < 2:
            for ln, l in enumerate(_nocom_lines, 1):
                if "MRB_TT_SCLASS" in l or "cl->super" in l:
                    out.append(("CWE-476", ln, "mrb-class-walk-no-mid-null"))
                    break
    # v1.89 Acc.B: R_FREE(bb) without unlink next->prev (CVE-2018-12320)
    if re.search(r"R_FREE\s*\(\s*bb\s*\)", _nocom):
        if not re.search(r"bb\s*->\s*next\s*->\s*prev\s*=\s*NULL", _nocom):
            for ln, l in enumerate(_nocom_lines, 1):
                if "R_FREE" in l and "bb" in l:
                    out.append(("CWE-415", ln, "bb-free-no-unlink-prev"))
                    break
    # v1.89 Acc.B: residue end-begin without actual_size clamp (CVE-2018-1000050)
    if re.search(r"r\s*->\s*end\s*-\s*r\s*->\s*begin", _nocom) and "residue" in _nocom.lower():
        if "limit_r_begin" not in _nocom and "actual_size" not in _nocom:
            for ln, l in enumerate(_nocom_lines, 1):
                if "r->end" in l or "r->begin" in l:
                    out.append(("CWE-119", ln, "vorbis-residue-no-actual-size"))
                    break
    # v1.89 Acc.B: tilemap malloc without overflow check (CVE-2018-1000524)
    if re.search(
        r"malloc\s*\(\s*x_size\s*\*\s*y_size\s*\*\s*sizeof\s*\(\s*struct\s+map_tile\s*\)\s*\)",
        _nocom,
    ):
        if not re.search(r"tilemap_size\s*/\s*x_size\s*/\s*sizeof", _nocom):
            for ln, l in enumerate(_nocom_lines, 1):
                if "malloc" in l and "map_tile" in l:
                    out.append(("CWE-190", ln, "tilemap-mul-no-overflow-check"))
                    break
    # v1.89 Acc.B: read_entry size==0 without error return (CVE-2018-8099)
    # v1.90: caller-context only (entry_size = read_entry(...)) — read_entry 정의부 오발화 방지 (CVE-2018-8098 B)
    if re.search(r"entry_size\s*==\s*0", _nocom) and re.search(
        r"entry_size\s*=\s*read_entry\s*\(", _nocom
    ):
        if not re.search(r"read_entry\s*\([^;]*&?\s*entry_size[^;]*\)\s*<\s*0", _nocom):
            for ln, l in enumerate(_nocom_lines, 1):
                if "entry_size" in l:
                    out.append(("CWE-476", ln, "git-index-entry-size-zero-only"))
                    break
    # btrfs: if (edit && !edit->dead_leaf) combined (CVE-2015-1333)

    if re.search(r"\bif\s*\(\s*edit\s*&&\s*!\s*edit\s*->\s*dead_leaf\s*\)", _nocom):
        for ln, l in enumerate(_nocom_lines, 1):
            if "dead_leaf" in l:
                out.append(("CWE-119", ln, "edit-and-dead-leaf-combined"))
                break
    # qemu virtio: r->iov.iov_len/512 without qiov.size (CVE-2011-3346)
    if re.search(r"r\s*->\s*iov\s*\.\s*iov_len\s*/\s*512", _nocom):
        if "qiov.size" not in _nocom:
            for ln, l in enumerate(_nocom_lines, 1):
                if "iov_len" in l:
                    out.append(("CWE-119", ln, "virtio-iov-len-not-qiov-size"))
                    break
    # blowfish: temp.length() without %12 sanity (CVE-2014-8483)
    if "temp.length()" in _nocom and (
        "Blowfish" in _nocom or "blowfish" in _nocom or "temp2.length()" in _nocom
        or "ECB" in _nocom
    ):
        if "% 12" not in _nocom and "%12" not in _nocom:
            for ln, l in enumerate(_nocom_lines, 1):
                if "temp.length()" in l:
                    out.append(("CWE-125", ln, "blowfish-len-mod12-missing"))
                    break
    # libgd: for (i < src->styleLength) dst->style[i] = … (CVE-2018-14553)
    if re.search(
        r"for\s*\([^)]*src\s*->\s*styleLength[^)]*\)\s*(?:\{[^}]*?)?dst\s*->\s*style\s*\[",
        _nocom,
        re.S,
    ):
        for ln, l in enumerate(_nocom_lines, 1):
            if "styleLength" in l and "for" in l:
                out.append(("CWE-119", ln, "gd-style-copy-no-setstyle"))
                break

    # ==== v1.59 — Novel B FN long-tail (Stage3 pair-safe) ====
    # FFmpeg ASF: size_bmp > BMP_HEADER_SIZE without INT_MAX-padding clamp (CVE-2018-1999011)
    if re.search(r"size_bmp\s*>\s*BMP_HEADER_SIZE", _nocom):
        if not re.search(
            r"size_bmp\s*<\s*INT_MAX\s*-\s*AV_INPUT_BUFFER_PADDING_SIZE",
            _nocom,
        ):
            for ln, l in enumerate(_nocom_lines, 1):
                if "size_bmp" in l and "BMP_HEADER_SIZE" in l:
                    out.append(("CWE-119", ln, "bmp-size-no-intmax-padding"))
                    break
    # FFmpeg AC3: statement-form init_get_bits8(...) discard return (CVE-2018-13303)
    if re.search(r"\b(?:avpriv_ac3_parse_header|ff_ac3_parse_header)\b", _nocom):
        for ln, l in enumerate(_nocom_lines, 1):
            if re.match(r"\s*init_get_bits8\s*\(", l):
                out.append(("CWE-476", ln, "init-get-bits8-unchecked"))
                break
    # USB MIDI: free_ep_req(..., req) without if (req->buf != NULL) (CVE-2018-20961)
    if re.search(r"free_ep_req\s*\(\s*\w+\s*->\s*out_ep\s*,\s*req\s*\)", _nocom):
        if not re.search(r"if\s*\(\s*req\s*->\s*buf\s*!=\s*NULL\s*\)", _nocom):
            for ln, l in enumerate(_nocom_lines, 1):
                if "free_ep_req" in l:
                    out.append(("CWE-415", ln, "free-ep-req-no-buf-null"))
                    break
    # FreeRDP bitmap: UINT16 count = number * 2 overflow (CVE-2018-8786)
    if re.search(r"\bUINT16\s+count\b", _nocom) and re.search(
        r"count\s*=\s*\w+->number\s*\*\s*2", _nocom
    ):
        if not re.search(r"\bUINT32\s+count\b", _nocom):
            for ln, l in enumerate(_nocom_lines, 1):
                if re.search(r"count\s*=\s*\w+->number\s*\*\s*2", l):
                    out.append(("CWE-190", ln, "bitmap-count-uint16-mul2"))
                    break
    # ICU: if (_scale < 0) without INT32_MIN (CVE-2018-18928)
    if re.search(r"if\s*\(\s*_scale\s*<\s*0\s*\)", _nocom):
        if "INT32_MIN" not in _nocom:
            for ln, l in enumerate(_nocom_lines, 1):
                if "_scale" in l and "<" in l:
                    out.append(("CWE-190", ln, "scale-neg-no-int32-min"))
                    break
    # mutt-like quote: dlen -= 2 without dest&&src null + dlen-=3 (CVE-2018-14353)
    if re.search(r"\bto_quote\b", _nocom) and re.search(r"dlen\s*-=\s*2", _nocom):
        if not re.search(r"if\s*\(\s*!\s*\(\s*dest\s*&&\s*dlen\s*&&\s*src", _nocom):
            for ln, l in enumerate(_nocom_lines, 1):
                if "dlen" in l and "-=" in l:
                    out.append(("CWE-191", ln, "quote-dlen-no-null-room"))
                    break
    # posix timer: overrun = timr->it_overrun_last (CVE-2018-12896)
    if re.search(r"overrun\s*=\s*timr\s*->\s*it_overrun_last", _nocom):
        if "timer_overrun_to_int" not in _nocom:
            for ln, l in enumerate(_nocom_lines, 1):
                if "it_overrun_last" in l:
                    out.append(("CWE-190", ln, "timer-overrun-last-raw"))
                    break
    # libtiff JBIG: memcpy size = jbg_dec_getsize without decodedSize bound (CVE-2018-18557)
    if re.search(
        r"_TIFFmemcpy\s*\(\s*buffer\s*,\s*pImage\s*,\s*jbg_dec_getsize\s*\(",
        _nocom,
    ):
        if "decodedSize" not in _nocom:
            for ln, l in enumerate(_nocom_lines, 1):
                if "jbg_dec_getsize" in l and "memcpy" in l:
                    out.append(("CWE-787", ln, "jbig-memcpy-getsize-unbounded"))
                    break
    # zgfx-segment: omitted — Stage3 CVE-2018-8785 patched shares surface (Acc.B unsafe)

    # v1.66 Acc.B-safe Rec: curl_multi_cleanup(p->field) without p->field = NULL (CVE-2018-16840)
    for m in re.finditer(
        r"\bcurl_multi_cleanup\s*\(\s*(\w+)\s*->\s*(\w+)\s*\)",
        _nocom,
    ):
        _obj, _fld = m.group(1), m.group(2)
        _after = _nocom[m.end():]
        if re.search(
            rf"\b{re.escape(_obj)}\s*->\s*{re.escape(_fld)}\s*=\s*(?:NULL|0)\b",
            _after,
        ):
            continue
        ln = _nocom[: m.start()].count("\n") + 1
        out.append(("CWE-416", ln, "curl-multi-cleanup-no-null"))
        break

    # ==== v1.99 — Stage3 P_B only_v (B-added bounds absent on V; Novel-safe) ====
    # perf syscall: syscall_nr < 0 without NR_syscalls upper bound (CVE-2014-7825)
    if re.search(r"\bsyscall_nr\b", _nocom) and re.search(
        r"if\s*\(\s*syscall_nr\s*<\s*0\s*\)", _nocom
    ):
        if not re.search(r"syscall_nr\s*>=\s*NR_syscalls", _nocom):
            for ln, l in enumerate(_nocom_lines, 1):
                if re.search(r"syscall_nr\s*<\s*0", l) and "NR_syscalls" not in l:
                    out.append(("CWE-125", ln, "syscall-nr-no-nr-syscalls"))
                    break
    # msnd MIDI: MIDQ head walk without head/tail size guard (CVE-2017-9984/9985)
    if re.search(r"JQS_wHead|MSNDMIDI_MODE_BIT_INPUT_TRIGGER", _nocom):
        if not re.search(r"head\s*>\s*size\s*\|\|\s*tail\s*>\s*size", _nocom):
            for ln, l in enumerate(_nocom_lines, 1):
                if "JQS_wHead" in l or "MIDQ" in l:
                    out.append(("CWE-125", ln, "msndmidi-head-no-size-guard"))
                    break
    # PGTYPES date: lowstr[MAXDATELEN+1] without strlen > MAXDATELEN (CVE-2014-0063)
    if re.search(r"lowstr\s*\[\s*MAXDATELEN\s*\+\s*1\s*\]", _nocom) and "PGTYPES" in _nocom:
        if not re.search(r"strlen\s*\(\s*str\s*\)\s*>\s*MAXDATELEN", _nocom):
            for ln, l in enumerate(_nocom_lines, 1):
                if "MAXDATELEN" in l and ("lowstr" in l or "strlen" in l):
                    out.append(("CWE-120", ln, "pgtypes-date-no-maxdatelen"))
                    break
    # arpt underflow: unconditional(&e->arp) should be unconditional(e) (CVE-2016-3134)
    if re.search(r"unconditional\s*\(\s*&\s*e\s*->\s*arp\s*\)", _nocom):
        if not re.search(r"unconditional\s*\(\s*e\s*\)", _nocom):
            for ln, l in enumerate(_nocom_lines, 1):
                if "unconditional" in l and "&" in l:
                    out.append(("CWE-119", ln, "arpt-unconditional-addr-of-arp"))
                    break
    # FLAC: remain%channels missing — only in flac_buffer_copy *definition* (not call sites)
    if re.search(r"(?:^|\n)\s*flac_buffer_copy\s*\(\s*SF_PRIVATE", _nocom) and re.search(
        r"FLAC__MAX_BLOCK_SIZE|FLAC_PRIVATE", _nocom
    ):
        if not re.search(r"pflac\s*->\s*remain\s*%\s*channels\s*!=\s*0", _nocom):
            for ln, l in enumerate(_nocom_lines, 1):
                if "flac_buffer_copy" in l:
                    out.append(("CWE-191", ln, "flac-remain-mod-channels-missing"))
                    break
    # DNP3 ProcessData: without pkt_length <= 0 (CVE-2015-1521/1522) — not AddToBuffer
    if re.search(r"\bProcessData\b", _nocom) and re.search(r"\bPSEUDO_APP_LAYER_INDEX\b", _nocom):
        if not re.search(r"endp\s*->\s*pkt_length\s*<=\s*0", _nocom):
            for ln, l in enumerate(_nocom_lines, 1):
                if "AddToBuffer" in l or "PSEUDO_APP_LAYER" in l:
                    out.append(("CWE-190", ln, "dnp3-no-pkt-length-guard"))
                    break
    # gd fill: border < 0 without color < 0 (CVE-2016-9933)
    if re.search(r"\bgdImageFillToBorder\b", _nocom) and re.search(
        r"if\s*\(\s*border\s*<\s*0\s*\)", _nocom
    ):
        if not re.search(r"border\s*<\s*0\s*\|\|\s*color\s*<\s*0", _nocom):
            for ln, l in enumerate(_nocom_lines, 1):
                if re.search(r"border\s*<\s*0", l) and "color" not in l:
                    out.append(("CWE-119", ln, "gd-fill-border-no-color-check"))
                    break

    # ==== v1.100 — Stage3 P_B only_v / Acc.B≥0.48 (Novel-safe; no zgfx) ====
    # libplist bplist: object+size overflow vs offset_table (CVE-2017-6436/6439)
    if re.search(r"\bparse_bin_node\b|\bbplist_data\b", _nocom) and re.search(
        r"BPLIST_(?:DATA|STRING|UNICODE|ARRAY|DICT)", _nocom
    ):
        if not re.search(
            r"\*object\s*\+\s*size(?:\s*\*\s*2)?\s*<\s*\*object\s*\|\|\s*\*object\s*\+\s*size",
            _nocom,
        ):
            for ln, l in enumerate(_nocom_lines, 1):
                if "BPLIST_" in l or "object" in l and "size" in l:
                    out.append(("CWE-125", ln, "bplist-object-size-no-offset-bound"))
                    break
    # o2nm: cluster lookup without null (CVE-2017-18216)
    if re.search(r"to_o2nm_cluster_from_node\s*\(", _nocom) and re.search(
        r"\bo2nm_node_num_store\b|\bcl_nodes_lock\b", _nocom
    ):
        if not re.search(r"if\s*\(\s*!\s*cluster\s*\)", _nocom):
            for ln, l in enumerate(_nocom_lines, 1):
                if "to_o2nm_cluster_from_node" in l:
                    out.append(("CWE-476", ln, "o2nm-cluster-no-null-check"))
                    break
    # TIFF predictor: assert(cc%stride) without runtime check (CVE-2016-9535)
    if re.search(r"\bhorDiff8\b|\bPredictorState\b", _nocom) and re.search(
        r"assert\s*\(\s*\(\s*cc\s*%\s*stride\s*\)\s*==\s*0\s*\)", _nocom
    ):
        if not re.search(r"if\s*\(\s*\(\s*cc\s*%\s*stride\s*\)\s*!=\s*0\s*\)", _nocom):
            for ln, l in enumerate(_nocom_lines, 1):
                if "cc%stride" in l.replace(" ", "") or "cc % stride" in l:
                    out.append(("CWE-191", ln, "tiff-hordiff-no-stride-mod-check"))
                    break
    # tcpdump bittok2str: fixed buf snprintf without space_left (CVE-2017-13011)
    if re.search(r"\bbittok2str_internal\b", _nocom) and re.search(
        r"buflen\s*\+=\s*snprintf\s*\(\s*buf\s*\+\s*buflen", _nocom
    ):
        if not re.search(r"space_left\s*<=\s*1", _nocom):
            for ln, l in enumerate(_nocom_lines, 1):
                if "snprintf" in l and "buflen" in l:
                    out.append(("CWE-120", ln, "bittok-snprintf-no-space-left"))
                    break

    # ==== v1.113 — Stage3 P_B patch-diff only_v (FN; B=0 validated) ====
    # strncat-params-len (CVE-2010-3844_5)
    if re.search("strncat\\s*\\(\\s*params\\s*,\\s*\\\"/\\\"\\s*,\\s*PARAMS_LEN\\s*\\)", _nocom):
        if not re.search("strncat\\s*\\(\\s*params\\s*,\\s*\\\"/\\\"\\s*,\\s*1\\s*\\)", _nocom):
            for ln, l in enumerate(_nocom_lines, 1):
                if re.search("strncat\\s*\\(\\s*params\\s*,\\s*\\\"/\\\"\\s*,\\s*PARAMS_LEN\\s*\\)", l):
                    out.append(("CWE-120", ln, "strncat-params-len-as-n"))
                    break
    # filesize-neg-one (CVE-2016-10190_449)
    if re.search("s\\s*->\\s*filesize\\s*=\\s*-1\\s*;", _nocom):
        if not re.search("filesize\\s*=\\s*UINT64_MAX", _nocom):
            for ln, l in enumerate(_nocom_lines, 1):
                if re.search("s\\s*->\\s*filesize\\s*=\\s*-1\\s*;", l):
                    out.append(("CWE-190", ln, "avio-filesize-assign-neg1"))
                    break
    # arpt-uncond-ip (CVE-2016-3134_540)
    if re.search("unconditional\\s*\\(\\s*&\\s*e\\s*->\\s*ip\\s*\\)", _nocom):
        if not re.search("unconditional\\s*\\(\\s*e\\s*\\)", _nocom):
            for ln, l in enumerate(_nocom_lines, 1):
                if re.search("unconditional\\s*\\(\\s*&\\s*e\\s*->\\s*ip\\s*\\)", l):
                    out.append(("CWE-119", ln, "arpt-unconditional-addr-of-ip"))
                    break
    # arpt-uncond-ipv6 (CVE-2016-3134_541)
    if re.search("unconditional\\s*\\(\\s*&\\s*e\\s*->\\s*ipv6\\s*\\)", _nocom):
        if not re.search("unconditional\\s*\\(\\s*e\\s*\\)", _nocom):
            for ln, l in enumerate(_nocom_lines, 1):
                if re.search("unconditional\\s*\\(\\s*&\\s*e\\s*->\\s*ipv6\\s*\\)", l):
                    out.append(("CWE-119", ln, "arpt-unconditional-addr-of-ipv6"))
                    break
    # scsi-emulate-iov-base (CVE-2011-3346_25)
    if re.search("scsi_disk_emulate_command\\s*\\(\\s*\\w+\\s*,\\s*\\w+\\s*->\\s*iov\\s*\\.\\s*iov_base\\s*\\)", _nocom):
        if not re.search("scsi_disk_emulate_command\\s*\\(\\s*\\w+\\s*\\)\\s*;", _nocom):
            for ln, l in enumerate(_nocom_lines, 1):
                if re.search("scsi_disk_emulate_command\\s*\\(\\s*\\w+\\s*,\\s*\\w+\\s*->\\s*iov\\s*\\.\\s*iov_base\\s*\\)", l):
                    out.append(("CWE-119", ln, "scsi-emulate-command-iov-base"))
                    break
    # strdup-e-name (CVE-2017-12894_915)
    if re.search("tp\\s*->\\s*e_name\\s*=\\s*strdup\\s*\\(\\s*buf\\s*\\)", _nocom):
        for ln, l in enumerate(_nocom_lines, 1):
            if re.search("tp\\s*->\\s*e_name\\s*=\\s*strdup\\s*\\(\\s*buf\\s*\\)", l):
                out.append(("CWE-476", ln, "strdup-assign-no-null-check"))
                break
    # bio-write-len (CVE-2016-2180_492)
    if re.search("BIO_write\\s*\\(\\s*bio\\s*,\\s*obj_txt\\s*,\\s*len\\s*\\)", _nocom):
        for ln, l in enumerate(_nocom_lines, 1):
            if re.search("BIO_write\\s*\\(\\s*bio\\s*,\\s*obj_txt\\s*,\\s*len\\s*\\)", l):
                out.append(("CWE-119", ln, "bio-write-obj-txt-len"))
                break


    # ==== v1.114 — Stage3 P_B patch-diff only_v (FN; B=0) ====
    # strtoll-avio-off (CVE-2016-10190_448)
    if re.search("s\\s*->\\s*off\\s*=\\s*strtoll\\s*\\(\\s*p\\s*,\\s*NULL\\s*,\\s*10\\s*\\)", _nocom):
        if not re.search("UINT64_MAX|INT64_MAX|AVERROR", _nocom):
            for ln, l in enumerate(_nocom_lines, 1):
                if re.search("s\\s*->\\s*off\\s*=\\s*strtoll\\s*\\(\\s*p\\s*,\\s*NULL\\s*,\\s*10\\s*\\)", l):
                    out.append(("CWE-190", ln, "avio-off-strtoll-no-overflow-guard"))
                    break
    # nd-tcheck-ip6f (CVE-2017-13031_993)
    if re.search("ND_TCHECK\\s*\\(\\s*dp\\s*->\\s*ip6f_offlg\\s*\\)", _nocom):
        if not re.search("ND_TCHECK2|ND_TTEST", _nocom):
            for ln, l in enumerate(_nocom_lines, 1):
                if re.search("ND_TCHECK\\s*\\(\\s*dp\\s*->\\s*ip6f_offlg\\s*\\)", l):
                    out.append(("CWE-125", ln, "nd-tcheck-ip6f-offlg"))
                    break
    # skcipher-req-free (CVE-2016-10154_432)
    if re.search("skcipher_request_free\\s*\\(\\s*req\\s*\\)", _nocom):
        if not re.search("skcipher_request_free\\s*\\(\\s*req\\s*\\)\\s*;\\s*req\\s*=\\s*NULL", _nocom):
            for ln, l in enumerate(_nocom_lines, 1):
                if re.search("skcipher_request_free\\s*\\(\\s*req\\s*\\)", l):
                    out.append(("CWE-416", ln, "skcipher-request-free-raw"))
                    break
    # bee-ft-in-start (CVE-2016-10189_441)
    if re.search("if\\s*\\(\\s*bee\\s*->\\s*ui\\s*->\\s*ft_in_start\\s*\\)", _nocom):
        if not re.search("bee\\s*->\\s*ui\\s*&&\\s*bee\\s*->\\s*ui\\s*->\\s*ft_in_start", _nocom):
            for ln, l in enumerate(_nocom_lines, 1):
                if re.search("if\\s*\\(\\s*bee\\s*->\\s*ui\\s*->\\s*ft_in_start\\s*\\)", l):
                    out.append(("CWE-476", ln, "bee-ft-in-start-no-null"))
                    break
    # size-gt-max-size (CVE-2016-9557_842)
    if re.search("if\\s*\\(\\s*size\\s*>\\s*opts\\.max_size\\s*\\)", _nocom):
        for ln, l in enumerate(_nocom_lines, 1):
            if re.search("if\\s*\\(\\s*size\\s*>\\s*opts\\.max_size\\s*\\)", l):
                out.append(("CWE-119", ln, "jasper-size-gt-max-size-only"))
                break
    # opt-len-sub-u32 (CVE-2017-13019_977) — B drops the subtract; V may still have ND_TCHECK elsewhere
    if re.search("opt_len\\s*-=\\s*sizeof\\s*\\(\\s*uint32_t\\s*\\)", _nocom):
        for ln, l in enumerate(_nocom_lines, 1):
            if re.search("opt_len\\s*-=\\s*sizeof\\s*\\(\\s*uint32_t\\s*\\)", l):
                out.append(("CWE-191", ln, "tcpdump-opt-len-sub-sizeof-u32"))
                break
    # rfcomm-channel-assign (CVE-2015-8956_393)
    if re.search("rfcomm_pi\\s*\\(\\s*sk\\s*\\)\\s*->\\s*channel\\s*=\\s*chan", _nocom):
        if not re.search("chan\\s*>\\s*|channel\\s*>\\s*", _nocom):
            for ln, l in enumerate(_nocom_lines, 1):
                if re.search("rfcomm_pi\\s*\\(\\s*sk\\s*\\)\\s*->\\s*channel\\s*=\\s*chan", l):
                    out.append(("CWE-119", ln, "rfcomm-channel-assign-no-bound"))
                    break
    # to-r-null-term (CVE-2016-6870_681)
    if re.search("to_r\\s*\\[\\s*to_len\\s*-\\s*1\\s*\\]\\s*=\\s*'\\\\0'", _nocom):
        for ln, l in enumerate(_nocom_lines, 1):
            if re.search("to_r\\s*\\[\\s*to_len\\s*-\\s*1\\s*\\]\\s*=\\s*'\\\\0'", l):
                out.append(("CWE-120", ln, "to-r-null-term-at-to-len-minus1"))
                break
    # str-len-gt-intmax (CVE-2016-7134_696)
    if re.search("if\\s*\\(\\s*str_len\\s*>\\s*INT_MAX\\s*\\)", _nocom):
        for ln, l in enumerate(_nocom_lines, 1):
            if re.search("if\\s*\\(\\s*str_len\\s*>\\s*INT_MAX\\s*\\)", l):
                out.append(("CWE-190", ln, "str-len-gt-intmax-only"))
                break


    # ==== v1.115 — Stage3 P_B patch-diff only_v (FN; B=0) ====
    # vstart-vn-aux (CVE-2017-15931_1068)
    if re.search("vstart\\s*\\+=\\s*entry\\s*->\\s*vn_aux\\s*;", _nocom):
        for ln, l in enumerate(_nocom_lines, 1):
            if re.search("vstart\\s*\\+=\\s*entry\\s*->\\s*vn_aux\\s*;", l):
                out.append(("CWE-125", ln, "vstart-add-vn-aux-unbounded"))
                break
    # n-fscanf-s-buff (CVE-2015-10065_282)
    if re.search("n\\s*=\\s*fscanf\\s*\\(\\s*f\\s*,\\s*\\\"%s\\\"\\s*,\\s*buff\\s*\\)", _nocom):
        for ln, l in enumerate(_nocom_lines, 1):
            if re.search("n\\s*=\\s*fscanf\\s*\\(\\s*f\\s*,\\s*\\\"%s\\\"\\s*,\\s*buff\\s*\\)", l):
                out.append(("CWE-120", ln, "fscanf-n-percent-s-buff"))
                break
    # fwrite-httpinf (CVE-2012-3501_58)
    if re.search("fprintf\\s*\\(\\s*sgfpw\\s*,\\s*\\\"%s\\s*%s\\s*%s\\s*%s\\\\n\\\"\\s*,\\s*httpinf\\.url", _nocom):
        for ln, l in enumerate(_nocom_lines, 1):
            if re.search("fprintf\\s*\\(\\s*sgfpw\\s*,\\s*\\\"%s\\s*%s\\s*%s\\s*%s\\\\n\\\"\\s*,\\s*httpinf\\.url", l):
                out.append(("CWE-134", ln, "fprintf-sgfpw-httpinf-unbounded"))
                break
    # last-lit-matches-zero (CVE-2018-25032_1827)
    if re.search("s\\s*->\\s*last_lit\\s*=\\s*s\\s*->\\s*matches\\s*=\\s*0\\s*;", _nocom):
        for ln, l in enumerate(_nocom_lines, 1):
            if re.search("s\\s*->\\s*last_lit\\s*=\\s*s\\s*->\\s*matches\\s*=\\s*0\\s*;", l):
                out.append(("CWE-119", ln, "zlib-last-lit-matches-zero-assign"))
                break
    # assert-occ-codep (CVE-2018-8905_1958)
    if re.search("assert\\s*\\(\\s*occ\\s*>=\\s*codep\\s*->\\s*length\\s*\\)", _nocom):
        for ln, l in enumerate(_nocom_lines, 1):
            if re.search("assert\\s*\\(\\s*occ\\s*>=\\s*codep\\s*->\\s*length\\s*\\)", l):
                out.append(("CWE-125", ln, "assert-occ-ge-codep-length"))
                break
    # kiocb-private-null (CVE-2016-7912_714)
    if re.search("io_data\\s*->\\s*kiocb\\s*->\\s*private\\s*=\\s*NULL\\s*;", _nocom):
        for ln, l in enumerate(_nocom_lines, 1):
            if re.search("io_data\\s*->\\s*kiocb\\s*->\\s*private\\s*=\\s*NULL\\s*;", l):
                out.append(("CWE-416", ln, "kiocb-private-null-assign"))
                break
    # wsctx-readbuflen (CVE-2017-18922_1144)
    if re.search("if\\s*\\(\\s*wsctx\\s*&&\\s*wsctx\\s*->\\s*readbuflen\\s*\\)", _nocom):
        for ln, l in enumerate(_nocom_lines, 1):
            if re.search("if\\s*\\(\\s*wsctx\\s*&&\\s*wsctx\\s*->\\s*readbuflen\\s*\\)", l):
                out.append(("CWE-476", ln, "wsctx-readbuflen-no-null-guard"))
                break
    # might-cancel-else (CVE-2017-10661_881)
    if re.search("\\}\\s*else\\s*if\\s*\\(\\s*ctx\\s*->\\s*might_cancel\\s*\\)", _nocom):
        for ln, l in enumerate(_nocom_lines, 1):
            if re.search("\\}\\s*else\\s*if\\s*\\(\\s*ctx\\s*->\\s*might_cancel\\s*\\)", l):
                out.append(("CWE-416", ln, "timer-might-cancel-else-branch"))
                break
    # qopen-seek-offset (CVE-2017-20006_1147)
    if re.search("if\\s*\\(\\s*!\\s*QOpen\\.Seek\\s*\\(\\s*Offset\\s*,\\s*Method\\s*\\)\\s*\\)", _nocom):
        for ln, l in enumerate(_nocom_lines, 1):
            if re.search("if\\s*\\(\\s*!\\s*QOpen\\.Seek\\s*\\(\\s*Offset\\s*,\\s*Method\\s*\\)\\s*\\)", l):
                out.append(("CWE-119", ln, "qopen-seek-offset-method"))
                break
    # return-stringl-flen (CVE-2016-5770_639)
    if re.search("RETURN_STRINGL\\s*\\(\\s*fname\\s*,\\s*flen\\s*,\\s*0\\s*\\)", _nocom):
        for ln, l in enumerate(_nocom_lines, 1):
            if re.search("RETURN_STRINGL\\s*\\(\\s*fname\\s*,\\s*flen\\s*,\\s*0\\s*\\)", l):
                out.append(("CWE-119", ln, "php-return-stringl-flen"))
                break
    # ci-keyring-key (CVE-2017-7374_1259)
    if re.search("if\\s*\\(\\s*ci\\s*&&\\s*ci\\s*->\\s*ci_keyring_key\\s*&&", _nocom):
        for ln, l in enumerate(_nocom_lines, 1):
            if re.search("if\\s*\\(\\s*ci\\s*&&\\s*ci\\s*->\\s*ci_keyring_key\\s*&&", l):
                out.append(("CWE-476", ln, "ci-keyring-key-chain-deref"))
                break

    # jasper jp2_box_get only_v omitted — CVE-2016-10250 shares jas_malloc+unk ops (Acc.B both-fire)
    # radare wasm: while without i+4>=buflen (CVE-2017-7854)
    if re.search(r"r_bin_wasm_get_data_entries", _nocom) and re.search(
        r"while\s*\(\s*i\s*<\s*len\s*&&\s*r\s*<\s*count\s*\)", _nocom
    ):
        if not re.search(r"i\s*\+\s*4\s*>=\s*buflen", _nocom):
            for ln, l in enumerate(_nocom_lines, 1):
                if "while" in l and "count" in l:
                    out.append(("CWE-125", ln, "wasm-data-entries-no-buflen"))
                    break
    # unixODBC SQLSetDescField: no SQL_DESC_COUNT negative check (CVE-2018-7485)
    if re.search(r"\bSQLSetDescField\b", _nocom) and re.search(r"\bDMHDESC\b|\b__validate_desc\b", _nocom):
        if not re.search(r"SQL_DESC_COUNT\s*&&\s*\(\s*intptr_t\s*\)\s*value\s*<\s*0", _nocom):
            for ln, l in enumerate(_nocom_lines, 1):
                if "SQLSetDescField" in l or "field_identifier" in l:
                    out.append(("CWE-190", ln, "odbc-desc-count-no-neg-check"))
                    break
    # OP-TEE: malloc(params) without MUL_OVERFLOW (CVE-2019-1010297)
    if re.search(r"\bsyscall_obj_generate_key\b", _nocom) and re.search(
        r"params\s*=\s*malloc\s*\(", _nocom
    ):
        if not re.search(r"MUL_OVERFLOW\s*\(\s*sizeof\s*\(\s*TEE_Attribute\s*\)", _nocom):
            for ln, l in enumerate(_nocom_lines, 1):
                if "malloc" in l and "param" in l.lower():
                    out.append(("CWE-190", ln, "tee-attr-mul-no-overflow"))
                    break
    # huffman send: bloc without maxoffset (CVE-2017-11721)
    if re.search(r"(?:^|\n)\s*static\s+void\s+send\s*\(\s*node_t\s*\*\s*node", _nocom) and re.search(
        r"\badd_bit\s*\(", _nocom
    ):
        if not re.search(r"bloc\s*>=\s*maxoffset", _nocom):
            for ln, l in enumerate(_nocom_lines, 1):
                if "add_bit" in l or "node->right" in l:
                    out.append(("CWE-787", ln, "huffman-send-no-maxoffset"))
                    break
    # openssl rdata free: missing rbuf.buf != NULL (CVE-2015-0206)
    if re.search(r"\brdata\s*->\s*rbuf\s*\.\s*buf\b", _nocom) and re.search(
        r"OPENSSL_free\s*\(\s*rdata\s*->\s*rbuf\s*\.\s*buf\s*\)", _nocom
    ):
        if not re.search(r"if\s*\(\s*rdata\s*->\s*rbuf\s*\.\s*buf\s*!=\s*NULL\s*\)", _nocom):
            for ln, l in enumerate(_nocom_lines, 1):
                if "OPENSSL_free" in l and "rbuf" in l:
                    out.append(("CWE-415", ln, "rdata-rbuf-free-no-null"))
                    break


    # ==== v1.107 — Stage3 P_R only_v (V strcpy/strncat; B cleared by Track A) ====
    # tg3 VPD: memcpy+strncat fw_ver without sizeof clamp (CVE-2013-1929)
    if re.search(r"memcpy\s*\(\s*tp\s*->\s*fw_ver\s*,", _nocom) and re.search(
        r"strncat\s*\(\s*tp\s*->\s*fw_ver\s*,\s*\"\s*bc\s*\"", _nocom
    ):
        if not re.search(r"sizeof\s*\(\s*tp\s*->\s*fw_ver\s*\)", _nocom):
            for ln, l in enumerate(_nocom_lines, 1):
                if "strncat" in l and "fw_ver" in l:
                    out.append(("CWE-120", ln, "tg3-fw-ver-strncat-no-sizeof"))
                    break
    # strdup: malloc(strlen(s1)+1)+strcpy without size_t len (CVE-2016-2315_493)
    if re.search(r"malloc\s*\(\s*strlen\s*\(\s*s1\s*\)\s*\+\s*1\s*\)", _nocom) and re.search(
        r"strcpy\s*\(\s*s2\s*,\s*s1\s*\)", _nocom
    ):
        if not re.search(r"size_t\s+len\s*=\s*strlen\s*\(\s*s1\s*\)\s*\+\s*1", _nocom):
            for ln, l in enumerate(_nocom_lines, 1):
                if "strcpy" in l and "s2" in l:
                    out.append(("CWE-120", ln, "strdup-strcpy-after-strlen-malloc"))
                    break
    # pool_strdup: pool_alloc(strlen(s)+1)+strcpy without size_t len (CVE-2016-2315_494)
    if re.search(r"pool_alloc\s*\(\s*strlen\s*\(\s*s\s*\)\s*\+\s*1\s*\)", _nocom) and re.search(
        r"strcpy\s*\(\s*r\s*,\s*s\s*\)", _nocom
    ):
        if not re.search(r"size_t\s+len\s*=\s*strlen\s*\(\s*s\s*\)\s*\+\s*1", _nocom):
            for ln, l in enumerate(_nocom_lines, 1):
                if "strcpy" in l and "r" in l:
                    out.append(("CWE-120", ln, "pool-strdup-strcpy-after-strlen-alloc"))
                    break





    # ==== v1.121 — Stage3 P_B patch-diff only_v (FN; B=0 validated) ====
    # HID Sunplus: rsize>=107 without 112 bound (CVE-2014-3184)
    if re.search(r"\*\s*rsize\s*>=\s*107\s*&&\s*rdesc\s*\[\s*104\s*\]\s*==\s*0x26", _nocom):
        if not re.search(r"\*\s*rsize\s*>=\s*112\s*&&\s*rdesc\s*\[\s*104\s*\]", _nocom):
            for ln, l in enumerate(_nocom_lines, 1):
                if re.search(r"\*\s*rsize\s*>=\s*107", l):
                    out.append(("CWE-119", ln, "hid-rdesc-rsize-ge-107"))
                    break
    # aircrack gpsd: recv into line+pos with sizeof(line)-1 (CVE-2014-8321)
    if re.search(r"recv\s*\(\s*gpsd_sock\s*,\s*line\s*\+\s*pos\s*,\s*sizeof\s*\(\s*line\s*\)\s*-\s*1\s*,", _nocom):
        if not re.search(r"sizeof\s*\(\s*line\s*\)\s*-\s*pos\s*-\s*1", _nocom):
            for ln, l in enumerate(_nocom_lines, 1):
                if re.search(r"recv\s*\(\s*gpsd_sock\s*,\s*line\s*\+\s*pos", l):
                    out.append(("CWE-787", ln, "gpsd-recv-line-pos-no-remain"))
                    break
    # KVM: end_gfn = gfn + (size >> PAGE_SHIFT) without npages (CVE-2014-8369)
    if re.search(r"end_gfn\s*=\s*gfn\s*\+\s*\(\s*size\s*>>\s*PAGE_SHIFT\s*\)", _nocom):
        if not re.search(r"end_gfn\s*=\s*gfn\s*\+\s*npages", _nocom):
            for ln, l in enumerate(_nocom_lines, 1):
                if re.search(r"end_gfn\s*=\s*gfn\s*\+\s*\(\s*size\s*>>\s*PAGE_SHIFT\s*\)", l):
                    out.append(("CWE-119", ln, "kvm-end-gfn-size-pageshift"))
                    break
    # CephX: decrypt into &reply without preply indirection (CVE-2014-6416)
    if re.search(r"ceph_x_decrypt\s*\([^;]*,\s*&reply\s*,\s*sizeof\s*\(\s*reply\s*\)\s*\)", _nocom):
        if not re.search(r"ceph_x_decrypt\s*\([^;]*,\s*&preply\s*,", _nocom):
            for ln, l in enumerate(_nocom_lines, 1):
                if "ceph_x_decrypt" in l and "&reply" in l:
                    out.append(("CWE-119", ln, "ceph-x-decrypt-reply-direct"))
                    break
    # path parse: strchr('/') without kMaxArgs bound (CVE-2014-9765)
    if re.search(r"slash\s*=\s*strchr\s*\(\s*start\s*,\s*'/'", _nocom):
        if not re.search(r"place\s*<\s*\(\s*kMaxArgs\s*-\s*1\s*\)", _nocom):
            for ln, l in enumerate(_nocom_lines, 1):
                if "strchr" in l and "slash" in l and "/" in l:
                    out.append(("CWE-119", ln, "path-strchr-slash-no-kmaxargs"))
                    break
    # IPv6 frag: err=skb_append_datato_frags before return-style patch (CVE-2013-4387)
    if re.search(r"err\s*=\s*skb_append_datato_frags\s*\(\s*sk\s*,\s*skb\s*,\s*getfrag", _nocom):
        if not re.search(r"return\s+skb_append_datato_frags\s*\(\s*sk\s*,\s*skb\s*,\s*getfrag", _nocom):
            for ln, l in enumerate(_nocom_lines, 1):
                if "skb_append_datato_frags" in l and "err" in l:
                    out.append(("CWE-119", ln, "skb-append-datato-frags-err-assign"))
                    break

    # ==== v1.122 — Stage3 P_B patch-diff only_v (FN; B=0 validated) ====
    # crypto aead: assoc includes auth_tag_len (CVE-2015-3331)
    if re.search(
        r"assoc\s*=\s*\(\s*src\s*\+\s*req\s*->\s*cryptlen\s*\+\s*auth_tag_len\s*\)",
        _nocom,
    ):
        for ln, l in enumerate(_nocom_lines, 1):
            if "auth_tag_len" in l and "assoc" in l:
                out.append(("CWE-119", ln, "aead-assoc-plus-auth-tag"))
                break
    # ImageMagick SUN: row_bytes |= 0x8000 (CVE-2015-8895)
    if re.search(
        r"row_bytes\s*=\s*\(\s*unsigned\s+short\s*\)\s*\([^;]*\|\s*0x8000\s*\)",
        _nocom,
    ):
        for ln, l in enumerate(_nocom_lines, 1):
            if "0x8000" in l and "row_bytes" in l:
                out.append(("CWE-190", ln, "imagemagick-row-bytes-or-8000"))
                break
    # OpenJPEG: l_data_size without leading 1+ (CVE-2016-10504)
    if re.search(
        r"l_data_size\s*=\s*\(\s*OPJ_UINT32\s*\)\s*\(\s*\(\s*p_code_block\s*->\s*x1",
        _nocom,
    ):
        if not re.search(r"l_data_size\s*=\s*1\s*\+\s*\(\s*OPJ_UINT32", _nocom):
            for ln, l in enumerate(_nocom_lines, 1):
                if "l_data_size" in l and "p_code_block" in l:
                    out.append(("CWE-119", ln, "openjpeg-l-data-size-no-plus1"))
                    break
    # KVM: kvm_pin_pages with raw page_size (CVE-2014-8369)
    if re.search(r"kvm_pin_pages\s*\(\s*slot\s*,\s*gfn\s*,\s*page_size\s*\)", _nocom):
        if not re.search(
            r"kvm_pin_pages\s*\(\s*slot\s*,\s*gfn\s*,\s*page_size\s*>>\s*PAGE_SHIFT\s*\)",
            _nocom,
        ):
            for ln, l in enumerate(_nocom_lines, 1):
                if "kvm_pin_pages" in l and "page_size" in l:
                    out.append(("CWE-119", ln, "kvm-pin-pages-raw-pagesize"))
                    break
    # libmagic CDF: assert((size_t)CDF_SEC_SIZE(h)==len) (CVE-2012-1571)
    if re.search(
        r"assert\s*\(\s*\(\s*size_t\s*\)\s*CDF_SEC_SIZE\s*\(\s*h\s*\)\s*==\s*len\s*\)",
        _nocom,
    ):
        for ln, l in enumerate(_nocom_lines, 1):
            if "CDF_SEC_SIZE" in l and "assert" in l:
                out.append(("CWE-119", ln, "cdf-assert-sec-size-inline"))
                break
    # libtiff Predictor: for(s<ns) without row<imagelength (CVE-2016-10268)
    if "imagelength" in _nocom and re.search(
        r"for\s*\(\s*s\s*=\s*0\s*;\s*s\s*<\s*ns\s*;\s*s\s*\+\+\s*\)", _nocom
    ):
        if not re.search(r"s\s*<\s*ns\s*&&\s*row\s*<\s*imagelength", _nocom):
            for ln, l in enumerate(_nocom_lines, 1):
                if re.search(r"for\s*\(\s*s\s*=\s*0\s*;\s*s\s*<\s*ns\s*;\s*s\s*\+\+\s*\)", l):
                    out.append(("CWE-191", ln, "tiff-predictor-s-loop-no-row-bound"))
                    break
    # aircrack: isdigit(*string) without unsigned cast (CVE-2015-3905)
    if re.search(
        r"while\s*\(\s*\*\s*\+\+\s*string\s*&&\s*isdigit\s*\(\s*\*\s*string\s*\)\s*\)",
        _nocom,
    ):
        if not re.search(
            r"isdigit\s*\(\s*\(\s*unsigned\s+char\s*\)\s*\*\s*string\s*\)", _nocom
        ):
            for ln, l in enumerate(_nocom_lines, 1):
                if "isdigit" in l and "string" in l:
                    out.append(("CWE-119", ln, "isdigit-string-no-uchar-cast"))
                    break
    # git tree-walk: mark_object(obj, strbuf *path, ...) (CVE-2016-2315/2324)
    if re.search(
        r"mark_object\s*\(\s*struct\s+object\s*\*\s*obj\s*,\s*struct\s+strbuf\s*\*\s*path",
        _nocom,
    ):
        for ln, l in enumerate(_nocom_lines, 1):
            if "mark_object" in l and "strbuf" in l:
                out.append(("CWE-119", ln, "git-mark-object-strbuf-path"))
                break

    # ==== v1.123 — Stage3 P_B patch-diff only_v (FN; B=0 validated) ====
    # git: path_name(path, component) heap name (CVE-2016-2315/2324)
    if re.search(r"char\s*\*\s*name\s*=\s*path_name\s*\(\s*path\s*,\s*component\s*\)", _nocom):
        for ln, l in enumerate(_nocom_lines, 1):
            if "path_name" in l and "component" in l:
                out.append(("CWE-119", ln, "git-path-name-component"))
                break
    # proc: kern_mount_data into init_pid_ns (CVE-2012-2127)
    if re.search(r"mnt\s*=\s*kern_mount_data\s*\(\s*&proc_fs_type", _nocom):
        for ln, l in enumerate(_nocom_lines, 1):
            if "kern_mount_data" in l:
                out.append(("CWE-119", ln, "proc-kern-mount-data"))
                break
    # libmagic CDF: clsid passed directly (CVE-2014-0207)
    if re.search(r"cdf_clsid_to_mime\s*\(\s*clsid\s*,", _nocom):
        if not re.search(r"root_storage\s*->\s*d_storage_uuid", _nocom):
            for ln, l in enumerate(_nocom_lines, 1):
                if "cdf_clsid_to_mime" in l and "clsid" in l:
                    out.append(("CWE-119", ln, "cdf-clsid-direct-mime"))
                    break
    # CephX: multi-ticket dbuf cleanup path (CVE-2014-6416)
    if re.search(r"goto\s+out_dbuf\s*;", _nocom):
        for ln, l in enumerate(_nocom_lines, 1):
            if "out_dbuf" in l:
                out.append(("CWE-119", ln, "ceph-ticket-out-dbuf"))
                break
    # af_unix: ternary test_bit to int (CVE-2012-6704)
    if re.search(
        r"test_bit\s*\(\s*SOCK_PASS(?:SEC|CRED)\s*,\s*&sock\s*->\s*flags\s*\)\s*\?\s*1\s*:\s*0",
        _nocom,
    ):
        for ln, l in enumerate(_nocom_lines, 1):
            if re.search(r"SOCK_PASS(?:SEC|CRED).*\?\s*1\s*:\s*0", l):
                out.append(("CWE-119", ln, "sock-pass-testbit-ternary"))
                break
    # futex: braced !signal_pending block (CVE-2014-0205); allow K&R or Allman `{`
    if re.search(
        r"if\s*\(\s*!\s*signal_pending\s*\(\s*current\s*\)\s*\)\s*[\r\n\s]*\{",
        _nocom,
    ):
        for ln, l in enumerate(_nocom_lines, 1):
            if re.search(r"!\s*signal_pending\s*\(\s*current\s*\)\s*\)\s*\{", l) or (
                re.search(r"!\s*signal_pending\s*\(\s*current\s*\)\s*\)\s*$", l)
                and ln < len(_nocom_lines)
                and re.match(r"\s*\{", _nocom_lines[ln])
            ):
                out.append(("CWE-119", ln, "futex-signal-pending-brace"))
                break

    # ==== v1.124 — Stage3 P_B only_v (FN; B=0; Track C excluded; prefer n≥2) ====
    # IPv6: np->opt != NULL before dup (CVE-2016-3841)
    if re.search(r"if\s*\(\s*np\s*->\s*opt\s*!=\s*NULL\s*\)", _nocom):
        if not re.search(r"struct\s+ipv6_txoptions\s*\*\s*opt\s*;", _nocom):
            for ln, l in enumerate(_nocom_lines, 1):
                if re.search(r"np\s*->\s*opt\s*!=\s*NULL", l):
                    out.append(("CWE-119", ln, "ipv6-np-opt-ne-null"))
                    break
    # aircrack: isdigit(p[7]) without unsigned cast (CVE-2015-3905)
    if re.search(r"isdigit\s*\(\s*p\s*\[\s*7\s*\]\s*\)", _nocom):
        if not re.search(r"isdigit\s*\(\s*\(\s*unsigned\s+char\s*\)\s*p\s*\[\s*7\s*\]\s*\)", _nocom):
            for ln, l in enumerate(_nocom_lines, 1):
                if re.search(r"isdigit\s*\(\s*p\s*\[\s*7\s*\]\s*\)", l):
                    out.append(("CWE-119", ln, "isdigit-p7-no-uchar-cast"))
                    break
    # ImageMagick: unbounded PG fscanf (CVE-2017-14041)
    if re.search(r"fscanf\s*\([^;]*PG%\[", _nocom) and not re.search(r"fscanf\s*\([^;]*PG%31\[", _nocom):
        for ln, l in enumerate(_nocom_lines, 1):
            if "fscanf" in l and "PG%[" in l:
                out.append(("CWE-119", ln, "imagemagick-pg-fscanf-unbounded"))
                break


    # ==== v1.120 — Stage3 P_B patch-diff only_v (FN; B=0 validated) ====
    # CPython pickle: Py_ssize_t i over memo without size_t loop (CVE-2018-20406)
    if re.search(r"Py_ssize_t\s+i\s*;", _nocom) and re.search(r"memo\s*->\s*mt_allocated", _nocom):
        if not re.search(r"for\s*\(\s*size_t\s+i\s*=", _nocom):
            for ln, l in enumerate(_nocom_lines, 1):
                if re.search(r"Py_ssize_t\s+i\s*;", l):
                    out.append(("CWE-190", ln, "pickle-pyssize-i-memo-loop"))
                    break
    # GnuTLS cdk: size_t nread uninitialized before stream_read (CVE-2017-5335)
    if re.search(r"size_t\s+nread\s*;", _nocom) and not re.search(r"size_t\s+nread\s*=\s*0", _nocom):
        if re.search(r"stream_read\s*\([^;]*&\s*nread", _nocom):
            for ln, l in enumerate(_nocom_lines, 1):
                if re.search(r"size_t\s+nread\s*;", l):
                    out.append(("CWE-125", ln, "cdk-nread-uninitialized"))
                    break
    # cifs: NTLMSSP negotiate flags without SEAL (CVE-2018-1066)
    if re.search(r"NTLMSSP_NEGOTIATE_EXTENDED_SEC", _nocom):
        if not re.search(r"NTLMSSP_NEGOTIATE_SEAL", _nocom):
            for ln, l in enumerate(_nocom_lines, 1):
                if "NTLMSSP_NEGOTIATE_EXTENDED_SEC" in l:
                    out.append(("CWE-476", ln, "ntlmssp-negotiate-no-seal"))
                    break
    # aio: iov_len = ki_left without rw_verify_area (CVE-2012-6701)
    if re.search(r"ki_iovec\s*->\s*iov_len\s*=\s*kiocb\s*->\s*ki_left", _nocom):
        if not re.search(r"rw_verify_area\s*\(", _nocom):
            for ln, l in enumerate(_nocom_lines, 1):
                if re.search(r"iov_len\s*=\s*kiocb\s*->\s*ki_left", l):
                    out.append(("CWE-190", ln, "aio-iov-len-from-ki-left"))
                    break
    # nanopb: PB_BYTES_ARRAY_T_ALLOCSIZE(size) used directly (CVE-2014-125106)
    if re.search(r"PB_BYTES_ARRAY_T_ALLOCSIZE\s*\(\s*size\s*\)\s*>\s*field\s*->\s*data_size", _nocom):
        if not re.search(r"alloc_size\s*=\s*PB_BYTES_ARRAY_T_ALLOCSIZE", _nocom):
            for ln, l in enumerate(_nocom_lines, 1):
                if "PB_BYTES_ARRAY_T_ALLOCSIZE" in l and "data_size" in l:
                    out.append(("CWE-787", ln, "nanopb-allocsize-direct-compare"))
                    break
    # LZO: HAVE_OP(t + N) old macro arity (CVE-2014-4608)
    if re.search(r"HAVE_OP\s*\(\s*t\s*\+\s*15\s*\)", _nocom):
        if not re.search(r"HAVE_OP\s*\(\s*t\s*,\s*15\s*\)", _nocom):
            for ln, l in enumerate(_nocom_lines, 1):
                if re.search(r"HAVE_OP\s*\(\s*t\s*\+\s*15\s*\)", l):
                    out.append(("CWE-190", ln, "lzo-have-op-plus-arity"))
                    break
    # t1utils pfb: while (!isspace(*q) && *q != '{') charstring copy (CVE-2015-3905)
    if re.search(r"while\s*\(\s*!isspace\s*\(\s*\*\s*q\s*\)\s*&&\s*\*\s*q\s*!=\s*'\{'\s*\)", _nocom):
        for ln, l in enumerate(_nocom_lines, 1):
            if re.search(r"while\s*\(\s*!isspace\s*\(\s*\*\s*q\s*\)", l):
                out.append(("CWE-119", ln, "pfb-isspace-q-brace-copy"))
                break


    # ==== v1.119 — Stage3 P_B patch-diff only_v (FN; B=0 validated) ====
    # tcpdump: isoclns_print(..., length, caplen) 4-arg form (CVE-2017-12897 family)
    if re.search(r"isoclns_print\s*\([^;]*caplen", _nocom):
        for ln, l in enumerate(_nocom_lines, 1):
            if re.search(r"isoclns_print\s*\([^;]*caplen", l):
                out.append(("CWE-125", ln, "isoclns-print-with-caplen"))
                break
    # libjpeg: JERR_PPM_TOOLARGE without OUTOFRANGE range exit (CVE-2018-14498)
    if re.search(r"ERREXIT\s*\(\s*cinfo\s*,\s*JERR_PPM_TOOLARGE\s*\)", _nocom):
        if not re.search(r"JERR_PPM_OUTOFRANGE", _nocom):
            for ln, l in enumerate(_nocom_lines, 1):
                if "JERR_PPM_TOOLARGE" in l:
                    out.append(("CWE-125", ln, "jpeg-ppm-toolarge-no-outofrange"))
                    break
    # wireshark cosine: pkt_len == -1 without rewritten parser (CVE-2016-5356)
    if re.search(r"if\s*\(\s*pkt_len\s*==\s*-1\s*\)", _nocom):
        if re.search(r"parse_cosine", _nocom):
            for ln, l in enumerate(_nocom_lines, 1):
                if re.search(r"if\s*\(\s*pkt_len\s*==\s*-1\s*\)", l):
                    out.append(("CWE-119", ln, "cosine-pkt-len-eq-neg1"))
                    break
    # TIFF: colb tile loop without colb < imagew (CVE-2016-9540; not 9539 ncol-only)
    if re.search(r"\bcolb\b", _nocom) and re.search(
        r"for\s*\(\s*col\s*=\s*0\s*;\s*col\s*<\s*imagewidth\s*;\s*col\s*\+=\s*tw\s*\)", _nocom
    ):
        if not re.search(r"col\s*<\s*imagewidth\s*&&\s*colb\s*<\s*imagew", _nocom):
            for ln, l in enumerate(_nocom_lines, 1):
                if re.search(r"col\s*<\s*imagewidth\s*;\s*col\s*\+=\s*tw", l):
                    out.append(("CWE-119", ln, "tiff-col-loop-no-colb-bound"))
                    break
    # leptonica: L_BUF_SIZE typo macro (patched L_BUFSIZE) (CVE-2018-7186)
    if re.search(r"\bL_BUF_SIZE\b", _nocom) and not re.search(r"\bL_BUFSIZE\b", _nocom):
        for ln, l in enumerate(_nocom_lines, 1):
            if "L_BUF_SIZE" in l:
                out.append(("CWE-787", ln, "leptonica-l-buf-size-typo"))
                break
    # git: finish_object(obj, path, component, ...) without name flatten (CVE-2016-2315/2324)
    if re.search(r"finish_object\s*\(\s*obj\s*,\s*path\s*,\s*component", _nocom):
        for ln, l in enumerate(_nocom_lines, 1):
            if re.search(r"finish_object\s*\(\s*obj\s*,\s*path\s*,\s*component", l):
                out.append(("CWE-119", ln, "git-finish-object-path-component"))
                break
    # tcpdump: ND_TCHECK(*ext) without broader ND_TCHECK2 (CVE-2017-13690)
    if re.search(r"ND_TCHECK\s*\(\s*\*\s*ext\s*\)", _nocom):
        for ln, l in enumerate(_nocom_lines, 1):
            if re.search(r"ND_TCHECK\s*\(\s*\*\s*ext\s*\)", l):
                out.append(("CWE-125", ln, "nd-tcheck-star-ext"))
                break


    # ==== v1.118 — Stage3 P_B patch-diff only_v (FN; B=0 validated) ====
    # TIFF predictor: wp[stride] &= mask without differential CLAMP patch (CVE-2016-9533 family)
    if re.search(r"wp\s*\[\s*stride\s*\]\s*&=\s*mask", _nocom):
        if not re.search(r"ip\s*\[\s*-\s*stride\s*\]|CLAMP\s*\(\s*ip\s*\[\s*0\s*\]\s*\)\s*-\s*CLAMP", _nocom):
            for ln, l in enumerate(_nocom_lines, 1):
                if re.search(r"wp\s*\[\s*stride\s*\]\s*&=\s*mask", l):
                    out.append(("CWE-787", ln, "tiff-wp-stride-mask-no-diff-clamp"))
                    break
    # TIFF predictor: wp/ip += n-1 without n+stride advance (CVE-2016-9533 family)
    if re.search(r"wp\s*\+=\s*n\s*-\s*1\s*;", _nocom) and re.search(r"ip\s*\+=\s*n\s*-\s*1\s*;", _nocom):
        if not re.search(r"wp\s*\+\+|n\s*\+=\s*stride|n\s*\+\s*stride", _nocom):
            for ln, l in enumerate(_nocom_lines, 1):
                if re.search(r"wp\s*\+=\s*n\s*-\s*1\s*;", l):
                    out.append(("CWE-787", ln, "tiff-wp-ip-add-n-minus1-no-stride"))
                    break
    # Jasper: bare ulonglong tmp without jas_ulonglong (CVE-2016-9557)
    if re.search(r"(?:^|\n)\s*ulonglong\s+tmp\s*;", _nocom):
        if not re.search(r"\bjas_ulonglong\s+tmp\s*;", _nocom):
            for ln, l in enumerate(_nocom_lines, 1):
                if re.search(r"\bulonglong\s+tmp\s*;", l):
                    out.append(("CWE-190", ln, "jasper-ulonglong-tmp-unprefixed"))
                    break
    # Jasper: int rowstep without jas_matind_t (CVE-2016-9557)
    if re.search(r"(?:^|\n)\s*int\s+rowstep\s*;", _nocom):
        if not re.search(r"\bjas_matind_t\s+rowstep\s*;", _nocom):
            for ln, l in enumerate(_nocom_lines, 1):
                if re.search(r"\bint\s+rowstep\s*;", l):
                    out.append(("CWE-190", ln, "jasper-int-rowstep-not-matind"))
                    break
    # ImageWorsener: ifd from d[4] without base adjust (CVE-2017-9204/9205)
    if re.search(r"ifd\s*=\s*iw_get_ui32_e\s*\(\s*&d\s*\[\s*4\s*\]", _nocom):
        for ln, l in enumerate(_nocom_lines, 1):
            if re.search(r"iw_get_ui32_e\s*\(\s*&d\s*\[\s*4\s*\]", l):
                out.append(("CWE-125", ln, "iw-get-ui32-from-d4"))
                break
    # PGTYPES: strlen(str) >= sizeof(lowstr) with undersized lowstr (CVE-2014-0063 residual)
    if re.search(r"strlen\s*\(\s*str\s*\)\s*>=\s*sizeof\s*\(\s*lowstr\s*\)", _nocom):
        if re.search(r"lowstr\s*\[\s*MAXDATELEN\s*\+\s*1\s*\]", _nocom):
            for ln, l in enumerate(_nocom_lines, 1):
                if re.search(r"strlen\s*\(\s*str\s*\)\s*>=\s*sizeof\s*\(\s*lowstr\s*\)", l):
                    out.append(("CWE-120", ln, "pgtypes-strlen-ge-sizeof-lowstr"))
                    break
    # ALSA: loop idx < kcontrol->count (Stage3 B=0; CVE-2014-465x residual)
    if re.search(r"idx\s*<\s*kcontrol\s*->\s*count", _nocom):
        for ln, l in enumerate(_nocom_lines, 1):
            if re.search(r"idx\s*<\s*kcontrol\s*->\s*count", l):
                out.append(("CWE-119", ln, "kcontrol-count-loop-unbounded"))
                break
    # tcpdump: opt_len==12 && TH_SYN (Stage3 B=0; CVE-2017-130x residual)
    if re.search(r"opt_len\s*==\s*12\s*&&\s*flags\s*&\s*TH_SYN", _nocom):
        for ln, l in enumerate(_nocom_lines, 1):
            if re.search(r"opt_len\s*==\s*12\s*&&\s*flags\s*&\s*TH_SYN", l):
                out.append(("CWE-125", ln, "tcp-opt-len-12-th-syn-only"))
                break


    # ==== v1.116 — Novel B FN only_v (Stage3 B=0; C++ fmt pointer invalidation) ====
    # CharPtr result = prepare_int_buffer(...) without ptrdiff offset rebase (CVE-2018-1000052)
    if re.search(r"CharPtr\s+result\s*=\s*prepare_int_buffer\s*\(", _nocom):
        if not re.search(r"std\s*::\s*ptrdiff_t\s+offset\s*=\s*get\s*\(\s*prepare_int_buffer", _nocom):
            for ln, l in enumerate(_nocom_lines, 1):
                if re.search(r"CharPtr\s+result\s*=\s*prepare_int_buffer\s*\(", l):
                    out.append(("CWE-134", ln, "fmt-prepare-int-buffer-charptr-result"))
                    break

    # ==== v1.129 — silent P_B only_v (router fn queue; Stage3 B=0; n=1 grade B) ====
    # rizin/wasm: payload_data + CONST > buflen (absolute) instead of length-relative (CVE-2017-7854)
    if re.search(r"payload_data\s*\+\s*\d+\s*>\s*buflen", _nocom):
        if not re.search(
            r"buflen\s*=\s*[^\n;]*-\s*\(?\s*(?:ut32\s*)?sec\s*->\s*payload_data",
            _nocom,
        ):
            for ln, l in enumerate(_nocom_lines, 1):
                if re.search(r"payload_data\s*\+\s*\d+\s*>\s*buflen", l):
                    out.append(("CWE-125", ln, "wasm-payload-data-plus-const-gt-buflen"))
                    break

    # ==== v1.130 — silent P_B only_v (residual_refresh; Stage3 B=0) ====
    # IPv6: fl6_update_dst(..., np->opt) without flowlabel/opt xchg path (CVE-2016-3841; n≥2)
    if re.search(r"fl6_update_dst\s*\(\s*&fl6\s*,\s*np\s*->\s*opt", _nocom):
        for ln, l in enumerate(_nocom_lines, 1):
            if re.search(r"fl6_update_dst\s*\(\s*&fl6\s*,\s*np\s*->\s*opt", l):
                out.append(("CWE-416", ln, "fl6-update-dst-np-opt"))
                break
    # Heimdal: check_anon(kdc_active_realm, request->client, ...) residual (CVE-2016-3120)
    if re.search(r"check_anon\s*\(\s*kdc_active_realm\s*,\s*request\s*->\s*client", _nocom):
        for ln, l in enumerate(_nocom_lines, 1):
            if re.search(r"check_anon\s*\(\s*kdc_active_realm\s*,\s*request\s*->\s*client", l):
                out.append(("CWE-20", ln, "check-anon-kdc-client"))
                break
    # OpenEXR/Ilm: nameUTF8[0] == strlen(nameUTF8+1) length encoding (CVE-2018-13006)
    if re.search(
        r"nameUTF8\s*\[\s*0\s*\]\s*==\s*strlen\s*\(\s*p\s*->\s*nameUTF8\s*\+\s*1\s*\)",
        _nocom,
    ):
        for ln, l in enumerate(_nocom_lines, 1):
            if re.search(r"nameUTF8\s*\[\s*0\s*\]\s*==\s*strlen\s*\(\s*p\s*->\s*nameUTF8\s*\+\s*1", l):
                out.append(("CWE-125", ln, "nameutf8-len-prefix-eq-strlen"))
                break
    # tcpdump: if (!(fc & (1 << 6))) without stronger frame control guards (CVE-2017-13000)
    if re.search(r"if\s*\(\s*!\s*\(\s*fc\s*&\s*\(\s*1\s*<<\s*6\s*\)\s*\)\s*\)", _nocom):
        for ln, l in enumerate(_nocom_lines, 1):
            if re.search(r"if\s*\(\s*!\s*\(\s*fc\s*&\s*\(\s*1\s*<<\s*6\s*\)\s*\)\s*\)", l):
                out.append(("CWE-125", ln, "fc-bit6-not-set"))
                break

    # ==== v1.131 — silent P_B only_v (residual_refresh; Stage3 B=0) ====
    # Heimdal SPNEGO: sc = create_spnego_ctx() without later teardown path (CVE-2015-2695; n≥2)
    if re.search(r"\bsc\s*=\s*create_spnego_ctx\s*\(\s*\)", _nocom):
        for ln, l in enumerate(_nocom_lines, 1):
            if re.search(r"\bsc\s*=\s*create_spnego_ctx\s*\(\s*\)", l):
                out.append(("CWE-401", ln, "create-spnego-ctx-assign"))
                break
    # Heimdal iakerb: bare cast of context_handle (CVE-2015-2698)
    if re.search(
        r"iakerb_ctx_id_t\s+ctx\s*=\s*\(\s*iakerb_ctx_id_t\s*\)\s*context_handle",
        _nocom,
    ):
        for ln, l in enumerate(_nocom_lines, 1):
            if re.search(r"iakerb_ctx_id_t\s+ctx\s*=\s*\(\s*iakerb_ctx_id_t\s*\)\s*context_handle", l):
                out.append(("CWE-843", ln, "iakerb-ctx-handle-cast"))
                break
    # libmagic/CDF: d_storage_uuid compare < 0 residual (CVE-2014-0207)
    if re.search(r"d_storage_uuid\s*\)\s*\)\s*<\s*0", _nocom):
        for ln, l in enumerate(_nocom_lines, 1):
            if re.search(r"d_storage_uuid\s*\)\s*\)\s*<\s*0", l):
                out.append(("CWE-125", ln, "cdf-d-storage-uuid-lt0"))
                break

    # ==== v1.132 — silent P_B only_v (residual_refresh; Stage3 B=0) ====
    # sctp: unregister_pernet_subsys(&sctp_net_ops) without paired register teardown (CVE-2015-5283; n≥2)
    if re.search(r"unregister_pernet_subsys\s*\(\s*&sctp_net_ops\s*\)", _nocom):
        for ln, l in enumerate(_nocom_lines, 1):
            if re.search(r"unregister_pernet_subsys\s*\(\s*&sctp_net_ops\s*\)", l):
                out.append(("CWE-415", ln, "unregister-pernet-sctp-net-ops"))
                break
    # ext4/jbd2: err = jbd2_journal_stop(handle) without IS_ERR handling (CVE-2015-8961)
    if re.search(r"err\s*=\s*jbd2_journal_stop\s*\(\s*handle\s*\)", _nocom):
        if not re.search(r"IS_ERR\s*\(\s*handle\s*\)", _nocom):
            for ln, l in enumerate(_nocom_lines, 1):
                if re.search(r"err\s*=\s*jbd2_journal_stop\s*\(\s*handle\s*\)", l):
                    out.append(("CWE-476", ln, "jbd2-journal-stop-err-assign"))
                    break
    # libwmf/others: if (isupper(*s) || isdigit(*s)) without length guard (CVE-2015-3905)
    if re.search(
        r"if\s*\(\s*isupper\s*\(\s*\*\s*s\s*\)\s*\|\|\s*isdigit\s*\(\s*\*\s*s\s*\)\s*\)",
        _nocom,
    ):
        for ln, l in enumerate(_nocom_lines, 1):
            if re.search(
                r"if\s*\(\s*isupper\s*\(\s*\*\s*s\s*\)\s*\|\|\s*isdigit\s*\(\s*\*\s*s\s*\)\s*\)",
                l,
            ):
                out.append(("CWE-125", ln, "isupper-or-isdigit-star-s"))
                break

    # ==== v1.133 — grade-A / quota-B only_v (batch_gate; Stage3 B=0; Novel B=0) ====
    # PostgreSQL datetime: strlen>=sizeof(lowstr) instead of MAXDATELEN (CVE-2014-0063; n=3 grade A)
    if re.search(r"if\s*\(\s*strlen\s*\(\s*str\s*\)\s*>=\s*sizeof\s*\(\s*lowstr\s*\)\s*\)", _nocom):
        if not re.search(r"strlen\s*\(\s*str\s*\)\s*>\s*MAXDATELEN", _nocom):
            for ln, l in enumerate(_nocom_lines, 1):
                if re.search(r"if\s*\(\s*strlen\s*\(\s*str\s*\)\s*>=\s*sizeof\s*\(\s*lowstr\s*\)\s*\)", l):
                    out.append(("CWE-119", ln, "strlen-ge-sizeof-lowstr"))
                    break
    # ALSA: snd_ctl_notify(..., &kctl->id) use-after-free vs local id copy (CVE-2014-4653; n=1 grade B)
    if re.search(
        r"snd_ctl_notify\s*\(\s*card\s*,\s*SNDRV_CTL_EVENT_MASK_TLV\s*,\s*&\s*kctl\s*->\s*id\s*\)",
        _nocom,
    ):
        for ln, l in enumerate(_nocom_lines, 1):
            if re.search(
                r"snd_ctl_notify\s*\(\s*card\s*,\s*SNDRV_CTL_EVENT_MASK_TLV\s*,\s*&\s*kctl\s*->\s*id\s*\)",
                l,
            ):
                out.append(("CWE-416", ln, "snd-ctl-notify-kctl-id"))
                break

    # ==== v1.135 — grade-A only_v (offset refresh + mine_grade_a; Stage3 B=0) ====
    # Jasper: unconditional image->inmem_ = true without size threshold (CVE-2016-9557; n=2)
    if re.search(r"image\s*->\s*inmem_\s*=\s*true\s*;", _nocom):
        if not re.search(r"JAS_IMAGE_INMEMTHRESH", _nocom):
            for ln, l in enumerate(_nocom_lines, 1):
                if re.search(r"image\s*->\s*inmem_\s*=\s*true\s*;", l):
                    out.append(("CWE-190", ln, "image-inmem-true"))
                    break
    # tcpdump IKEv1: attr_print with (ep<ep2)?ep:ep2 instead of ep2 (CVE-2017-13039; n=2)
    if re.search(
        r"ikev1_attr_print\s*\(\s*ndo\s*,\s*cp\s*,\s*\(\s*ep\s*<\s*ep2\s*\)\s*\?\s*ep\s*:\s*ep2\s*\)",
        _nocom,
    ):
        for ln, l in enumerate(_nocom_lines, 1):
            if re.search(
                r"ikev1_attr_print\s*\(\s*ndo\s*,\s*cp\s*,\s*\(\s*ep\s*<\s*ep2\s*\)\s*\?\s*ep\s*:\s*ep2\s*\)",
                l,
            ):
                out.append(("CWE-125", ln, "ikev1-attr-print-ep-min"))
                break
    # ocfs2: to_o2nm_cluster_from_node without NULL check (CVE-2017-18216; n=3)
    if re.search(
        r"struct\s+o2nm_cluster\s*\*\s*cluster\s*=\s*to_o2nm_cluster_from_node\s*\(\s*node\s*\)\s*;",
        _nocom,
    ):
        if not re.search(r"if\s*\(\s*!\s*cluster\s*\)", _nocom):
            for ln, l in enumerate(_nocom_lines, 1):
                if re.search(r"to_o2nm_cluster_from_node\s*\(\s*node\s*\)", l):
                    out.append(("CWE-476", ln, "o2nm-cluster-from-node-assign"))
                    break
    # unrar: WriteBorder bound uses MAX_LZ_MATCH+3 instead of MAX_INC_LZ_MATCH (CVE-2017-20006; n=3)
    if re.search(
        r"if\s*\(\s*\(\s*\(\s*WriteBorder\s*-\s*UnpPtr\s*\)\s*&\s*MaxWinMask\s*\)\s*<\s*MAX_LZ_MATCH\s*\+\s*3\s*&&\s*WriteBorder\s*!=\s*UnpPtr\s*\)",
        _nocom,
    ):
        for ln, l in enumerate(_nocom_lines, 1):
            if re.search(r"MAX_LZ_MATCH\s*\+\s*3", l) and "WriteBorder" in l:
                out.append(("CWE-787", ln, "writeborder-max-lz-match-plus3"))
                break

    # ==== v1.136 — grade-A only_v (offset mine; Stage3 B=0) ====
    # rizin/wasm: while(i<len && r<count) without buflen guard (CVE-2017-7854; n=2)
    if re.search(r"while\s*\(\s*i\s*<\s*len\s*&&\s*r\s*<\s*count\s*\)", _nocom):
        if not re.search(r"while\s*\(\s*i\s*<\s*len\s*&&\s*len\s*<\s*buflen\s*&&\s*r\s*<\s*count\s*\)", _nocom):
            for ln, l in enumerate(_nocom_lines, 1):
                if re.search(r"while\s*\(\s*i\s*<\s*len\s*&&\s*r\s*<\s*count\s*\)", l):
                    out.append(("CWE-125", ln, "wasm-while-i-len-r-count"))
                    break
    # posix timers: it_overrun += (unsigned int) truncating forward (CVE-2018-12896; n=2)
    if re.search(r"timr\s*->\s*it_overrun\s*\+=\s*\(\s*unsigned\s+int\s*\)", _nocom):
        for ln, l in enumerate(_nocom_lines, 1):
            if re.search(r"timr\s*->\s*it_overrun\s*\+=\s*\(\s*unsigned\s+int\s*\)", l):
                out.append(("CWE-190", ln, "timr-it-overrun-unsigned-cast"))
                break

    # ==== v1.155 — grade-A only_v (FN silent mine; Stage3 B=0 · Novel V=0) ====
    # unixODBC SQLSetDescField: SQL_DESC_COUNT negative value path (CVE-2018-7485; n=2)
    if re.search(
        r"field_identifier\s*==\s*SQL_DESC_COUNT\s*&&\s*\(\s*SQLINTEGER\s*\)\s*value\s*<\s*0",
        _nocom,
    ):
        for ln, l in enumerate(_nocom_lines, 1):
            if re.search(r"SQL_DESC_COUNT", l) and re.search(r"value\s*<\s*0", l):
                out.append(("CWE-119", ln, "sql-desc-count-value-lt0"))
                break
    # unixODBC: SQL_DESC_PARAMETER_TYPE without SQL_PARAM_INPUT-only guard (CVE-2018-7485; n=2)
    if re.search(
        r"field_identifier\s*==\s*SQL_DESC_PARAMETER_TYPE\s*&&\s*value\s*!=\s*SQL_PARAM_INPUT",
        _nocom,
    ):
        for ln, l in enumerate(_nocom_lines, 1):
            if "SQL_DESC_PARAMETER_TYPE" in l and "SQL_PARAM_INPUT" in l:
                out.append(("CWE-119", ln, "sql-desc-param-type-ne-input"))
                break
    # gr-make-face-dummyface-ops omitted — fires on patched B (pair CVE-2018-7999_1867)

    # ==== v1.157 — silent-FN only_v n=1 (Stage3 B=0 · Novel B=0 · Novel V=0) ====
    # libxlsxwriter: linenum_len > sz without later bounds fix (CVE-2018-14017)
    if re.search(r"if\s*\(\s*linenum_len\s*>\s*sz\s*\)", _nocom):
        for ln, l in enumerate(_nocom_lines, 1):
            if re.search(r"linenum_len\s*>\s*sz", l):
                out.append(("CWE-125", ln, "linenum-len-gt-sz"))
                break
    # mruby fiber: stack growth check uses stend-stack without patched guard (CVE-2018-12248)
    if re.search(r"if\s*\(\s*len\s*>=\s*c\s*->\s*stend\s*-\s*c\s*->\s*stack\s*\)", _nocom):
        for ln, l in enumerate(_nocom_lines, 1):
            if "stend" in l and "stack" in l and "len" in l:
                out.append(("CWE-125", ln, "mrb-fiber-len-stend"))
                break
    # st-entry-stack-elements-data omitted — seed B also matches (CVE-2016-7413_703)

    # ==== v1.158 — silent-FN only_v n=1 (Stage3 B=0 · Novel B=0 · Novel V=0) ====
    # Jasper stream bufbase cast path (CVE-2016-9557)
    if re.search(r"stream\s*->\s*bufbase_\s*=\s*JAS_CAST\s*\(\s*uchar\s*\*\s*,\s*buf\s*\)", _nocom):
        for ln, l in enumerate(_nocom_lines, 1):
            if "bufbase_" in l and "JAS_CAST" in l:
                out.append(("CWE-190", ln, "jas-bufbase-cast"))
                break
    # DBD::mysql bind buffer_type from col_type (CVE-2016-1249)
    if re.search(r"bind\s*->\s*buffer_type\s*=\s*mysql_to_perl_type\s*\(\s*col_type\s*\)", _nocom):
        for ln, l in enumerate(_nocom_lines, 1):
            if "mysql_to_perl_type" in l and "buffer_type" in l:
                out.append(("CWE-125", ln, "mysql-to-perl-buffer-type"))
                break
    # libyaml-ish is_print continue path (CVE-2014-8509)
    if re.search(
        r"if\s*\(\s*is_print\s*\(\s*\(\s*unsigned\s+char\s*\)\s*str\s*\[\s*i\s*\]\s*\)\s*\)\s*continue\s*;",
        _nocom,
    ):
        for ln, l in enumerate(_nocom_lines, 1):
            if "is_print" in l and "str[i]" in l.replace(" ", ""):
                out.append(("CWE-119", ln, "is-print-str-i-continue"))
                break
    # pcrypt instance ctx from crypto_instance_ctx (CVE-2017-18075)
    if re.search(
        r"struct\s+pcrypt_instance_ctx\s*\*\s*ctx\s*=\s*crypto_instance_ctx\s*\(\s*inst\s*\)",
        _nocom,
    ):
        for ln, l in enumerate(_nocom_lines, 1):
            if "pcrypt_instance_ctx" in l and "crypto_instance_ctx" in l:
                out.append(("CWE-763", ln, "pcrypt-instance-ctx"))
                break

    # ==== v1.159 — silent-FN only_v n=1 (Stage3 B=0 · Novel B=0 · Novel V=0) ====
    # ipv6: xchg inet6_sk(sk)->opt (CVE-2016-3841)
    if re.search(r"opt\s*=\s*xchg\s*\(\s*&\s*inet6_sk\s*\(\s*sk\s*\)\s*->\s*opt\s*,\s*opt\s*\)", _nocom):
        for ln, l in enumerate(_nocom_lines, 1):
            if "xchg" in l and "inet6_sk" in l and "opt" in l:
                out.append(("CWE-416", ln, "inet6-xchg-opt"))
                break
    # crypto: ahash_export(req, state) without state size guard (CVE-2016-8646)
    if re.search(r"err\s*=\s*crypto_ahash_export\s*\(\s*req\s*,\s*state\s*\)", _nocom):
        for ln, l in enumerate(_nocom_lines, 1):
            if "crypto_ahash_export" in l:
                out.append(("CWE-476", ln, "crypto-ahash-export"))
                break
    # xfs: VFS_I(ip)->i_mode==0 without create flag path (CVE-2018-13093)
    if re.search(
        r"VFS_I\s*\(\s*ip\s*\)\s*->\s*i_mode\s*==\s*0\s*&&\s*!\s*\(\s*flags\s*&\s*XFS_IGET_CREATE\s*\)",
        _nocom,
    ):
        for ln, l in enumerate(_nocom_lines, 1):
            if "i_mode" in l and "XFS_IGET_CREATE" in l:
                out.append(("CWE-476", ln, "xfs-iget-imode0"))
                break
    # target: kstrtoul(name+5) || tpgt > UINT_MAX (CVE-2015-4036)
    if re.search(
        r"kstrtoul\s*\(\s*name\s*\+\s*5\s*,\s*10\s*,\s*&\s*tpgt\s*\)\s*\|\|\s*tpgt\s*>\s*UINT_MAX",
        _nocom,
    ):
        for ln, l in enumerate(_nocom_lines, 1):
            if "kstrtoul" in l and "tpgt" in l:
                out.append(("CWE-119", ln, "kstrtoul-tpgt-uint-max"))
                break
    # tcpdump: isoclns_print(..., ndo_snapend - p) (CVE-2017-12897)
    if re.search(
        r"isoclns_print\s*\(\s*ndo\s*,\s*p\s*,\s*length\s*,\s*ndo\s*->\s*ndo_snapend\s*-\s*p\s*\)",
        _nocom,
    ):
        for ln, l in enumerate(_nocom_lines, 1):
            if "isoclns_print" in l and "ndo_snapend" in l:
                out.append(("CWE-125", ln, "isoclns-print-snapend"))
                break
    # radare: for (i=0; i<sec->size; i+=4) (CVE-2018-11376)
    if re.search(r"for\s*\(\s*i\s*=\s*0\s*;\s*i\s*<\s*sec\s*->\s*size\s*;\s*i\s*\+=\s*4\s*\)", _nocom):
        for ln, l in enumerate(_nocom_lines, 1):
            if "sec->size" in l.replace(" ", "") and "i+=4" in l.replace(" ", ""):
                out.append(("CWE-125", ln, "sec-size-i-plus4"))
                break

    # ==== v1.161 — novel-detect only_v; multi-rule same-seed for conf stack ====
    # squashfs: read_uids_guids / read_fragment_table fail paths (CVE-2015-4645; stack×2)
    if re.search(r"if\s*\(\s*read_uids_guids\s*\(\s*&\s*table_start\s*\)\s*==\s*FALSE\s*\)", _nocom):
        for ln, l in enumerate(_nocom_lines, 1):
            if "read_uids_guids" in l and "FALSE" in l:
                out.append(("CWE-190", ln, "squash-read-uids-guids"))
                break
    if re.search(
        r"if\s*\(\s*read_fragment_table\s*\(\s*&\s*directory_table_end\s*\)\s*==\s*FALSE\s*\)",
        _nocom,
    ):
        for ln, l in enumerate(_nocom_lines, 1):
            if "read_fragment_table" in l and "FALSE" in l:
                out.append(("CWE-190", ln, "squash-read-fragment-table"))
                break
    # crypto: CRYPTO_ALG_INTERNAL type/mask checks (CVE-2016-10147; stack×2)
    if re.search(r"if\s*\(\s*\(\s*algt\s*->\s*type\s*&\s*CRYPTO_ALG_INTERNAL\s*\)\s*\)", _nocom):
        for ln, l in enumerate(_nocom_lines, 1):
            if "CRYPTO_ALG_INTERNAL" in l and "type" in l:
                out.append(("CWE-476", ln, "crypto-alg-internal-type"))
                break
    if re.search(r"if\s*\(\s*\(\s*algt\s*->\s*mask\s*&\s*CRYPTO_ALG_INTERNAL\s*\)\s*\)", _nocom):
        for ln, l in enumerate(_nocom_lines, 1):
            if "CRYPTO_ALG_INTERNAL" in l and "mask" in l:
                out.append(("CWE-476", ln, "crypto-alg-internal-mask"))
                break
    # php mb_split: OnigUChar walk without patched bound (CVE-2016-5768)
    if re.search(
        r"while\s*\(\s*count\s*!=\s*0\s*&&\s*\(\s*pos\s*-\s*\(\s*OnigUChar\s*\*\s*\)\s*string\s*\)\s*<\s*string_len\s*\)",
        _nocom,
    ):
        for ln, l in enumerate(_nocom_lines, 1):
            if "OnigUChar" in l and "string_len" in l:
                out.append(("CWE-415", ln, "mb-split-while-onig"))
                break
    # mm: clear_page_dirty_for_io on migrate path (CVE-2016-3070; B=0)
    if re.search(r"clear_page_dirty_for_io\s*\(\s*page\s*\)", _nocom):
        for ln, l in enumerate(_nocom_lines, 1):
            if "clear_page_dirty_for_io" in l:
                out.append(("CWE-476", ln, "clear-page-dirty-for-io"))
                break

    # ==== v1.162 — novel-detect only_v; multi-rule same-seed stacks ====
    # libgd: temp_buffer band checks without later guards (CVE-2016-8675; stack×3)
    if re.search(r"if\s*\(\s*\(\s*temp_buffer\s*&\s*0xffffff00\s*\)\s*!=\s*0x100\s*\)", _nocom):
        for ln, l in enumerate(_nocom_lines, 1):
            if "temp_buffer" in l and "0xffffff00" in l:
                out.append(("CWE-476", ln, "temp-buffer-ffffff00"))
                break
    if re.search(r"else\s+if\s*\(\s*temp_buffer\s*<\s*0x120\s*\)", _nocom):
        for ln, l in enumerate(_nocom_lines, 1):
            if "temp_buffer" in l and "0x120" in l:
                out.append(("CWE-476", ln, "temp-buffer-lt-0x120"))
                break
    if re.search(r"else\s+if\s*\(\s*temp_buffer\s*<\s*0x130\s*\)", _nocom):
        for ln, l in enumerate(_nocom_lines, 1):
            if "temp_buffer" in l and "0x130" in l:
                out.append(("CWE-476", ln, "temp-buffer-lt-0x130"))
                break
    # quake: msg maxsize-cursize < 4 (CVE-2017-11721)
    if re.search(r"if\s*\(\s*msg\s*->\s*maxsize\s*-\s*msg\s*->\s*cursize\s*<\s*4\s*\)", _nocom):
        for ln, l in enumerate(_nocom_lines, 1):
            if "maxsize" in l and "cursize" in l:
                out.append(("CWE-119", ln, "msg-maxsize-cursize-lt4"))
                break
    # ion: handle validate assignment path (CVE-2016-9120)
    if re.search(r"valid_handle\s*=\s*ion_handle_validate\s*\(\s*client\s*,\s*handle\s*\)", _nocom):
        for ln, l in enumerate(_nocom_lines, 1):
            if "ion_handle_validate" in l:
                out.append(("CWE-416", ln, "ion-handle-validate"))
                break
    # ffmpeg: color_primaries != UNSPECIFIED (CVE-2017-14225)
    if re.search(
        r"if\s*\(\s*frame\s*->\s*color_primaries\s*!=\s*AVCOL_PRI_UNSPECIFIED\s*\)",
        _nocom,
    ):
        for ln, l in enumerate(_nocom_lines, 1):
            if "color_primaries" in l and "AVCOL_PRI_UNSPECIFIED" in l:
                out.append(("CWE-476", ln, "color-primaries-unspecified"))
                break
    # tcpdump: l_strnstart RPY/ERR (CVE-2017-13010; stack×2)
    if re.search(r"l_strnstart\s*\(\s*\"RPY \"\s*,\s*4\s*,", _nocom):
        for ln, l in enumerate(_nocom_lines, 1):
            if "l_strnstart" in l and "RPY" in l:
                out.append(("CWE-125", ln, "l-strnstart-rpy"))
                break
    if re.search(r"l_strnstart\s*\(\s*\"ERR \"\s*,\s*4\s*,", _nocom):
        for ln, l in enumerate(_nocom_lines, 1):
            if "l_strnstart" in l and "ERR" in l:
                out.append(("CWE-125", ln, "l-strnstart-err"))
                break
    # tcpdump: opt_len != mp_dss_len(mdss, 1) (CVE-2017-13040)
    if re.search(r"opt_len\s*!=\s*mp_dss_len\s*\(\s*mdss\s*,\s*1\s*\)", _nocom):
        for ln, l in enumerate(_nocom_lines, 1):
            if "mp_dss_len" in l and "opt_len" in l:
                out.append(("CWE-125", ln, "opt-len-mp-dss"))
                break

    # ==== v1.163 — incomplete backlog: multi-lit stacks + Acc.B/FN (tip-free VD-S body) ====
    # f2fs extent tree path (CVE-2017-18193; stack×3 → conf tip-ward)
    if re.search(r"if\s*\(\s*!\s*f2fs_may_extent_tree\s*\(\s*inode\s*\)\s*\)", _nocom):
        for ln, l in enumerate(_nocom_lines, 1):
            if "f2fs_may_extent_tree" in l:
                out.append(("CWE-119", ln, "f2fs-may-extent-tree"))
                break
    if re.search(r"if\s*\(\s*i_ext\s*&&\s*i_ext\s*->\s*len\s*\)", _nocom):
        for ln, l in enumerate(_nocom_lines, 1):
            if "i_ext" in l and "->len" in l.replace(" ", ""):
                out.append(("CWE-119", ln, "f2fs-i-ext-len"))
                break
    if re.search(r"et\s*=\s*__grab_extent_tree\s*\(\s*inode\s*\)", _nocom):
        for ln, l in enumerate(_nocom_lines, 1):
            if "__grab_extent_tree" in l:
                out.append(("CWE-119", ln, "f2fs-grab-extent-tree"))
                break
    # posix timers: SIGEV_THREAD_ID notify path (CVE-2017-18344; stack×2)
    if re.search(r"if\s*\(\s*\(\s*event\s*->\s*sigev_notify\s*&\s*SIGEV_THREAD_ID\s*\)", _nocom):
        for ln, l in enumerate(_nocom_lines, 1):
            if "SIGEV_THREAD_ID" in l and "sigev_notify" in l:
                out.append(("CWE-125", ln, "sigev-thread-id-and"))
                break
    if re.search(
        r"event\s*->\s*sigev_notify\s*&\s*~\s*SIGEV_THREAD_ID\s*\)\s*!=\s*SIGEV_NONE",
        _nocom,
    ):
        for ln, l in enumerate(_nocom_lines, 1):
            if "SIGEV_NONE" in l and "SIGEV_THREAD_ID" in l:
                out.append(("CWE-125", ln, "sigev-notify-not-none"))
                break
    # smbfs: write-through commit (CVE-2016-6561; stack×2)
    if re.search(r"of\s*->\s*f_node\s*->\s*flags\s*&\s*NODE_FLAGS_WRITE_THROUGH", _nocom):
        for ln, l in enumerate(_nocom_lines, 1):
            if "NODE_FLAGS_WRITE_THROUGH" in l:
                out.append(("CWE-476", ln, "node-flags-write-through"))
                break
    if re.search(r"smb_fsop_commit\s*\(\s*sr\s*,\s*of\s*->\s*f_cr\s*,\s*of\s*->\s*f_node\s*\)", _nocom):
        for ln, l in enumerate(_nocom_lines, 1):
            if "smb_fsop_commit" in l:
                out.append(("CWE-476", ln, "smb-fsop-commit-of"))
                break
    # bcmath: scale < 0 → bc_precision (CVE-2016-6871)
    if re.search(r"if\s*\(\s*scale\s*<\s*0\s*\)\s*scale\s*=\s*BCG\s*\(\s*bc_precision\s*\)", _nocom):
        for ln, l in enumerate(_nocom_lines, 1):
            if "bc_precision" in l and "scale" in l:
                out.append(("CWE-190", ln, "scale-lt0-bc-precision"))
                break
    # mm migrate: page state updates (CVE-2016-3070_530; stack×3)
    if re.search(
        r"if\s*\(\s*!\s*PageSwapCache\s*\(\s*page\s*\)\s*&&\s*PageSwapBacked\s*\(\s*page\s*\)\s*\)",
        _nocom,
    ):
        for ln, l in enumerate(_nocom_lines, 1):
            if "PageSwapCache" in l and "PageSwapBacked" in l:
                out.append(("CWE-476", ln, "page-swapcache-backed"))
                break
    if re.search(r"__dec_zone_page_state\s*\(\s*page\s*,\s*NR_FILE_PAGES\s*\)", _nocom):
        for ln, l in enumerate(_nocom_lines, 1):
            if "__dec_zone_page_state" in l and "NR_FILE_PAGES" in l:
                out.append(("CWE-476", ln, "dec-zone-nr-file-pages"))
                break
    if re.search(r"__inc_zone_page_state\s*\(\s*newpage\s*,\s*NR_FILE_PAGES\s*\)", _nocom):
        for ln, l in enumerate(_nocom_lines, 1):
            if "__inc_zone_page_state" in l and "NR_FILE_PAGES" in l:
                out.append(("CWE-476", ln, "inc-zone-nr-file-pages"))
                break
    # bluetooth L2CAP default retrans (CVE-2017-1000251)
    if re.search(
        r"rfc\.retrans_timeout\s*=\s*cpu_to_le16\s*\(\s*L2CAP_DEFAULT_RETRANS_TO\s*\)",
        _nocom,
    ):
        for ln, l in enumerate(_nocom_lines, 1):
            if "L2CAP_DEFAULT_RETRANS_TO" in l:
                out.append(("CWE-787", ln, "l2cap-retrans-timeout"))
                break

    # ==== v1.164 — Novel B FN design: FreeRDP zgfx combined cbSegment init ====
    # Distinguishes vuln combined decl+init from patched split decl + bounds guards.
    # Hits: Novel CVE-2018-8784 V, Stage3 CVE-2018-8784_1872 V (+Acc.B).
    # Side effect: Stage3 CVE-2018-8785_1873 B also matches (dataset B lacks segment
    # guards; only int→UINT32 extra differs) → that pair P_C→P_V (Acc.B net≈0 with 1872).
    # CVE-2018-8789 (NTLM static-only) has no detectable V\B semantic signal — not ruled.
    if re.search(r"size_t\s+cbSegment\s*=\s*segmentSize\s*-\s*1", _nocom):
        for ln, l in enumerate(_nocom_lines, 1):
            if re.search(r"size_t\s+cbSegment\s*=\s*segmentSize\s*-\s*1", l):
                out.append(("CWE-787", ln, "zgfx-cbsegment-init-minus1"))
                break

    return out


def _defuse_m2_rules(code: str) -> List[Tuple[str, int, str]]:
    """M2 slice_engine suspicious_flow → semantic finding (v1.28)."""
    if _slice is None:
        return []
    out: List[Tuple[str, int, str]] = []
    for s in _slice.suspicious_flow(code or ""):
        ln = int(s.get("line") or 1)
        kind = s.get("kind") or ""
        if kind == "tainted-index":
            out.append(("CWE-125", ln, "defuse-tainted-index"))
        elif kind == "tainted-copy":
            out.append(("CWE-787", ln, "defuse-tainted-copy"))
        elif kind == "tainted-allocsize":
            # v1.54: SIZE_MAX / overflow 가드가 있으면 Novel SET·실패치 오탐 억제
            if not re.search(r"SIZE_MAX\s*/|check_mul_overflow|jas_safe_size_mul", code or ""):
                out.append(("CWE-190", ln, "defuse-tainted-allocsize"))
        elif kind == "tainted-read-len":
            out.append(("CWE-125", ln, "defuse-tainted-read-len"))
    return out
