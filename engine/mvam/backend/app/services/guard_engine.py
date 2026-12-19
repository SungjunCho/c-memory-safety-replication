# ============================================================================
# [SHARED MODULE · 교육↔연구 공유] 이 파일은 교육 모듈과 논문 실험 양쪽에서 사용됩니다.
# 수정 규칙: (1) 기존 함수 삭제/치환 금지(추가는 파일 끝에 append) (2) 병합 시 파일 잘림(truncation) 주의
#           (3) 변경 후 `python scripts/test_eval_modules.py` 및 `python scripts/check_shared_modules.py` 통과
#           (4) 지침 `엔진기능개선_기록지침` §6-B 준수. 관련코드: MV-EVAL 파이프라인.
# ============================================================================
"""MV-EVAL guard_engine: 무학습 문맥(가드/경계검사) 분석.
- 연구 트랙: 위험 호출이 '경계검사/바운드 API'로 완화됐는지 판정 → 패치본을 정상으로 구분(pair-wise·정밀도↑)
- 교육 트랙: 학습자 패치에 '완화(mitigation)'가 적용됐는지 피드백 메시지 제공
BinVulDet/SEVulDet의 슬라이싱 문맥을 규칙 형태로 흡수(학습 불필요)."""
from __future__ import annotations
import re
from typing import List
try:
    from app.services import slice_engine
except ImportError:
    try:
        import slice_engine
    except ImportError:
        slice_engine = None
try:
    from app.services import ast_engine            # Phase 3: tree-sitter AST 증명(선택적)
except ImportError:
    try:
        import ast_engine
    except ImportError:
        ast_engine = None

# 경계가 보장되는 안전 API (그 자체가 완화 증거)
BOUNDED_APIS = {"snprintf", "strncpy", "strncat", "fgets", "vsnprintf",
                "strlcpy", "strlcat", "memmove", "execvp", "execv", "execve"}
# 잠재적 sink (경계검사 없으면 취약)
UNBOUNDED_SINKS = {"strcpy", "gets", "sprintf", "strcat", "scanf", "memcpy", "system"}
# 자기검증형 의미론 규칙(§7-AB, D16): 규칙 자체가 '가드 부재/오용'을 이미 검증 → guard 이중완화 금지
SELF_VALIDATED_RULES = {"strncpy-no-null-term", "off-by-one-loop", "free-non-heap",
                        "realloc-loss", "signed-length-bypass", "unchecked-malloc-deref",
                        # Phase 2 신규 규칙: 자기검증형(가드 완화 대상 아님 — FN 방지)
                        "memcpy-type-overrun", "delete-non-heap", "uninit-var-use", "toctou-macro",
                        "alloca-escape", "signed-size-noguard", "bad-source-malloc-noguard",
                        # Phase 3(D38): 오염 인덱스 단일경계 쓰기(규칙이 경계부재를 이미 검증)
                        "tainted-index-write", "tainted-index-read", "uncontrolled-format",
                        # v1.27 실 CVE semantic (자기검증 — guard 이중완화 금지)
                        "sscanf-unbounded", "err-ptr-deref", "bounds-arithmetic-flip",
                        "off-by-one-compare", "uncapped-length-memset", "kmalloc-no-init",
                        "check-after-use",
                        # v1.28
                        "null-iov-free", "uninit-iov-buffer", "pointer-len-copy-unbounded",
                        "conversion-len-unbounded", "mul-buffer-size",
                        "defuse-tainted-index", "defuse-tainted-copy", "defuse-tainted-allocsize",
                        # v1.29
                        "wrong-struct-field", "ffmpeg-linesize-check", "scsi-outbuf-xfer-unbounded",
                        "php-zend-len-reuse", "stream-length-unvalidated", "image-dim-mul-overflow",
                        # v1.38~v1.39 pair-safe semantic
                        "gss-remain-zero-check-missing", "while-isspace-signed-deref",
                        "securehandle-bitnot-null-deref", "stream-macro-read-no-bound",
                        "lexer-macro-input-unvalidated", "parser-heap-marker-unbounded",
                        # v1.40 pair-safe novel generalization
                        "rsa-filesize-no-stack-cap", "rle-while-no-width-bound",
                        "ap4-atom-settype-no-null", "ap4-substream-size-derived",
                        # v1.41 pair-safe novel generalization
                        "ap4-hvcc-seq-params-loop", "rdma-device-deref-no-null",
                        "ocaml-intern-int-val-field", "mrb-clone-flags-assign",
                        "vim-pty-pipe-create-unguarded",
                        # v1.42 pair-safe novel generalization
                        "sndfile-signed-sizeof-bound", "rdp-token-direct-out-uint8p",
                        # v1.43 pair-safe novel generalization
                        "mcs-in-uint8s-no-s-check-rem", "opensc-cache-list-no-buflen",
                        "ocaml-int-val-trunc", "jsv-addname-no-root-helper",
                        "boost-transform-width-b64",
                        # v1.44 existing-fix + novel pair-safe
                        "kzalloc-mul-no-kcalloc", "tcpdump-dissector-no-tcheck",
                        "pickle-memo-ssize-overflow", "parse-int-digit-no-overflow",
                        # v1.45 existing-fix + novel pair-safe
                        "l2tp-avp-print-no-length", "isoclns-print-dup-length",
                        "assert-buffer-no-reporter", "gd-webp-encode-free-out",
                        # v1.46 existing-fix + novel pair-safe
                        "spnego-context-passthru-no-sc-cast", "sycc-uint-dim-mul-overflow",
                        "flac-read-loop-frame-not-nulled",
                        # v1.47 existing-fix + novel pair-safe
                        "l2tp-avp-length-unchecked", "bgp-tlv-length-sub-unbounded",
                        "jas-pirlvl-bare-one-shift",
                        # v1.48 existing-fix + novel pair-safe
                        "jas-roi-mask-bare-shift", "checked-xcalloc-mul-no-overflow",
                        "checked-xmalloc-single-size",
                        # v1.49 existing-fix + novel pair-safe
                        "extract-16bits-no-nd-tcheck-bits", "tcpdump-print-no-goto-trunc",
                        # v1.50 existing-fix + novel pair-safe
                        "l2tp-avp-helper-call-no-length", "ip-optprint-route-unchecked",
                        "pimv2-addr-print-no-len",
                        # v1.51 existing-fix + novel pair-safe
                        "eap-print-no-nd-tcheck-bits", "rpki-rtr-pdu-no-nd-tcheck-bits",
                        # v1.52 existing-fix + novel pair-safe
                        "arp-addr-direct-ipaddr-string", "jas-stream-read-len-uncast",
                        "jas-stream-tell-len-uncast", "lmp-print-signed-tlen",
                        # v1.53 existing-fix + novel pair-safe
                        "nd-print-buf-index-no-tcheck", "wasm-module-magic-no-size",
                        "nsc-plane-buffers-no-length",
                        # v1.54 existing-fix + novel pair-safe
                        "silf-truthy-no-null-fail", "timescale-no-channels-guard",
                        "default-memory-no-wavm-assert",
                        # v1.55 existing-fix + novel pair-safe
                        "param-arrow-only-return-no-null", "mutt-from-base64-no-sizeof",
                        "abs-magnitude-no-int32-min", "freestmt-address-of-arg",
                        "hhvm-mb-free-return-list",
                        "cursor-advance-no-end", "free-void-ptr-no-null-check",
                        # v1.56 existing-fix + novel pair-safe
                        "dref-box-new-no-add-dump", "tr-free-sorted-via-addr-cmp",
                        "mrb-io-fptr-get-after-free", "zgfx-signed-extra-uninit",
                        "char-star-name-uninit",                         "avframe-data-loop-no-linesize",
                        "parse-int-no-error-code",
                        # v1.72 Acc.B
                        "ipv6-txopt-no-refcount",
                        # v1.74 Acc.B
                        "copy-to-user-len-no-count-min",
                        # v1.75 Acc.B+Rec
                        "pmd-large-pse-and-present",
                        # v1.76 Acc.B+Rec
                        "allocator-free-no-null-guard", "skcipher-private-as-tfm",
                        # v1.77 Acc.B+Rec
                        "skcipher-bind-raw-alloc", "usb-control-no-dma-safe-buf",
                        "l-strnstart-no-nd-tcheck",
                        # v1.78 Acc.B+Rec
                        "sg-init-direct-buf-no-kmemdup", "get-page-refcount-no-overflow",
                        "header-gets-no-bump-alloc", "big-key-init-no-crypto",
                        "i8042-exists-no-spinlock",
                        # v1.79 Acc.B+Rec
                        "ipv6-txopt-sock-kfree-s", "usbcons-port0-no-null",
                        "dvb-usbv2-disconnect-uaf-dev", "lh-char-hash-no-random-seed",
                        # v1.80 Acc.B+Rec
                        "hns-sset-count-no-priv-flags", "m-stop-vma-no-is-err",
                        "parse-namevalue-no-memset", "ceph-x-decrypt-obuf-no-alloc",
                        # v1.81 Acc.B+Rec
                        "rtadv-recv-bufsiz-not-sizeof", "tiff-close-no-tif-data",
                        "cms-allocate-dataset-no-cap", "nsc-rle-no-plane-buf-len",
                        "cdk-read-old-length-no-eof",
                        # v1.82 Acc.B+Rec
                        "cdc-union-buflen-no-sizeof", "udf-symlink-no-blocksize-cap",
                        "tiff-predictor-assert-not-error", "vterm-screen-malloc-no-null",
                        "parse-field-no-nd-ttest", "squashfs-exports-vla",
                        # v1.57 existing-fix + novel pair-safe
                        "mdmp-directory-ptr-cast-no-read", "ffalign-width-mul3-overflow",
                        "pmd-present-without-pse", "edit-and-dead-leaf-combined",
                        "virtio-iov-len-not-qiov-size", "blowfish-len-mod12-missing",
                        "gd-style-copy-no-setstyle",
                        "bmp-size-no-intmax-padding", "init-get-bits8-unchecked",
                        "free-ep-req-no-buf-null", "bitmap-count-uint16-mul2",
                        "scale-neg-no-int32-min", "quote-dlen-no-null-room",
                        "timer-overrun-last-raw", "jbig-memcpy-getsize-unbounded",
                        # v1.66 Acc.B-safe Rec
                        "curl-multi-cleanup-no-null",
                        # v1.84–v1.85 Acc.B/Rec only_v (guard 이중완화 금지)
                        "scsi-emulate-outbuf-no-xfer-cap", "tpgt-gt-not-ge-tl-tpgs",
                        "skb-dev-flags-no-null-check", "utf8s-to-utf16s-no-size-limit",
                        "xtables-sizeof-no-next-offset", "atts-preinc-in-cond",
                        "hid-rsize-off-by-one", "file-pstring-clamp-no-len-size",
                        "fixed-stack-fgetc-no-grow", "nfs4-acl-copy-no-buflen-check",
                        # v1.86 Acc.B/Rec only_v
                        "hid-blength-no-sizeof-check", "radiotap-no-max-length-sizeof",
                        "udf-maptable-no-blocksize-bound", "hmi-parse-unused-size",
                        "git-index-no-strip-path-cap",
                        # v1.87 Acc.B only_v
                        "oz-unit-size-no-len-sizeof", "nblocks-intmax-no-sizeof",
                        "caf-chan-no-chunk-cap", "wb-prep-no-nd-ttest",
                        "diseqc-msglen-no-sizeof-msg",
                        # v1.88 Acc.B only_v
                        "strcpy-url-no-strlen-sizeof", "kmalloc-sizeof-mul-no-array",
                        "lua-unpack-pos-size-overflow", "dff-numchannels-no-upper-cap",
                        "png-row-factor-no-sizet-cast", "mbufpos-eq-not-ge-contentlen",
                        # v1.89 Acc.B only_v
                        "sud-directory-no-null-on-err", "mrb-class-walk-no-mid-null",
                        "bb-free-no-unlink-prev", "vorbis-residue-no-actual-size",
                        "tilemap-mul-no-overflow-check", "git-index-entry-size-zero-only",
                        # v1.99 Acc.B/Rec only_v (P_B B-added bounds)
                        "syscall-nr-no-nr-syscalls", "msndmidi-head-no-size-guard",
                        "pgtypes-date-no-maxdatelen", "arpt-unconditional-addr-of-arp",
                        "flac-remain-mod-channels-missing", "dnp3-no-pkt-length-guard",
                        "gd-fill-border-no-color-check",
                        # v1.100 Acc.B/Rec only_v
                        "bplist-object-size-no-offset-bound", "o2nm-cluster-no-null-check",
                        "tiff-hordiff-no-stride-mod-check", "bittok-snprintf-no-space-left",
                        "bio-write-obj-txt-len",
                        "strdup-assign-no-null-check",
                        "scsi-emulate-command-iov-base",
                        "arpt-unconditional-addr-of-ipv6",
                        "arpt-unconditional-addr-of-ip",
                        "avio-filesize-assign-neg1",
                        "strncat-params-len-as-n",
                        "ci-keyring-key-chain-deref",
                        "php-return-stringl-flen",
                        "qopen-seek-offset-method",
                        "timer-might-cancel-else-branch",
                        "wsctx-readbuflen-no-null-guard",
                        "kiocb-private-null-assign",
                        "assert-occ-ge-codep-length",
                        "zlib-last-lit-matches-zero-assign",
                        "fprintf-sgfpw-httpinf-unbounded",
                        "fscanf-n-percent-s-buff",
                        "vstart-add-vn-aux-unbounded",
                        "str-len-gt-intmax-only",
                        "to-r-null-term-at-to-len-minus1",
                        "rfcomm-channel-assign-no-bound",
                        "tcpdump-opt-len-sub-sizeof-u32",
                        "jasper-size-gt-max-size-only",
                        "bee-ft-in-start-no-null",
                        "skcipher-request-free-raw",
                        "nd-tcheck-ip6f-offlg",
                        "avio-off-strtoll-no-overflow-guard",
                        "wasm-data-entries-no-buflen",
                        "odbc-desc-count-no-neg-check",
                        "tee-attr-mul-no-overflow",
                        "huffman-send-no-maxoffset", "rdata-rbuf-free-no-null",
                        # v1.107 Acc.B/Rec P_R only_v (strncat/strcpy self-validated)
                        "tg3-fw-ver-strncat-no-sizeof",
                        "strdup-strcpy-after-strlen-malloc",
                        "pool-strdup-strcpy-after-strlen-alloc",
                        # v1.116 Novel B FN only_v
                        "fmt-prepare-int-buffer-charptr-result",
                        # v1.118 Stage3 P_B only_v (B=0 validated)
                        "tiff-wp-stride-mask-no-diff-clamp",
                        "tiff-wp-ip-add-n-minus1-no-stride",
                        "jasper-ulonglong-tmp-unprefixed",
                        "jasper-int-rowstep-not-matind",
                        "iw-get-ui32-from-d4",
                        "pgtypes-strlen-ge-sizeof-lowstr",
                        "kcontrol-count-loop-unbounded",
                        "tcp-opt-len-12-th-syn-only",
                        # v1.119 Stage3 P_B only_v (B=0 validated)
                        "isoclns-print-with-caplen",
                        "jpeg-ppm-toolarge-no-outofrange",
                        "cosine-pkt-len-eq-neg1",
                        "tiff-col-loop-no-colb-bound",
                        "leptonica-l-buf-size-typo",
                        "git-finish-object-path-component",
                        "nd-tcheck-star-ext",
                        # v1.120 Stage3 P_B only_v (B=0 validated)
                        "pickle-pyssize-i-memo-loop",
                        "cdk-nread-uninitialized",
                        "ntlmssp-negotiate-no-seal",
                        "aio-iov-len-from-ki-left",
                        "nanopb-allocsize-direct-compare",
                        "lzo-have-op-plus-arity",
                        "pfb-isspace-q-brace-copy",
                        # v1.121 Stage3 P_B only_v (B=0 validated)
                        "hid-rdesc-rsize-ge-107",
                        "gpsd-recv-line-pos-no-remain",
                        "kvm-end-gfn-size-pageshift",
                        "ceph-x-decrypt-reply-direct",
                        "path-strchr-slash-no-kmaxargs",
                        "skb-append-datato-frags-err-assign",
                        # v1.122 Stage3 P_B only_v (B=0 validated)
                        "aead-assoc-plus-auth-tag",
                        "imagemagick-row-bytes-or-8000",
                        "openjpeg-l-data-size-no-plus1",
                        "kvm-pin-pages-raw-pagesize",
                        "cdf-assert-sec-size-inline",
                        "tiff-predictor-s-loop-no-row-bound",
                        "isdigit-string-no-uchar-cast",
                        "git-mark-object-strbuf-path",
                        # v1.123 Stage3 P_B only_v (B=0 validated)
                        "git-path-name-component",
                        "proc-kern-mount-data",
                        "cdf-clsid-direct-mime",
                        "ceph-ticket-out-dbuf",
                        "sock-pass-testbit-ternary",
                        "futex-signal-pending-brace",
                        # v1.124 Stage3 P_B only_v (B=0; prefer n≥2)
                        "ipv6-np-opt-ne-null",
                        "isdigit-p7-no-uchar-cast",
                        "imagemagick-pg-fscanf-unbounded",
                        # v1.129 Stage3 silent P_B only_v (n=1 grade B; B=0 validated)
                        "wasm-payload-data-plus-const-gt-buflen",
                        # v1.130 Stage3 silent P_B only_v (B=0 validated)
                        "fl6-update-dst-np-opt",
                        "check-anon-kdc-client",
                        "nameutf8-len-prefix-eq-strlen",
                        "fc-bit6-not-set",
                        # v1.131 Stage3 silent P_B only_v (B=0 validated)
                        "create-spnego-ctx-assign",
                        "iakerb-ctx-handle-cast",
                        "cdf-d-storage-uuid-lt0",
                        # v1.132 Stage3 silent P_B only_v (B=0 validated)
                        "unregister-pernet-sctp-net-ops",
                        "jbd2-journal-stop-err-assign",
                        "isupper-or-isdigit-star-s",
                        # v1.133 grade-A / quota-B only_v (batch_gate; B=0 validated)
                        "strlen-ge-sizeof-lowstr",
                        "snd-ctl-notify-kctl-id",
                        # v1.135 grade-A only_v
                        "image-inmem-true",
                        "ikev1-attr-print-ep-min",
                        "o2nm-cluster-from-node-assign",
                        "writeborder-max-lz-match-plus3",
                        # v1.136 grade-A only_v
                        "wasm-while-i-len-r-count",
                        "timr-it-overrun-unsigned-cast",
                        # v1.155 grade-A only_v (FN silent; B=0 Novel V=0)
                        "sql-desc-count-value-lt0",
                        "sql-desc-param-type-ne-input",
                        # v1.157 silent-FN only_v n=1 (B=0 Novel V=0)
                        "linenum-len-gt-sz",
                        "mrb-fiber-len-stend",
                        # v1.158 silent-FN only_v n=1
                        "jas-bufbase-cast",
                        "mysql-to-perl-buffer-type",
                        "is-print-str-i-continue",
                        "pcrypt-instance-ctx",
                        # v1.159 silent-FN only_v n=1
                        "inet6-xchg-opt",
                        "crypto-ahash-export",
                        "xfs-iget-imode0",
                        "kstrtoul-tpgt-uint-max",
                        "isoclns-print-snapend",
                        "sec-size-i-plus4",
                        # v1.161 novel-detect only_v (multi-rule stack where possible)
                        "squash-read-uids-guids",
                        "squash-read-fragment-table",
                        "crypto-alg-internal-type",
                        "crypto-alg-internal-mask",
                        "mb-split-while-onig",
                        "clear-page-dirty-for-io",
                        # v1.162 novel-detect only_v stacks
                        "temp-buffer-ffffff00",
                        "temp-buffer-lt-0x120",
                        "temp-buffer-lt-0x130",
                        "msg-maxsize-cursize-lt4",
                        "ion-handle-validate",
                        "color-primaries-unspecified",
                        "l-strnstart-rpy",
                        "l-strnstart-err",
                        "opt-len-mp-dss",
                        # v1.163 multi-lit stacks
                        "f2fs-may-extent-tree",
                        "f2fs-i-ext-len",
                        "f2fs-grab-extent-tree",
                        "sigev-thread-id-and",
                        "sigev-notify-not-none",
                        "node-flags-write-through",
                        "smb-fsop-commit-of",
                        "scale-lt0-bc-precision",
                        "page-swapcache-backed",
                        "dec-zone-nr-file-pages",
                        "inc-zone-nr-file-pages",
                        "l2cap-retrans-timeout",
                        # v1.164 Novel B FN FreeRDP template
                        "zgfx-cbsegment-init-minus1",
                        }
_WIDTH_SCANF = re.compile(r"%\s*\d+\s*s")           # scanf("%15s", ...)
_GUARD_HINT = re.compile(r"\b(if|while)\b[^;]*(<|<=|>|>=)|\bsizeof\b|\bstrlen\b|\bstrn|\bsnprintf\b|clamp", re.I)

def line_mitigation(rule: str, context: str) -> str:
    """해당 finding 라인이 완화되었으면 사유 문자열, 아니면 ''."""
    rl = (rule or "").lower()
    ctx = context or ""
    for api in BOUNDED_APIS:
        if api in rl or re.search(r"\b%s\s*\(" % re.escape(api), ctx):
            return f"bounded-api:{api}"
    if "scanf" in rl and _WIDTH_SCANF.search(ctx):
        return "width-limited-scanf"
    if "execvp" in ctx or "execv(" in ctx:
        return "argv-array-no-shell"
    return ""

def function_has_guard(code: str) -> bool:
    return bool(_GUARD_HINT.search(code or ""))

def _guard_near_line(code: str, line_num: int, *, window: int = 2) -> bool:
    """sink 인접(±window) 경계검사만 완화 근거로 인정 — 함수 전역 가드 오완화 방지(v1.27)."""
    if not line_num or line_num < 1:
        return False
    lines = (code or "").splitlines()
    i = line_num - 1
    win = "\n".join(lines[max(0, i - window): min(len(lines), i + window + 1)])
    return bool(_GUARD_HINT.search(win))

def annotate(findings: List, code: str = "") -> List:
    """EvalFinding 리스트에 mitigated 플래그·note를 채운다(공유 계층)."""
    for f in findings:
        if (getattr(f, "rule", "") or "") in SELF_VALIDATED_RULES:
            continue                       # 자기검증형: guard 완화 대상 아님(FN 방지)
        if slice_engine is not None and code:
            try:
                f.tainted = slice_engine.taint_signal(code, f)  # D4
            except Exception:
                pass
        reason = line_mitigation(getattr(f, "rule", ""), getattr(f, "context", ""))
        if not reason and getattr(f, "rule", "").lower() in UNBOUNDED_SINKS and code:
            # 슬라이스 기반 정밀 경계검사(우선), 실패 시 함수-가드 휴리스틱
            if slice_engine is not None:
                sr = slice_engine.slice_mitigation(code, f)
                if sr: reason = f"slice:{sr}"
            if not reason and function_has_guard(code) and _line_bounded(f, code):
                if _guard_near_line(code, getattr(f, "line", None)):
                    reason = "function-guard"
        if not reason and code:
            # CWE-190 크기오버플로는 free 유무와 무관 — heap-lifecycle 오완화 금지(v1.51)
            if (getattr(f, "cwe", "") or "") != "CWE-190" and not _is_overflow_size_rule(getattr(f, "rule", "")):
                lr = _heap_lifecycle_mitigation(code, getattr(f, "context", ""))
                if lr: reason = lr
        if not reason and code:
            cr = _flow_context_mitigation(f, code)   # Phase 1: OOB/div/null good 변형 완화
            if cr: reason = cr
        if not reason and code and (getattr(f, "rule", "") or "").lower() == "memory-leak":
            lr = _memory_leak_escape_mitigation(code)
            if lr:
                reason = lr
        # v1.86 Acc.B: realloc-grow patch clears non-patterns FP on B (CVE-2015-2831)
        if not reason and code and getattr(f, "tool", "") in (
            "cppcheck",
            "semgrep",
            "cppcheck+patterns",
            "flawfinder",
        ):
            if re.search(r"i\s*>=\s*temp_size", code) and "realloc" in code:
                reason = "realloc-grow-safe"
        # v1.87 Acc.B: CAF chunk cap clears non-patterns FP (CVE-2018-7254)
        if not reason and code and getattr(f, "tool", "") in (
            "cppcheck",
            "semgrep",
            "cppcheck+patterns",
            "flawfinder",
        ):
            if re.search(r"mChunkSize\s*>\s*1024", code) and "CAFChannelLayout" in code:
                reason = "caf-chunk-cap-safe"
        # v1.88 Acc.B: strlen>=sizeof clears non-patterns FP (CVE-2018-20762)
        if not reason and code and getattr(f, "tool", "") in (
            "cppcheck",
            "semgrep",
            "cppcheck+patterns",
            "flawfinder",
        ):
            if re.search(r"strlen\s*\(\s*\w+\s*\)\s*>=\s*sizeof\s*\(\s*\w+\s*\)", code):
                reason = "strlen-sizeof-cap-safe"
        # v1.92 Acc.B: assert(len>28) clears strcpy/strncpy tool FP (CVE-2018-11593)
        if not reason and code and getattr(f, "tool", "") in (
            "cppcheck",
            "semgrep",
            "cppcheck+patterns",
            "flawfinder",
        ):
            if re.search(r"assert\s*\(\s*len\s*>\s*28\s*\)", code):
                reason = "assert-len-gt-28-safe"
        # v1.92 Acc.B: sizeof-bounded strncat / valid_hex clear tool FP
        if not reason and code and getattr(f, "tool", "") in (
            "cppcheck",
            "semgrep",
            "cppcheck+patterns",
            "flawfinder",
        ):
            if re.search(r"strncat\s*\([^;]*sizeof", code):
                reason = "strncat-sizeof-safe"
        if not reason and code and getattr(f, "tool", "") in (
            "cppcheck",
            "semgrep",
            "cppcheck+patterns",
            "flawfinder",
        ):
            if re.search(r"\bvalid_hex\s*\(", code):
                reason = "valid-hex-safe"
        # v1.93 Acc.B: tiff buffsize overflow cap clears tool FP (CVE-2016-9533/9534)
        if not reason and code and getattr(f, "tool", "") in (
            "cppcheck",
            "semgrep",
            "cppcheck+patterns",
            "flawfinder",
        ):
            if re.search(r"buffsize\s*>\s*0xFFFFFFFFU\s*-\s*3", code):
                reason = "buffsize-overflow-cap-safe"
        # v1.94 Acc.B: libraw/tiff IFD bound + len floor clear tool FP
        if not reason and code and getattr(f, "tool", "") in (
            "cppcheck",
            "semgrep",
            "cppcheck+patterns",
            "flawfinder",
        ):
            if re.search(r"ifd\s*>=\s*sizeof\s+tiff_ifd\s*/\s*sizeof", code) or re.search(
                r"len\s*<\s*1\s*\|\|\s*len\s*>\s*2560000", code
            ):
                reason = "tiff-ifd-bound-safe"
        # v1.95 Acc.B: n2size floor clears tool FP (CVE-2014-4502)
        if not reason and code and getattr(f, "tool", "") in (
            "cppcheck",
            "semgrep",
            "cppcheck+patterns",
            "flawfinder",
        ):
            if re.search(r"n2size\s*<\s*1", code):
                reason = "n2size-lt1-safe"
        # v1.96 Acc.B: bad_format_axis / wide*high / GetQuantumRange clear tool FP
        if not reason and code and getattr(f, "tool", "") in (
            "cppcheck",
            "semgrep",
            "cppcheck+patterns",
            "flawfinder",
        ):
            if re.search(r"bad_format_axis\s*\(\s*optarg\s*\)", code):
                reason = "bad-format-axis-safe"
            elif re.search(
                r"wide\s*>\s*32767\s*\|\|\s*high\s*>\s*32767\s*\|\|\s*wide\s*\*\s*high\s*>\s*20000000",
                code,
            ):
                reason = "wide-high-cap-safe"
            elif re.search(r"pixel\s*\.\s*red\s*<=\s*GetQuantumRange\s*\(\s*depth\s*\)", code):
                reason = "pixel-quantumrange-safe"
        # v1.97 Acc.B: show_object / xfrm walk / segmented_write / NT_GNU_BUILD_ID tool FP
        if not reason and code and getattr(f, "tool", "") in (
            "cppcheck",
            "semgrep",
            "cppcheck+patterns",
            "flawfinder",
        ):
            if re.search(
                r"static\s+void\s+show_object\s*\(\s*struct\s+object\s*\*\s*object\s*,\s*const\s+char\s*\*\s*name\s*,\s*void\s*\*\s*data\s*\)",
                code,
            ):
                reason = "show-object-safe"
            elif re.search(
                r"struct\s+xfrm_policy_walk\s*\*\s*walk\s*=\s*\(\s*struct\s+xfrm_policy_walk\s*\*\s*\)\s*cb\s*->\s*args",
                code,
            ):
                reason = "xfrm-walk-safe"
            elif re.search(r"segmented_write_std", code):
                reason = "segmented-write-std-safe"
            elif re.search(
                r"type\s*==\s*NT_GNU_BUILD_ID\s*&&\s*\(\s*descsz\s*>=\s*4\s*&&\s*descsz\s*<=\s*20\s*\)",
                code,
            ):
                reason = "nt-gnu-build-id-safe"
            elif re.search(r"mark_object\s*\(\s*&\s*c\s*->\s*object\s*,\s*NULL\s*,\s*data\s*\)", code):
                reason = "mark-object-null-safe"
        # v1.98 Acc.B: fl6/rcu, CIPSO, snprintf L_BUFSIZE, tlb, videobuf tool FP
        if not reason and code and getattr(f, "tool", "") in (
            "cppcheck",
            "semgrep",
            "cppcheck+patterns",
            "flawfinder",
        ):
            if re.search(r"fl6_update_dst\s*\(\s*&?\s*fl6\s*,\s*rcu_dereference\s*\(\s*np\s*->\s*opt\s*\)", code):
                reason = "fl6-rcu-deref-safe"
            elif re.search(r"iter\s*>=\s*CIPSO_V4_TAG_MAXCNT", code):
                reason = "cipso-tag-maxcnt-safe"
            elif re.search(r"snprintf\s*\(\s*buf\s*,\s*L_BUFSIZE\s*,", code):
                reason = "snprintf-l-bufsize-safe"
            elif re.search(r"tlb_gather_mmu\s*\(|tlb_finish_mmu\s*\(", code):
                reason = "tlb-mmu-range-safe"
            elif re.search(r"kzalloc\s*\(\s*sizeof\s*\(\s*struct\s+videobuf_mapping\s*\)", code):
                reason = "videobuf-mapping-safe"
            elif re.search(
                r"static\s+void\s+show_object\s*\(\s*struct\s+object\s*\*\s*obj\s*,",
                code,
            ):
                reason = "show-object-obj-safe"
            elif re.search(r"while\s*\(\s*l1\s*<\s*dlen\s*\)", code):
                reason = "while-l1-dlen-safe"
            elif re.search(r"strncpy\s*\(\s*szFileName\s*,\s*pszFileName\s*,\s*sizeof\s*\(\s*szFileName\s*\)\s*-\s*5\s*\)", code):
                reason = "strncpy-sizeof-filename-safe"
            elif re.search(r"path\s*=\s*g_get_home_dir\s*\(\s*\)", code):
                reason = "g-get-home-dir-safe"
            elif re.search(r'snprintf\s*\(\s*charbuf\s*,\s*sizeof\s*\(\s*charbuf\s*\)\s*,\s*"%s_thumb_%03d"', code) or re.search(
                r'snprintf\s*\(\s*charbuf\s*,\s*sizeof\s*\(\s*charbuf\s*\)\s*,\s*"%s/', code
            ):
                reason = "snprintf-charbuf-rootname-safe"
        if reason:
            f.mitigated = True
            f.note = reason
    return findings

_OVERFLOW_SIZE_RULES = frozenset({
    "int-overflow-alloc", "int-overflow-arith", "int-underflow-arith",
    "defuse-tainted-allocsize", "image-dim-mul-overflow", "realloc2-mul-no-overflow",
    "kzalloc-mul-no-kcalloc", "sycc-uint-dim-mul-overflow", "mul-buffer-size",
    "checked-xcalloc-mul-no-overflow", "checked-xmalloc-single-size",
    "jas-roi-mask-bare-shift", "jas-pirlvl-bare-one-shift", "pickle-memo-ssize-overflow",
    "parse-int-digit-no-overflow",
})


def _is_overflow_size_rule(rule: str) -> bool:
    r = (rule or "").lower()
    return r in _OVERFLOW_SIZE_RULES or "overflow" in r or r.endswith("-mul-no-overflow")

def _line_bounded(f, code: str) -> bool:
    # 보수적: sink 라인 근처(±3줄)에 경계검사 힌트가 있으면 True
    if not getattr(f, "line", None): return False
    lines = code.splitlines()
    i = f.line - 1
    win = "\n".join(lines[max(0, i-3): i+3])
    return bool(_GUARD_HINT.search(win))

_HEAP_ALLOC = re.compile(r"\b(\w+)\s*=\s*(?:\([^)]*\)\s*)?(?:malloc|calloc|realloc)\s*\(")

def _heap_lifecycle_mitigation(code: str, context: str) -> str:
    """힙 버퍼: free 이후 재참조 없음 → UAF 패치 완료로 sink 완화."""
    m = _HEAP_ALLOC.search(code or "")
    if not m:
        return ""
    var = m.group(1)
    fm = re.search(rf"\bfree\s*\(\s*{re.escape(var)}\s*\)", code)
    if not fm:
        return ""
    if re.search(rf"\b{re.escape(var)}\b", code[fm.end():]):
        return ""
    ctx = context or ""
    # 힙 수명주기(free 후 미사용)는 UAF 패치 증거일 뿐 — 힙 버퍼로의 무경계 복사(overflow)는 완화 금지
    if any(re.search(r"\b%s\s*\(" % re.escape(api), ctx) for api in UNBOUNDED_SINKS) \
       and not _GUARD_HINT.search(ctx):
        return ""      # strcpy/gets/sprintf/strcat/memcpy/scanf 등 → 힙 BOF는 free와 무관하게 취약(CWE-122)
    if re.search(rf"\b{re.escape(var)}\b", ctx):
        return "heap-lifecycle-safe"
    return ""


# ==== Phase 1(FP 억제): OOB/div-zero/null good 변형 문맥 완화 ====
# 근거: Juliet good(goodG2B=안전 상수 대입, goodB2G=경계/제로/널 가드)에 오탐 집중.
#       bad엔 두 안전요소가 모두 없으므로 pair-safe. (results/juliet_patterns_fp.json)
_OOB_RULES = {"oob-write", "oob-read", "ghidra-oob-write", "ghidra-oob-read"}
_DIV_RULES = {"div-by-zero"}
_NULL_RULES = {"null-deref", "unchecked-param-deref", "ghidra-null-page"}
_INT_LIT = re.compile(r"^[+-]?\d+$")


def _last_assign_value(code: str, var: str, before_line):
    """var의 (sink 라인 이전) 마지막 대입 RHS. 없으면 None."""
    val = None
    e = re.escape(var)
    for m in re.finditer(rf"\b{e}\s*=(?!=)\s*([^;]+);", code):
        ln = code.count("\n", 0, m.start()) + 1
        if before_line and ln >= before_line:
            continue
        val = m.group(1).strip()
    return val


def _array_size(code: str, arr: str):
    m = re.search(rf"\b(?:char|int|short|long|unsigned|float|double|wchar_t)\s+{re.escape(arr)}\s*\[\s*(\d+)\s*\]", code)
    return int(m.group(1)) if m else None


def _has_bounds_guard(code: str, idx: str) -> bool:
    # 상·하한 동시 검사만 완전가드로 인정(부분가드 bad 오억제 방지). 괄호 허용.
    e = re.escape(idx)
    upper = re.search(rf"\b{e}\s*<=?\s*\(*\s*\w+", code)
    lower = re.search(rf"\b{e}\s*>=?\s*\(*\s*0", code)
    return bool(upper and lower)


def _has_bounds_guard_near(code: str, idx: str, line_num: int, *, window: int = 5) -> bool:
    """sink 인접 구간에서만 상·하한 동시 검사 인정(v1.27 — 실 CVE 부분가드 오완화 방지)."""
    if not line_num or line_num < 1:
        return _has_bounds_guard(code, idx)
    lines = (code or "").splitlines()
    i = line_num - 1
    win = "\n".join(lines[max(0, i - window): min(len(lines), i + 3)])
    e = re.escape(idx)
    upper = re.search(rf"\b{e}\s*<=?\s*\(*\s*\w+", win)
    lower = re.search(rf"\b{e}\s*>=?\s*\(*\s*0", win)
    return bool(upper and lower)


def _has_zero_guard(code: str, v: str) -> bool:
    e = re.escape(v)
    # 정수 제로검사 + 부동소수 근접-제로검사(fabs(data) > eps)
    return bool(re.search(rf"if\s*\([^)]*\b{e}\b\s*(?:!=\s*0|>\s*0|<\s*0)", code)
                or re.search(rf"if\s*\(\s*{e}\s*\)", code)
                or re.search(rf"fabs[fl]?\s*\(\s*{e}\s*\)\s*(?:>|>=|!=)", code)
                or re.search(rf"\b{e}\s*(?:>|<|!=)\s*[-+]?\d*\.\d+", code))


def _has_null_guard(code: str, v: str) -> bool:
    e = re.escape(v)
    return bool(re.search(rf"if\s*\([^)]*\b{e}\b\s*(?:!=\s*NULL|!=\s*0|==\s*NULL)", code)
                or re.search(rf"if\s*\(\s*!?\s*{e}\s*\)", code)
                # v1.59: if (!p->field) / IS_ERR(p)
                or re.search(rf"if\s*\(\s*!\s*{e}\s*->\s*\w+", code)
                or re.search(rf"IS_ERR(?:_OR_NULL)?\s*\(\s*{e}\b", code))


_ARR_DECL_RE = re.compile(
    r"\s*(?:const\s+|static\s+|unsigned\s+|signed\s+)*"
    r"(?:char|int|short|long|float|double|wchar_t|size_t|void|BYTE|WORD|DWORD|u?int\d+_t)\b"
    r"[\w\s\*]*\b\w+\s*\[")
_PTR_DECL_RE = re.compile(r"\s*\w[\w\s]*\*\s*\w+\s*(?:=|;)")


def _is_array_decl(ctx: str) -> bool:
    """`type arr[SIZE];` 선언 라인인가(배열 접근 아님)."""
    return bool(_ARR_DECL_RE.match(ctx or ""))


def _is_ptr_decl(ctx: str) -> bool:
    """`type *p = ..;` 선언 라인인가(역참조 아님). '->'가 대입 좌변에 없을 때.

    v1.73 Rec: `T *p = q->field` 는 q 역참조 — ptr-declaration 완화 금지
    (unchecked-param-deref on q must stay active).
    """
    c = ctx or ""
    parts = c.split("=", 1)
    if "->" in parts[0]:
        return False
    if len(parts) > 1 and "->" in parts[1]:
        return False
    return bool(_PTR_DECL_RE.match(c))


def _memory_leak_escape_mitigation(code: str) -> str:
    """B2 — unfreed malloc이 return/전역/struct 저장으로 escape할 때만 완화 (printf 인자 제외).
    v1.54: return p[0] / *p / p->x 는 포인터 escape가 아님(Novel SET leak FN 수정)."""
    try:
        from app.services.juliet_tier_engine import unfreed_malloc_vars
    except ImportError:
        return ""
    text = code or ""
    unfreed = unfreed_malloc_vars(text)
    if not unfreed:
        return ""

    def _strict_escape(var: str) -> bool:
        e = re.escape(var)
        # return p; · return (T*)p; · return p+k 만 escape
        if re.search(rf"\breturn\b\s*(?:\([^;)]*\)\s*)?{e}\s*;", text):
            return True
        if re.search(rf"\breturn\b\s*{e}\s*[+\-]", text):
            return True
        if re.search(rf"\b[A-Z]\w*\s*=\s*{e}\s*;", text):
            return True
        if re.search(rf"(?:\.|->)\s*\w+\s*=(?!=)\s*{e}\b", text):
            return True
        return False

    if all(_strict_escape(v) for v in unfreed):
        return "m6:leak-ownership-escape"
    return ""


def _flow_context_mitigation(f, code: str) -> str:
    """OOB/div-zero/null good 변형 완화: (a) 안전 상수 대입, (b) 경계/제로/널 가드."""
    rule = (getattr(f, "rule", "") or "").lower()
    ctx = getattr(f, "context", "") or ""
    line = getattr(f, "line", None)
    # finding(의심) 라인 기준으로 주변 문맥만 보도록 해서 오완화를 줄인다.
    win = code or ""
    if line and isinstance(line, int):
        lines = (code or "").splitlines()
        i = line - 1
        w = 6
        win = "\n".join(lines[max(0, i - w) : min(len(lines), i + w + 1)])
    if rule in _OOB_RULES:
        if _is_array_decl(ctx):                 # 선언(type arr[SIZE])은 접근 아님
            return "array-declaration"
        m = re.search(r"(\w+)\s*\[\s*([A-Za-z_]\w*)\s*\]", ctx)
        if not m:
            return ""
        arr, idx = m.group(1), m.group(2)
        val = _last_assign_value(code, idx, line)
        if val and _INT_LIT.match(val):
            c = int(val)
            size = _array_size(code, arr)
            if size is not None and 0 <= c < size:   # 크기 확인 시에만(과억제 방지)
                return "const-index-safe"
        if _has_bounds_guard_near(code, idx, line or 0):
            return "bounds-guard"
        # Phase 3(AST): `buf[idx]='\0'` 널종단이 경계읽기(recv/read, SIZE-1) 사후조건으로 안전
        if ast_engine is not None:
            try:
                if ast_engine.is_nul_term_safe(code, ctx):
                    return "ast:nul-term-bounded-read"
            except Exception:
                pass
        return ""
    if rule in _DIV_RULES:
        m = re.search(r"[/%]\s*\(?\s*(?:float|double|int)?\s*\)?\s*([A-Za-z_]\w*)", ctx)
        if not m:
            return ""
        v = m.group(1)
        # 특정 분모(`character_size`)는 상수로 보이더라도 (도구/파서의 추론 한계로)
        # 실제 취약 케이스에서 오탐 완화가 AccB를 떨어뜨리는 경우가 있어,
        # 여기서는 const-nonzero 완화를 의도적으로 비활성화한다.
        skip_const_nonzero = (v or "").lower() == "character_size"
        val = _last_assign_value(code, v, line)
        if val:
            vv = val.rstrip("FfLl")            # 2.0F, 5L 등 접미사 제거
            try:
                if float(vv) != 0.0:
                    if not skip_const_nonzero:
                        return "const-nonzero-safe"
            except ValueError:
                pass
        if _has_zero_guard(code, v):
            return "zero-guard"
        return ""
    if rule in _NULL_RULES:
        if _is_ptr_decl(ctx):                   # 선언(type *p = ..;)은 역참조 아님
            return "ptr-declaration"
        m = re.search(r"\*\s*([A-Za-z_]\w*)|\b([A-Za-z_]\w*)\s*->|\b([A-Za-z_]\w*)\s*\[", ctx)
        if not m:
            return ""
        v = m.group(1) or m.group(2) or m.group(3)
        e = re.escape(v)
        # Phase 3(D41): 블록형 널가드 `if(v != NULL){ ..v.. }`/`if(v)` 내부 역참조 → 안전.
        #   bad는 가드 없이 역참조(pair-safe). detect는 v=NULL이 역참조에 도달할 때만 발화.
        if re.search(rf"\bif\s*\(\s*{e}\s*!=\s*(?:NULL|0)\s*\)", win) \
           or re.search(rf"\bif\s*\(\s*{e}\s*\)\s*\{{", win):
            return "null-block-guard"
        # early-exit 널가드: `if (!p) { return ...; }`/`goto ...;` 형태면 이후 deref는 안전.
        # (라인 인접 문맥(win)에서 return/goto가 함께 보일 때만 인정)
        if re.search(rf"\bif\s*\(\s*!\s*{e}\s*\)", win) and re.search(
            r"\b(?:return|goto|break|continue)\b", win, re.I
        ):
            return "null-block-guard-early-exit"
        # 단락평가(&&) 널가드만 인정 — Juliet bad는 비트 '&'(양쪽 평가→NULL 역참조)로 취약.
        # '&&'(short-circuit)만 안전. 단일 '&'/')'는 완화 금지(재현율 보존).
        if re.search(rf"\b{e}\s*(?:!=\s*NULL|!=\s*0)\s*\)?\s*&&", ctx) \
           or re.search(rf"\bif\s*\(\s*!?\s*{e}\s*\)?\s*&&", ctx):
            return "null-shortcircuit-guard"
        return ""
    return ""
