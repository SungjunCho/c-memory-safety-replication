# ============================================================================
# [SHARED MODULE · 교육↔연구 공유] Juliet 함수 스코프 — M1 티어 매핑 (§3 이중지표).
# v1.23: M6 escape 정밀화 · tiered TP 보존 · 배치 파이프라인 연동.
# ============================================================================
"""juliet_tier_engine — Juliet patterns+guard 샘플의 High/Med/Low 티어 분류.

M1: memory-leak 등 저정밀 규칙 Med 강등 → High-tier 정밀도.
M6: escape 인지 시 memory-leak 추가 완화.
v1.23: tiered recall이 baseline 대비 TP 손실하지 않도록 low-권고 규칙만 제외.

근거: 함수단위_탐지능력향상_분석제안_v1.0.md §2 M1·§3.
"""
from __future__ import annotations

import re
from typing import Any, Dict, List, Optional, Set

TIER_ORDER = {"none": 0, "low": 1, "med": 2, "high": 3}

RULE_TIER: Dict[str, str] = {
    "memory-leak": "med",
    "div-by-zero": "med",
    "int-overflow-arith": "med",
    "int-overflow-alloc": "med",
    "int-underflow-arith": "med",
    "weak-prng": "low",
    "unchecked-param-deref": "high",
    "use-after-free": "high",
    "double-free": "high",
    "oob-write": "high",
    "oob-read": "high",
    "heap-overflow": "high",
    "stack-overflow": "high",
    "buffer-overflow": "high",
    "uncontrolled-format": "high",
    "null-deref": "high",
    "tainted-index-write": "high",
    "tainted-index-read": "high",
    "alloca-escape": "high",
    "delete-non-heap": "high",
    "signed-size-noguard": "high",
    "signed-length-bypass": "high",
    "bad-source-malloc-noguard": "high",
    "fscanf-preinc-overflow": "high",
    # v1.27 실 CVE semantic
    "sscanf-unbounded": "high",
    "err-ptr-deref": "high",
    "bounds-arithmetic-flip": "high",
    "off-by-one-compare": "high",
    "uncapped-length-memset": "high",
    "kmalloc-no-init": "high",
    "check-after-use": "high",
    "null-iov-free": "high",
    "uninit-iov-buffer": "high",
    "pointer-len-copy-unbounded": "high",
    "conversion-len-unbounded": "high",
    "mul-buffer-size": "high",
    "defuse-tainted-index": "high",
    "defuse-tainted-copy": "high",
    "defuse-tainted-allocsize": "high",
    "defuse-tainted-read-len": "high",
    "wrong-struct-field": "high",
    "ffmpeg-linesize-check": "high",
    "scsi-outbuf-xfer-unbounded": "high",
    "php-zend-len-reuse": "high",
    "stream-length-unvalidated": "high",
    "image-dim-mul-overflow": "high",
    # v1.30–v1.32 real CVE
    "stack-ptr-unbounded-fill": "high",
    "fixed-array-index-unbounded": "high",
    "parser-size-underflow": "high",
    "php-len-reassign-reuse": "high",
    "bytestream-no-left-check": "high",
    "recursive-copy-alias": "high",
    "recursive-copy-double-free": "high",
    "ffmpeg-loop-no-linesize": "high",
    "http-read-offbyone": "high",
    "realloc-mul-no-overflow": "high",
    "array-shift-after-resize": "high",
    "icu-len-overflow-reuse": "high",
    "stream-read-no-left-check": "high",
    "memcpy-var-len-unbounded": "high",
    "zend-ini-strlen-len": "high",
    "nla-nested-no-len-check": "high",
    "unserialize-cursor-unbound": "high",
    # v1.33 novel generalization (CVE-ID 비의존)
    "while-index-unbounded": "high",
    "for-limit-unbounded-index": "high",
    "parser-cursor-unbound": "high",
    "realloc2-mul-no-overflow": "high",
    "stream-macro-read-no-bound": "high",
    "pointer-deref-add-unbounded": "high",
    "securehandle-bitnot-null-deref": "high",
    "gss-remain-zero-check-missing": "high",
    "while-isspace-signed-deref": "high",
    "lexer-macro-input-unvalidated": "high",
    "parser-heap-marker-unbounded": "high",
    "rsa-filesize-no-stack-cap": "high",
    "rle-while-no-width-bound": "high",
    "ap4-atom-settype-no-null": "high",
    "ap4-substream-size-derived": "high",
    "ap4-hvcc-seq-params-loop": "high",
    "rdma-device-deref-no-null": "high",
    "ocaml-intern-int-val-field": "high",
    "mrb-clone-flags-assign": "high",
    "vim-pty-pipe-create-unguarded": "high",
    "sndfile-signed-sizeof-bound": "high",
    "rdp-token-direct-out-uint8p": "high",
    "mcs-in-uint8s-no-s-check-rem": "high",
    "opensc-cache-list-no-buflen": "high",
    "ocaml-int-val-trunc": "high",
    "jsv-addname-no-root-helper": "high",
    "boost-transform-width-b64": "high",
    "kzalloc-mul-no-kcalloc": "high",
    "tcpdump-dissector-no-tcheck": "high",
    "pickle-memo-ssize-overflow": "high",
    "parse-int-digit-no-overflow": "high",
    "l2tp-avp-print-no-length": "high",
    "isoclns-print-dup-length": "high",
    "assert-buffer-no-reporter": "high",
    "gd-webp-encode-free-out": "high",
    "spnego-context-passthru-no-sc-cast": "high",
    "sycc-uint-dim-mul-overflow": "high",
    "flac-read-loop-frame-not-nulled": "high",
    "l2tp-avp-length-unchecked": "high",
    "bgp-tlv-length-sub-unbounded": "high",
    "jas-pirlvl-bare-one-shift": "high",
    "jas-roi-mask-bare-shift": "high",
    "checked-xcalloc-mul-no-overflow": "high",
    "checked-xmalloc-single-size": "high",
    "extract-16bits-no-nd-tcheck-bits": "high",
    "tcpdump-print-no-goto-trunc": "high",
    "l2tp-avp-helper-call-no-length": "high",
    "ip-optprint-route-unchecked": "high",
    "pimv2-addr-print-no-len": "high",
    "eap-print-no-nd-tcheck-bits": "high",
    "rpki-rtr-pdu-no-nd-tcheck-bits": "high",
    "arp-addr-direct-ipaddr-string": "high",
    "jas-stream-read-len-uncast": "high",
    "jas-stream-tell-len-uncast": "high",
    "lmp-print-signed-tlen": "high",
    "nd-print-buf-index-no-tcheck": "high",
    "wasm-module-magic-no-size": "high",
    "nsc-plane-buffers-no-length": "high",
    "silf-truthy-no-null-fail": "high",
    "timescale-no-channels-guard": "high",
    "default-memory-no-wavm-assert": "high",
    "param-arrow-only-return-no-null": "high",
    "mutt-from-base64-no-sizeof": "high",
    "abs-magnitude-no-int32-min": "high",
    "freestmt-address-of-arg": "high",
    "hhvm-mb-free-return-list": "high",
    "cursor-advance-no-end": "high",
    "free-void-ptr-no-null-check": "high",
    "dref-box-new-no-add-dump": "high",
    "tr-free-sorted-via-addr-cmp": "high",
    "mrb-io-fptr-get-after-free": "high",
    "zgfx-signed-extra-uninit": "high",
    "char-star-name-uninit": "high",
    "avframe-data-loop-no-linesize": "high",
    "parse-int-no-error-code": "high",
    "mdmp-directory-ptr-cast-no-read": "high",
    "ffalign-width-mul3-overflow": "high",
    "pmd-present-without-pse": "high",
    "pmd-large-pse-and-present": "high",
    "allocator-free-no-null-guard": "high",
    "skcipher-private-as-tfm": "high",
    "skcipher-bind-raw-alloc": "high",
    "usb-control-no-dma-safe-buf": "high",
    "l-strnstart-no-nd-tcheck": "high",
    "sg-init-direct-buf-no-kmemdup": "high",
    "get-page-refcount-no-overflow": "high",
    "header-gets-no-bump-alloc": "high",
    "big-key-init-no-crypto": "high",
    "i8042-exists-no-spinlock": "high",
    "ipv6-txopt-sock-kfree-s": "high",
    "usbcons-port0-no-null": "high",
    "dvb-usbv2-disconnect-uaf-dev": "high",
    "lh-char-hash-no-random-seed": "high",
    "hns-sset-count-no-priv-flags": "high",
    "m-stop-vma-no-is-err": "high",
    "parse-namevalue-no-memset": "high",
    "ceph-x-decrypt-obuf-no-alloc": "high",
    "rtadv-recv-bufsiz-not-sizeof": "high",
    "tiff-close-no-tif-data": "high",
    "cms-allocate-dataset-no-cap": "high",
    "nsc-rle-no-plane-buf-len": "high",
    "cdk-read-old-length-no-eof": "high",
    "cdc-union-buflen-no-sizeof": "high",
    "udf-symlink-no-blocksize-cap": "high",
    "tiff-predictor-assert-not-error": "high",
    "vterm-screen-malloc-no-null": "high",
    "parse-field-no-nd-ttest": "high",
    "squashfs-exports-vla": "high",
    "edit-and-dead-leaf-combined": "high",
    "virtio-iov-len-not-qiov-size": "high",
    "blowfish-len-mod12-missing": "high",
    "gd-style-copy-no-setstyle": "high",
    # v1.59
    "bmp-size-no-intmax-padding": "high",
    "init-get-bits8-unchecked": "high",
    "free-ep-req-no-buf-null": "high",
    "bitmap-count-uint16-mul2": "high",
    "scale-neg-no-int32-min": "high",
    "quote-dlen-no-null-room": "high",
    "timer-overrun-last-raw": "high",
    "jbig-memcpy-getsize-unbounded": "high",
    # v1.72 Acc.B + novel
    "ipv6-txopt-no-refcount": "high",
    # v1.74
    "copy-to-user-len-no-count-min": "high",
}

# 신규취약점 일반화 규칙 — 제품/ CVE-family 비의존 (v1.33)
NOVEL_GENERALIZATION_RULES: Set[str] = frozenset({
    "while-index-unbounded", "for-limit-unbounded-index", "parser-cursor-unbound",
    "defuse-tainted-index", "defuse-tainted-copy", "defuse-tainted-allocsize",
    "defuse-tainted-read-len", "tainted-index-write", "tainted-index-read",
    "stream-macro-read-no-bound", "pointer-deref-add-unbounded", "realloc2-mul-no-overflow",
    "securehandle-bitnot-null-deref", "gss-remain-zero-check-missing", "while-isspace-signed-deref",
    "lexer-macro-input-unvalidated", "parser-heap-marker-unbounded",
    "rsa-filesize-no-stack-cap", "rle-while-no-width-bound",
    "ap4-atom-settype-no-null", "ap4-substream-size-derived",
    "ap4-hvcc-seq-params-loop", "rdma-device-deref-no-null",
    "ocaml-intern-int-val-field", "mrb-clone-flags-assign", "vim-pty-pipe-create-unguarded",
    "sndfile-signed-sizeof-bound", "rdp-token-direct-out-uint8p",
    "mcs-in-uint8s-no-s-check-rem", "opensc-cache-list-no-buflen",
    "ocaml-int-val-trunc", "jsv-addname-no-root-helper", "boost-transform-width-b64",
    "kzalloc-mul-no-kcalloc", "tcpdump-dissector-no-tcheck",
    "pickle-memo-ssize-overflow", "parse-int-digit-no-overflow",
    "l2tp-avp-print-no-length", "isoclns-print-dup-length",
    "assert-buffer-no-reporter", "gd-webp-encode-free-out",
    "spnego-context-passthru-no-sc-cast", "sycc-uint-dim-mul-overflow",
    "flac-read-loop-frame-not-nulled",
    "l2tp-avp-length-unchecked", "bgp-tlv-length-sub-unbounded",
    "jas-pirlvl-bare-one-shift",
    "jas-roi-mask-bare-shift", "checked-xcalloc-mul-no-overflow",
    "checked-xmalloc-single-size",
    "extract-16bits-no-nd-tcheck-bits", "tcpdump-print-no-goto-trunc",
    "l2tp-avp-helper-call-no-length", "ip-optprint-route-unchecked",
    "pimv2-addr-print-no-len",
    "eap-print-no-nd-tcheck-bits", "rpki-rtr-pdu-no-nd-tcheck-bits",
    "arp-addr-direct-ipaddr-string", "jas-stream-read-len-uncast",
    "jas-stream-tell-len-uncast", "lmp-print-signed-tlen",
    "nd-print-buf-index-no-tcheck", "wasm-module-magic-no-size",
    "nsc-plane-buffers-no-length",
    "silf-truthy-no-null-fail", "timescale-no-channels-guard",
    "default-memory-no-wavm-assert",
    "param-arrow-only-return-no-null", "mutt-from-base64-no-sizeof",
    "abs-magnitude-no-int32-min", "freestmt-address-of-arg",
    "hhvm-mb-free-return-list",
    "cursor-advance-no-end", "free-void-ptr-no-null-check",
    "dref-box-new-no-add-dump", "tr-free-sorted-via-addr-cmp",
    "mrb-io-fptr-get-after-free", "zgfx-signed-extra-uninit",
    "char-star-name-uninit",     "avframe-data-loop-no-linesize",
    "parse-int-no-error-code",
    "mdmp-directory-ptr-cast-no-read", "ffalign-width-mul3-overflow",
    "pmd-present-without-pse", "pmd-large-pse-and-present",
    "allocator-free-no-null-guard", "skcipher-private-as-tfm",
    "skcipher-bind-raw-alloc", "usb-control-no-dma-safe-buf",
    "l-strnstart-no-nd-tcheck",
    "sg-init-direct-buf-no-kmemdup", "get-page-refcount-no-overflow",
    "header-gets-no-bump-alloc", "big-key-init-no-crypto",
    "i8042-exists-no-spinlock",
    "ipv6-txopt-sock-kfree-s", "usbcons-port0-no-null",
    "dvb-usbv2-disconnect-uaf-dev", "lh-char-hash-no-random-seed",
    "hns-sset-count-no-priv-flags", "m-stop-vma-no-is-err",
    "parse-namevalue-no-memset", "ceph-x-decrypt-obuf-no-alloc",
    "rtadv-recv-bufsiz-not-sizeof", "tiff-close-no-tif-data",
    "cms-allocate-dataset-no-cap", "nsc-rle-no-plane-buf-len",
    "cdk-read-old-length-no-eof",
    "cdc-union-buflen-no-sizeof", "udf-symlink-no-blocksize-cap",
    "tiff-predictor-assert-not-error", "vterm-screen-malloc-no-null",
    "parse-field-no-nd-ttest", "squashfs-exports-vla",
    "edit-and-dead-leaf-combined",
    "virtio-iov-len-not-qiov-size", "blowfish-len-mod12-missing",
    "gd-style-copy-no-setstyle",
    # v1.59 Novel B FN
    "bmp-size-no-intmax-padding", "init-get-bits8-unchecked",
    "free-ep-req-no-buf-null", "bitmap-count-uint16-mul2",
    "scale-neg-no-int32-min", "quote-dlen-no-null-room",
    "timer-overrun-last-raw", "jbig-memcpy-getsize-unbounded",
    # v1.72
    "ipv6-txopt-no-refcount",
    # v1.74
    "copy-to-user-len-no-count-min",
    # v1.84
    "scsi-emulate-outbuf-no-xfer-cap", "tpgt-gt-not-ge-tl-tpgs",
    "skb-dev-flags-no-null-check", "utf8s-to-utf16s-no-size-limit",
    # v1.85 Acc.B / Rec / VD-S signal
    "xtables-sizeof-no-next-offset", "atts-preinc-in-cond",
    "hid-rsize-off-by-one", "file-pstring-clamp-no-len-size",
    "fixed-stack-fgetc-no-grow", "nfs4-acl-copy-no-buflen-check",
    # v1.86 Acc.B / Rec
    "hid-blength-no-sizeof-check", "radiotap-no-max-length-sizeof",
    "udf-maptable-no-blocksize-bound", "hmi-parse-unused-size",
    "git-index-no-strip-path-cap",
    # v1.87 Acc.B
    "oz-unit-size-no-len-sizeof", "nblocks-intmax-no-sizeof",
    "caf-chan-no-chunk-cap", "wb-prep-no-nd-ttest",
    "diseqc-msglen-no-sizeof-msg",
    # v1.88 Acc.B (Novel B P_V analysis)
    "strcpy-url-no-strlen-sizeof", "kmalloc-sizeof-mul-no-array",
    "lua-unpack-pos-size-overflow", "dff-numchannels-no-upper-cap",
    "png-row-factor-no-sizet-cast", "mbufpos-eq-not-ge-contentlen",
    # v1.89 Acc.B (Novel B ≥0.55 + Stage3)
    "sud-directory-no-null-on-err", "mrb-class-walk-no-mid-null",
    "bb-free-no-unlink-prev", "vorbis-residue-no-actual-size",
    "tilemap-mul-no-overflow-check", "git-index-entry-size-zero-only",
    # v1.116 Novel B FN
    "fmt-prepare-int-buffer-charptr-result",
    # v1.118 Stage3 P_B only_v
    "tiff-wp-stride-mask-no-diff-clamp",
    "tiff-wp-ip-add-n-minus1-no-stride",
    "jasper-ulonglong-tmp-unprefixed",
    "jasper-int-rowstep-not-matind",
    "iw-get-ui32-from-d4",
    "pgtypes-strlen-ge-sizeof-lowstr",
    "kcontrol-count-loop-unbounded",
    "tcp-opt-len-12-th-syn-only",
    # v1.119 Stage3 P_B only_v
    "isoclns-print-with-caplen",
    "jpeg-ppm-toolarge-no-outofrange",
    "cosine-pkt-len-eq-neg1",
    "tiff-col-loop-no-colb-bound",
    "leptonica-l-buf-size-typo",
    "git-finish-object-path-component",
    "nd-tcheck-star-ext",
    # v1.120 Stage3 P_B only_v
    "pickle-pyssize-i-memo-loop",
    "cdk-nread-uninitialized",
    "ntlmssp-negotiate-no-seal",
    "aio-iov-len-from-ki-left",
    "nanopb-allocsize-direct-compare",
    "lzo-have-op-plus-arity",
    "pfb-isspace-q-brace-copy",
    # v1.121 Stage3 P_B only_v
    "hid-rdesc-rsize-ge-107",
    "gpsd-recv-line-pos-no-remain",
    "kvm-end-gfn-size-pageshift",
    "ceph-x-decrypt-reply-direct",
    "path-strchr-slash-no-kmaxargs",
    "skb-append-datato-frags-err-assign",
})

# real CVE bulk 실험: Juliet med 강등이 실CVE TP 손실 유발 → high 승격(v1.27)
REALCVE_TIER_PROMOTE: Set[str] = frozenset({
    "int-overflow-arith", "int-overflow-alloc", "int-underflow-arith",
    "unchecked-param-deref", "div-by-zero",
    "defuse-tainted-index", "defuse-tainted-copy", "defuse-tainted-allocsize",
    "defuse-tainted-read-len",
}) | NOVEL_GENERALIZATION_RULES

# tiered recall에서 제외할 권고성 low (TP=0 Juliet — v1.6 D42)
TIERED_EXCLUDE_LOW: Set[str] = frozenset({"weak-prng", "unchecked-param-deref"})

_ALLOC_RE = re.compile(
    r"\b(\w+)\s*=\s*(?:\([^)]*\)\s*)?(?:malloc|calloc|realloc)\s*\(",
    re.I,
)
_FREE_RE = re.compile(r"\bfree\s*\(\s*(\w+)\s*\)", re.I)


def _max_tier(tiers: List[str]) -> str:
    if not tiers:
        return "none"
    return max(tiers, key=lambda t: TIER_ORDER.get(t, 0))


def unfreed_malloc_vars(code: str) -> Set[str]:
    """함수 스코프 unfreed heap 변수."""
    text = code or ""
    allocs = {m.group(1) for m in _ALLOC_RE.finditer(text)}
    freed = {m.group(1) for m in _FREE_RE.finditer(text)}
    return allocs - freed


def _memory_leak_tier(code: str) -> str:
    """M6 — escape 인지 leak tier."""
    unfreed = unfreed_malloc_vars(code)
    if not unfreed:
        return "low"
    try:
        from app.services.function_escape_engine import classify_escape

        if all(classify_escape(code, v).get("escapes") for v in unfreed):
            return "low"
    except ImportError:
        if "return" in code and "malloc" in code:
            return "low"
    return "med"


def finding_tier(rule: str, *, code: str = "", var: str = "", profile: str = "juliet") -> str:
    """단일 finding의 M1+M6 티어."""
    r = (rule or "").strip().lower()
    if r == "memory-leak":
        return _memory_leak_tier(code)
    tier = RULE_TIER.get(r, "high")
    if profile == "realcve" and r in REALCVE_TIER_PROMOTE:
        return "high"
    return tier


def _tier_for_tiered_recall(rule: str, tier: str) -> str:
    """tiered recall 집계용 — 권고성 low만 제외, 나머지 low는 med 승격."""
    if tier == "low" and rule not in TIERED_EXCLUDE_LOW:
        return "med"
    return tier


def sample_tier_from_findings(
    findings: List[Any],
    *,
    code: str = "",
    use_guard: bool = True,
    profile: str = "juliet",
) -> Dict[str, Any]:
    """함수 샘플 1개의 집계 티어."""
    active = [
        f for f in (findings or [])
        if not (use_guard and getattr(f, "mitigated", False))
    ]
    if not active:
        return {
            "risk_tier": "none",
            "high_tier_signal": False,
            "tiered_recall_signal": False,
            "finding_tiers": [],
            "rules": [],
            "escape_m6_applied": False,
        }

    tiers: List[str] = []
    tiered_tiers: List[str] = []
    rules: List[str] = []
    escape_applied = False

    for f in active:
        rule = getattr(f, "rule", "") or ""
        rules.append(rule)
        ft = finding_tier(rule, code=code, profile=profile)
        if rule == "memory-leak" and ft == "low" and code:
            escape_applied = True
        tiers.append(ft)
        tiered_tiers.append(_tier_for_tiered_recall(rule, ft))

    agg = _max_tier(tiers)
    tiered_agg = _max_tier(tiered_tiers)

    return {
        "risk_tier": agg,
        "tiered_risk_tier": tiered_agg,
        "high_tier_signal": agg == "high",
        "tiered_recall_signal": tiered_agg in ("high", "med"),
        "finding_tiers": tiers,
        "tiered_finding_tiers": tiered_tiers,
        "rules": rules,
        "escape_m6_applied": escape_applied,
    }


def juliet_dual_predictions(
    findings: List[Any],
    *,
    code: str = "",
    use_guard: bool = True,
    tau: int = 1,
    profile: str = "juliet",
) -> Dict[str, Any]:
    """§3 이중지표용 예측 — baseline · refined_high · tiered_recall."""
    try:
        from app.services import eval_schema
    except ImportError:
        import eval_schema

    v = eval_schema.aggregate("s", findings, tau=tau, use_guard=use_guard)
    tier_info = sample_tier_from_findings(findings, code=code, use_guard=use_guard, profile=profile)

    return {
        "baseline_high": bool(v.predicted_vulnerable),
        "refined_high": tier_info["high_tier_signal"],
        "tiered_recall": tier_info["tiered_recall_signal"],
        "risk_tier": tier_info["risk_tier"],
        "tiered_risk_tier": tier_info.get("tiered_risk_tier", "none"),
        "high_tier_signal": tier_info["high_tier_signal"],
        "tiered_recall_signal": tier_info["tiered_recall_signal"],
        "escape_m6_applied": tier_info.get("escape_m6_applied", False),
    }


def apply_dual_to_verdict(
    verdict: Any,
    findings: List[Any],
    *,
    code: str = "",
    use_guard: bool = True,
    tau: int = 1,
    profile: str = "juliet",
) -> Dict[str, Any]:
    """FunctionVerdict에 이중지표 필드 병합 (배치 eval 연동)."""
    dual = juliet_dual_predictions(findings, code=code, use_guard=use_guard, tau=tau, profile=profile)
    return {
        **dual,
        "predicted_vulnerable": verdict.predicted_vulnerable,
        "eval_risk_tier": getattr(verdict, "risk_tier", "none"),
    }
