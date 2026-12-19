# -*- coding: utf-8 -*-
"""Bench2 memory-operation coverage audit (dev/val only; BENCH2_PROTOCOL_v0.3 design stage).

Phase 1: inventory of MVAM v1.164 rule ids (semantic_engine) by operation family and generality, plus
         Track A suppression entries and empirical firing on the split.
Phase 2: lexical memory-operation extraction on vulnerable (V) and patched (B) functions; operation families
         on lines changed by the fix (diff used as an analysis oracle only, never as detector input);
         CWE x family and MVAM pair class x family matrices; warning-patch relatedness; failure-stage
         decomposition (no operation at the fix / operation missed / guard not recognised / unrelated warning).
"""
from __future__ import annotations

import argparse
import csv
import difflib
import json
import pickle
import re
import sys
from collections import Counter, defaultdict
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
import run_paper1_v078_review_experiments as V  # noqa: E402

V.SAST_RESTORED_DEFAULT = False
ROOT = HERE.parents[2]
SPLITS = HERE.parent / "datasets" / "bench2"
RES = HERE.parent / "results"
SE_SRC = HERE.parents[1] / "backend" / "app" / "services" / "semantic_engine.py"

FAMILIES = ("string_api", "memcopy_api", "array_index", "pointer_deref", "alloc", "free_lifetime", "int_size", "user_call")

GENERIC_RULES = {
    "alloc-size-no-sizeof", "alloca-escape", "array-shift-after-resize", "bounds-arithmetic-flip", "buffer-overread-size",
    "buffer-underread", "buffer-underwrite", "check-after-use", "conversion-len-unbounded", "defuse-tainted-allocsize",
    "defuse-tainted-copy", "defuse-tainted-index", "defuse-tainted-read-len", "delete-non-heap", "div-by-zero",
    "double-free", "err-ptr-deref", "fixed-array-index-unbounded", "for-limit-unbounded-index", "free-non-heap",
    "free-void-ptr-no-null-check", "ghidra-null-page", "ghidra-oob-read", "ghidra-oob-write", "int-overflow-alloc",
    "int-overflow-arith", "int-underflow-arith", "kmalloc-no-init", "memcpy-type-overrun", "memcpy-var-len-unbounded",
    "memory-leak", "mul-buffer-size", "null-deref", "off-by-one-compare", "off-by-one-loop", "oob-read", "oob-write",
    "parser-cursor-unbound", "pointer-deref-add-unbounded", "pointer-len-copy-unbounded", "realloc-loss",
    "realloc-mul-no-overflow", "realloc2-mul-no-overflow", "recursive-copy-alias", "recursive-copy-double-free",
    "signed-length-bypass", "signed-size-noguard", "sscanf-unbounded", "stack-ptr-unbounded-fill",
    "stream-length-unvalidated", "strdup-assign-no-null-check", "strncpy-no-null-term", "tainted-allocsize",
    "tainted-copy", "tainted-index", "tainted-index-read", "tainted-index-write", "tainted-read-len", "toctou-macro",
    "unbounded-copy-loop", "uncapped-length-memset", "unchecked-malloc-deref", "unchecked-param-deref",
    "uncontrolled-format", "uninit-iov-buffer", "uninit-var-use", "use-after-free", "weak-prng", "while-index-unbounded",
    "wrong-struct-field",
}

RULE_FAMILY = [
    ("free_lifetime", r"use-after|uaf|double-free|free|leak|delete|refcount|realloc-loss|dangling"),
    ("pointer_deref", r"null|deref|err-ptr"),
    ("string_api", r"strcpy|strcat|strncat|strncpy|sprintf|snprintf|sscanf|fscanf|gets|format|strdup|strlen|lowstr"),
    ("memcopy_api", r"memcpy|memmove|memset|copy|read-len|copy-to-user"),
    ("alloc", r"alloc|kmalloc|kzalloc|calloc"),
    ("int_size", r"overflow|underflow|signed|div-by-zero|int32|intmax|mul|trunc|uint|shift|cast"),
    ("array_index", r"index|oob|bound|off-by-one|loop|len|size|cursor|tcheck|offset|overread|underread|underwrite|remain|cap|limit"),
]
RULE_STYLE = [
    ("dataflow", r"tainted|defuse"),
    ("lifecycle", r"use-after|double-free|free|leak|delete|realloc-loss"),
    ("api_name", r"memcpy|strcpy|strncpy|strncat|sscanf|fscanf|snprintf|strdup|kmalloc|alloc|copy-to-user|memset"),
]


def rule_family(r: str) -> str:
    return next((f for f, p in RULE_FAMILY if re.search(p, r)), "other")


def rule_style(r: str) -> str:
    return next((s for s, p in RULE_STYLE if re.search(p, r)), "structural")


KW = {"if", "for", "while", "switch", "return", "sizeof", "else", "do", "case", "goto", "defined", "typeof", "__attribute__"}
P_STRING = re.compile(r"\b(strcpy|strcat|strncpy|strncat|sprintf|vsprintf|snprintf|vsnprintf|gets|sscanf|strdup|strndup|strlcpy|strlcat|wcscpy)\s*\(")
P_MEM = re.compile(r"\b(memcpy|memmove|memset|bcopy|copy_from_user|copy_to_user|fread|recv|recvfrom|read|skb_copy_bits|__copy_from_user|get_user|put_user)\s*\(")
P_ALLOC = re.compile(r"\b(\w*alloc\w*|new\b|\w*_new|strdup|av_malloc\w*|g_new0?)\s*[\(\[<]")
P_FREE = re.compile(r"\b(free|kfree|vfree|kvfree|\w+_free|\w+_unref|\w+_put|\w+_release|\w+_destroy)\s*\(|\bdelete\s*(\[\s*\])?")
P_INT = re.compile(r"\*\s*sizeof\b|sizeof\s*\([^)]*\)\s*\*|\b\w*(len|size|count|num|width|height|offset|off|pos)\w*\s*[-+*]\s*\w|"
                   r"[-+*]\s*\w*(len|size|count|num|width|height)\w*\b|<<|\(\s*(unsigned|int|size_t|u?int\d+_t|u\d+|s\d+)\s*\)")
P_CALL = re.compile(r"\b([A-Za-z_]\w*)\s*\(")


def strip_comments(code: str) -> str:
    code = re.sub(r"/\*.*?\*/", lambda m: "\n" * m.group(0).count("\n"), code, flags=re.S)
    return re.sub(r"//[^\n]*", "", code)


def line_ops(line: str) -> set:
    ops = set()
    if P_STRING.search(line):
        ops.add("string_api")
    if P_MEM.search(line):
        ops.add("memcopy_api")
    for m in re.finditer(r"\[([^\[\]]+)\]", line):
        if not re.fullmatch(r"\s*(\d+|[A-Z_][A-Z0-9_]*)?\s*", m.group(1)):
            ops.add("array_index")
            break
    if "->" in line or re.search(r"(^|[=(,;!&|+\-]\s*|return\s+)\*\s*\(?[A-Za-z_]", line):
        ops.add("pointer_deref")
    if P_ALLOC.search(line):
        ops.add("alloc")
    if P_FREE.search(line):
        ops.add("free_lifetime")
    if P_INT.search(line):
        ops.add("int_size")
    known = P_STRING.pattern + P_MEM.pattern
    for m in P_CALL.finditer(line):
        n = m.group(1)
        if n not in KW and not re.search(rf"\b{re.escape(n)}\b", known) and not re.match(r"\w*alloc|free|kfree", n):
            ops.add("user_call")
            break
    return ops


def fn_ops(code: str) -> Counter:
    c = Counter()
    for l in strip_comments(code).splitlines():
        for o in line_ops(l):
            c[o] += 1
    return c


def changed_lines(a: list, b: list):
    va, vb = set(), set()
    for tag, i1, i2, j1, j2 in difflib.SequenceMatcher(None, a, b, autojunk=False).get_opcodes():
        if tag in ("replace", "delete"):
            va.update(range(i1 + 1, i2 + 1))
        if tag in ("replace", "insert"):
            vb.update(range(j1 + 1, j2 + 1))
    return va, vb


FIX_TYPES = ("lock_or_refcount", "guard_added", "free_or_lifetime", "call_site_change", "constant_or_size",
             "type_change", "rename_or_refactor_only", "other")
P_LOCK = re.compile(r"\b\w*(lock|unlock|mutex|rcu_read|rcu_assign|synchronize_rcu|refcount|kref|atomic_(inc|dec)|sem_|down_read|up_read|down_write|up_write)\w*\s*\(|\b\w+_(get|put|ref|unref|hold)\s*\(")
P_GUARD = re.compile(r"\b(if|while)\s*\(.*(<|>|==|!=|!\s*\w|\bNULL\b|\bnullptr\b)|\bassert\w*\s*\(|\b(BUG|WARN)_ON\w*\s*\(|\bunlikely\s*\(|\b(min|max|min_t|clamp)\w*\s*\(")
P_TYPE = re.compile(r"\b(unsigned|signed|size_t|ssize_t|u?int\d+_t|u\d+|s\d+|long|short|int|char)\b")


def _tokens(s: str) -> list:
    return re.findall(r"[A-Za-z_]\w*|\d+\w*|\S", s)


def fix_types(a_clean: list, b_clean: list, cv: set, cb: set) -> set:
    """Multi-label fix type from the changed lines (analysis oracle only)."""
    dl = [a_clean[i - 1] for i in sorted(cv) if i <= len(a_clean)]
    il = [b_clean[i - 1] for i in sorted(cb) if i <= len(b_clean)]
    dl_t = [l for l in dl if l.strip()]
    il_t = [l for l in il if l.strip()]
    if not dl_t and not il_t:
        return {"other"}
    ft = set()
    if any(P_LOCK.search(l) for l in il_t + dl_t):
        ft.add("lock_or_refcount")
    if any(P_GUARD.search(l) for l in il_t) and len([l for l in il_t if P_GUARD.search(l)]) > len([l for l in dl_t if P_GUARD.search(l)]) - 1:
        ft.add("guard_added")
    if any(P_FREE.search(l) or re.search(r"=\s*NULL\s*;", l) for l in il_t + dl_t):
        ft.add("free_or_lifetime")
    ta, tb = [_tokens(l) for l in dl_t], [_tokens(l) for l in il_t]
    calls_a = {m.group(1) for l in dl_t for m in P_CALL.finditer(l) if m.group(1) not in KW}
    calls_b = {m.group(1) for l in il_t for m in P_CALL.finditer(l) if m.group(1) not in KW}
    if (calls_a or calls_b) and (calls_a != calls_b or (calls_a & calls_b)) and not ft & {"guard_added"}:
        ft.add("call_site_change")
    nums_a = {t for l in ta for t in l if re.fullmatch(r"\d+\w*|[A-Z_][A-Z0-9_]{2,}", t)}
    nums_b = {t for l in tb for t in l if re.fullmatch(r"\d+\w*|[A-Z_][A-Z0-9_]{2,}", t)}
    if nums_a != nums_b and (len(dl_t) == len(il_t)):
        ft.add("constant_or_size")
    ty_a = [t for l in ta for t in l if P_TYPE.fullmatch(t)]
    ty_b = [t for l in tb for t in l if P_TYPE.fullmatch(t)]
    if ty_a != ty_b and len(dl_t) == len(il_t):
        ft.add("type_change")
    if len(dl_t) == len(il_t) and not ft:
        shape = lambda toks: [("ID" if re.fullmatch(r"[A-Za-z_]\w*", t) and t not in KW else t) for t in toks]
        if all(shape(x) == shape(y) for x, y in zip(ta, tb)):
            ft.add("rename_or_refactor_only")
    return ft or {"other"}


def primary_fix_type(ft: set) -> str:
    return next(t for t in FIX_TYPES if t in ft)


def near(line: int, s: set, d=1) -> bool:
    return any(line + k in s for k in range(-d, d + 1))


def rule_inventory() -> dict:
    s = SE_SRC.read_text(encoding="utf-8")
    rules = sorted(set(re.findall(r'"([a-z][a-z0-9]*(?:-[a-z0-9]+)+)"', s)))
    inv = {}
    for r in rules:
        inv[r] = {"family": rule_family(r), "style": rule_style(r), "generic": r in GENERIC_RULES}
    return inv


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--split", default="val", choices=["dev", "val", "test_T"])
    a = ap.parse_args()
    rows = [json.loads(l) for l in (SPLITS / f"{a.split}.jsonl").open(encoding="utf-8")]
    samples = V.RC.filter_memory(V.RC.load_realcve(str(ROOT / "tmp" / "bench2" / f"{a.split}_realcve.json")))
    cache = pickle.loads((V.CACHE / f"bench2_{a.split}.pkl").read_bytes())
    fm = V.build_fm(samples, cache, ("cppcheck", "patterns"))
    cls = V.score(samples, fm, use_guard=True)["_cls"]
    side = {(s.pair, s.label): s for s in samples}

    inv = rule_inventory()
    fired = Counter()
    fired_projects = defaultdict(set)

    pres = Counter()
    cwe_fam = defaultdict(Counter)
    pc_fam = defaultdict(Counter)
    pc_n = Counter()
    stage = defaultdict(Counter)
    rel = Counter()
    pc_fix = defaultdict(Counter)
    nomem_fix = Counter()
    fix_rows = []
    for i, r in enumerate(rows):
        key = f"{r['cve']}_{i}"
        if key not in cls:
            continue
        c = cls[key]
        pc_n[c] += 1
        sv, sb = side[(key, "vulnerable")], side[(key, "benign")]
        a_lines = Path(sv.path).read_text(encoding="utf-8", errors="replace").splitlines()
        b_lines = Path(sb.path).read_text(encoding="utf-8", errors="replace").splitlines()
        a_clean, b_clean = strip_comments("\n".join(a_lines)).splitlines(), strip_comments("\n".join(b_lines)).splitlines()
        ov, ob = fn_ops("\n".join(a_lines)), fn_ops("\n".join(b_lines))
        for side_name, o in (("V", ov), ("B", ob)):
            for f in FAMILIES:
                pres[(side_name, f)] += o[f] > 0
            pres[(side_name, "strcpy_or_memcpy")] += bool(re.search(r"\b(strcpy|memcpy)\s*\(", "\n".join(a_lines if side_name == "V" else b_lines)))
            pres[(side_name, "no_memory_operation")] += not any(o[f] for f in FAMILIES if f != "user_call")
        cv, cb = changed_lines(a_lines, b_lines)
        touched = set()
        for ln in cv:
            if ln <= len(a_clean):
                touched |= line_ops(a_clean[ln - 1])
        for ln in cb:
            if ln <= len(b_clean):
                touched |= line_ops(b_clean[ln - 1])
        mem_touched = touched - {"user_call"}
        ftypes = fix_types(a_clean, b_clean, cv, cb)
        pft = primary_fix_type(ftypes)
        cwe = next((x for x in r["cwes"] if x in V.RC.MEMORY_CWES), r["cwes"][0])
        for f in (mem_touched or {"none_memory_op"}):
            cwe_fam[cwe][f] += 1
            pc_fam[c][f] += 1
        pc_fix[c][pft] += 1
        if not mem_touched:
            nomem_fix[pft] += 1
        fix_rows.append({"pair": key, "cve": r["cve"], "class": c, "fix_types": sorted(ftypes), "primary": pft,
                         "families_at_fix": sorted(mem_touched)})
        for f in fm[sv.id]:
            fired[f.rule] += 1
            fired_projects[f.rule].add(r["project"])
        for f in fm[sb.id]:
            fired[f.rule] += 1
            fired_projects[f.rule].add(r["project"])

        v_rel = [f for f in fm[sv.id] if near(int(f.line), cv)]
        b_rel = [f for f in fm[sb.id] if near(int(f.line), cb)]
        b_unrel = [f for f in fm[sb.id] if not near(int(f.line), cb)]
        rel[(c, "V_findings")] += len(fm[sv.id])
        rel[(c, "V_findings_spatially_matched_to_fix")] += len(v_rel)
        rel[(c, "B_findings")] += len(fm[sb.id])
        rel[(c, "B_findings_spatially_unmatched")] += len(b_unrel)

        if c == "P_B":
            st = "no_classified_memory_operation_at_fix" if not mem_touched else "classified_operation_at_fix_not_flagged"
        elif c == "P_V":
            if not v_rel:
                st = "V_flags_spatially_unmatched_to_fix"
            elif b_unrel and not b_rel:
                st = "fix_site_cleared_but_spatially_unmatched_B_flags_remain"
            elif b_rel and not b_unrel:
                st = "fix_site_still_flagged_in_B"
            else:
                st = "fix_site_still_flagged_and_spatially_unmatched_B_flags"
        elif c == "P_C":
            st = "V_flag_spatially_matched_to_fix" if v_rel else "V_flag_spatially_unmatched_to_fix"
        else:
            st = "reversed"
        stage[c][st] += 1

    n = len(cls)
    gen = sum(v["generic"] for v in inv.values())
    fam_inv = Counter(v["family"] for v in inv.values())
    style_inv = Counter(v["style"] for v in inv.values())
    fired_generic = sum(v for k, v in fired.items() if k in GENERIC_RULES)
    out = {
        "split": a.split, "pairs": n, "pair_classes_mvam_v1164": dict(pc_n),
        "rule_inventory": {"semantic_rule_ids": len(inv), "generic": gen, "specialised": len(inv) - gen,
                           "by_family": dict(fam_inv), "by_matching_style": dict(style_inv),
                           "track_a_suppression_entries": len(V.TA.TRACK_A_ENTRIES),
                           "external": "cppcheck 2.21.0 --enable=all, memory-CWE ids only"},
        "rule_firing_on_split": {"findings_total": sum(fired.values()), "share_from_generic_rules": round(fired_generic / max(sum(fired.values()), 1), 4),
                                 "distinct_rules_fired": len(fired),
                                 "specialised_rules_fired": sorted(k for k in fired if k not in GENERIC_RULES and k != "cppcheck"),
                                 "top_rules": fired.most_common(20)},
        "operation_presence_rate": {f"{s}:{f}": round(v / n, 4) for (s, f), v in sorted(pres.items())},
        "pair_class_by_touched_family": {c: dict(v) for c, v in pc_fam.items()},
        "warning_patch_relatedness": {f"{c}:{k}": v for (c, k), v in sorted(rel.items())},
        "failure_stage": {c: dict(v) for c, v in stage.items()},
        "fix_type_primary_by_pair_class": {c: dict(v) for c, v in pc_fix.items()},
        "fix_type_primary_when_no_classified_memory_op_at_fix": dict(nomem_fix),
        "definitions": {
            "spatial_match": "finding line within +-1 line of a line changed by the fix (V: deleted/replaced; B: inserted/replaced)",
            "spatially_unmatched": "not spatially matched; may still be semantically related (e.g., guard added before an unchanged sink)",
            "fix_type": "lexical multi-label classification of changed lines; primary = first of " + ", ".join(FIX_TYPES),
        },
        "rules": inv,
    }
    (RES / f"bench2_operation_inventory_{a.split}.json").write_text(json.dumps(out, indent=1), encoding="utf-8")
    fams = list(FAMILIES[:-1]) + ["none_memory_op"]
    with (RES / f"bench2_operation_cwe_matrix_{a.split}.csv").open("w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["cwe"] + fams)
        for cwe in sorted(cwe_fam, key=lambda k: -sum(cwe_fam[k].values())):
            w.writerow([cwe] + [cwe_fam[cwe][f] for f in fams])
    with (RES / f"bench2_pairclass_operation_matrix_{a.split}.csv").open("w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["pair_class", "pairs"] + fams + [f"fix:{t}" for t in FIX_TYPES])
        for c in ("P_C", "P_V", "P_B", "P_R"):
            w.writerow([c, pc_n[c]] + [pc_fam[c][f] for f in fams] + [pc_fix[c][t] for t in FIX_TYPES])
    (RES / f"bench2_fix_types_{a.split}.jsonl").write_text("\n".join(json.dumps(x) for x in fix_rows), encoding="utf-8")
    print(json.dumps({k: out[k] for k in ("split", "pairs", "warning_patch_relatedness", "failure_stage",
                                          "fix_type_primary_by_pair_class", "fix_type_primary_when_no_classified_memory_op_at_fix")}, indent=1))
    rf = out["rule_firing_on_split"]
    print("fired:", rf["findings_total"], "generic share", rf["share_from_generic_rules"], "distinct", rf["distinct_rules_fired"],
          "specialised fired", len(rf["specialised_rules_fired"]))
    print("top:", rf["top_rules"][:12])


if __name__ == "__main__":
    main()
