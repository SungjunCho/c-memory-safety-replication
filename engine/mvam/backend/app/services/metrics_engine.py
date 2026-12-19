# ============================================================================
# [SHARED MODULE · 교육↔연구 공유] 이 파일은 교육 모듈과 논문 실험 양쪽에서 사용됩니다.
# 수정 규칙: (1) 기존 함수 삭제/치환 금지(추가는 파일 끝에 append) (2) 병합 시 파일 잘림(truncation) 주의
#           (3) 변경 후 `python scripts/test_eval_modules.py` 및 `python scripts/check_shared_modules.py` 통과
#           (4) 지침 `엔진기능개선_기록지침` §6-B 준수. 관련코드: MV-EVAL 파이프라인.
# ============================================================================
"""MV-EVAL metrics_engine: 논문급 지표(공유). 순수 파이썬.
식별(Acc/Pre/Rec/F1/Acc.V/Acc.B), 분류(top1/macro-F1), pair-wise(P-C/V/B/R),
VD-Score(FPR<=r 하 FNR), 부트스트랩 CI, 혼동행렬."""
from __future__ import annotations
import random
from typing import Any, Dict, List, Callable, Tuple
try:
    from app.services import cwe_map
except ImportError:
    import cwe_map

def identification(labels: Dict[str, bool], preds: Dict[str, bool]) -> Dict:
    TP=FP=FN=TN=0
    for k, gold in labels.items():
        p = preds.get(k, False)
        if gold and p: TP+=1
        elif gold and not p: FN+=1
        elif (not gold) and p: FP+=1
        else: TN+=1
    P = TP/(TP+FP) if TP+FP else 0.0
    R = TP/(TP+FN) if TP+FN else 0.0
    F1 = 2*P*R/(P+R) if P+R else 0.0
    acc = (TP+TN)/(TP+TN+FP+FN) if labels else 0.0
    accB = TN/(TN+FP) if TN+FP else 0.0
    return dict(TP=TP, FP=FP, FN=FN, TN=TN, Acc=round(acc,3), Pre=round(P,3),
                Rec=round(R,3), F1=round(F1,3), AccV=round(R,3), AccB=round(accB,3))

def classification(gold: Dict[str, str], pred_cwes: Dict[str, List[str]],
                   relaxed: bool = True) -> Dict:
    vuln = [k for k,g in gold.items() if g and g!="none"]
    if not vuln: return dict(top1=0.0, macroF1=0.0)
    correct = sum(1 for k in vuln if cwe_map.match(pred_cwes.get(k,[]), gold[k], relaxed))
    # macro-F1 over CWE classes
    classes = set(gold[k] for k in vuln)
    f1s=[]
    for c in classes:
        tp=sum(1 for k in vuln if gold[k]==c and cwe_map.match(pred_cwes.get(k,[]),c,relaxed))
        fp=sum(1 for k in vuln if gold[k]!=c and c in (pred_cwes.get(k,[]) or []))
        fn=sum(1 for k in vuln if gold[k]==c and not cwe_map.match(pred_cwes.get(k,[]),c,relaxed))
        P=tp/(tp+fp) if tp+fp else 0; R=tp/(tp+fn) if tp+fn else 0
        f1s.append(2*P*R/(P+R) if P+R else 0)
    return dict(top1=round(correct/len(vuln),3), macroF1=round(sum(f1s)/len(f1s),3) if f1s else 0.0)

def pairwise(pairs: Dict[str, Dict[str, bool]]) -> Dict:
    PC=PV=PB=PR=0
    for _, d in pairs.items():
        v=d.get("vulnerable"); b=d.get("benign")
        if v is None or b is None: continue
        if v and not b: PC+=1
        elif v and b: PV+=1
        elif (not v) and (not b): PB+=1
        else: PR+=1
    n=PC+PV+PB+PR
    return dict(P_C=PC, P_V=PV, P_B=PB, P_R=PR, pairs=n, P_C_rate=round(PC/n,3) if n else 0.0)

def vd_score(labels: Dict[str,bool], scores: Dict[str,float], r: float = 0.05) -> Dict:
    """FPR<=r 를 만족하는 임계에서의 FNR(미탐율). scores 높을수록 취약."""
    benign=[scores.get(k,0) for k,g in labels.items() if not g]
    vulns=[scores.get(k,0) for k,g in labels.items() if g]
    if not benign or not vulns: return dict(VD_S=None, thr=None, FPR=None)
    thrs=sorted(set(list(scores.values())+[0]), reverse=True)
    best=None
    for t in thrs:
        fp=sum(1 for s in benign if s>=t); fpr=fp/len(benign)
        if fpr<=r:
            fn=sum(1 for s in vulns if s<t); fnr=fn/len(vulns)
            best=(round(fnr,3), t, round(fpr,3))
    if best is None: return dict(VD_S=1.0, thr=None, FPR=None)
    return dict(VD_S=best[0], thr=best[1], FPR=best[2])

def bootstrap_ci(labels: Dict[str,bool], preds: Dict[str,bool],
                 metric: str = "F1", n: int = 1000, seed: int = 42) -> Tuple[float,float]:
    keys=list(labels.keys()); rnd=random.Random(seed); vals=[]
    for _ in range(n):
        samp=[rnd.choice(keys) for _ in keys]
        lab={f"{i}":labels[k] for i,k in enumerate(samp)}
        prd={f"{i}":preds.get(k,False) for i,k in enumerate(samp)}
        vals.append(identification(lab,prd)[metric])
    vals.sort()
    lo=vals[int(0.025*len(vals))]; hi=vals[int(0.975*len(vals))-1]
    return (round(lo,3), round(hi,3))

def localization(gold_lines, pred_lines, tol: int = 0) -> dict:
    """라인 단위 로컬라이제이션: 예측 라인이 정답 라인의 ±tol 내면 hit."""
    ids = [k for k in gold_lines if gold_lines.get(k)]
    if not ids: return dict(hit_rate=0.0, n=0)
    hit = 0
    for k in ids:
        gset = gold_lines[k]; pset = pred_lines.get(k, set())
        if any(any(abs(p-g) <= tol for p in pset) for g in gset):
            hit += 1
    return dict(hit_rate=round(hit/len(ids), 3), n=len(ids), hits=hit)

def region_localization(gold_ranges, pred_lines) -> dict:
    """함수(영역) 단위 로컬라이제이션 — 전체-바이너리 디컴파일(Track B)용.
    gold_ranges: {sample_id: (start_line, end_line)} 취약 함수 라인범위,
    pred_lines : {sample_id: set(line)} 도구 예측 라인. 예측이 범위 내면 hit."""
    ids = [k for k in gold_ranges if gold_ranges.get(k)]
    if not ids:
        return dict(hit_rate=0.0, n=0)
    hit = 0
    for k in ids:
        lo, hi = gold_ranges[k]
        if any(lo <= p <= hi for p in pred_lines.get(k, set())):
            hit += 1
    return dict(hit_rate=round(hit / len(ids), 3), n=len(ids), hits=hit)


def identification_dual(
    labels: Dict[str, bool],
    preds_high: Dict[str, bool],
    preds_tiered: Dict[str, bool],
) -> Dict[str, Any]:
    """§3 이중 지표 — High-tier(정밀도) vs Tiered recall(High+Med, 신규탐지 트리아지)."""
    return {
        "high_tier": identification(labels, preds_high),
        "tiered_recall": identification(labels, preds_tiered),
    }

import math as _math

def mcnemar(labels: dict, preds_a: dict, preds_b: dict) -> dict:
    """McNemar 쌍체 유의성 검정 — 두 설정(예: guard OFF vs ON)의 정오답 변화가 유의한가.
    n01=A오답·B정답, n10=A정답·B오답. 연속성 보정 χ²(df=1) → p값(erfc)."""
    n01 = n10 = 0
    for k, y in labels.items():
        a = (preds_a.get(k) == y); b = (preds_b.get(k) == y)
        if (not a) and b: n01 += 1
        elif a and (not b): n10 += 1
    disc = n01 + n10
    if disc == 0:
        return dict(n01=0, n10=0, chi2=0.0, p_value=1.0, significant=False, improved=False)
    chi2 = (abs(n01 - n10) - 1) ** 2 / disc
    p = _math.erfc(_math.sqrt(chi2 / 2.0))
    return dict(n01=n01, n10=n10, chi2=round(chi2, 3), p_value=round(p, 5),
                significant=bool(p < 0.05), improved=bool(n01 > n10))

def per_cwe(gold_cwe: dict, labels: dict, preds: dict) -> dict:
    """CWE 클래스별 재현율(취약 샘플 기준) — 어느 취약유형에서 탐지가 잘/안 되는지."""
    from collections import defaultdict
    tot = defaultdict(int); hit = defaultdict(int)
    for k, y in labels.items():
        if not y:
            continue
        c = gold_cwe.get(k, "none")
        tot[c] += 1
        if preds.get(k):
            hit[c] += 1
    return {c: {"n": tot[c], "recall": round(hit[c] / tot[c], 3)} for c in sorted(tot)}


# ── SCIE primary KPI helpers (PrimeVul VD-S / Acc.B; append-only) ─────────────
# Default FPR budgets: 0.5% · 1% · 5% (PrimeVul-style operating points).
SCIE_VD_RATES = (0.005, 0.01, 0.05)


def vd_score_curve(
    labels: Dict[str, bool],
    scores: Dict[str, float],
    rates: Tuple[float, ...] = SCIE_VD_RATES,
) -> Dict[str, Any]:
    """Multi-threshold VD-Score: FNR@(FPR≤r) for each r in rates.

    Lower VD_S is better (fewer missed vulns at a fixed false-positive budget).
    Also returns Recall@r = 1 − FNR for paper tables.
    """
    by_r: Dict[str, Any] = {}
    for r in rates:
        one = vd_score(labels, scores, r=float(r))
        vd = one.get("VD_S")
        key = f"FPR_le_{str(r).replace('.', 'p')}"
        # normalize keys: 0.005 → FPR_le_0p005, 0.01 → FPR_le_0p01, 0.05 → FPR_le_0p05
        if isinstance(r, float):
            key = "FPR_le_" + format(r, "g").replace(".", "p")
        entry = dict(one)
        if vd is not None and isinstance(vd, (int, float)):
            entry["Recall_at_r"] = round(1.0 - float(vd), 3)
        else:
            entry["Recall_at_r"] = None
        entry["r"] = r
        by_r[key] = entry
    # Convenience aliases used in papers / CLI
    aliases = {}
    for r, alias in ((0.005, "VD_S_0p5pct"), (0.01, "VD_S_1pct"), (0.05, "VD_S_5pct")):
        one = vd_score(labels, scores, r=r)
        aliases[alias] = one.get("VD_S")
        aliases[alias.replace("VD_S_", "Recall_")] = (
            round(1.0 - float(one["VD_S"]), 3)
            if isinstance(one.get("VD_S"), (int, float))
            else None
        )
    return {
        "by_r": by_r,
        "rates": list(rates),
        "primary_r": 0.05,
        "VD_S": vd_score(labels, scores, r=0.05).get("VD_S"),  # backward-compat primary
        **aliases,
    }


def pair_acc_b(pairwise_metrics: Dict[str, Any]) -> Dict[str, Any]:
    """PrimeVul Acc.B from pairwise dict (P_C / pairs).

    Distinct from identification['AccB'] which is specificity TN/(TN+FP).
    """
    n = int(pairwise_metrics.get("pairs") or 0)
    pc = int(pairwise_metrics.get("P_C") or 0)
    return {
        "Acc.B": round(pc / n, 4) if n else None,
        "pairs_ok": pc,
        "pairs_total": n,
        "P_C": pc,
        "P_V": pairwise_metrics.get("P_V"),
        "P_B": pairwise_metrics.get("P_B"),
        "P_R": pairwise_metrics.get("P_R"),
        "note": "PrimeVul pair-wise: vuln=TP and patched=TN",
    }


def scie_primary_kpis(
    identification: Dict[str, Any],
    pairwise_metrics: Dict[str, Any],
    vd_curve: Dict[str, Any],
) -> Dict[str, Any]:
    """SCIE-facing KPI package: Acc.B & VD-S primary, F1 secondary."""
    accb = pair_acc_b(pairwise_metrics)
    return {
        "schema": "scie-primary-kpis-v1",
        "primary": {
            "Acc.B": accb["Acc.B"],
            "Acc.B_pairs_ok": accb["pairs_ok"],
            "Acc.B_pairs_total": accb["pairs_total"],
            "VD_S_0p5pct": vd_curve.get("VD_S_0p5pct"),
            "VD_S_1pct": vd_curve.get("VD_S_1pct"),
            "VD_S_5pct": vd_curve.get("VD_S_5pct"),
            "Recall_0p5pct": vd_curve.get("Recall_0p5pct"),
            "Recall_1pct": vd_curve.get("Recall_1pct"),
            "Recall_5pct": vd_curve.get("Recall_5pct"),
        },
        "secondary": {
            "F1": identification.get("F1"),
            "Pre": identification.get("Pre"),
            "Rec": identification.get("Rec"),
            "FP": identification.get("FP"),
            "FN": identification.get("FN"),
            "AccB_specificity": identification.get("AccB"),
        },
        "pairwise": accb,
        "vd_score_curve": vd_curve,
        "kpi_priority": ["Acc.B", "VD_S@FPR≤0.5%/1%/5%", "F1"],
    }
