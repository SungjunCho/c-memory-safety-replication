# ============================================================================
# [SHARED MODULE · 교육↔연구 공유] 이 파일은 교육 모듈과 논문 실험 양쪽에서 사용됩니다.
# 수정 규칙: (1) 기존 함수 삭제/치환 금지(추가는 파일 끝에 append) (2) 병합 시 파일 잘림(truncation) 주의
#           (3) 변경 후 `python scripts/test_eval_modules.py` 및 `python scripts/check_shared_modules.py` 통과
#           (4) 지침 `엔진기능개선_기록지침` §6-B 준수. 관련코드: MV-EVAL 파이프라인.
# ============================================================================
"""MV-EVAL dataset_loader: 라벨 코퍼스 로더(공유). 교육 실습셋/연구 벤치마크 공통 포맷."""
from __future__ import annotations
import csv, os
from dataclasses import dataclass
from typing import List, Optional

@dataclass
class Sample:
    id: str; path: str; cwe: str; label: str; pair: str; lexical: bool
    @property
    def is_vulnerable(self) -> bool: return self.label == "vulnerable"
    def code(self) -> str:
        try: return open(self.path, encoding="utf-8", errors="ignore").read()
        except Exception: return ""

def load_labeled_dir(labels_csv: str, base_dir: Optional[str] = None) -> List[Sample]:
    base_dir = base_dir or os.path.dirname(labels_csv)
    out=[]
    for r in csv.DictReader(open(labels_csv, encoding="utf-8")):
        out.append(Sample(r["id"], os.path.join(base_dir, r["file"]), r.get("cwe","none"),
                          r["label"], r.get("pair",r["id"]),
                          str(r.get("lexical","")).lower() in ("true","1")))
    return out


def dataset_stats(samples) -> dict:
    """데이터셋 프로파일: 구성·클래스균형·CWE분포·쌍 완전성·중복률(무결성 검증)."""
    import hashlib
    from collections import Counter, defaultdict
    n = len(samples)
    if n == 0:
        return {"n": 0}
    n_vuln = sum(1 for s in samples if s.is_vulnerable)
    cwe = Counter(s.cwe for s in samples if s.is_vulnerable and s.cwe and s.cwe != "none")
    pairs = defaultdict(set)
    for s in samples:
        pairs[s.pair].add(s.label)
    n_pairs = len(pairs)
    complete = sum(1 for v in pairs.values() if {"vulnerable", "benign"} <= v)
    hashes = Counter()
    for s in samples:
        try:
            hashes[hashlib.md5(s.code().encode("utf-8", "ignore")).hexdigest()] += 1
        except Exception:
            pass
    dup = sum(c - 1 for c in hashes.values() if c > 1)
    lex = sum(1 for s in samples if getattr(s, "lexical", False) and s.is_vulnerable)
    return {
        "n": n, "n_vulnerable": n_vuln, "n_benign": n - n_vuln,
        "class_balance": round(n_vuln / n, 3),
        "n_cwe_classes": len(cwe), "cwe_top": cwe.most_common(10),
        "n_pairs": n_pairs, "pairs_complete": complete,
        "pair_completeness": round(complete / n_pairs, 3) if n_pairs else 0.0,
        "duplicate_rate": round(dup / n, 3),
        "lexical_vuln": lex, "semantic_only_vuln": n_vuln - lex,
    }
