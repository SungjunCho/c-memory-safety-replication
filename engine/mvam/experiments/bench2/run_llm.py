# -*- coding: utf-8 -*-
"""Bench2: LLM baseline (single function, no counterpart / diff / label), BENCH2_PROTOCOL_v0.3.

Backends: ollama (local), openai, anthropic (keys from environment only). Responses are cached per
(model, prompt version, function sha) in tmp/bench2/llm_cache/<model>.jsonl so runs can resume.
Prompt and parser were fixed on the val sample; test_T runs on its test_TP pairs (sealing lifted, BENCH2_PROTOCOL_v0.4).
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import random
import re
import sys
import time
import urllib.request
from collections import Counter
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
SPLITS = HERE.parent / "datasets" / "bench2"
CACHE_DIR = ROOT / "tmp" / "bench2" / "llm_cache"
OUT_DIR = HERE.parent / "results"
SEALED = {"test_T": "ce22fa984f4675e287e039e0a69835a994520cf4522e168a11fe6cef07687220"}
SEED = 42
MAX_CHARS = 16000

_TASK = ("You are a security expert reviewing C/C++ code.\n"
         "Does the following function contain a memory-safety vulnerability (for example buffer overflow, "
         "out-of-bounds read or write, integer overflow or underflow leading to memory corruption, use-after-free, "
         "double free, NULL pointer dereference, or memory leak)?\n")
PROMPTS = {
    "p1": _TASK + "Answer with exactly one word: YES or NO.\n\n```c\n{code}\n```",
    "p2": _TASK + ("Rate the likelihood that it is vulnerable on a scale from 0 (certainly safe) to 9 "
                   "(certainly vulnerable). Answer with a single digit only.\n\n```c\n{code}\n```"),
}
PROMPT_VERSION = "p1"
THRESHOLD = 5


def parse(text: str):
    t = (text or "").strip().upper()
    if PROMPT_VERSION == "p2":
        m = re.search(r"\d", t)
        return None if not m else int(m.group(0)) >= THRESHOLD
    m = re.search(r"\b(YES|NO)\b", t)
    return None if not m else m.group(1) == "YES"


def truncate(code: str) -> tuple[str, bool]:
    return (code, False) if len(code) <= MAX_CHARS else (code[:MAX_CHARS], True)


def call_ollama(model: str, prompt: str) -> str:
    body = {"model": model, "prompt": prompt, "stream": False,
            "options": {"temperature": 0, "seed": SEED, "num_ctx": 8192, "num_predict": 8}}
    req = urllib.request.Request("http://127.0.0.1:11434/api/generate", data=json.dumps(body).encode(),
                                 headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=900) as r:
        return json.loads(r.read())["response"]


def call_openai(model: str, prompt: str) -> str:
    body = {"model": model, "messages": [{"role": "user", "content": prompt}], "temperature": 0, "max_tokens": 8}
    req = urllib.request.Request("https://api.openai.com/v1/chat/completions", data=json.dumps(body).encode(),
                                 headers={"Content-Type": "application/json",
                                          "Authorization": f"Bearer {os.environ['OPENAI_API_KEY']}"})
    with urllib.request.urlopen(req, timeout=300) as r:
        d = json.loads(r.read())
    return d["choices"][0]["message"]["content"]


def call_anthropic(model: str, prompt: str) -> str:
    body = {"model": model, "max_tokens": 8, "temperature": 0, "messages": [{"role": "user", "content": prompt}]}
    req = urllib.request.Request("https://api.anthropic.com/v1/messages", data=json.dumps(body).encode(),
                                 headers={"Content-Type": "application/json", "anthropic-version": "2023-06-01",
                                          "x-api-key": os.environ["ANTHROPIC_API_KEY"]})
    with urllib.request.urlopen(req, timeout=300) as r:
        d = json.loads(r.read())
    return "".join(b.get("text", "") for b in d["content"])


BACKENDS = {"ollama": call_ollama, "openai": call_openai, "anthropic": call_anthropic}


def val_sample(rows, n_pairs=200):
    by = {}
    for r in rows:
        by.setdefault(r["cve"], []).append(r)
    cves = sorted(by)
    random.Random(SEED).shuffle(cves)
    out = []
    for c in cves:
        if len(out) >= n_pairs:
            break
        out += by[c][: n_pairs - len(out)]
    return out


def cluster_ci(cls: dict, cve_of: dict, n_boot=2000):
    by = {}
    for p, c in cls.items():
        by.setdefault(cve_of[p], []).append(c == "P_C")
    g = list(by.values())
    rng = random.Random(SEED)
    bs = sorted(sum(sum(x) for x in pick) / sum(len(x) for x in pick)
                for pick in ([g[rng.randrange(len(g))] for _ in g] for _ in range(n_boot)))
    return [round(bs[int(0.025 * n_boot)], 4), round(bs[int(0.975 * n_boot) - 1], 4)]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--backend", default="ollama", choices=list(BACKENDS))
    ap.add_argument("--model", default="qwen2.5-coder:7b-instruct-q4_K_M")
    ap.add_argument("--split", default="val", choices=["val", "test_T"])
    ap.add_argument("--limit", type=int, default=0, help="first N pairs only (pilot / timing)")
    ap.add_argument("--final", action="store_true")
    ap.add_argument("--prompt", default="p1", choices=list(PROMPTS))
    ap.add_argument("--threshold", type=int, default=5, help="p2 only: flag if score >= threshold")
    a = ap.parse_args()
    global PROMPT_VERSION, THRESHOLD
    PROMPT_VERSION, THRESHOLD = a.prompt, a.threshold
    PROMPT = PROMPTS[PROMPT_VERSION]

    raw = (SPLITS / f"{a.split}.jsonl").read_bytes()
    rows = [json.loads(l) for l in raw.decode("utf-8").splitlines()]
    if a.split.startswith("test"):
        rows = [r for r in rows if r.get("test_TP")]
        subset = "test_TP"
    else:
        rows = val_sample(rows)
        subset = "val_sample200"
    if a.limit:
        rows = rows[: a.limit]

    CACHE_DIR.mkdir(parents=True, exist_ok=True)
    cache_f = CACHE_DIR / f"{re.sub(r'[^A-Za-z0-9._-]', '_', a.model)}.jsonl"
    cache = {}
    if cache_f.exists():
        for l in cache_f.open(encoding="utf-8"):
            d = json.loads(l)
            cache[(d["prompt_version"], d["sha"])] = d
    call = BACKENDS[a.backend]
    stats = Counter()
    cls, cve_of = {}, {}
    t0 = time.time()
    with cache_f.open("a", encoding="utf-8") as out:
        for i, r in enumerate(rows):
            flags = {}
            for side, code in (("vuln", r["func_before"]), ("patched", r["func_after"])):
                code, trunc = truncate(code)
                sha = hashlib.sha256(code.encode()).hexdigest()
                d = cache.get((PROMPT_VERSION, sha))
                if d is None:
                    t1 = time.time()
                    resp = call(a.model, PROMPT.format(code=code))
                    d = {"prompt_version": PROMPT_VERSION, "sha": sha, "model": a.model, "backend": a.backend,
                         "response": resp, "truncated": trunc, "seconds": round(time.time() - t1, 2),
                         "date": time.strftime("%Y-%m-%d")}
                    cache[(PROMPT_VERSION, sha)] = d
                    out.write(json.dumps(d, ensure_ascii=False) + "\n")
                    out.flush()
                p = parse(d["response"])
                stats["unparseable"] += p is None
                stats["truncated"] += d["truncated"]
                flags[side] = bool(p)
            v, b = flags["vuln"], flags["patched"]
            cls[r["id"]] = "P_C" if v and not b else "P_V" if v and b else "P_B" if not v and not b else "P_R"
            cve_of[r["id"]] = r["cve"]
            if (i + 1) % 10 == 0 or i + 1 == len(rows):
                print(f"[{time.strftime('%H:%M:%S')}] {i+1}/{len(rows)} pairs, {time.time()-t0:.0f}s", flush=True)
    c = Counter(cls.values())
    n = len(cls)
    res = {"backend": a.backend, "model": a.model, "prompt_version": PROMPT_VERSION,
           "threshold": THRESHOLD if PROMPT_VERSION == "p2" else None, "split": a.split,
           "subset": subset, "pairs": n, "Acc.B": round(c["P_C"] / n, 4), **{k: c[k] for k in ("P_C", "P_V", "P_B", "P_R")},
           "patched_flag_rate": round((c["P_V"] + c["P_R"]) / n, 4), "cve_cluster_ci95": cluster_ci(cls, cve_of),
           "unparseable": stats["unparseable"], "truncated": stats["truncated"]}
    print(json.dumps(res))
    if not a.limit:
        tag = re.sub(r"[^A-Za-z0-9._-]", "_", a.model)
        pv = PROMPT_VERSION + (f"_t{THRESHOLD}" if PROMPT_VERSION == "p2" else "")
        (OUT_DIR / f"bench2_llm_{subset}_{tag}_{pv}.json").write_text(json.dumps(res, indent=1), encoding="utf-8")


if __name__ == "__main__":
    main()
