"""MV-SG-01: Semgrep — Ghidra pseudo-C·소스 위험 API 패턴 (OSS, 무료)."""
from __future__ import annotations

import json
import os
import re
import subprocess
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional

from app.config import settings
from app.services.tools_engine import detect_semgrep

MVAM_ROOT = Path(__file__).resolve().parents[3]
DEFAULT_RULES = MVAM_ROOT / "tools" / "semgrep" / "rules" / "mvam-memory.yaml"

BUILTIN_PATTERNS: Dict[str, tuple] = {
    "mvam.strcpy": ("ERROR", "CWE-120", r"\bstrcpy\s*\("),
    "mvam.gets": ("ERROR", "CWE-242", r"\bgets\s*\("),
    "mvam.sprintf-no-fmt": ("WARNING", "CWE-120", r"\bsprintf\s*\("),
    "mvam.strcat": ("ERROR", "CWE-120", r"\bstrcat\s*\("),
    "mvam.printf-user-fmt": ("ERROR", "CWE-134", r"\bprintf\s*\(\s*\w+\s*\)"),
    "mvam.free-then-use": ("ERROR", "CWE-416", r"\bfree\s*\([^)]+\)"),
}


@dataclass
class SemgrepFinding:
    rule_id: str
    message: str
    severity: str
    line: int
    cwe: str = ""
    path: str = ""


@dataclass
class SemgrepResult:
    success: bool
    findings: List[SemgrepFinding] = field(default_factory=list)
    rules_path: str = ""
    engine: str = "semgrep"
    mock: bool = False
    error: Optional[str] = None


def rules_path() -> Path:
    env = os.environ.get("MVAM_SEMGREP_RULES", "")
    if env and Path(env).exists():
        return Path(env)
    return DEFAULT_RULES


def _builtin_scan(text: str, file_path: str) -> SemgrepResult:
    findings: List[SemgrepFinding] = []
    for rule_id, (sev, cwe, pat) in BUILTIN_PATTERNS.items():
        for i, line in enumerate(text.splitlines(), 1):
            if re.search(pat, line):
                findings.append(
                    SemgrepFinding(
                        rule_id=rule_id,
                        message=f"[builtin] {rule_id}",
                        severity=sev,
                        line=i,
                        cwe=cwe,
                        path=file_path,
                    )
                )
    return SemgrepResult(
        success=bool(findings),
        findings=findings,
        rules_path=str(rules_path()),
        engine="semgrep-builtin",
        mock=True,
    )


def run_on_file(target: Path, *, config: Optional[Path] = None) -> SemgrepResult:
    if not target.exists():
        return SemgrepResult(success=False, error="file not found")

    # v1.66: batch Acc.B KPI — skip native semgrep (Windows hang) when set
    if os.environ.get("MVAM_SEMGREP_BUILTIN", "").strip() in ("1", "true", "yes"):
        try:
            text = target.read_text(encoding="utf-8", errors="replace")
        except OSError as e:
            return SemgrepResult(success=False, error=str(e))
        return _builtin_scan(text, str(target))

    cfg = config or rules_path()
    info = detect_semgrep()
    if not info.available:
        try:
            text = target.read_text(encoding="utf-8", errors="replace")
        except OSError as e:
            return SemgrepResult(success=False, error=str(e))
        return _builtin_scan(text, str(target))

    cmd = [info.path or "semgrep", "--config", str(cfg), "--json", "--quiet", str(target)]
    if info.note == "python -m semgrep":
        cmd = [info.path, "-m", "semgrep", "--config", str(cfg), "--json", "--quiet", str(target)]

    creationflags = subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0
    try:
        proc = subprocess.Popen(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            creationflags=creationflags,
        )
        try:
            stdout, stderr = proc.communicate(timeout=25)
        except subprocess.TimeoutExpired:
            # Windows: kill process tree (semgrep-core grandchildren otherwise linger)
            if os.name == "nt":
                subprocess.run(
                    ["taskkill", "/F", "/T", "/PID", str(proc.pid)],
                    capture_output=True,
                    creationflags=creationflags,
                )
                for _im in ("semgrep-core.exe", "osemgrep.exe", "pysemgrep.exe", "semgrep.exe"):
                    subprocess.run(
                        ["taskkill", "/F", "/IM", _im],
                        capture_output=True,
                        creationflags=creationflags,
                    )
            else:
                proc.kill()
            try:
                proc.communicate(timeout=5)
            except Exception:
                pass
            text = target.read_text(encoding="utf-8", errors="replace")
            return _builtin_scan(text, str(target))
        proc = type("P", (), {"stdout": stdout, "stderr": stderr, "returncode": proc.returncode})()
    except (OSError, subprocess.SubprocessError) as e:
        text = target.read_text(encoding="utf-8", errors="replace")
        return _builtin_scan(text, str(target))

    raw = (proc.stdout or "").strip()
    if not raw:
        return SemgrepResult(success=False, findings=[], rules_path=str(cfg), engine="semgrep")

    try:
        data = json.loads(raw)
    except json.JSONDecodeError:
        text = target.read_text(encoding="utf-8", errors="replace")
        return _builtin_scan(text, str(target))

    findings: List[SemgrepFinding] = []
    for item in data.get("results", []):
        extra = item.get("extra", {})
        meta = extra.get("metadata", {})
        cwe = meta.get("cwe", "")
        if isinstance(cwe, list):
            cwe = cwe[0] if cwe else ""
        findings.append(
            SemgrepFinding(
                rule_id=item.get("check_id", "semgrep"),
                message=extra.get("message", item.get("check_id", "")),
                severity=str(extra.get("severity", "WARNING")).upper(),
                line=int(item.get("start", {}).get("line", 0)),
                cwe=str(cwe),
                path=item.get("path", str(target)),
            )
        )

    return SemgrepResult(
        success=bool(findings),
        findings=findings,
        rules_path=str(cfg),
        engine="semgrep",
    )


def run_on_source_and_decompile(
    source_path: Path,
    decompile_path: Optional[Path] = None,
) -> SemgrepResult:
    """소스 + Ghidra decompile에 Semgrep 적용 (문서 Ghidra+Semgrep 파이프라인)."""
    merged: List[SemgrepFinding] = []
    rules = str(rules_path())
    engines: List[str] = []

    for label, path in (("source", source_path), ("decompile", decompile_path)):
        if path is None or not path.exists():
            continue
        r = run_on_file(path)
        engines.append(r.engine)
        for f in r.findings:
            f.rule_id = f"{label}:{f.rule_id}"
            merged.append(f)

    if not merged and not any(p and p.exists() for p in (source_path, decompile_path)):
        return SemgrepResult(success=False, error="no input files")

    return SemgrepResult(
        success=bool(merged),
        findings=merged,
        rules_path=rules,
        engine="semgrep" if "semgrep" in engines else (engines[0] if engines else "semgrep-builtin"),
        mock=any("builtin" in e for e in engines),
    )


def semgrep_result_to_dict(result: SemgrepResult) -> Dict[str, Any]:
    cwes = sorted({f.cwe for f in result.findings if f.cwe})
    return {
        "success": result.success,
        "engine": result.engine,
        "mock": result.mock,
        "rules_path": result.rules_path,
        "MVAM_SEMGREP_FINDINGS": len(result.findings),
        "MVAM_SEMGREP_CWE": cwes,
        "findings_count": len(result.findings),
        "findings": [
            {
                "rule_id": f.rule_id,
                "message": f.message,
                "severity": f.severity,
                "line": f.line,
                "cwe": f.cwe,
                "path": f.path,
            }
            for f in result.findings[:25]
        ],
        "error": result.error,
    }


def automation_status() -> Dict[str, Any]:
    info = detect_semgrep()
    rp = rules_path()
    return {
        "available": info.available,
        "path": info.path,
        "rules": str(rp),
        "rules_exist": rp.exists(),
        "mode": "semgrep" if info.available else "builtin-fallback",
        "cli": ["semgrep --config <rules.yaml> --json <file>"],
        "markers": ["MVAM_SEMGREP_FINDINGS", "MVAM_SEMGREP_CWE"],
        "note": info.note or "pip install semgrep",
        "bug_bounty_use": "Ghidra decompile + pattern rules (HN Security pipeline)",
    }
