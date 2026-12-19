import json
import os
import shutil
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional

from app.config import settings

MVAM_ROOT = Path(__file__).resolve().parents[3]
TOOLS_ROOT = MVAM_ROOT / "tools"
MANIFEST_PATH = TOOLS_ROOT / "manifest.json"

# mvam/tools 표준 경로 (설치 스크립트와 동일)
MVAM_TOOL_PATHS = {
    "x64dbg": TOOLS_ROOT / "x64dbg" / "release" / "x32" / "x32dbg.exe",
    "ghidra_home": TOOLS_ROOT / "ghidra",
    "ghidra_headless": TOOLS_ROOT / "ghidra" / "support" / "analyzeHeadless.bat",
    "drmemory": TOOLS_ROOT / "drmemory" / "bin" / "drmemory.exe",
    "cppcheck": TOOLS_ROOT / "cppcheck" / "cppcheck.exe",
    "rabin2": TOOLS_ROOT / "radare2" / "rabin2.exe",
    "ropper": TOOLS_ROOT / "python" / "venv" / "Scripts" / "ropper.exe",
    "flawfinder": TOOLS_ROOT / "python" / "venv" / "Scripts" / "flawfinder.exe",
    "semgrep": TOOLS_ROOT / "python" / "venv" / "Scripts" / "semgrep.exe",
    "winafl": TOOLS_ROOT / "winafl" / "winafl-fuzz.exe",
    "volatility3": TOOLS_ROOT / "python" / "venv" / "Scripts" / "vol.exe",
    "clang": TOOLS_ROOT / "clang" / "bin" / "clang.exe",
}


@dataclass
class ToolInfo:
    id: str
    name: str
    available: bool
    path: Optional[str] = None
    note: Optional[str] = None


def tools_root() -> Path:
    env = os.environ.get("MVAM_TOOLS_ROOT")
    if env and Path(env).exists():
        return Path(env)
    return TOOLS_ROOT


def _mvam_path(key: str) -> Optional[Path]:
    root = tools_root()
    mapping = {
        "x64dbg": root / "x64dbg" / "release" / "x32" / "x32dbg.exe",
        "ghidra_home": root / "ghidra",
        "ghidra_headless": root / "ghidra" / "support" / "analyzeHeadless.bat",
        "drmemory": root / "drmemory" / "bin" / "drmemory.exe",
        "cppcheck": root / "cppcheck" / "cppcheck.exe",
        "rabin2": root / "radare2" / "rabin2.exe",
        "ropper": root / "python" / "venv" / "Scripts" / "ropper.exe",
        "flawfinder": root / "python" / "venv" / "Scripts" / "flawfinder.exe",
        "semgrep": root / "python" / "venv" / "Scripts" / "semgrep.exe",
        "winafl": root / "winafl" / "winafl-fuzz.exe",
        "volatility3": root / "python" / "venv" / "Scripts" / "vol.exe",
        "clang": root / "clang" / "bin" / "clang.exe",
    }
    p = mapping.get(key)
    return p if p and p.exists() else None


def load_manifest() -> Dict[str, Any]:
    if MANIFEST_PATH.exists():
        try:
            return json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
        except json.JSONDecodeError:
            pass
    return {"tools_root": str(TOOLS_ROOT), "tools": {}}


def detect_x64dbg() -> ToolInfo:
    env = os.environ.get("MVAM_X64DBG_PATH") or settings.x64dbg_path
    if env and Path(env).exists():
        return ToolInfo("x64dbg", "x64dbg", True, env, "MVAM_X64DBG_PATH")
    local = _mvam_path("x64dbg")
    if local:
        return ToolInfo("x64dbg", "x64dbg", True, str(local), "mvam/tools")
    return ToolInfo("x64dbg", "x64dbg", False, note="scripts/install-tools.ps1 실행 필요")


def detect_ghidra() -> ToolInfo:
    env = os.environ.get("MVAM_GHIDRA_HOME") or settings.ghidra_home
    if env:
        headless = Path(env) / "support" / "analyzeHeadless.bat"
        if headless.exists():
            return ToolInfo("ghidra", "Ghidra analyzeHeadless", True, str(headless), "MVAM_GHIDRA_HOME")
    local = _mvam_path("ghidra_headless")
    if local:
        return ToolInfo("ghidra", "Ghidra analyzeHeadless", True, str(local), "mvam/tools")
    return ToolInfo("ghidra", "Ghidra analyzeHeadless", False, note="scripts/install-tools.ps1 실행 필요")


def detect_drmemory() -> ToolInfo:
    env = os.environ.get("MVAM_DRMEMORY_PATH") or settings.drmemory_path
    if env and Path(env).exists():
        return ToolInfo("drmemory", "Dr.Memory", True, env, "MVAM_DRMEMORY_PATH")
    local = _mvam_path("drmemory")
    if local:
        return ToolInfo("drmemory", "Dr.Memory", True, str(local), "mvam/tools(32-bit)")
    return ToolInfo("drmemory", "Dr.Memory", False, note="scripts/install-tools.ps1 실행 필요")


def detect_cppcheck() -> ToolInfo:
    env = settings.cppcheck_path or os.environ.get("MVAM_CPPCHECK_PATH", "")
    if env and Path(env).exists():
        return ToolInfo("cppcheck", "cppcheck", True, env, "MVAM_CPPCHECK_PATH")
    local = _mvam_path("cppcheck")
    if local:
        return ToolInfo("cppcheck", "cppcheck", True, str(local), "mvam/tools")
    found = shutil.which("cppcheck")
    if found:
        return ToolInfo("cppcheck", "cppcheck", True, found, "PATH")
    return ToolInfo("cppcheck", "cppcheck", False, note="scripts/install-tools.ps1 실행 필요")


def _which_or_local(key: str, env_name: str, settings_val: str = "") -> Optional[str]:
    env = os.environ.get(env_name) or settings_val
    if env and Path(env).exists():
        return env
    local = _mvam_path(key)
    if local:
        return str(local)
    return shutil.which(key.replace("_", "")) or shutil.which(key)


def detect_rabin2() -> ToolInfo:
    p = _which_or_local("rabin2", "MVAM_RABIN2_PATH")
    if p:
        return ToolInfo("rabin2", "rabin2 (radare2)", True, p, "binary recon")
    found = shutil.which("rabin2")
    if found:
        return ToolInfo("rabin2", "rabin2 (radare2)", True, found, "PATH")
    return ToolInfo(
        "rabin2",
        "rabin2 (radare2)",
        False,
        note="winget Radare2.Radare2 or pe-native fallback",
    )


def detect_ropper() -> ToolInfo:
    p = _which_or_local("ropper", "MVAM_ROPPER_PATH")
    if p:
        return ToolInfo("ropper", "Ropper", True, p, "ROP gadgets")
    found = shutil.which("ropper")
    if found:
        return ToolInfo("ropper", "Ropper", True, found, "PATH")
    return ToolInfo("ropper", "Ropper", False, note="pip install ropper (free)")


def detect_flawfinder() -> ToolInfo:
    p = _which_or_local("flawfinder", "MVAM_FLAWFINDER_PATH")
    if p:
        return ToolInfo("flawfinder", "Flawfinder", True, p, "CWE static")
    found = shutil.which("flawfinder")
    if found:
        return ToolInfo("flawfinder", "Flawfinder", True, found, "PATH")
    try:
        import flawfinder  # noqa: F401

        return ToolInfo("flawfinder", "Flawfinder", True, sys.executable, "python -m flawfinder")
    except ImportError:
        pass
    return ToolInfo("flawfinder", "Flawfinder", False, note="pip install flawfinder (GPL, free)")


def detect_appverif() -> ToolInfo:
    env = os.environ.get("MVAM_APPVERIF_PATH", "")
    if env and Path(env).exists():
        return ToolInfo("appverif", "Application Verifier", True, env, "MVAM_APPVERIF_PATH")
    candidates = [
        Path(r"C:\Program Files (x86)\Windows Kits\10\Debuggers\x64\appverif.exe"),
        Path(r"C:\Program Files (x86)\Application Verifier\appverif.exe"),
    ]
    for c in candidates:
        if c.exists():
            return ToolInfo("appverif", "Application Verifier", True, str(c), "Windows SDK")
    found = shutil.which("appverif")
    if found:
        return ToolInfo("appverif", "Application Verifier", True, found, "PATH")
    return ToolInfo("appverif", "Application Verifier", False, note="Windows SDK (free)")


def detect_semgrep() -> ToolInfo:
    p = _which_or_local("semgrep", "MVAM_SEMGREP_PATH")
    if p:
        return ToolInfo("semgrep", "Semgrep", True, p, "pattern rules")
    found = shutil.which("semgrep")
    if found:
        return ToolInfo("semgrep", "Semgrep", True, found, "PATH")
    py = _mvam_path("semgrep")
    if py:
        return ToolInfo("semgrep", "Semgrep", True, str(py), "mvam/tools")
    try:
        import semgrep  # noqa: F401

        return ToolInfo("semgrep", "Semgrep", True, sys.executable, "python -m semgrep")
    except ImportError:
        pass
    return ToolInfo("semgrep", "Semgrep", False, note="pip install semgrep (free OSS)")


def detect_volatility3() -> ToolInfo:
    p = _mvam_path("volatility3")
    if p and Path(p).exists():
        return ToolInfo("volatility3", "Volatility 3", True, p, "memory forensics")
    py = tools_root() / "python" / "venv" / "Scripts" / "vol.exe"
    if py.exists():
        return ToolInfo("volatility3", "Volatility 3", True, str(py), "mvam/tools")
    try:
        import volatility3  # noqa: F401

        return ToolInfo("volatility3", "Volatility 3", True, sys.executable, "python vol.exe")
    except ImportError:
        pass
    return ToolInfo("volatility3", "Volatility 3", False, note="pip install volatility3 (free OSS)")


def detect_angr() -> ToolInfo:
    from app.services.angr_engine import detect_angr as _detect_angr

    d = _detect_angr()
    return ToolInfo(
        "angr",
        "angr",
        bool(d.get("available")),
        d.get("path"),
        d.get("mode", "builtin"),
    )


def detect_aflplusplus() -> ToolInfo:
    from app.services.aflplusplus_engine import detect_aflplusplus as _detect

    d = _detect()
    return ToolInfo(
        "aflplusplus",
        "AFL++",
        bool(d.get("available")),
        d.get("path"),
        d.get("mode", "fallback"),
    )


def detect_clang() -> ToolInfo:
    from app.services.asan_engine import detect_clang as _detect_clang

    d = _detect_clang()
    return ToolInfo(
        "clang",
        "Clang/ASan",
        bool(d.get("available")),
        d.get("path"),
        d.get("version") or "ASan build",
    )


def detect_winafl() -> ToolInfo:
    p = _which_or_local("winafl", "MVAM_WINAFL_PATH")
    if p:
        return ToolInfo("winafl", "WinAFL", True, p, "Windows coverage fuzzer")
    for name in ("winafl-fuzz.exe", "afl-fuzz.exe"):
        local = tools_root() / "winafl" / name
        if local.exists():
            return ToolInfo("winafl", "WinAFL", True, str(local), "mvam/tools")
    found = shutil.which("winafl-fuzz")
    if found:
        return ToolInfo("winafl", "WinAFL", True, found, "PATH")
    return ToolInfo("winafl", "WinAFL", False, note="WinAFL + DynamoRIO in tools/winafl")


def detect_pe_native() -> ToolInfo:
    return ToolInfo("pe_native", "PE Native Analyzer", True, "builtin", "no install — always on")


def list_tools() -> List[ToolInfo]:
    return [
        detect_x64dbg(),
        detect_ghidra(),
        detect_drmemory(),
        detect_cppcheck(),
        detect_rabin2(),
        detect_ropper(),
        detect_flawfinder(),
        detect_semgrep(),
        detect_volatility3(),
        detect_angr(),
        detect_aflplusplus(),
        detect_clang(),
        detect_winafl(),
        detect_appverif(),
        detect_pe_native(),
    ]


def detect_docker_tool() -> ToolInfo:
    from app.services.docker_engine import detect_docker

    d = detect_docker()
    return ToolInfo(
        "docker",
        "Docker Sandbox",
        d.available,
        path=d.version,
        note=d.note or ("image ready" if d.image_ready else "see docker/images/*.tar"),
    )


def detect_vmware_tool() -> ToolInfo:
    from app.services.vmware_engine import detect_vmware

    v = detect_vmware()
    return ToolInfo(
        "vmware",
        "VMware Sandbox",
        v.available,
        path=v.vmx_path,
        note=v.note or ("vm ready" if v.vm_ready else "setup-vmware-lab.ps1"),
    )


def tools_status() -> Dict[str, Any]:
    tools = list_tools()
    docker = detect_docker_tool()
    vmware = detect_vmware_tool()
    tools.extend([docker, vmware])
    return {
        "tools_root": str(tools_root()),
        "manifest": MANIFEST_PATH.exists(),
        "tools": [
            {
                "id": t.id,
                "name": t.name,
                "available": t.available,
                "path": t.path,
                "note": t.note,
            }
            for t in tools
        ],
        "ready_for_enhanced_dynamic": detect_x64dbg().available,
        "ready_for_headless_static": detect_ghidra().available,
        "ready_for_runtime_memcheck": detect_drmemory().available,
        "ready_for_binary_recon": detect_rabin2().available or detect_pe_native().available,
        "ready_for_rop_analysis": detect_ropper().available,
        "ready_for_flawfinder": detect_flawfinder().available,
        "ready_for_semgrep": detect_semgrep().available,
        "ready_for_winafl": detect_winafl().available,
        "ready_for_volatility3": detect_volatility3().available,
        "ready_for_angr": detect_angr().available,
        "ready_for_aflplusplus": detect_aflplusplus().available,
        "ready_for_clang": detect_clang().available,
        "ready_for_asan": detect_clang().available,
        "ready_for_tool_control": True,
        "tool_control_api": "/api/tools/control",
        "ready_for_appverif": detect_appverif().available,
        "ready_for_docker_labs": docker.available or settings.docker_mock,
        "ready_for_vmware_labs": (vmware.available and vmware.path is not None) or settings.vmware_mock,
    }


def resolved_tool_paths() -> Dict[str, Optional[str]]:
    gh = detect_ghidra()
    return {
        "tools_root": str(tools_root()),
        "x64dbg": detect_x64dbg().path,
        "ghidra_home": str(Path(gh.path).parent.parent) if gh.path else None,
        "drmemory": detect_drmemory().path,
        "cppcheck": detect_cppcheck().path,
        "rabin2": detect_rabin2().path,
        "ropper": detect_ropper().path,
        "flawfinder": detect_flawfinder().path,
        "semgrep": detect_semgrep().path,
        "winafl": detect_winafl().path,
        "volatility3": detect_volatility3().path,
        "angr": detect_angr().path,
        "aflplusplus": detect_aflplusplus().path,
        "clang": detect_clang().path,
        "appverif": detect_appverif().path,
    }
