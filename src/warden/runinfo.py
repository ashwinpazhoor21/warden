"""Provenance for every results/ file: command, commit, date, model, machine."""

from __future__ import annotations

import hashlib
import json
import platform
import shlex
import subprocess
import sys
import time
import urllib.request
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]


def _run(*cmd: str) -> str:
    try:
        return subprocess.run(cmd, capture_output=True, text=True, check=True, cwd=ROOT).stdout.strip()
    except (OSError, subprocess.CalledProcessError):
        return "unknown"


def git_info() -> dict[str, Any]:
    return {
        "commit": _run("git", "rev-parse", "HEAD"),
        "dirty": bool(_run("git", "status", "--porcelain", "--untracked-files=no")),
    }


def machine_info() -> dict[str, Any]:
    info: dict[str, Any] = {"platform": platform.platform(), "python": platform.python_version()}
    if sys.platform == "darwin":
        info["cpu"] = _run("sysctl", "-n", "machdep.cpu.brand_string")
        mem = _run("sysctl", "-n", "hw.memsize")
        info["memory_gb"] = int(mem) // 2**30 if mem.isdigit() else "unknown"
    return info


def ollama_model_info(base_url: str, model: str) -> dict[str, Any]:
    """Details Ollama reports for the model (quantization, size), plus its server version."""
    root = base_url.removesuffix("/").removesuffix("/v1")
    out: dict[str, Any] = {"name": model, "server": root}
    try:
        req = urllib.request.Request(f"{root}/api/show", data=json.dumps({"model": model}).encode(), method="POST")
        with urllib.request.urlopen(req, timeout=10) as resp:
            out["details"] = json.load(resp).get("details", {})
        with urllib.request.urlopen(f"{root}/api/version", timeout=10) as resp:
            out["ollama_version"] = json.load(resp).get("version")
    except OSError as exc:
        out["error"] = str(exc)
    return out


def file_sha256(path: str | Path) -> str:
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def header(extra: dict[str, Any] | None = None) -> dict[str, Any]:
    return {
        "command": "uv run --extra eval python " + shlex.join(sys.argv),
        "date_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "git": git_info(),
        "machine": machine_info(),
        **(extra or {}),
    }
