"""Agent contract: each agent owns one analysis capability and reports through the common model."""
from __future__ import annotations

import hashlib
import importlib.util
import os
import re
import shutil
import subprocess
import sys
import sysconfig
import tempfile
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

from cragent.engine.config import Config
from cragent.engine.discovery import FileRef
from cragent.engine.logging_setup import get_logger
from cragent.engine.response_model import ERROR, UNAVAILABLE, AgentRun, StandardFinding

LOGGER = get_logger("agents")
_WINDOWS_EXTS = (".exe", ".cmd", ".bat")
_REQUIREMENTS = Path(__file__).resolve().parents[3] / "requirements.txt"


@dataclass
class ScanContext:
    root: str
    config: Config
    files: List[FileRef]
    changed_files: Optional[List[str]] = None
    _line_counts: Dict[str, int] = field(default_factory=dict, repr=False)
    _memo: Dict[str, Any] = field(default_factory=dict, repr=False, compare=False)
    _memo_lock: Any = field(default_factory=threading.Lock, repr=False, compare=False)
    _memo_key_locks: Dict[str, Any] = field(default_factory=dict, repr=False, compare=False)

    def memo(self, key: str, factory: Callable[[], Any]) -> Any:
        """Compute a value once per scan and share it between agents running in threads."""
        with self._memo_lock:
            if key in self._memo:
                return self._memo[key]
            key_lock = self._memo_key_locks.setdefault(key, threading.Lock())
        # Per-key lock: a slow factory (e.g. venv creation) must not block unrelated keys.
        with key_lock:
            with self._memo_lock:
                if key in self._memo:
                    return self._memo[key]
            value = factory()
            with self._memo_lock:
                self._memo[key] = value
            return value

    def __getstate__(self) -> Dict[str, Any]:
        # Process-pool agents get a copy without the lock or thread-local results.
        state = dict(self.__dict__)
        state["_memo"], state["_memo_lock"], state["_memo_key_locks"] = {}, None, {}
        return state

    def __setstate__(self, state: Dict[str, Any]) -> None:
        self.__dict__.update(state)
        self._memo_lock = threading.Lock()

    @property
    def settings(self) -> Dict[str, Any]:
        return self.config.data.get("vulnerability_scan", {}) or {}

    @property
    def timeout(self) -> int:
        return int(self.settings.get("command_timeout_seconds", 180))

    def paths(self, language: Optional[str] = None) -> List[str]:
        return [ref.path for ref in self.files if language is None or ref.language == language]

    def relpath(self, path: Any) -> str:
        try:
            return Path(str(path)).resolve().relative_to(Path(self.root).resolve()).as_posix()
        except (OSError, ValueError):
            return str(path or "").replace("\\", "/")

    def kloc(self, language: Optional[str] = None) -> float:
        total = 0
        for ref in self.files:
            if language and ref.language != language:
                continue
            if ref.path not in self._line_counts:
                try:
                    with open(ref.path, "rb") as handle:
                        self._line_counts[ref.path] = handle.read().count(b"\n") + 1
                except OSError:
                    self._line_counts[ref.path] = 0
            total += self._line_counts[ref.path]
        return round(total / 1000.0, 3)


@dataclass
class AgentOutcome:
    status: str
    findings: List[StandardFinding] = field(default_factory=list)
    detail: str = ""
    checks: Dict[str, Any] = field(default_factory=dict)


class Agent:
    name = ""
    category = ""
    tool = ""
    description = ""
    enabled_setting: Optional[str] = None
    cpu_bound: bool = False
    selected = True

    def enabled(self, ctx: ScanContext) -> bool:
        return True if not self.enabled_setting else bool(ctx.settings.get(self.enabled_setting, True))

    def unavailable_reason(self, ctx: ScanContext) -> Optional[str]:
        return None

    def execute(self, ctx: ScanContext) -> AgentOutcome:
        raise NotImplementedError

    def run(self, ctx: ScanContext) -> Tuple[AgentRun, List[StandardFinding]]:
        """Never raises: a failing agent is reported, not allowed to abort the scan."""
        started = time.perf_counter()
        reason = self.unavailable_reason(ctx)
        if reason:
            outcome = AgentOutcome(UNAVAILABLE, detail=reason)
        else:
            try:
                outcome = self.execute(ctx)
            except Exception as exc:  # noqa: BLE001
                LOGGER.exception("agent %s failed", self.name)
                outcome = AgentOutcome(ERROR, detail=f"{type(exc).__name__}: {exc}"[:500])
        for finding in outcome.findings:
            finding.agent = self.name
            finding.tool = finding.tool or self.tool
            finding.category = finding.category or self.category
        run = AgentRun(
            name=self.name,
            category=self.category,
            tool=self.tool,
            status=outcome.status,
            duration_seconds=round(time.perf_counter() - started, 2),
            findings_count=len(outcome.findings),
            detail=outcome.detail,
            checks=outcome.checks,
        )
        return run, outcome.findings


def find_executable(command: str) -> Optional[str]:
    """Resolve an executable cross-platform, checking .exe/.cmd/.bat on Windows and Python's bin/Scripts dir."""
    if not command:
        return None
    candidate = Path(command)
    if candidate.is_file():
        return str(candidate)
    if os.name == "nt" and not candidate.suffix:
        for ext in _WINDOWS_EXTS:
            with_ext = Path(f"{command}{ext}")
            if with_ext.is_file():
                return str(with_ext)

    found = shutil.which(command)
    if found:
        return found
    if os.name == "nt" and not candidate.suffix:
        for ext in _WINDOWS_EXTS:
            found = shutil.which(f"{command}{ext}")
            if found:
                return found

    # Also check the active interpreter's script directories (pip installs CLIs there, often off PATH).
    names = [command] + ([f"{command}{ext}" for ext in _WINDOWS_EXTS] if os.name == "nt" and not candidate.suffix else [])
    for scripts_dir in _script_dirs():
        for name in names:
            local = scripts_dir / name
            if local.is_file():
                return str(local)
    return None


def _script_dirs() -> List[Path]:
    dirs = [Path(sys.executable).resolve().parent]
    for scheme in (None, f"{os.name}_user"):
        try:
            path = sysconfig.get_path("scripts", scheme) if scheme else sysconfig.get_path("scripts")
        except KeyError:
            continue
        if path and Path(path) not in dirs:
            dirs.append(Path(path))
    return dirs


def has_python_module(name: str) -> bool:
    return importlib.util.find_spec(name) is not None


def _venv_python(venv_dir: Path) -> Path:
    if os.name == "nt":
        return venv_dir / "Scripts" / "python.exe"
    return venv_dir / "bin" / "python"


def _pinned(packages: Sequence[str]) -> List[str]:
    """Map package names to the exact versions pinned in the scanner's requirements.txt."""
    pins: Dict[str, str] = {}
    try:
        for line in _REQUIREMENTS.read_text(encoding="utf-8").splitlines():
            match = re.match(r"^\s*([A-Za-z0-9_.-]+)\s*==\s*([^\s;#]+)", line)
            if match:
                pins[re.sub(r"[-_.]+", "-", match.group(1).lower())] = f"{match.group(1)}=={match.group(2)}"
    except OSError:
        pass
    return [pins.get(re.sub(r"[-_.]+", "-", pkg.lower()), pkg) for pkg in packages]


def ensure_isolated_python_env(
    root: str,
    tools: Sequence[str] = ("bandit", "pip-audit"),
    timeout: int = 120,
) -> Optional[Path]:
    """Create or reuse an isolated temporary .venv for Python target-environment tools."""
    key = hashlib.sha256(os.path.abspath(root).encode("utf-8")).hexdigest()[:12]
    venv_dir = Path(tempfile.gettempdir()) / f"cragent-venv-{key}"
    py_path = _venv_python(venv_dir)
    try:
        if not py_path.is_file():
            completed = subprocess.run(
                [sys.executable, "-m", "venv", str(venv_dir)],
                capture_output=True, text=True, timeout=timeout, check=False,
            )
            if completed.returncode != 0 or not py_path.is_file():
                LOGGER.warning("could not create isolated venv at %s: %s", venv_dir, completed.stderr.strip())
                return None
        missing: List[str] = []
        for pkg in tools:
            mod = pkg.replace("-", "_")
            probe = subprocess.run(
                [str(py_path), "-c", f"import {mod}"],
                capture_output=True, text=True, timeout=15, check=False,
            )
            if probe.returncode != 0:
                missing.append(pkg)
        if missing:
            installed = subprocess.run(
                [str(py_path), "-m", "pip", "install", "--quiet", "--disable-pip-version-check", *_pinned(missing)],
                capture_output=True, text=True, timeout=timeout, check=False,
            )
            if installed.returncode != 0:
                LOGGER.warning("could not install %s into %s: %s", missing, venv_dir, installed.stderr.strip()[-500:])
                return None
        return py_path
    except (OSError, subprocess.TimeoutExpired) as exc:
        LOGGER.warning("isolated venv setup failed: %s", exc)
        return None
