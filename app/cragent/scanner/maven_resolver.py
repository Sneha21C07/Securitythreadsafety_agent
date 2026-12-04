"""Resolves full Maven dependency trees with the system `mvn` so OSV sees transitive and BOM-managed versions."""
from __future__ import annotations

import re
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

_DEPENDENCY_LINE = re.compile(
    r"^\s*([\w.\-]+):([\w.\-]+):[\w.\-]+(?::[\w.\-]+)?:([\w.\-+]+):(?:compile|runtime|provided|system)\b"
)
# Repository-controlled Maven settings that would let the scanned project run its own code inside `mvn`.
_CODE_LOADING_OPTIONS = re.compile(r"javaagent|agentlib|agentpath|ext\.class\.path|classpath|-cp\b")
_POM_EXTENSIONS = re.compile(r"<extensions>\s*(?:true\s*</extensions>|<extension\b)")


def parse_dependency_list(text: str, manifest: str) -> List[Dict[str, str]]:
    packages: Dict[Tuple[str, str, str], Dict[str, str]] = {}
    for line in text.splitlines():
        match = _DEPENDENCY_LINE.match(line)
        if not match or match.group(3).endswith("-SNAPSHOT"):
            continue
        group, artifact, version = match.groups()
        packages[(group, artifact, version)] = {
            "ecosystem": "Maven", "name": f"{group}:{artifact}", "version": version, "manifest": manifest,
        }
    return list(packages.values())


def unsafe_build_reason(root: Path, poms: List[Path]) -> Optional[str]:
    mvn_dir = root / ".mvn"
    if (mvn_dir / "extensions.xml").exists():
        return ".mvn/extensions.xml declares build extensions"
    for name in ("jvm.config", "maven.config"):
        config = mvn_dir / name
        if config.exists() and _CODE_LOADING_OPTIONS.search(config.read_text(encoding="utf-8", errors="replace")):
            return f".mvn/{name} loads extra code into Maven"
    for pom in poms:
        try:
            if _POM_EXTENSIONS.search(pom.read_text(encoding="utf-8", errors="replace")):
                return f"{pom.relative_to(root).as_posix()} declares build extensions"
        except OSError:
            continue
    return None


def _top_level(poms: List[Path]) -> List[Path]:
    directories = {pom.parent for pom in poms}
    return sorted(pom for pom in poms if not any(parent in directories for parent in pom.parent.parents))


def resolve(root: str, pom_paths: List[str], settings: Dict[str, Any]) -> Tuple[Optional[List[Dict[str, str]]], str]:
    """Return (packages, note). packages is None when resolution was not possible."""
    options = settings.get("maven_resolution") or {}
    if not options.get("enabled", True):
        return None, "Maven resolution disabled"
    mvn = shutil.which(str(options.get("command", "mvn")))
    if not mvn:
        return None, "mvn not on PATH: only versions pinned in pom.xml were checked"

    root_path = Path(root).resolve()
    poms = [root_path / path for path in pom_paths]
    reason = unsafe_build_reason(root_path, poms)
    if reason:
        return None, f"Maven resolution skipped ({reason})"

    timeout = int(options.get("timeout_seconds", 600))
    settings_file = options.get("settings_file")
    top_level = _top_level(poms)
    failures = 0
    with tempfile.TemporaryDirectory(prefix="cragent-mvn-") as temporary:
        output = Path(temporary) / "dependencies.txt"
        for pom in top_level:
            command = [mvn, "-B", "-q", "-fae", "-f", str(pom), "dependency:list",
                       f"-DoutputFile={output}", "-DappendOutput=true", "-DincludeScope=runtime"]
            if settings_file:
                command += ["-s", str(settings_file)]
            try:
                completed = subprocess.run(
                    command, capture_output=True, text=True, encoding="utf-8", errors="replace",
                    timeout=timeout, check=False, cwd=str(pom.parent),
                )
                failures += completed.returncode != 0
            except (OSError, subprocess.TimeoutExpired):
                failures += 1
        text = output.read_text(encoding="utf-8", errors="replace") if output.exists() else ""

    manifest = top_level[0].relative_to(root_path).as_posix() if top_level else "pom.xml"
    packages = parse_dependency_list(text, manifest)
    if not packages:
        return None, f"mvn dependency:list resolved nothing ({failures} of {len(top_level)} build(s) failed)"
    note = f"{len(packages)} Maven package(s) resolved with mvn (including transitive)"
    if failures:
        note += f"; {failures} of {len(top_level)} build(s) resolved only partially"
    return packages, note
