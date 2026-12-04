"""Resolves a scan target (GitHub URL or local directory) into a local, disposable checkout."""
from __future__ import annotations

import base64
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple

from cragent.engine.logging_setup import get_logger

LOGGER = get_logger("source")

GITHUB_URL_RE = re.compile(
    r"^https://github\.com/(?P<owner>[A-Za-z0-9](?:[A-Za-z0-9-]{0,38}))/"
    r"(?P<repo>[A-Za-z0-9_.-]{1,100}?)(?:\.git)?/?$"
)
BRANCH_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/-]{0,199}$")
URL_LIKE_RE = re.compile(r"^(?:[a-z][a-z0-9+.-]*://|git@)", re.IGNORECASE)
TOKEN_ENV_VARS = ("GITHUB_TOKEN", "GH_TOKEN")


class SourceError(Exception):
    """The target cannot be resolved or fetched."""


@dataclass
class Source:
    root: str
    kind: str
    display: str
    repository: Optional[str] = None
    branch: Optional[str] = None
    commit: Optional[str] = None
    authenticated: bool = False
    _temp_dir: Optional[str] = field(default=None, repr=False)

    def describe(self) -> Dict[str, Any]:
        return {
            "kind": self.kind,
            "display": self.display,
            "repository": self.repository,
            "url": f"https://github.com/{self.repository}" if self.repository else None,
            "branch": self.branch,
            "commit": self.commit,
            "authenticated": self.authenticated,
        }

    def cleanup(self) -> None:
        if self._temp_dir:
            _remove_tree(self._temp_dir)
            self._temp_dir = None


def parse_github_url(url: str) -> Tuple[str, str]:
    match = GITHUB_URL_RE.match(url.strip())
    if not match or match.group("repo") in {".", ".."}:
        raise SourceError(
            "only https://github.com/<owner>/<repository> URLs are supported "
            "(no credentials, sub-paths, query strings or SSH URLs)"
        )
    return match.group("owner"), match.group("repo")


def open_source(target: str, branch: Optional[str] = None, clone_timeout: int = 300) -> Source:
    value = (target or "").strip()
    if not value:
        raise SourceError("no scan target given")
    if URL_LIKE_RE.match(value):
        owner, repository = parse_github_url(value)
        return _clone(owner, repository, branch, clone_timeout)
    path = os.path.abspath(value)
    if not os.path.isdir(path):
        raise SourceError(f"target is neither a GitHub URL nor an existing directory: {target}")
    git = shutil.which("git")
    commit = _git_output(git, path, ["rev-parse", "HEAD"]) if git else None
    current = _git_output(git, path, ["rev-parse", "--abbrev-ref", "HEAD"]) if git else None
    return Source(root=path, kind="local", display=path, branch=current, commit=commit)


def _clone(owner: str, repository: str, branch: Optional[str], timeout: int) -> Source:
    git = shutil.which("git")
    if not git:
        raise SourceError("git is required to scan GitHub repositories but was not found on PATH")
    if branch and not BRANCH_RE.match(branch):
        raise SourceError(f"invalid branch name: {branch!r}")

    token = next((os.environ[name] for name in TOKEN_ENV_VARS if os.environ.get(name)), None)
    env = os.environ.copy()
    env.update({"GIT_TERMINAL_PROMPT": "0", "GIT_CONFIG_NOSYSTEM": "1"})
    if token:
        # Passed through git's env-config channel so the token never appears in argv or the remote URL.
        basic = base64.b64encode(f"x-access-token:{token}".encode("utf-8")).decode("ascii")
        env.update({
            "GIT_CONFIG_COUNT": "1",
            "GIT_CONFIG_KEY_0": "http.https://github.com/.extraheader",
            "GIT_CONFIG_VALUE_0": f"AUTHORIZATION: basic {basic}",
        })

    temp_dir = tempfile.mkdtemp(prefix="cragent-")
    checkout = os.path.join(temp_dir, repository)
    command = [git, "-c", "core.longpaths=true", "clone", "--depth", "1", "--no-tags", "--single-branch"]
    if branch:
        command += ["--branch", branch]
    command += ["--", f"https://github.com/{owner}/{repository}.git", checkout]

    LOGGER.info("cloning %s/%s branch=%s authenticated=%s", owner, repository, branch or "<default>", bool(token))
    try:
        completed = subprocess.run(
            command, capture_output=True, text=True, encoding="utf-8", errors="replace",
            timeout=timeout, check=False, env=env,
        )
    except subprocess.TimeoutExpired as exc:
        _remove_tree(temp_dir)
        raise SourceError(f"git clone timed out after {timeout}s") from exc
    except OSError as exc:
        _remove_tree(temp_dir)
        raise SourceError(f"git clone could not start: {exc}") from exc

    if completed.returncode != 0:
        _remove_tree(temp_dir)
        message = _redact(completed.stderr.strip(), token)[-500:]
        hint = "" if token else " (private repositories require GITHUB_TOKEN or GH_TOKEN)"
        raise SourceError(f"git clone failed for {owner}/{repository}{hint}: {message}")

    return Source(
        root=checkout,
        kind="github",
        display=f"https://github.com/{owner}/{repository}",
        repository=f"{owner}/{repository}",
        branch=branch or _git_output(git, checkout, ["rev-parse", "--abbrev-ref", "HEAD"]),
        commit=_git_output(git, checkout, ["rev-parse", "HEAD"]),
        authenticated=bool(token),
        _temp_dir=temp_dir,
    )


def _git_output(git: Optional[str], cwd: str, args: List[str]) -> Optional[str]:
    if not git or not os.path.isdir(os.path.join(cwd, ".git")):
        return None
    try:
        completed = subprocess.run(
            [git, "-C", cwd, *args], capture_output=True, text=True, timeout=30, check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    value = completed.stdout.strip()
    return value if completed.returncode == 0 and value else None


def _redact(text: str, token: Optional[str]) -> str:
    return text.replace(token, "***") if token else text


def _remove_tree(path: str) -> None:
    def make_writable_and_retry(func, target, _exc):
        # git marks pack files read-only, which blocks deletion on Windows.
        os.chmod(target, stat.S_IWRITE)
        func(target)

    try:
        if sys.version_info >= (3, 12):
            shutil.rmtree(path, onexc=make_writable_and_retry)
        else:
            shutil.rmtree(path, onerror=make_writable_and_retry)
    except OSError as exc:
        LOGGER.warning("could not remove temporary checkout %s: %s", path, exc)
