"""Hardened HTTP client for package registries: HTTPS-only, bounded responses, retries, offline mode and a TTL cache."""
from __future__ import annotations

import hashlib
import json
import os
import random
import tempfile
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, Mapping, Optional, Tuple
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import Request, urlopen

from cragent.engine.logging_setup import get_logger

LOGGER = get_logger("http")

# (url, headers, timeout) -> (status code, body bytes)
Transport = Callable[[str, Mapping[str, str], float], Tuple[int, bytes]]

_RETRYABLE_STATUS = frozenset({408, 425, 429, 500, 502, 503, 504})


class HttpClientError(Exception):
    """A request failed after all retries, or violated the client's safety policy."""


@dataclass
class HttpSettings:
    timeout_seconds: float = 20.0
    retries: int = 2
    backoff_seconds: float = 0.5
    max_response_bytes: int = 10 * 1024 * 1024
    cache_dir: Optional[str] = None
    cache_ttl_hours: float = 24.0
    offline: bool = False
    allow_insecure_http: bool = False
    user_agent: str = "cragent-security-scanner"
    max_workers: int = 8
    extra_headers: Dict[str, str] = field(default_factory=dict)

    @classmethod
    def from_config(cls, data: Optional[Mapping[str, Any]]) -> "HttpSettings":
        data = data or {}
        defaults = cls()
        offline_env = os.environ.get("CRAGENT_OFFLINE", "").strip().lower() in ("1", "true", "yes")
        return cls(
            timeout_seconds=float(data.get("timeout_seconds", defaults.timeout_seconds)),
            retries=max(0, int(data.get("retries", defaults.retries))),
            backoff_seconds=max(0.0, float(data.get("backoff_seconds", defaults.backoff_seconds))),
            max_response_bytes=max(1024, int(data.get("max_response_bytes", defaults.max_response_bytes))),
            cache_dir=data.get("cache_dir") or None,
            cache_ttl_hours=max(0.0, float(data.get("cache_ttl_hours", defaults.cache_ttl_hours))),
            offline=bool(data.get("offline", defaults.offline)) or offline_env,
            allow_insecure_http=bool(data.get("allow_insecure_http", defaults.allow_insecure_http)),
            user_agent=str(data.get("user_agent") or defaults.user_agent),
            max_workers=max(1, int(data.get("max_workers", defaults.max_workers))),
            extra_headers={str(k): str(v) for k, v in (data.get("headers") or {}).items()},
        )


def _urllib_transport(max_bytes: int) -> Transport:
    def send(url: str, headers: Mapping[str, str], timeout: float) -> Tuple[int, bytes]:
        request = Request(url, headers=dict(headers), method="GET")
        try:
            with urlopen(request, timeout=timeout) as response:  # noqa: S310 - scheme validated by the client
                body = response.read(max_bytes + 1)
                return int(response.status), body
        except HTTPError as exc:
            return int(exc.code), b""
    return send


@dataclass
class _Entry:
    status: int
    body: bytes
    fetched_at: float


class CachingHttpClient:
    """Thread-safe GET client. 404s are cached (negative cache) so repeated scans stay cheap."""

    def __init__(self, settings: Optional[HttpSettings] = None, transport: Optional[Transport] = None) -> None:
        self.settings = settings or HttpSettings()
        self._transport = transport or _urllib_transport(self.settings.max_response_bytes)
        self._memory: Dict[str, _Entry] = {}
        self._lock = threading.Lock()
        self._cache_dir = Path(self.settings.cache_dir or Path(tempfile.gettempdir()) / "cragent-registry-cache")
        self.stats = {"requests": 0, "memory_hits": 0, "disk_hits": 0, "offline_misses": 0, "errors": 0}

    # public API
    def get_json(self, url: str, headers: Optional[Mapping[str, str]] = None) -> Optional[Any]:
        body = self.get_bytes(url, headers)
        if body is None:
            return None
        try:
            return json.loads(body.decode("utf-8"))
        except (UnicodeDecodeError, ValueError) as exc:
            raise HttpClientError(f"invalid JSON from {self._redact(url)}: {exc}") from exc

    def get_text(self, url: str, headers: Optional[Mapping[str, str]] = None) -> Optional[str]:
        body = self.get_bytes(url, headers)
        return None if body is None else body.decode("utf-8", errors="replace")

    def get_bytes(self, url: str, headers: Optional[Mapping[str, str]] = None) -> Optional[bytes]:
        """Body for 2xx, None for 404/410; raises HttpClientError for anything else."""
        self._check_url(url)
        key = hashlib.sha256(url.encode("utf-8")).hexdigest()
        entry = self._cached(key)
        if entry is None:
            if self.settings.offline:
                with self._lock:
                    self.stats["offline_misses"] += 1
                return None
            entry = self._fetch(url, headers or {})
            self._store(key, entry)
        if entry.status in (404, 410):
            return None
        return entry.body

    # internals
    def _check_url(self, url: str) -> None:
        parts = urlsplit(url)
        allowed = ("https", "http") if self.settings.allow_insecure_http else ("https",)
        if parts.scheme not in allowed or not parts.netloc:
            raise HttpClientError(f"refusing non-{'/'.join(allowed)} URL: {self._redact(url)}")

    @staticmethod
    def _redact(url: str) -> str:
        parts = urlsplit(url)
        host = parts.hostname or ""
        return f"{parts.scheme}://{host}{parts.path}"

    def _fresh(self, entry: _Entry) -> bool:
        return self.settings.offline or (time.time() - entry.fetched_at) <= self.settings.cache_ttl_hours * 3600

    def _cached(self, key: str) -> Optional[_Entry]:
        with self._lock:
            entry = self._memory.get(key)
            if entry is not None and self._fresh(entry):
                self.stats["memory_hits"] += 1
                return entry
        path = self._cache_dir / key[:2] / f"{key}.json"
        try:
            record = json.loads(path.read_text(encoding="utf-8"))
            entry = _Entry(int(record["status"]), bytes.fromhex(record["body"]), float(record["fetched_at"]))
        except (OSError, ValueError, KeyError, TypeError):
            return None
        if not self._fresh(entry):
            return None
        with self._lock:
            self._memory[key] = entry
            self.stats["disk_hits"] += 1
        return entry

    def _store(self, key: str, entry: _Entry) -> None:
        with self._lock:
            self._memory[key] = entry
        if self.settings.cache_ttl_hours <= 0:
            return
        path = self._cache_dir / key[:2] / f"{key}.json"
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            handle, temporary = tempfile.mkstemp(dir=str(path.parent), suffix=".tmp")
            with os.fdopen(handle, "w", encoding="utf-8") as stream:
                json.dump({"status": entry.status, "fetched_at": entry.fetched_at, "body": entry.body.hex()}, stream)
            os.replace(temporary, path)
        except OSError as exc:
            LOGGER.debug("registry cache write failed: %s", exc)

    def _fetch(self, url: str, headers: Mapping[str, str]) -> _Entry:
        merged = {"User-Agent": self.settings.user_agent, "Accept": "application/json, application/xml, */*",
                  **self.settings.extra_headers, **headers}
        last_error = ""
        for attempt in range(self.settings.retries + 1):
            with self._lock:
                self.stats["requests"] += 1
            try:
                status, body = self._transport(url, merged, self.settings.timeout_seconds)
                last_error = f"HTTP {status}"
            except (URLError, TimeoutError, OSError) as exc:
                status, body, last_error = 0, b"", str(exc)
            if len(body) > self.settings.max_response_bytes:
                raise HttpClientError(f"response from {self._redact(url)} exceeds "
                                      f"{self.settings.max_response_bytes} bytes")
            if 200 <= status < 300 or status in (404, 410):
                return _Entry(status, body, time.time())
            if status and status not in _RETRYABLE_STATUS:
                break
            if attempt < self.settings.retries:
                time.sleep(self.settings.backoff_seconds * (2 ** attempt) * (1 + random.random() / 2))
        with self._lock:
            self.stats["errors"] += 1
        raise HttpClientError(f"GET {self._redact(url)} failed: {last_error}")
