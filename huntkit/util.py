from __future__ import annotations

import hashlib
import json
import os
import re
import sys
import threading
import time
from datetime import datetime, timezone
from pathlib import Path


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def iso(dt: datetime | None = None) -> str:
    return (dt or utcnow()).astimezone().isoformat(timespec="seconds")


def short_hash(text: str, n: int = 6) -> str:
    return hashlib.sha1(text.encode("utf-8", "replace")).hexdigest()[:n].upper()


def read_json(path, default=None):
    try:
        return json.loads(Path(path).read_text(encoding="utf-8"))
    except Exception:
        return default


def write_json(path, obj) -> None:
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(obj, ensure_ascii=False, indent=2), encoding="utf-8")


def dedupe(items):
    seen = set()
    out = []
    for it in items:
        if it in seen:
            continue
        seen.add(it)
        out.append(it)
    return out


def truncate(text: str, limit: int = 4000) -> str:
    if text is None:
        return ""
    if len(text) <= limit:
        return text
    return text[:limit] + "\n... [truncated, %d chars total]" % len(text)


def safe_name(text: str) -> str:
    return re.sub(r"[^A-Za-z0-9._-]+", "_", text)[:80] or "x"


class RateLimiter:
    """Simple per-key token spacing. One request per interval, per host."""

    def __init__(self, per_second: float = 5.0):
        self.interval = 1.0 / max(float(per_second), 0.1)
        self._lock = threading.Lock()
        self._next: dict[str, float] = {}

    def wait(self, key: str) -> None:
        with self._lock:
            now = time.monotonic()
            nxt = self._next.get(key, 0.0)
            delay = nxt - now if nxt > now else 0.0
            self._next[key] = max(now, nxt) + self.interval
        if delay > 0:
            time.sleep(min(delay, 5.0))


_QUIET = False


def set_quiet(value: bool) -> None:
    global _QUIET
    _QUIET = bool(value)


def log(msg: str = "") -> None:
    if not _QUIET:
        print(msg, flush=True)


def err(msg: str) -> None:
    print(msg, file=sys.stderr, flush=True)


def elapsed_human(seconds: float) -> str:
    seconds = int(max(0, seconds))
    if seconds < 60:
        return "%ds" % seconds
    minutes, sec = divmod(seconds, 60)
    if minutes < 60:
        return "%dm %ds" % (minutes, sec)
    hours, minutes = divmod(minutes, 60)
    return "%dh %dm" % (hours, minutes)
