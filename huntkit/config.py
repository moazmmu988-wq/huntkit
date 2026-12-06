from __future__ import annotations

import os
from pathlib import Path

from .util import read_json, write_json


def home() -> Path:
    env = os.environ.get("HUNTKIT_HOME")
    return Path(env).expanduser() if env else Path.home() / ".huntkit"


def config_path() -> Path:
    return home() / "config.json"


def scope_path() -> Path:
    return home() / "scope.json"


def runs_dir() -> Path:
    return home() / "runs"


DEFAULTS = {
    "handle": "",
    "program": "",
    "rate": 5.0,
    "concurrency": 8,
    "timeout": 10,
    "max_hosts": 60,
    "max_urls": 250,
    "max_requests": 900,
    "profile": "quick",
    "open_report": True,
}


def load() -> dict:
    cfg = dict(DEFAULTS)
    stored = read_json(config_path(), {}) or {}
    if isinstance(stored, dict):
        cfg.update({k: v for k, v in stored.items() if v is not None})
    return cfg


def save(cfg: dict) -> None:
    write_json(config_path(), cfg)


def ensure_dirs() -> None:
    home().mkdir(parents=True, exist_ok=True)
    runs_dir().mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(home(), 0o700)
    except Exception:
        pass


def handle(cfg: dict | None = None) -> str:
    cfg = cfg or load()
    return str(cfg.get("handle") or "").strip()
