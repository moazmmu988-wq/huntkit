"""Open things on the phone: Termux first, then Android intents, then a local server."""

from __future__ import annotations

import os
import shutil
import socket
import subprocess
import sys
import time
from pathlib import Path

from .util import log

IS_TERMUX = os.environ.get("PREFIX", "").startswith("/data/data/com.termux") or bool(
    shutil.which("termux-open-url"))


def _run(cmd: list[str], timeout: float = 12.0) -> tuple[int, str]:
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return proc.returncode, ((proc.stdout or "") + (proc.stderr or "")).strip()
    except FileNotFoundError:
        return 127, "not installed"
    except PermissionError as exc:
        return 126, str(exc)
    except Exception as exc:
        return 1, "%s: %s" % (type(exc).__name__, exc)


def _has(name: str) -> bool:
    return bool(shutil.which(name))


def free_port(start: int = 8765, end: int = 8840) -> int:
    for port in range(start, end):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            try:
                sock.bind(("127.0.0.1", port))
                return port
            except OSError:
                continue
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def start_server(directory: Path, port: int | None = None) -> tuple[str, int]:
    """Serve the report on 127.0.0.1 only. It keeps running after this command exits."""
    directory = Path(directory)
    port = port or free_port()
    log_dir = directory / "logs"
    log_dir.mkdir(parents=True, exist_ok=True)
    logf = open(log_dir / "report-server.log", "ab")
    proc = subprocess.Popen(
        [sys.executable, "-m", "http.server", str(port), "--bind", "127.0.0.1",
         "--directory", str(directory)],
        stdout=logf, stderr=logf, start_new_session=True,
    )
    (directory / "server.pid").write_text(str(proc.pid), encoding="utf-8")
    time.sleep(0.6)
    return "http://127.0.0.1:%d/" % port, proc.pid


def stop_server(directory: Path) -> bool:
    pid_file = Path(directory) / "server.pid"
    if not pid_file.exists():
        return False
    try:
        pid = int(pid_file.read_text().strip())
        os.kill(pid, 15)
        pid_file.unlink()
        return True
    except Exception:
        return False


def _candidates(uri: str) -> list[tuple[str, list[str]]]:
    """Ordered opener attempts that exist on this device."""
    items: list[tuple[str, list[str]]] = []
    if uri.startswith("file://"):
        path = uri[len("file://"):]
        if _has("termux-open"):
            items.append(("termux-open", ["termux-open", path]))
    if _has("termux-open-url"):
        items.append(("termux-open-url", ["termux-open-url", uri]))
    if _has("am"):
        items.append(("am start", ["am", "start", "-a", "android.intent.action.VIEW", "-d", uri]))
    if IS_TERMUX and _has("su"):
        items.append(("am start via su",
                      ["su", "-c", 'am start -a android.intent.action.VIEW -d "%s"'
                       % uri.replace('"', "")]))
    if _has("xdg-open"):
        items.append(("xdg-open", ["xdg-open", uri]))
    return items


def open_uri(uri: str) -> dict:
    attempts = []
    candidates = _candidates(uri)
    if not candidates:
        return {"ok": False, "method": "", "url": uri,
                "attempts": [{"method": "none", "rc": 127,
                              "detail": "no opener found (install Termux:API for termux-open-url)"}]}
    for name, cmd in candidates:
        rc, out = _run(cmd)
        attempts.append({"method": name, "rc": rc, "detail": out[:200]})
        if rc == 0:
            return {"ok": True, "method": name, "url": uri, "attempts": attempts}
    return {"ok": False, "method": "", "url": uri, "attempts": attempts}


def open_report(path: Path, force_server: bool = False) -> dict:
    """Open the HTML report. Falls back to a local URL he can tap."""
    path = Path(path).resolve()
    if not path.exists():
        return {"ok": False, "method": "", "url": "", "error": "report file missing: %s" % path}
    if not force_server:
        result = open_uri("file://%s" % path)
        if result["ok"]:
            result["via"] = "file"
            return result
    url, pid = start_server(path.parent)
    result = open_uri(url)
    result.update({"server_url": url, "server_pid": pid, "report_url": url + path.name,
                   "via": "server"})
    if not result["ok"]:
        result["attempts"].append({"method": "local server", "rc": 0,
                                   "detail": "serving on %s" % url})
    return result


def open_page(url: str) -> dict:
    """Open a scanned page in the browser (a normal http/https URL)."""
    return open_uri(url)
