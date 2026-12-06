#!/usr/bin/env python3
"""End-to-end self test: starts a deliberately vulnerable local server, runs huntkit
against it, and checks that real findings and a report come out.

Run:  python3 tests/selftest.py
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def _send(self, code: int, body: str, ctype: str = "text/html", extra: dict | None = None):
        raw = body.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(raw)))
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(raw)

    def do_OPTIONS(self):
        self._send(200, "", extra={"Allow": "GET, POST, OPTIONS, PUT, DELETE"})

    def do_GET(self):
        parsed = urllib.parse.urlsplit(self.path)
        path = parsed.path
        query = urllib.parse.parse_qs(parsed.query)

        if path == "/":
            self._send(200,
                       '<html><head><title>Selftest App</title></head><body>'
                       '<a href="/page?q=hello&url=/next">page</a>'
                       '<a href="/api/user?id=1">api</a>'
                       '<a href="/next?url=/home">next</a>'
                       '<script src="/static/app.js"></script>'
                       '</body></html>',
                       extra={"Set-Cookie": "sid=abc123; Path=/"})
            return
        if path == "/page":
            q = (query.get("q") or [""])[0]
            self._send(200, "<html><body><h1>Search</h1><div>%s</div></body></html>" % q)
            return
        if path == "/next":
            target = (query.get("url") or ["/"])[0]
            self.send_response(302)
            self.send_header("Location", target)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        if path == "/api/user":
            uid = (query.get("id") or ["1"])[0]
            if "'" in uid:
                self._send(500, "You have an error in your SQL syntax; check the manual that "
                                "corresponds to your MySQL server version")
            else:
                self._send(200, '{"id": %s}' % uid, ctype="application/json")
            return
        if path == "/.git/config":
            self._send(200, "[core]\n\trepositoryformatversion = 0\n\tbare = false\n")
            return
        if path == "/.env":
            self._send(200, "APP_ENV=production\nDB_PASSWORD=hunter2\nSECRET_KEY=abc123\n",
                       ctype="text/plain")
            return
        if path == "/admin/":
            self._send(200, "<html><head><title>Index of /admin</title></head>"
                            "<body><h1>Index of /admin</h1></body></html>")
            return
        if path == "/robots.txt":
            self._send(200, "User-agent: *\nDisallow: /secret-admin\n", ctype="text/plain")
            return
        if path == "/static/app.js":
            self._send(200, 'var API="/api/internal/users"; var k="AKIAABCDEFGHIJKLMNOP";',
                       ctype="application/javascript")
            return
        self._send(404, "not found")


def main() -> int:
    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    port = server.server_address[1]
    threading.Thread(target=server.serve_forever, daemon=True).start()
    print("test server on 127.0.0.1:%d" % port)

    tmp_home = Path(tempfile.mkdtemp(prefix="huntkit-selftest-"))
    env = dict(os.environ, HUNTKIT_HOME=str(tmp_home), PYTHONPATH=str(ROOT))
    target = "127.0.0.1:%d" % port

    def cli(*args: str, expect: int = 0) -> str:
        proc = subprocess.run([sys.executable, "-m", "huntkit", *args], cwd=str(ROOT),
                              env=env, capture_output=True, text=True, timeout=600)
        out = (proc.stdout or "") + (proc.stderr or "")
        print("$ huntkit %s\n%s" % (" ".join(args), out.strip()[-2500:]))
        if proc.returncode != expect:
            raise SystemExit("command failed (%s): %s" % (proc.returncode, " ".join(args)))
        return out

    cli("init", "--handle", "selftest-researcher", "--program", "Selftest")
    cli("scope", "add", "127.0.0.1", "--allow-private", "--program", "Selftest")
    cli("run", "--target", target, "--no-open", "--rate", "40")

    runs = sorted((tmp_home / "runs").iterdir())
    run_dir = runs[-1]
    findings = json.loads((run_dir / "findings.json").read_text(encoding="utf-8"))
    report = (run_dir / "report.html").read_text(encoding="utf-8")

    checks = [f["check"] for f in findings]
    urls = " ".join(f["url"] for f in findings)
    required = {
        "git config exposed": any(c.startswith("exposed-") and "git" in f["url"] for c, f in
                                  zip(checks, findings)),
        "env exposed": any(f["url"].endswith("/.env") for f in findings),
        "clickjacking/headers": "clickjacking" in checks or "headers-low" in checks,
        "cookie flags": "cookie-flags" in checks,
        "open redirect": "open-redirect" in checks,
        "xss reflection": "xss-reflect" in checks,
        "sql error": "sql-error" in checks,
        "directory listing": "dir-listing" in checks,
        "js secret": "js-secret" in checks,
        "report html arabic": 'dir="rtl"' in report and "تقرير" in report,
        "report links to page": "href=\"http://127.0.0.1" in report,
        "severity present": any(f["severity"] in ("high", "critical") for f in findings),
    }

    print("\n--- results ---")
    failures = []
    for name, ok in required.items():
        print("%-28s %s" % (name, "PASS" if ok else "FAIL"))
        if not ok:
            failures.append(name)
    print("\nfindings: %d" % len(findings))
    for f in findings:
        print("  %-9s %-9s %s  %s" % (f["id"], f["severity"], f["title"][:60], f["url"]))

    server.shutdown()
    if failures:
        print("\nFAILED: %s" % ", ".join(failures))
        print("run dir kept: %s" % run_dir)
        return 1
    print("\nALL PASS  (run dir: %s)" % run_dir)
    if os.environ.get("HUNTKIT_KEEP") == "1":
        print("kept: %s" % run_dir)
    else:
        shutil.rmtree(tmp_home, ignore_errors=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
