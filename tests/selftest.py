#!/usr/bin/env python3
"""End-to-end self test: starts a deliberately vulnerable local server, runs huntkit
against it, and checks that real findings and a report come out.

Run:  python3 tests/selftest.py
"""

from __future__ import annotations

import json
import os
import shutil
import ssl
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


# Self-signed certificate for 127.0.0.1, generated for this test only (expires 2036).
# It exists so the TLS case can prove huntkit keeps a host whose certificate is invalid.
SELFSIGNED_CERT = """-----BEGIN CERTIFICATE-----
MIIDGjCCAgKgAwIBAgIUZohMg8KzB7/Bv9FvNVkKECgPa4AwDQYJKoZIhvcNAQEL
BQAwFDESMBAGA1UEAwwJMTI3LjAuMC4xMB4XDTI2MTIwNjIyMDgyN1oXDTM2MTIw
MzIyMDgyN1owFDESMBAGA1UEAwwJMTI3LjAuMC4xMIIBIjANBgkqhkiG9w0BAQEF
AAOCAQ8AMIIBCgKCAQEA44b2pMZiCXcJg7rUz6/SvCgux7IeVmxEQTy+9RFH4IFr
xX9Rwbyqo1Nev8sSWKITGDf2CmsMXTVWeFs/vOUkFjMd4hagCkTQlXT8Rv1GeK/k
gnDtWrR5gtSOJH8OmWHw2Rwz6ughbfpXewUpjydIVgX7g4Q9J2mEimLQMT2yps/v
Maheo/Ww2WiWCQArMJExZEqKh99ajIuUiJdv2/xILm5a0FD9PZ2S7kAmfscgUmyl
QCWtBJfMYGsFpFc9RlapmvNruPXH+XzO90ff1T3O/wXnHN5tU4neEClZas0gZdoY
jydJqbJbyDRe3bBBzE6v+DHoybozkIqU5mdNC41mJQIDAQABo2QwYjAdBgNVHQ4E
FgQUpoKQbwpR6ZJBMDBs+fTLxy5CR6EwHwYDVR0jBBgwFoAUpoKQbwpR6ZJBMDBs
+fTLxy5CR6EwDwYDVR0TAQH/BAUwAwEB/zAPBgNVHREECDAGhwR/AAABMA0GCSqG
SIb3DQEBCwUAA4IBAQCstMZRlxmuBx0LZnGUUZukh+/RvjfK9ZwR73kMOV9xAiNK
IVWQ35BAAlB2ggxXE+/BtnB//nRHpN2KXRKWnT70gpQ5hTMqFxYvZlgrieyHOrXN
3aWRPTTIF4RcXgfiD3iH6M9sa5Yhfcsr1hET4TcWM++ZYbyTPCI5eTGEjzA5FR9p
dyyyv9E4sXsod0hinDkZOs6Gkgee6mEtSXWXqPRswhO+Wj18JztVbsffIR6n69HM
+TcT2Kaf4vXnCKAcnsMkYs4IcGEwT8a4n6+XakQse/grHEtUwbUSjrXnsbTSQXAc
j7xTs21g/z7tpZtxbxGmDL2JwEwrnRGwNcm3Kav2
-----END CERTIFICATE-----"""

SELFSIGNED_KEY = """-----BEGIN PRIVATE KEY-----
MIIEvwIBADANBgkqhkiG9w0BAQEFAASCBKkwggSlAgEAAoIBAQDjhvakxmIJdwmD
utTPr9K8KC7Hsh5WbERBPL71EUfggWvFf1HBvKqjU16/yxJYohMYN/YKawxdNVZ4
Wz+85SQWMx3iFqAKRNCVdPxG/UZ4r+SCcO1atHmC1I4kfw6ZYfDZHDPq6CFt+ld7
BSmPJ0hWBfuDhD0naYSKYtAxPbKmz+8xqF6j9bDZaJYJACswkTFkSoqH31qMi5SI
l2/b/EgublrQUP09nZLuQCZ+xyBSbKVAJa0El8xgawWkVz1GVqma82u49cf5fM73
R9/VPc7/Becc3m1Tid4QKVlqzSBl2hiPJ0mpslvINF7dsEHMTq/4MejJujOQipTm
Z00LjWYlAgMBAAECggEAKnNeZjzbQr/SZyD/HqbDzzZCECEj9uTpUTCnwiqQugr7
lBQeqWJthd6CsY8OY7oNjPm37patbmCKuxbvS+uGsZuk6i9lebUAI7p5bTdJJDBR
FqNCLae5ehb1VEreavCykpdn+l6ICjBojPvYFqzyGpawKAgOruFJiNZJ2L4VrHiK
LDRjar2JkkEHp7546KqRoyqvFTuKpIbtyP9Uelyi767+FHseoBRWUxdkv5HMjR2r
u1GV2RZ8Nd4DpsQkazN9RCOABnTOzSr4ov1+K8sWsSPB/R6tuZN41I5rHM3ttRkR
i4WTLhN4pJJ0mip2HnyjUdulgqonKdGZz1f304F8MQKBgQD0L5C7Vjsr4NmMCIYi
ts9PNC1IkATsinYloeA1Lw1WXIvn+ZmtuECiKfu3fTVxvI6PAaRR68zgmq/ohYzQ
aI0U9b4nbB5OHDPgLg1GDaGppxlPVLU16NRKdH6MQg8ReerUp6Y1NNEV++jCU7iA
wJ+syfYXO6DXBij283mQ3vzoTQKBgQDuiRFwLJkBEL+nwzFxgA9Hc9OOaKVDqa2f
ufuQ8KOsBYlDsMO+oFcko1x2JW6hw35pIbNb5ja6D9yvVZXsX1VaUwRAUAxoij7Q
aHqhn/jM3zIGnIFMmWIFda7uzJ8PyjiiSKWMAsNMLsc3Zy48MdhoYyayTQvUZvDf
KBSUOlrhOQKBgQDB47riZbgaQTG8VVBc5Bd8ZovGYETopZDmlMB4umG2v0l/6tsx
62m22es7aTo0k2oG92DIg5lshqdC1DhZi4rqp65TkzAFCbPPQAHeLBi/oyUfrr0s
jzFx5UpOiG16jPn/3RbGjKew8xOAqgWIhmrDQqIbFIfD9Oo2HGHcvJLIyQKBgQC/
r2RVCXG2+neZX/FGrUsZ90klopBUDHGa7sDrG4XbgeNpgw36DS2aIrD1vGToF4po
/4z7p8eIw6BrQdKlzYJwgE/lQq6F/7o0jhEl+sDcGexAhdod7RBpJMX73nFgJfhW
6RwnpDy+5sRukDsGYmPulucM139PI54jJjlLWI2ZeQKBgQCboJalIkDJmb4nkTE6
lc/oXGQDE0GiPB3evfk3F5yawXzHbMSyUXndRLI7kEwtL1p4VdIAmJKXZ5fsD5zU
tcgmgMegBtL6Y0kNiL5INV5GpASm1RYFQO5TG7bR7Fz5dad5+HiGajYpmcyQerLX
hioP0E6bwv5snYdDINhx5VOBbQ==
-----END PRIVATE KEY-----"""


def tls_case() -> list[str]:
    """A self-signed HTTPS host must be reported as live, with a certificate finding."""
    tmp = Path(tempfile.mkdtemp(prefix="huntkit-tls-"))
    cert_path = tmp / "cert.pem"
    key_path = tmp / "key.pem"
    cert_path.write_text(SELFSIGNED_CERT, encoding="utf-8")
    key_path.write_text(SELFSIGNED_KEY, encoding="utf-8")

    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(str(cert_path), str(key_path))
    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    server.socket = ctx.wrap_socket(server.socket, server_side=True)
    port = server.server_address[1]
    threading.Thread(target=server.serve_forever, daemon=True).start()
    print("\nself-signed HTTPS server on 127.0.0.1:{}".format(port))

    home = Path(tempfile.mkdtemp(prefix="huntkit-tls-home-"))
    env = dict(os.environ, HUNTKIT_HOME=str(home), PYTHONPATH=str(ROOT))
    target = "127.0.0.1:{}".format(port)

    def cli(*args):
        proc = subprocess.run([sys.executable, "-m", "huntkit", *args], cwd=str(ROOT),
                              env=env, capture_output=True, text=True, timeout=600)
        out = (proc.stdout or "") + (proc.stderr or "")
        if proc.returncode != 0:
            raise SystemExit("tls case failed ({}) : {}\n{}".format(proc.returncode, " ".join(args), out))
        return out

    cli("init", "--handle", "selftest-researcher")
    cli("scope", "add", "127.0.0.1", "--allow-private")
    out = cli("run", "--target", target, "--no-open", "--rate", "40")
    print(out.strip()[-1400:])

    run_dir = sorted((home / "runs").iterdir())[-1]
    data = json.loads((run_dir / "run.json").read_text(encoding="utf-8"))
    findings = data.get("findings") or []
    meta = data.get("run") or {}
    hosts = meta.get("hosts") or []
    stages = {st["stage"]: st for st in (meta.get("stages") or [])}
    checks = [f["check"] for f in findings]
    report = (run_dir / "report.html").read_text(encoding="utf-8")

    results = {
        "tls host kept alive": bool(hosts) and int(hosts[0].get("status") or 0) == 200,
        "tls probe says live": "1 live" in str(stages.get("probe", {}).get("detail", "")),
        "tls certificate finding": "tls-invalid" in checks,
        "tls scheme is https": bool(hosts) and hosts[0].get("scheme") == "https",
        "tls host in report": "127.0.0.1" in report,
    }
    server.shutdown()
    failures = []
    print("--- tls case ---")
    for name, ok in results.items():
        print("{:<28} {}".format(name, "PASS" if ok else "FAIL"))
        if not ok:
            failures.append(name)
    shutil.rmtree(home, ignore_errors=True)
    shutil.rmtree(tmp, ignore_errors=True)
    return failures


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
    failures += tls_case()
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
