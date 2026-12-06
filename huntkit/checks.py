"""Pure-Python checks. These always run, even when no external scanner is installed."""

from __future__ import annotations

import ipaddress
import re
import ssl
import urllib.parse
from dataclasses import dataclass, field

from .findings import Finding, FindingStore, build
from .net import HttpClient
from .scope import Scope, ScopeViolation
from .util import dedupe, log, short_hash, truncate

MARKER_HOST = "huntkit-test.invalid"

SECURITY_HEADERS = [
    ("strict-transport-security", "HSTS", "low"),
    ("content-security-policy", "CSP", "medium"),
    ("x-frame-options", "X-Frame-Options", "medium"),
    ("x-content-type-options", "X-Content-Type-Options", "low"),
    ("referrer-policy", "Referrer-Policy", "low"),
    ("permissions-policy", "Permissions-Policy", "info"),
]

SENSITIVE_FILES = [
    ("/.git/config", "high", "Git repository exposed",
     lambda t: "[core]" in t and "repositoryformatversion" in t,
     "ملف إعدادات Git متاح للعامة. ده معناه إن الكود المصدري ممكن يتنزّل بالكامل.",
     "امنع الوصول لـ /.git/ من السيرفر (deny rule) وامسح الفولدر من الـ webroot."),
    ("/.env", "high", "Environment file exposed",
     lambda t: bool(re.search(r"(?m)^[A-Z0-9_]{3,}=", t)) and any(
         k in t.upper() for k in ("PASS", "SECRET", "KEY", "TOKEN", "DB_")),
     "ملف .env فيه مفاتيح وكلمات سر. أي حد يقدر يقراه.",
     "انقل الملف خارج الـ webroot، وامنع الوصول لملفات النقط، واعمل rotate لكل مفتاح كان جواه."),
    ("/.git/HEAD", "medium", "Git HEAD exposed",
     lambda t: t.strip().startswith("ref:") or bool(re.match(r"^[0-9a-f]{40}$", t.strip())),
     "جزء من مستودع Git مكشوف.",
     "امنع الوصول لـ /.git/ بالكامل."),
    ("/.svn/entries", "medium", "SVN metadata exposed",
     lambda t: t.strip()[:1].isdigit() or "dir" in t[:200],
     "بيانات SVN مكشوفة.",
     "امنع الوصول لـ /.svn/."),
    ("/backup.zip", "high", "Backup archive exposed",
     lambda t: t[:2] == "PK",
     "نسخة احتياطية مضغوطة متاحة للتحميل.",
     "شيل النسخ الاحتياطية من الـ webroot وحدد مكان آمن ليها."),
    ("/db.sql", "high", "Database dump exposed",
     lambda t: "INSERT INTO" in t.upper() or "CREATE TABLE" in t.upper(),
     "دامب قاعدة بيانات متاح للتحميل.",
     "شيل الدامب من الـ webroot فوراً وراجع لو حد نزّله."),
    ("/server-status", "medium", "Apache server-status exposed",
     lambda t: "Apache Server Status" in t,
     "صفحة حالة السيرفر مكشوفة وبتوضح المسارات والريكوستات.",
     "اقفل /server-status بـ Require local."),
    ("/actuator/env", "high", "Spring Actuator env exposed",
     lambda t: '"propertySources"' in t or '"activeProfiles"' in t,
     "Actuator بيسرّب إعدادات ومتغيرات بيئة.",
     "اقفل actuator أو خليه على localhost واقصر exposure على health بس."),
    ("/phpinfo.php", "high", "phpinfo() exposed",
     lambda t: "PHP Version" in t and "php.ini" in t,
     "phpinfo بيسرّب مسارات وإعدادات السيرفر.",
     "امسح الملف نهائياً."),
    ("/config.php.bak", "high", "Config backup exposed",
     lambda t: "<?php" in t or "DB_PASSWORD" in t,
     "نسخة احتياطية من ملف إعدادات فيه أسرار.",
     "امنع الامتدادات الاحتياطية (.bak, .old, ~) على السيرفر."),
    ("/.htaccess", "low", "htaccess exposed",
     lambda t: "RewriteEngine" in t or "<IfModule" in t,
     "ملف .htaccess مكشوف.",
     "امنع الوصول للملفات المخفية."),
    ("/web.config", "medium", "web.config exposed",
     lambda t: "<configuration" in t,
     "إعدادات IIS مكشوفة.",
     "امنع الوصول لـ web.config."),
    ("/composer.json", "low", "composer.json exposed",
     lambda t: '"require"' in t and "{" in t,
     "قائمة الحزم والنسخ مكشوفة، بتسهّل استهداف ثغرات معروفة.",
     "امنع الوصول للملفات الوصفية أو انقلها خارج الـ webroot."),
    ("/package.json", "low", "package.json exposed",
     lambda t: '"dependencies"' in t or '"devDependencies"' in t,
     "قائمة الحزم والنسخ مكشوفة.",
     "امنع الوصول للملفات الوصفية."),
    ("/.DS_Store", "low", "DS_Store exposed",
     lambda t: "Bud1" in t[:16] or t[:8].count("\x00") >= 3,
     "ملف ماك بيسرّب أسماء ملفات.",
     "امنع الوصول لـ .DS_Store."),
    ("/swagger.json", "low", "API documentation exposed",
     lambda t: '"swagger"' in t or '"openapi"' in t,
     "توثيق API متاح، بيسهّل اكتشاف الـ endpoints.",
     "اقصر الوصول على التوثيق أو احتاجه على بيئة داخلية."),
    ("/.well-known/security.txt", "info", "security.txt present",
     lambda t: "Contact:" in t,
     "فيه security.txt، يعني البرنامج بيستقبل بلاغات.",
     "مش مشكلة، دي معلومة مفيدة."),
]

SQL_ERRORS = [
    r"SQL syntax.*?MySQL", r"Warning.{0,40}mysql_", r"valid MySQL result",
    r"PostgreSQL.{0,40}ERROR", r"Warning.{0,40}pg_", r"ORA-\d{4,5}",
    r"Microsoft OLE DB Provider for SQL Server", r"Unclosed quotation mark after the character string",
    r"SQLite/JDBCDriver", r"SQLite.Exception", r"System\.Data\.SQLite\.SQLiteException",
    r"quoted string not properly terminated", r"syntax error at or near",
    r"MySqlException", r"SQLSTATE\[",
]

REDIRECT_PARAMS = {"url", "uri", "next", "redirect", "redirect_uri", "redirect_url", "return",
                   "returnurl", "return_url", "continue", "dest", "destination", "to", "goto",
                   "target", "redir", "callback", "returnTo"}


@dataclass
class Ctx:
    scope: Scope
    client: HttpClient
    store: FindingStore
    cfg: dict
    hosts: list = field(default_factory=list)
    urls: list = field(default_factory=list)
    content_hits: list = field(default_factory=list)
    secrets: list = field(default_factory=list)
    profile: str = "quick"
    budget: dict = field(default_factory=lambda: {"used": 0, "max": 900})
    notes: list = field(default_factory=list)

    def can_request(self, n: int = 1) -> bool:
        return self.budget["used"] + n <= self.budget["max"]

    def spend(self, n: int = 1) -> None:
        self.budget["used"] += n


def _add(ctx: Ctx, check: str, title: str, sev: str, host: str, url: str, **kw) -> None:
    ctx.store.add(build(check, title, sev, host, url, **kw))


def _curl(url: str, handle: str, extra: str = "") -> str:
    base = "curl -s -D- '%s' -H 'X-Researcher: %s'" % (url, handle)
    return (base + " " + extra).strip()


# ---------------------------------------------------------------- headers
def check_headers(ctx: Ctx) -> None:
    handle = ctx.client.handle
    for info in ctx.hosts:
        if not info.headers:
            continue
        present = {k.lower(): v for k, v in info.headers.items()}
        missing = [(label, sev) for key, label, sev in SECURITY_HEADERS
                   if key not in present or not str(present.get(key, "")).strip()]
        if not missing:
            continue
        csp_missing = any(label == "CSP" for label, _ in missing)
        frame_missing = any(label == "X-Frame-Options" for label, _ in missing)
        if csp_missing and frame_missing:
            _add(ctx, "clickjacking", "Clickjacking possible: no frame protection", "medium",
                 info.host, info.url, confidence="confirmed",
                 evidence="Response headers from %s do not include X-Frame-Options or a CSP "
                          "frame-ancestors directive.\nStatus: %s\nServer: %s"
                          % (info.url, info.status, info.server or "-"),
                 reproduce=_curl(info.url, handle) + " | grep -i -E 'x-frame|content-security'",
                 remediation="ضيف هيدر Content-Security-Policy فيه frame-ancestors 'self' "
                             "أو X-Frame-Options: DENY.",
                 cvss="CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:L/A:N", cvss_score=4.3,
                 tags=["headers", "clickjacking"])
        hsts_missing = any(label == "HSTS" for label, _ in missing)
        if hsts_missing and info.scheme == "https":
            _add(ctx, "hsts", "HSTS header missing", "low", info.host, info.url,
                 confidence="confirmed",
                 evidence="No Strict-Transport-Security header on %s." % info.url,
                 reproduce=_curl(info.url, handle) + " | grep -i strict-transport",
                 remediation="ضيف Strict-Transport-Security: max-age=31536000; includeSubDomains "
                             "على HTTPS.",
                 cvss="CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N", cvss_score=3.1,
                 tags=["headers", "tls"])
        low_ones = [label for label, sev in missing if sev in ("low", "info")]
        if low_ones:
            _add(ctx, "headers-low", "Security headers missing", "low", info.host, info.url,
                 confidence="confirmed",
                 evidence="Missing on %s: %s" % (info.url, ", ".join(low_ones)),
                 reproduce=_curl(info.url, handle) + " | head -20",
                 remediation="ضيف الهيدرز الناقصة: X-Content-Type-Options: nosniff، "
                             "Referrer-Policy: strict-origin-when-cross-origin، Permissions-Policy.",
                 cvss="CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N", cvss_score=3.1,
                 tags=["headers"])
        if info.server and re.search(r"\d+\.\d+", info.server):
            _add(ctx, "server-banner", "Server version disclosed", "info", info.host, info.url,
                 confidence="confirmed",
                 evidence="Server header: %s" % info.server,
                 reproduce=_curl(info.url, handle) + " | grep -i '^server'",
                 remediation="شيل رقم النسخة من هيدر Server.",
                 cvss="", cvss_score=0.0, tags=["headers", "fingerprint"])


# ---------------------------------------------------------------- tls
def cert_info(host: str, port: int = 443, timeout: float = 8.0) -> dict:
    out = {}
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        with ssl_socket(host, port, ctx, timeout) as sock:
            cert = sock.getpeercert()
            out["cert"] = cert
            out["cipher"] = sock.cipher()
            out["version"] = sock.version()
    except Exception as exc:
        out["error"] = "%s: %s" % (type(exc).__name__, exc)
    return out


def ssl_socket(host: str, port: int, context, timeout: float):
    import socket as _socket
    raw = _socket.create_connection((host, port), timeout=timeout)
    return context.wrap_socket(raw, server_hostname=host)


def check_tls(ctx: Ctx) -> None:
    handle = ctx.client.handle
    for info in ctx.hosts:
        if info.scheme != "https":
            continue
        if info.tls_error:
            _add(ctx, "tls-invalid", "TLS certificate not trusted", "medium", info.host, info.url,
                 confidence="confirmed",
                 evidence="The HTTPS request to %s failed certificate validation: %s\n"
                          "The check continued with verification disabled." % (info.url, info.tls_error),
                 reproduce="openssl s_client -connect %s:443 -servername %s </dev/null 2>&1 | head -30"
                           % (info.host, info.host),
                 remediation="استخدم شهادة موقعة من CA معروف، وجددها قبل الانتهاء.",
                 cvss="CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:L/A:N", cvss_score=4.8,
                 tags=["tls"])
            continue
        if not ctx.can_request(1):
            return
        ctx.spend(1)
        try:
            ctx.scope.guard_host(info.host)
        except ScopeViolation:
            continue
        data = cert_info(info.host)
        if data.get("error"):
            continue
        cert = data.get("cert") or {}
        not_after = cert.get("notAfter", "")
        if not_after:
            try:
                from datetime import datetime, timezone
                exp = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
                days = (exp - datetime.now(timezone.utc)).days
                if days < 0:
                    _add(ctx, "tls-expired", "TLS certificate expired", "high", info.host, info.url,
                         confidence="confirmed",
                         evidence="Certificate for %s expired on %s." % (info.host, not_after),
                         reproduce="echo | openssl s_client -connect %s:443 -servername %s 2>/dev/null "
                                   "| openssl x509 -noout -dates" % (info.host, info.host),
                         remediation="جدد الشهادة فوراً.",
                         cvss="CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:L/A:N", cvss_score=4.8,
                         tags=["tls"])
                elif days <= 14:
                    _add(ctx, "tls-expiring", "TLS certificate expires soon", "low", info.host,
                         info.url, confidence="confirmed",
                         evidence="Certificate for %s expires in %d days (%s)." % (info.host, days, not_after),
                         reproduce="echo | openssl s_client -connect %s:443 2>/dev/null | openssl x509 "
                                   "-noout -dates" % info.host,
                         remediation="جدد الشهادة قبل ما تنتهي.",
                         cvss="", cvss_score=0.0, tags=["tls"])
            except Exception:
                pass
        version = str(data.get("version") or "")
        if version and version in ("TLSv1", "TLSv1.1", "SSLv3", "SSLv2"):
            _add(ctx, "tls-old", "Old TLS version accepted (%s)" % version, "low", info.host, info.url,
                 confidence="confirmed",
                 evidence="Negotiated protocol: %s" % version,
                 reproduce="nmap --script ssl-enum-ciphers -p 443 %s" % info.host,
                 remediation="اقصر الدعم على TLS 1.2 و 1.3.",
                 cvss="", cvss_score=0.0, tags=["tls"])


# ---------------------------------------------------------------- cookies
def check_cookies(ctx: Ctx) -> None:
    handle = ctx.client.handle
    for info in ctx.hosts:
        raw = info.headers.get("set-cookie", "")
        if not raw:
            continue
        for chunk in re.split(r",(?=[^;]+?=)", raw):
            name = chunk.split("=")[0].strip()
            if not name or len(name) > 60:
                continue
            problems = []
            low = chunk.lower()
            if info.scheme == "https" and "secure" not in low:
                problems.append("Secure")
            if "httponly" not in low:
                problems.append("HttpOnly")
            if "samesite" not in low:
                problems.append("SameSite")
            if not problems:
                continue
            _add(ctx, "cookie-flags", "Cookie missing flags: %s" % name, "low", info.host, info.url,
                 confidence="confirmed",
                 evidence="Set-Cookie for %s is missing: %s\n%s" % (name, ", ".join(problems),
                                                                    truncate(chunk.strip(), 300)),
                 reproduce=_curl(info.url, handle) + " | grep -i set-cookie",
                 remediation="ضيف Secure و HttpOnly و SameSite=Lax (أو Strict) للكوكيز الحساسة.",
                 cvss="CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:L/A:N", cvss_score=4.2,
                 tags=["cookies"])


# ---------------------------------------------------------------- cors
def check_cors(ctx: Ctx) -> None:
    handle = ctx.client.handle
    for info in ctx.hosts[:8]:
        if not ctx.can_request(1):
            return
        ctx.spend(1)
        origin = "https://%s" % MARKER_HOST
        try:
            resp = ctx.client.get(info.url, headers={"Origin": origin})
        except ScopeViolation:
            continue
        if not resp.status:
            continue
        acao = resp.header("access-control-allow-origin")
        acac = resp.header("access-control-allow-credentials").lower()
        if not acao:
            continue
        if acao.strip() == origin and acac == "true":
            _add(ctx, "cors", "CORS reflects any origin with credentials", "high", info.host, info.url,
                 confidence="confirmed",
                 evidence="Request with Origin: %s\nResponse: Access-Control-Allow-Origin: %s\n"
                          "Access-Control-Allow-Credentials: true" % (origin, acao),
                 reproduce=_curl(info.url, handle, "-H 'Origin: %s'" % origin),
                 remediation="اقصر Access-Control-Allow-Origin على قائمة أصول محددة، وما ترجعش "
                             "credentials مع أصل متغير.",
                 cvss="CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:H/I:N/A:N", cvss_score=8.1,
                 tags=["cors"])
        elif acao.strip() == origin:
            _add(ctx, "cors-reflect", "CORS reflects any origin", "medium", info.host, info.url,
                 confidence="confirmed",
                 evidence="Origin: %s was reflected in Access-Control-Allow-Origin." % origin,
                 reproduce=_curl(info.url, handle, "-H 'Origin: %s'" % origin),
                 remediation="اقصر الأصول المسموحة على قائمة معروفة.",
                 cvss="CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:N/A:N", cvss_score=4.3,
                 tags=["cors"])
        elif acao.strip() == "*" and acac == "true":
            _add(ctx, "cors-star-cred", "CORS wildcard with credentials", "medium", info.host, info.url,
                 confidence="confirmed",
                 evidence="Access-Control-Allow-Origin: * together with credentials.",
                 reproduce=_curl(info.url, handle, "-H 'Origin: %s'" % origin),
                 remediation="ما تستخدمش * مع credentials.",
                 cvss="CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:N/A:N", cvss_score=4.3,
                 tags=["cors"])


# ---------------------------------------------------------------- exposed files
def check_exposed_files(ctx: Ctx) -> None:
    handle = ctx.client.handle
    hosts = ctx.hosts[:6]
    found: dict[str, bool] = {}
    for info in hosts:
        for path, sev, title, signature, why, fix in SENSITIVE_FILES:
            if not ctx.can_request(1):
                return
            url = info.url.rstrip("/") + path
            try:
                ctx.scope.guard_url(url)
            except ScopeViolation:
                continue
            ctx.spend(1)
            resp = ctx.client.get(url)
            if resp.status not in (200, 206) or not resp.body:
                continue
            text = resp.text
            try:
                ok = bool(signature(text))
            except Exception:
                ok = False
            if not ok:
                continue
            if path == "/.well-known/security.txt":
                _add(ctx, "security-txt", "security.txt published", "info", info.host, url,
                     confidence="confirmed",
                     evidence=truncate(text, 600), reproduce=_curl(url, handle),
                     remediation="معلومة مفيدة: فيه قناة للإبلاغ.", cvss="", cvss_score=0.0,
                     tags=["recon"])
                continue
            if found.get(path):
                continue
            found[path] = True
            _add(ctx, "exposed-" + path.strip("/").replace("/", "-").replace(".", ""),
                 "%s (%s)" % (title, path), sev, info.host, url,
                 confidence="confirmed",
                 evidence="HTTP %s from %s\nContent-Type: %s\n\n%s"
                          % (resp.status, url, resp.header("content-type", "-"),
                             truncate(text, 800)),
                 reproduce=_curl(url, handle),
                 remediation=fix, why=why,
                 cvss="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N" if sev == "high"
                 else "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
                 cvss_score=7.5 if sev == "high" else 5.3,
                 tags=["exposure"])


# ---------------------------------------------------------------- http -> https
def check_https(ctx: Ctx) -> None:
    handle = ctx.client.handle
    for info in ctx.hosts:
        if info.scheme != "http":
            continue
        _add(ctx, "no-https", "Host serves plain HTTP", "medium", info.host, info.url,
             confidence="confirmed",
             evidence="%s answered over HTTP with status %s and no HTTPS upgrade."
                      % (info.url, info.status),
             reproduce=_curl(info.url, handle),
             remediation="فعّل HTTPS وحوّل كل HTTP لـ HTTPS بـ 301.",
             cvss="CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:L/A:N", cvss_score=4.8,
             tags=["tls"])


# ---------------------------------------------------------------- methods
def check_methods(ctx: Ctx) -> None:
    handle = ctx.client.handle
    for info in ctx.hosts[:6]:
        if not ctx.can_request(1):
            return
        ctx.spend(1)
        try:
            resp = ctx.client.request(info.url, method="OPTIONS")
        except ScopeViolation:
            continue
        allow = resp.header("allow")
        if not allow:
            continue
        risky = [m for m in ("PUT", "DELETE", "TRACE", "PATCH") if m in allow.upper()]
        if risky:
            _add(ctx, "http-methods", "Risky HTTP methods advertised", "low", info.host, info.url,
                 confidence="confirmed",
                 evidence="OPTIONS %s -> Allow: %s" % (info.url, allow),
                 reproduce="curl -s -X OPTIONS -D- '%s' -H 'X-Researcher: %s'" % (info.url, handle),
                 remediation="اقصر الـ methods على اللي محتاجه بس، واقفل TRACE.",
                 cvss="CVSS:3.1/AV:N/AC:H/PR:L/UI:N/S:U/C:L/I:L/A:N", cvss_score=3.5,
                 tags=["methods"])


# ---------------------------------------------------------------- directory listing
def check_listing(ctx: Ctx) -> None:
    handle = ctx.client.handle
    for url, status, length, ctype in ctx.content_hits:
        if status != 200 or not ctx.can_request(1):
            continue
        ctx.spend(1)
        try:
            resp = ctx.client.get(url)
        except ScopeViolation:
            continue
        text = resp.text[:4000]
        if re.search(r"<title>\s*Index of /", text, re.I) or "Directory listing for /" in text:
            host = urllib.parse.urlsplit(url).hostname or ""
            _add(ctx, "dir-listing", "Directory listing enabled", "medium", host, url,
                 confidence="confirmed",
                 evidence="The server returns an auto-generated index page for %s.\n\n%s"
                          % (url, truncate(text, 400)),
                 reproduce=_curl(url, handle),
                 remediation="اقفل autoindex / Options -Indexes.",
                 cvss="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N", cvss_score=5.3,
                 tags=["exposure"])


# ---------------------------------------------------------------- params
def param_urls(ctx: Ctx, limit: int = 10) -> list[str]:
    with_query = [u for u in ctx.urls if "?" in u and "=" in u]
    return dedupe(with_query)[:limit]


def _params(url: str) -> list[tuple[str, str]]:
    q = urllib.parse.urlsplit(url).query
    return urllib.parse.parse_qsl(q, keep_blank_values=True)


def _swap(url: str, name: str, value: str) -> str:
    parts = urllib.parse.urlsplit(url)
    pairs = [(k, value if k == name else v) for k, v in urllib.parse.parse_qsl(parts.query, keep_blank_values=True)]
    return urllib.parse.urlunsplit((parts.scheme, parts.netloc, parts.path,
                                    urllib.parse.urlencode(pairs), ""))


def check_open_redirect(ctx: Ctx) -> None:
    handle = ctx.client.handle
    for url in param_urls(ctx, 12):
        for name, value in _params(url):
            if name.lower() not in REDIRECT_PARAMS:
                continue
            if not ctx.can_request(1):
                return
            target = "https://%s/" % MARKER_HOST
            test = _swap(url, name, target)
            ctx.spend(1)
            try:
                resp = ctx.client.get(test, follow=False)
            except ScopeViolation:
                continue
            location = resp.header("location")
            body_hit = target in resp.text[:3000]
            if (resp.status in (301, 302, 303, 307, 308) and MARKER_HOST in location) or body_hit:
                host = urllib.parse.urlsplit(url).hostname or ""
                sev = "high" if name.lower() in ("redirect_uri", "return", "returnurl", "callback") else "medium"
                _add(ctx, "open-redirect", "Open redirect in parameter '%s'" % name, sev, host, test,
                     confidence="confirmed",
                     evidence="Request: %s\nResponse status: %s\nLocation: %s\n"
                              "The app sent the browser to an external domain taken from '%s'."
                              % (test, resp.status, location or "(in body)", name),
                     reproduce=_curl(test, handle, "-o /dev/null -w '%{redirect_url}\\n'"),
                     remediation="اقبل مسارات نسبية بس، أو تحقق من الدومين مقابل allowlist.",
                     cvss="CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:L/A:N", cvss_score=5.4,
                     tags=["redirect"])


def check_reflection(ctx: Ctx) -> None:
    handle = ctx.client.handle
    for url in param_urls(ctx, 12 if ctx.profile == "full" else 6):
        for name, value in _params(url)[:4]:
            if not ctx.can_request(1):
                return
            token = "hk" + short_hash(url + name, 5).lower()
            payload = '%s"><%s>' % (token, token)
            test = _swap(url, name, payload)
            ctx.spend(1)
            try:
                resp = ctx.client.get(test)
            except ScopeViolation:
                continue
            text = resp.text
            is_html = "html" in resp.header("content-type", "").lower()
            host = urllib.parse.urlsplit(url).hostname or ""
            if "<%s>" % token in text and is_html:
                _add(ctx, "xss-reflect", "Reflected input, possible XSS ('%s')" % name, "medium", host,
                     test, confidence="needs-verification",
                     evidence="Payload: %s\nValue of '%s' came back unencoded in the HTML body.\n\n%s"
                              % (payload, name, truncate(_around(text, "<%s>" % token), 500)),
                     reproduce=_curl(test, handle) + " | grep -o '<%s>'" % token,
                     remediation="اعمل encode للمخرجات (HTML entity) واستخدم CSP صارم. "
                                 "التأكيد النهائي محتاج تشغيل الـ payload في متصفح.",
                     cvss="CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", cvss_score=6.1,
                     tags=["xss", "reflection"])
            elif token in text:
                _add(ctx, "reflect", "Parameter reflected in response ('%s')" % name, "info", host, test,
                     confidence="confirmed",
                     evidence="Value of '%s' appears in the response body (encoded)." % name,
                     reproduce=_curl(test, handle) + " | grep -o '%s'" % token,
                     remediation="مش ثغرة بحد ذاتها، بس مدخل بيتعكس، يستاهل نظرة.",
                     cvss="", cvss_score=0.0, tags=["reflection"])


def _around(text: str, needle: str, span: int = 220) -> str:
    idx = text.find(needle)
    if idx < 0:
        return text[:span]
    return text[max(0, idx - span): idx + span]


def check_sql_errors(ctx: Ctx) -> None:
    handle = ctx.client.handle
    for url in param_urls(ctx, 8):
        for name, value in _params(url)[:3]:
            if not ctx.can_request(1):
                return
            test = _swap(url, name, (value or "1") + "'")
            ctx.spend(1)
            try:
                base = ctx.client.get(url)
                resp = ctx.client.get(test)
            except ScopeViolation:
                continue
            if not resp.status:
                continue
            body = resp.text
            base_body = base.text
            for pattern in SQL_ERRORS:
                if re.search(pattern, body, re.I) and not re.search(pattern, base_body, re.I):
                    host = urllib.parse.urlsplit(url).hostname or ""
                    _add(ctx, "sql-error", "Database error on quote in '%s' (possible SQL injection)"
                         % name, "high", host, test, confidence="needs-verification",
                         evidence="Baseline: %s -> HTTP %s\nWith a single quote: HTTP %s\n\n"
                                  "Matched error pattern: %s\n\n%s"
                                  % (url, base.status, resp.status, pattern,
                                     truncate(_around(body, "'"), 600)),
                         reproduce=_curl(test, handle) + "\n# or confirm it:\n"
                                   "sqlmap -u '%s' --batch --level 1 --risk 1" % test,
                         remediation="استخدم prepared statements / parameterized queries، "
                                     "وما تعرضش أخطاء قاعدة البيانات للمستخدم.",
                         cvss="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", cvss_score=9.8,
                         tags=["sqli"])
                    break


# ---------------------------------------------------------------- js secrets
def check_js_secrets(ctx: Ctx) -> None:
    for item in ctx.secrets[:20]:
        host = urllib.parse.urlsplit(item["url"]).hostname or ""
        _add(ctx, "js-secret", "Possible secret in JavaScript: %s" % item["name"], "high", host,
             item["url"], confidence="needs-verification",
             evidence="File: %s\nMatch: %s\nContext:\n%s" % (item["url"], item["match"],
                                                             truncate(item.get("context", ""), 400)),
             reproduce="curl -s '%s' | grep -o '%s'" % (item["url"], re.escape(item["match"])[:60]),
             remediation="انقل المفاتيح لسيرفر أو لخدمة إعدادات، واعمل rotate للمفتاح لو حقيقي.",
             cvss="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N", cvss_score=8.2,
             tags=["secrets", "javascript"])


# ---------------------------------------------------------------- robots
def check_robots(ctx: Ctx) -> None:
    handle = ctx.client.handle
    for info in ctx.hosts[:5]:
        for path in ("/robots.txt", "/sitemap.xml"):
            if not ctx.can_request(1):
                return
            url = info.url.rstrip("/") + path
            ctx.spend(1)
            try:
                resp = ctx.client.get(url)
            except ScopeViolation:
                continue
            if resp.status != 200:
                continue
            text = resp.text
            if path == "/robots.txt" and ("Disallow" in text or "Allow" in text):
                dis = [ln.strip() for ln in text.splitlines() if ln.strip().lower().startswith("disallow")]
                _add(ctx, "robots", "robots.txt lists hidden paths", "info", info.host, url,
                     confidence="confirmed",
                     evidence=truncate(text, 900),
                     reproduce=_curl(url, handle),
                     remediation="مش ثغرة، بس المسارات دي غالباً فيها حاجات مثيرة.",
                     cvss="", cvss_score=0.0, tags=["recon"])
            if path == "/sitemap.xml" and "<loc>" in text:
                locs = re.findall(r"<loc>([^<]+)</loc>", text)[:40]
                _add(ctx, "sitemap", "sitemap.xml found", "info", info.host, url,
                     confidence="confirmed",
                     evidence="%d URLs, first ones:\n%s" % (len(locs), "\n".join(locs[:15])),
                     reproduce=_curl(url, handle), remediation="معلومة استطلاع مفيدة.",
                     cvss="", cvss_score=0.0, tags=["recon"])


ALL_CHECKS = [
    ("headers", check_headers),
    ("tls", check_tls),
    ("cookies", check_cookies),
    ("cors", check_cors),
    ("https", check_https),
    ("methods", check_methods),
    ("exposed-files", check_exposed_files),
    ("listing", check_listing),
    ("robots", check_robots),
    ("js-secrets", check_js_secrets),
    ("open-redirect", check_open_redirect),
    ("reflection", check_reflection),
    ("sql-errors", check_sql_errors),
]


def run_all(ctx: Ctx) -> list[dict]:
    stage_rows = []
    for name, fn in ALL_CHECKS:
        before = ctx.store.counts()["total"]
        try:
            fn(ctx)
        except ScopeViolation as exc:
            stage_rows.append({"stage": "check:" + name, "status": "blocked", "detail": str(exc)})
            continue
        except Exception as exc:
            stage_rows.append({"stage": "check:" + name, "status": "failed",
                               "detail": "%s: %s" % (type(exc).__name__, exc)})
            continue
        after = ctx.store.counts()["total"]
        stage_rows.append({"stage": "check:" + name, "status": "ok",
                           "detail": "%d finding(s)" % max(0, after - before)})
    return stage_rows
