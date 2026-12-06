"""HTTP client. Every request is checked against scope before it leaves the phone."""

from __future__ import annotations

import gzip
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request
import zlib
from dataclasses import dataclass, field

from .scope import Scope, ScopeViolation
from .util import RateLimiter

MAX_BODY = 300_000
DEFAULT_ACCEPT = "text/html,application/xhtml+xml,application/json;q=0.9,*/*;q=0.8"


@dataclass
class Response:
    url: str
    status: int = 0
    headers: dict = field(default_factory=dict)
    body: bytes = b""
    error: str = ""
    redirects: list = field(default_factory=list)
    elapsed: float = 0.0
    tls_error: str = ""

    @property
    def text(self) -> str:
        charset = "utf-8"
        ctype = self.headers.get("content-type", "")
        if "charset=" in ctype:
            charset = ctype.split("charset=")[-1].split(";")[0].strip() or "utf-8"
        try:
            return self.body.decode(charset, "replace")
        except Exception:
            return self.body.decode("utf-8", "replace")

    def header(self, name: str, default: str = "") -> str:
        return self.headers.get(name.lower(), default)

    def snippet(self, limit: int = 500) -> str:
        return self.text[:limit]


def cert_error_text(exc: BaseException) -> str:
    """Return a message when this exception is a TLS certificate problem, else ''."""
    reason = getattr(exc, "reason", exc)
    if isinstance(reason, ssl.SSLError):
        return "%s: %s" % (type(reason).__name__, reason)
    if isinstance(reason, ssl.CertificateError):
        return "certificate error: %s" % reason
    text = str(reason) or str(exc)
    low = text.lower()
    if ("certificate_verify_failed" in low or "certificate verify failed" in low
            or "self signed certificate" in low or "self-signed certificate" in low
            or "hostname mismatch" in low or "certificate has expired" in low):
        return text
    return ""


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class HttpClient:
    def __init__(self, scope: Scope, handle: str, rate: float = 5.0, timeout: float = 10.0):
        self.scope = scope
        self.handle = handle or "unset"
        self.limiter = RateLimiter(rate)
        self.timeout = timeout
        self.count = 0
        self.blocked = 0
        self.tls_relaxed: set[str] = set()
        self.user_agent = (
            "huntkit/1.0 (bug bounty research; researcher: %s)" % self.handle
        )

    def base_headers(self, extra: dict | None = None) -> dict:
        hdrs = {
            "User-Agent": self.user_agent,
            "X-Researcher": self.handle,
            "Accept": DEFAULT_ACCEPT,
            "Accept-Language": "en-US,en;q=0.8",
            "Connection": "close",
        }
        if extra:
            for k, v in extra.items():
                if v is None:
                    continue
                hdrs[k] = v
        return hdrs

    def _once(self, url: str, method: str, headers: dict, data: bytes | None,
              timeout: float, verify: bool) -> Response:
        started = time.monotonic()
        req = urllib.request.Request(url, data=data, method=method)
        for k, v in headers.items():
            req.add_header(k, v)
        handlers = [_NoRedirect()]
        if url.startswith("https"):
            ctx = ssl.create_default_context()
            if not verify:
                ctx = ssl._create_unverified_context()
            handlers.append(urllib.request.HTTPSHandler(context=ctx))
        opener = urllib.request.build_opener(*handlers)
        try:
            with opener.open(req, timeout=timeout) as resp:
                body = resp.read(MAX_BODY)
                raw = dict(resp.headers)
                return Response(url=resp.geturl(), status=resp.status,
                                headers={k.lower(): v for k, v in raw.items()},
                                body=body, elapsed=time.monotonic() - started)
        except urllib.error.HTTPError as exc:
            try:
                body = exc.read(MAX_BODY) if exc.fp else b""
            except Exception:
                body = b""
            raw = dict(exc.headers or {})
            return Response(url=url, status=exc.code,
                            headers={k.lower(): v for k, v in raw.items()},
                            body=body, elapsed=time.monotonic() - started)
        except urllib.error.URLError as exc:
            tls = cert_error_text(exc)
            return Response(url=url,
                            error=("TLS: %s" % tls) if tls else "%s: %s" % (type(exc).__name__, exc),
                            elapsed=time.monotonic() - started, tls_error=tls)
        except ssl.SSLError as exc:
            return Response(url=url, error="TLS: %s" % exc, elapsed=time.monotonic() - started,
                            tls_error=str(exc))
        except Exception as exc:
            tls = cert_error_text(exc)
            return Response(url=url,
                            error=("TLS: %s" % tls) if tls else "%s: %s" % (type(exc).__name__, exc),
                            elapsed=time.monotonic() - started, tls_error=tls)

    def request(self, url: str, method: str = "GET", headers: dict | None = None,
                data: bytes | None = None, follow: bool = True, timeout: float | None = None,
                verify: bool = True, max_hops: int = 5) -> Response:
        hdrs = self.base_headers(headers)
        timeout = timeout or self.timeout
        hops: list[str] = []
        current = url
        last = Response(url=url)
        for _ in range(max_hops):
            self.scope.guard_url(current)  # raises ScopeViolation when outside scope
            host = urllib.parse.urlsplit(current).hostname or ""
            self.limiter.wait(host)
            self.count += 1
            use_verify = verify and host not in self.tls_relaxed
            last = self._once(current, method, hdrs, data, timeout, use_verify)
            if last.tls_error:
                # The host is alive, its certificate is not trusted. Keep the host and
                # remember it so later requests to it do not repeat the failed handshake.
                self.tls_relaxed.add(host)
                if use_verify:
                    reason = last.tls_error
                    self.count += 1
                    retry = self._once(current, method, hdrs, data, timeout, False)
                    retry.tls_error = retry.tls_error or reason
                    last = retry
            location = last.header("location")
            if follow and last.status in (301, 302, 303, 307, 308) and location:
                nxt = urllib.parse.urljoin(current, location)
                hops.append(nxt)
                try:
                    self.scope.guard_url(nxt)
                except ScopeViolation:
                    last.redirects = hops
                    return last
                if method == "POST" and last.status in (301, 302, 303):
                    method, data = "GET", None
                current = nxt
                continue
            last.redirects = hops
            return last
        last.redirects = hops
        return last

    def get(self, url: str, **kw) -> Response:
        return self.request(url, "GET", **kw)

    def probe(self, url: str, **kw) -> Response:
        return self.request(url, "GET", **kw)
