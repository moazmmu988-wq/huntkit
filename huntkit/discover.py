"""Discovery: subdomains, live hosts, ports, crawl, content, JavaScript analysis."""

from __future__ import annotations

import json
import re
import socket
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from html.parser import HTMLParser
from pathlib import Path

from .scope import Scope, ScopeViolation
from .net import HttpClient, Response
from .util import dedupe, log, truncate

PATH_WORDLIST = Path(__file__).resolve().parent.parent / "wordlists" / "paths.txt"
SUBDOMAIN_WORDLIST = Path(__file__).resolve().parent.parent / "wordlists" / "subdomains.txt"

UA_TECH = {
    "wp-content": "WordPress",
    "__next_data__": "Next.js",
    "csrfmiddlewaretoken": "Django",
    "ng-version": "Angular",
    "data-reactroot": "React",
    "_nuxt": "Nuxt",
    "x-powered-by": "",
}

SECRET_PATTERNS = [
    ("AWS access key", r"AKIA[0-9A-Z]{16}"),
    ("Google API key", r"AIza[0-9A-Za-z_\-]{35}"),
    ("Stripe live key", r"sk_live_[0-9a-zA-Z]{20,}"),
    ("Slack token", r"xox[baprs]-[0-9A-Za-z\-]{10,}"),
    ("Private key block", r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"),
    ("JSON Web Token", r"eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}"),
    ("GitHub token", r"gh[pousr]_[A-Za-z0-9]{30,}"),
]


@dataclass
class HostInfo:
    host: str
    netloc: str = ""
    url: str = ""
    scheme: str = "https"
    status: int = 0
    title: str = ""
    server: str = ""
    powered_by: str = ""
    tech: list = field(default_factory=list)
    headers: dict = field(default_factory=dict)
    body_len: int = 0
    redirect: str = ""
    tls_error: str = ""
    error: str = ""

    def to_dict(self) -> dict:
        return {
            "host": self.host, "netloc": self.netloc, "url": self.url, "scheme": self.scheme,
            "status": self.status, "title": self.title, "server": self.server,
            "powered_by": self.powered_by, "tech": self.tech,
            "headers": self.headers, "body_len": self.body_len,
            "redirect": self.redirect, "tls_error": self.tls_error, "error": self.error,
        }


class _LinkParser(HTMLParser):
    def __init__(self):
        super().__init__()
        self.links: list[str] = []
        self.scripts: list[str] = []
        self.title = ""
        self._in_title = False

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == "title":
            self._in_title = True
        if tag == "script" and a.get("src"):
            self.scripts.append(a["src"])
        for key in ("href", "src", "action"):
            val = a.get(key)
            if val:
                self.links.append(val)

    def handle_endtag(self, tag):
        if tag == "title":
            self._in_title = False

    def handle_data(self, data):
        if self._in_title:
            self.title += data


def title_of(html: str) -> str:
    m = re.search(r"<title[^>]*>(.*?)</title>", html, re.I | re.S)
    return re.sub(r"\s+", " ", m.group(1)).strip()[:120] if m else ""


def fingerprint(resp: Response, html: str) -> list:
    tech = []
    server = resp.header("server")
    if server:
        tech.append(server.split("/")[0].strip())
    powered = resp.header("x-powered-by")
    if powered:
        tech.append(powered.strip())
    cookies = resp.header("set-cookie")
    for marker, name in (("PHPSESSID", "PHP"), ("JSESSIONID", "Java"), ("ASP.NET_SessionId", "ASP.NET")):
        if marker in cookies:
            tech.append(name)
    low = html.lower()
    for marker, name in UA_TECH.items():
        if name and marker in low:
            tech.append(name)
    gen = re.search(r'<meta[^>]+name=["\']generator["\'][^>]+content=["\']([^"\']+)', html, re.I)
    if gen:
        tech.append(gen.group(1)[:40])
    out = []
    for t in tech:
        if t and t not in out:
            out.append(t)
    return out


# ---------------------------------------------------------------- subdomains
def _public_json(url: str, timeout: float = 20.0):
    req = urllib.request.Request(url, headers={
        "User-Agent": "huntkit/1.0 (bug bounty research)",
        "Accept": "application/json",
    })
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read(4_000_000).decode("utf-8", "replace"))


def crt_sh(domain: str) -> list:
    out = []
    try:
        rows = _public_json("https://crt.sh/?q=%%25.%s&output=json" % urllib.parse.quote(domain))
        for row in rows:
            for name in str(row.get("name_value", "")).splitlines():
                name = name.strip().lower().lstrip("*.")
                if name.endswith(domain) and " " not in name:
                    out.append(name)
    except Exception as exc:
        log("  crt.sh lookup failed: %s" % exc)
    return dedupe(out)


def certspotter(domain: str) -> list:
    """Passive source that stays up when crt.sh is overloaded."""
    out = []
    try:
        rows = _public_json("https://api.certspotter.com/v1/issuances?domain=%s"
                            "&include_subdomains=true&expand=dns_names"
                            % urllib.parse.quote(domain))
        for row in rows if isinstance(rows, list) else []:
            for name in row.get("dns_names") or []:
                name = str(name).strip().lower().lstrip("*.")
                if name.endswith(domain) and " " not in name:
                    out.append(name)
    except Exception as exc:
        log("  certspotter lookup failed: %s" % exc)
    return dedupe(out)


def dns_bruteforce(domain: str, words: list[str], concurrency: int = 12) -> list:
    found = []

    def check(word: str):
        host = "%s.%s" % (word, domain)
        try:
            socket.getaddrinfo(host, None)
            return host
        except Exception:
            return None

    with ThreadPoolExecutor(max_workers=max(1, concurrency)) as pool:
        futures = [pool.submit(check, w) for w in words]
        for fut in as_completed(futures):
            host = fut.result()
            if host:
                found.append(host)
    return dedupe(found)


def load_words(path: Path, limit: int = 0) -> list[str]:
    try:
        words = [ln.strip() for ln in path.read_text(encoding="utf-8").splitlines()
                 if ln.strip() and not ln.strip().startswith("#")]
    except Exception:
        return []
    return words[:limit] if limit else words


def enum_subdomains(scope: Scope, target: str, concurrency: int, external=None) -> list:
    hosts = [target]
    if external and external.available("subfinder"):
        hosts += external.run_subfinder(target)
        log("  subfinder: %d names" % (len(hosts) - 1))
    else:
        log("  subfinder not installed - using certificate transparency + DNS wordlist")
        hosts += certspotter(target)
        hosts += crt_sh(target)
        words = load_words(SUBDOMAIN_WORDLIST)
        if words:
            hosts += dns_bruteforce(target, words, concurrency)
    good = []
    for h in dedupe(hosts):
        try:
            scope.guard_host(h)
            good.append(h)
        except ScopeViolation:
            continue
    return good


# ---------------------------------------------------------------- probe
def netloc_host(netloc: str) -> str:
    return urllib.parse.urlsplit("//" + netloc).hostname or netloc


def probe_host(scope: Scope, client: HttpClient, netloc: str) -> HostInfo | None:
    info = HostInfo(host=netloc_host(netloc), netloc=netloc)
    for scheme in ("https", "http"):
        url = "%s://%s" % (scheme, netloc)
        try:
            scope.guard_url(url)
        except ScopeViolation:
            return None
        resp = client.get(url)
        if resp.error and not resp.status:
            if scheme == "http":
                info.error = resp.error
            continue
        info.scheme = scheme
        info.url = url
        info.status = resp.status
        info.headers = resp.headers
        info.server = resp.header("server")
        info.powered_by = resp.header("x-powered-by")
        info.body_len = len(resp.body)
        info.tls_error = resp.tls_error
        info.redirect = resp.redirects[-1] if resp.redirects else ""
        html = resp.text
        info.title = title_of(html) or ""
        info.tech = fingerprint(resp, html)
        return info
    return info if info.error else None


def hosts_from_httpx(rows: list, scope: Scope) -> list:
    """Convert httpx -json rows into HostInfo. Rows outside scope are dropped."""
    out = []
    for row in rows or []:
        url = str(row.get("url") or row.get("input") or "")
        if not url:
            continue
        if "://" not in url:
            url = "https://" + url
        parts = urllib.parse.urlsplit(url)
        host = parts.hostname or ""
        if not host:
            continue
        try:
            scope.guard_host(host)
        except ScopeViolation:
            continue
        headers = {str(k).lower(): v for k, v in (row.get("header") or {}).items()}
        info = HostInfo(
            host=host, netloc=parts.netloc, url=url, scheme=parts.scheme,
            status=int(row.get("status_code") or 0),
            title=str(row.get("title") or ""),
            server=str(row.get("webserver") or headers.get("server", "")),
            powered_by=str(headers.get("x-powered-by", "")),
            tech=[str(t) for t in (row.get("tech") or [])],
            headers=headers,
            body_len=int(row.get("content_length") or 0),
            redirect=str(row.get("final_url") or "") if row.get("final_url") != url else "",
            tls_error=str(row.get("tls_error") or ""),
        )
        if info.status:
            out.append(info)
    return out


def probe_hosts(scope: Scope, client: HttpClient, hosts: list, concurrency: int = 8) -> list:
    out = []
    with ThreadPoolExecutor(max_workers=max(1, concurrency)) as pool:
        futures = {pool.submit(probe_host, scope, client, h): h for h in hosts}
        for fut in as_completed(futures):
            try:
                info = fut.result()
            except Exception:
                info = None
            if info and info.status:
                out.append(info)
    order = {h: i for i, h in enumerate(hosts)}
    out.sort(key=lambda i: order.get(i.host, 999))
    return out


# ---------------------------------------------------------------- ports
TOP_PORTS = [80, 443, 8080, 8443, 8000, 8888, 3000, 5000, 9000, 22, 21, 25, 3306,
             5432, 6379, 9200, 27017, 11211, 4443, 8081, 8082, 8090, 9090, 10000]


def socket_scan(scope: Scope, host: str, ports: list, timeout: float = 1.2) -> list:
    open_ports = []
    try:
        scope.guard_host(host)
    except ScopeViolation:
        return []
    for port in ports:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        try:
            if sock.connect_ex((host, port)) == 0:
                open_ports.append(port)
        except Exception:
            pass
        finally:
            sock.close()
    return open_ports


def scan_ports(scope: Scope, hosts: list, ports: list, external=None, limit_hosts: int = 5) -> dict:
    result = {}
    for host in hosts[:limit_hosts]:
        if external and external.available("naabu"):
            found = external.run_naabu(host, ports)
        elif external and external.available("nmap"):
            found = external.run_nmap(host, ports)
        else:
            found = socket_scan(scope, host, ports)
        result[host] = sorted(set(found))
    return result


# ---------------------------------------------------------------- crawl
def crawl(scope: Scope, client: HttpClient, seeds: list, max_pages: int = 60,
          depth: int = 2, extra_hosts: list | None = None) -> tuple[list, list, list]:
    """Returns (every URL visited, javascript URLs, links skipped as out of scope)."""
    seen = set()
    visited: list[str] = []
    scripts: list[str] = []
    skipped: list[str] = []
    parsed = 0
    queue = [(u, 0) for u in seeds]
    hosts_allowed = set(extra_hosts or [])
    for s in seeds:
        hosts_allowed.add(urllib.parse.urlsplit(s).hostname or "")
    while queue and parsed < max_pages:
        url, level = queue.pop(0)
        if url in seen:
            continue
        seen.add(url)
        try:
            scope.guard_url(url)
        except ScopeViolation:
            skipped.append(url)
            continue
        resp = client.get(url)
        if resp.error and not resp.status:
            continue
        visited.append(url)
        if "html" not in resp.header("content-type", "html"):
            continue
        parsed += 1
        parser = _LinkParser()
        try:
            parser.feed(resp.text[:200_000])
        except Exception:
            pass
        for link in parser.scripts:
            full = urllib.parse.urljoin(url, link)
            if full.lower().split("?")[0].endswith(".js") and full not in scripts:
                scripts.append(full)
        if level >= depth:
            continue
        for link in parser.links:
            if link.startswith(("mailto:", "tel:", "javascript:", "#")):
                continue
            full = urllib.parse.urljoin(url, link).split("#")[0]
            host = urllib.parse.urlsplit(full).hostname or ""
            if host not in hosts_allowed:
                continue
            if full not in seen:
                queue.append((full, level + 1))
    return visited, scripts, skipped


def content_discovery(scope: Scope, client: HttpClient, base_urls: list, limit: int = 40,
                      concurrency: int = 6) -> list:
    words = load_words(PATH_WORDLIST, limit)
    if not words:
        return []
    hits = []

    def check(pair):
        base, word = pair
        url = base.rstrip("/") + "/" + word.lstrip("/")
        try:
            scope.guard_url(url)
        except ScopeViolation:
            return None
        resp = client.get(url)
        if resp.status in (200, 201, 204, 301, 302, 401, 403) and resp.status != 0:
            return (url, resp.status, len(resp.body), resp.header("content-type"))
        return None

    pairs = [(b, w) for b in base_urls for w in words]
    with ThreadPoolExecutor(max_workers=max(1, concurrency)) as pool:
        futures = [pool.submit(check, p) for p in pairs]
        for fut in as_completed(futures):
            try:
                res = fut.result()
            except Exception:
                res = None
            if res:
                hits.append(res)
    hits.sort(key=lambda h: (h[1], h[0]))
    return hits


def analyze_js(scope: Scope, client: HttpClient, js_urls: list, max_files: int = 20) -> tuple[list, list]:
    endpoints: list[str] = []
    secrets: list[dict] = []
    for js in js_urls[:max_files]:
        try:
            scope.guard_url(js)
        except ScopeViolation:
            continue
        resp = client.get(js)
        if not resp.status:
            continue
        text = resp.text
        for m in re.finditer(r"""["'`](\/[A-Za-z0-9_\-./]{2,80})["'`]""", text):
            path = m.group(1)
            if path.startswith("//") or path.endswith((".png", ".jpg", ".svg", ".css", ".woff")):
                continue
            endpoints.append(path)
        for name, pattern in SECRET_PATTERNS:
            for m in re.finditer(pattern, text):
                secrets.append({"name": name, "match": truncate(m.group(0), 80),
                                "url": js, "context": truncate(text[max(0, m.start() - 60):m.end() + 60], 200)})
    return dedupe(endpoints)[:400], secrets
