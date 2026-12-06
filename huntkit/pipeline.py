"""The run pipeline: recon -> discovery -> checks -> report."""

from __future__ import annotations

import time
import urllib.parse
from dataclasses import dataclass, field
from pathlib import Path

from . import __version__
from .browser import open_report
from .checks import Ctx, run_all
from .config import ensure_dirs, load, runs_dir
from .discover import (PATH_WORDLIST, TOP_PORTS, analyze_js, content_discovery, crawl,
                       enum_subdomains, hosts_from_httpx, load_words, probe_hosts, scan_ports)
from .external import External
from .findings import SEVERITY_ORDER, FindingStore, build
from .net import HttpClient
from .report import write_json_report, write_report
from .scope import Scope, ScopeViolation
from .util import dedupe, elapsed_human, iso, log, utcnow


def normalize_target(target: str) -> tuple[str, str]:
    """Return (hostname, scheme). The port is kept separately as netloc."""
    t = (target or "").strip()
    if not t:
        return "", "https"
    parts = urllib.parse.urlsplit(t if "://" in t else "//" + t)
    return (parts.hostname or ""), (parts.scheme or "https")


@dataclass
class RunResult:
    run_id: str
    run_dir: Path
    report_path: Path
    findings: list = field(default_factory=list)
    hosts: list = field(default_factory=list)
    stages: list = field(default_factory=list)
    counts: dict = field(default_factory=dict)
    open_result: dict = field(default_factory=dict)
    run_meta: dict = field(default_factory=dict)


def nuclei_to_findings(rows: list) -> list:
    out = []
    for row in rows or []:
        info = row.get("info") or {}
        sev = str(info.get("severity") or "info").lower()
        if sev not in SEVERITY_ORDER:
            sev = "info"
        url = row.get("matched-at") or row.get("host") or row.get("url") or ""
        host = urllib.parse.urlsplit(url).hostname or ""
        template = row.get("template-id") or "nuclei"
        title = "%s [%s]" % (info.get("name") or template, template)
        evidence_bits = ["Template: %s" % template,
                         "Matcher: %s" % (row.get("matcher-name") or "-"),
                         "Matched at: %s" % url]
        req = row.get("request") or ""
        resp = row.get("response") or ""
        if req:
            evidence_bits.append("\n--- request ---\n" + str(req)[:1200])
        if resp:
            evidence_bits.append("\n--- response ---\n" + str(resp)[:1200])
        extracted = row.get("extracted-results") or []
        if extracted:
            evidence_bits.append("\nExtracted: " + ", ".join(str(x) for x in extracted[:10]))
        refs = info.get("reference") or []
        if isinstance(refs, str):
            refs = [refs]
        out.append(build(
            "nuclei:" + str(template), title, sev, host, url,
            confidence="confirmed",
            evidence="\n".join(evidence_bits),
            reproduce="nuclei -u '%s' -t '%s' -no-color" % (url, template),
            remediation=str(info.get("remediation") or "راجع تفاصيل التمبلت وطبّق الإصلاح المقترح."),
            cvss="", cvss_score=float((info.get("classification") or {}).get("cvss-score") or 0),
            references=[str(r) for r in refs][:5],
            tags=[str(t) for t in (info.get("tags") or [])][:6],
            source="nuclei",
        ))
    return out


def run(target: str, profile: str = "quick", options: dict | None = None) -> RunResult:
    options = options or {}
    cfg = load()
    ensure_dirs()
    scope = Scope.load()
    handle = str(cfg.get("handle") or "").strip()
    if not handle:
        raise SystemExit("No researcher handle set. Run: huntkit init --handle YOUR-HANDLE")
    if not scope.entries:
        raise SystemExit("Scope is empty. Add your program scope first: huntkit scope add example.com")

    host, scheme = normalize_target(target)
    if not host:
        raise SystemExit("Could not read a host from target %r" % target)
    parsed = urllib.parse.urlsplit(target if "://" in target else "//" + target)
    netloc = parsed.netloc or host
    try:
        scope.guard_host(host)
    except ScopeViolation as exc:
        raise SystemExit("Refused: %s" % exc)

    run_id = time.strftime("%Y%m%d-%H%M%S") + "-" + host.replace(".", "_")[:40]
    run_dir = runs_dir() / run_id
    run_dir.mkdir(parents=True, exist_ok=True)
    started = utcnow()
    t0 = time.monotonic()

    rate = float(options.get("rate") or cfg.get("rate") or 5.0)
    timeout = float(cfg.get("timeout") or 10)
    concurrency = int(cfg.get("concurrency") or 8)
    max_hosts = int(options.get("max_hosts") or cfg.get("max_hosts") or 60)
    max_requests = int(options.get("max_requests") or cfg.get("max_requests") or 900)
    ports = options.get("ports") or TOP_PORTS
    full = profile == "full"

    client = HttpClient(scope, handle, rate=rate, timeout=timeout)
    external = External(run_dir, handle, rate=rate)
    store = FindingStore()
    stages: list[dict] = []
    hosts_info: list = []
    discovered: list = []
    urls: list = []
    secrets: list = []
    js_files: list = []
    tools = external.status()

    log("huntkit %s - run %s" % (__version__, run_id))
    log("Researcher: %s" % handle)
    log("Scope: %s" % scope.describe())
    log("Target: %s (profile: %s, rate: %s req/s)" % (host, profile, rate))
    log("")

    def stage(name: str, status: str, detail: str) -> None:
        stages.append({"stage": name, "status": status, "detail": detail})
        log("  [%-14s] %-8s %s" % (name, status, detail))

    # 1. subdomains
    t = time.monotonic()
    if options.get("subdomains", True):
        try:
            sub_hosts = enum_subdomains(scope, host, concurrency, external if external.available("subfinder") else None)
            sub_hosts = sub_hosts[:max_hosts]
            stage("subdomains", "ok", "%d host(s) in scope (%.1fs)" % (len(sub_hosts), time.monotonic() - t))
        except Exception as exc:
            sub_hosts = [host]
            stage("subdomains", "failed", "%s: %s" % (type(exc).__name__, exc))
    else:
        sub_hosts = [host]
        stage("subdomains", "skipped", "disabled by flag")

    # 2. probe
    t = time.monotonic()
    probe_targets = [netloc] + [h for h in sub_hosts if h != host]
    hosts_info = []
    probe_engine = "python"
    if external.available("httpx"):
        rows = external.run_httpx(probe_targets)
        hosts_info = hosts_from_httpx(rows, scope)
        if hosts_info:
            probe_engine = "httpx"
    covered = {h.host for h in hosts_info}
    leftovers = [t for t in probe_targets
                 if (urllib.parse.urlsplit("//" + t).hostname or t) not in covered]
    if leftovers or not hosts_info:
        hosts_info += probe_hosts(scope, client, leftovers or probe_targets, concurrency)
    if not hosts_info:
        stage("probe", "failed", "no host answered on https or http")
    else:
        stage("probe", "ok", "%d live of %d via %s (%.1fs)"
              % (len(hosts_info), len(probe_targets), probe_engine, time.monotonic() - t))

    base_urls = dedupe([h.url for h in hosts_info if h.url])

    # 3. ports
    t = time.monotonic()
    port_map = {}
    if hosts_info and options.get("ports_scan", full):
        try:
            port_map = scan_ports(scope, [h.host for h in hosts_info], ports, external,
                                  limit_hosts=5 if not full else 10)
            total_open = sum(len(v) for v in port_map.values())
            stage("ports", "ok", "%d open port(s) across %d host(s) (%.1fs)"
                  % (total_open, len(port_map), time.monotonic() - t))
            for h, open_ports in port_map.items():
                for port in open_ports:
                    scheme_guess = "https" if port in (443, 8443, 4443) else "http"
                    if port in (80, 443):
                        continue
                    purl = "%s://%s:%d" % (scheme_guess, h, port)
                    store.add(build("open-port", "Non-standard port open: %d" % port, "info", h, purl,
                                    confidence="confirmed",
                                    evidence="TCP %d is open on %s." % (port, h),
                                    reproduce="nmap -Pn -p %d %s" % (port, h),
                                    remediation="اقفل أي بورت مش محتاجه للعامة.",
                                    tags=["ports"]))
        except Exception as exc:
            stage("ports", "failed", "%s: %s" % (type(exc).__name__, exc))
    else:
        stage("ports", "skipped", "off (use --ports or --profile full)")

    # 4. crawl
    t = time.monotonic()
    if hosts_info:
        try:
            seeds = base_urls[:3]
            if external.available("katana"):
                crawled = []
                for seed in seeds:
                    crawled += external.run_katana(seed, depth=2 if full else 1)
                pages = []
                for u in crawled:
                    try:
                        scope.guard_url(u)
                    except ScopeViolation:
                        continue
                    pages.append(u)
                pages = dedupe(pages)[: (250 if full else 80)]
                scripts = [u for u in pages if u.split("?")[0].lower().endswith(".js")]
                stage("crawl", "ok", "%d URL(s) via katana (%.1fs)" % (len(pages), time.monotonic() - t))
            else:
                pages, scripts, skipped_links = crawl(scope, client, seeds,
                                                      max_pages=120 if full else 50,
                                                      depth=2 if full else 1)
                stage("crawl", "ok", "%d URL(s), %d script(s) via python crawler (%.1fs)"
                      % (len(pages), len(scripts), time.monotonic() - t))
            js_files = dedupe(scripts + [u for u in pages if u.split("?")[0].lower().endswith(".js")])
            urls = dedupe(pages + js_files + base_urls)[: int(cfg.get("max_urls") or 250)]
        except Exception as exc:
            stage("crawl", "failed", "%s: %s" % (type(exc).__name__, exc))
            urls = base_urls
    else:
        stage("crawl", "skipped", "no live hosts")

    # 5. content discovery
    t = time.monotonic()
    content_hits = []
    if hosts_info and options.get("content", True):
        try:
            limit = 120 if full else 45
            if external.available("ffuf") and PATH_WORDLIST.exists():
                for base in base_urls[:2]:
                    content_hits += external.run_ffuf(base, PATH_WORDLIST, limit)
                stage("content", "ok", "%d hit(s) via ffuf (%.1fs)" % (len(content_hits), time.monotonic() - t))
            else:
                content_hits = content_discovery(scope, client, base_urls[:2], limit=limit,
                                                 concurrency=concurrency)
                stage("content", "ok", "%d hit(s) via python wordlist (%.1fs)"
                      % (len(content_hits), time.monotonic() - t))
            discovered = [{"url": u, "status": s, "size": ln} for (u, s, ln, _ct) in content_hits][:200]
        except Exception as exc:
            stage("content", "failed", "%s: %s" % (type(exc).__name__, exc))
    else:
        stage("content", "skipped", "off")

    # 6. javascript analysis
    t = time.monotonic()
    js_urls = dedupe(js_files + [u for u in urls if u.split("?")[0].lower().endswith(".js")])
    if js_urls:
        try:
            endpoints, secrets = analyze_js(scope, client, js_urls, max_files=25 if full else 12)
            extra = [urllib.parse.urljoin(base_urls[0], p) for p in endpoints[:80]] if base_urls else []
            urls = dedupe(urls + extra)[: int(cfg.get("max_urls") or 250)]
            stage("js", "ok", "%d endpoint(s), %d possible secret(s) (%.1fs)"
                  % (len(endpoints), len(secrets), time.monotonic() - t))
        except Exception as exc:
            stage("js", "failed", "%s: %s" % (type(exc).__name__, exc))
    else:
        stage("js", "skipped", "no javascript files found")

    # 7. nuclei
    t = time.monotonic()
    if hosts_info and external.available("nuclei") and options.get("nuclei", True):
        try:
            targets_for_nuclei = dedupe(base_urls + [u for u in urls if "?" in u])[:60]
            rows = external.run_nuclei(targets_for_nuclei, severity="info,low,medium,high,critical" if full
                                       else "low,medium,high,critical")
            found = nuclei_to_findings(rows)
            store.add_many(found)
            stage("nuclei", "ok", "%d template match(es) (%.1fs)" % (len(found), time.monotonic() - t))
        except Exception as exc:
            stage("nuclei", "failed", "%s: %s" % (type(exc).__name__, exc))
    elif hosts_info:
        stage("nuclei", "skipped", "nuclei not installed - python checks only")
    else:
        stage("nuclei", "skipped", "no live hosts")

    # 8. python checks
    t = time.monotonic()
    ctx = Ctx(scope=scope, client=client, store=store, cfg=cfg, hosts=hosts_info, urls=urls,
              content_hits=content_hits, secrets=secrets, profile=profile,
              budget={"used": client.count, "max": max_requests})
    check_rows = run_all(ctx)
    stages.extend(check_rows)
    ok_count = len([r for r in check_rows if r["status"] == "ok"])
    stage("python-checks", "ok" if ok_count else "failed",
          "%d/%d check group(s) ran (%.1fs)" % (ok_count, len(check_rows), time.monotonic() - t))

    # 9. opt-in deep tools
    if options.get("sqlmap"):
        t = time.monotonic()
        if external.available("sqlmap"):
            targets = [u for u in urls if "?" in u][:5]
            hits = 0
            for u in targets:
                try:
                    scope.guard_url(u)
                except ScopeViolation:
                    continue
                res = external.run_sqlmap(u)
                if res.get("vulnerable"):
                    hits += 1
                    hostname = urllib.parse.urlsplit(u).hostname or ""
                    store.add(build("sqlmap", "SQL injection confirmed by sqlmap", "critical", hostname, u,
                                    confidence="confirmed",
                                    evidence="Parameters: %s\nTypes: %s\n\n%s"
                                             % (", ".join(res["params"]), ", ".join(res["types"]),
                                                res.get("output", "")[:1500]),
                                    reproduce="sqlmap -u '%s' --batch --level 1 --risk 1" % u,
                                    remediation="Prepared statements ومراجعة كل استعلام بياخد مدخل من المستخدم.",
                                    cvss="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", cvss_score=9.8,
                                    tags=["sqli"]))
            stage("sqlmap", "ok", "%d/%d URL(s) confirmed injectable (%.1fs)"
                  % (hits, len(targets), time.monotonic() - t))
        else:
            stage("sqlmap", "skipped", "sqlmap not installed (pkg install sqlmap)")
    if options.get("xss_deep"):
        t = time.monotonic()
        if external.available("dalfox"):
            targets = [u for u in urls if "?" in u][:5]
            hits = 0
            for u in targets:
                try:
                    scope.guard_url(u)
                except ScopeViolation:
                    continue
                res = external.run_dalfox(u)
                if res.get("vulnerable"):
                    hits += 1
                    hostname = urllib.parse.urlsplit(u).hostname or ""
                    store.add(build("dalfox", "XSS confirmed by dalfox", "high", hostname,
                                    (res.get("pocs") or [u])[0], confidence="confirmed",
                                    evidence=res.get("evidence", "")[:1500],
                                    reproduce="dalfox url '%s' --no-color" % u,
                                    remediation="Output encoding حسب السياق و CSP صارم.",
                                    cvss="CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", cvss_score=6.1,
                                    tags=["xss"]))
            stage("dalfox", "ok", "%d/%d URL(s) with XSS (%.1fs)" % (hits, len(targets), time.monotonic() - t))
        else:
            stage("dalfox", "skipped", "dalfox not installed")

    # 10. report
    finished = utcnow()
    findings = store.all()
    counts = store.counts()
    run_meta = {
        "version": __version__,
        "run_id": run_id,
        "target": host,
        "program": str(cfg.get("program") or ""),
        "handle": handle,
        "scope": scope.describe(),
        "profile": profile,
        "started": started.astimezone().strftime("%Y-%m-%d %H:%M:%S"),
        "finished": finished.astimezone().strftime("%Y-%m-%d %H:%M:%S"),
        "duration": elapsed_human(time.monotonic() - t0),
        "requests": client.count,
        "hosts": [h.to_dict() for h in hosts_info],
        "counts": counts,
        "stages": stages,
        "discovered": discovered,
        "blocked": scope.blocked,
    }
    store.save(run_dir / "findings.json")
    write_json_report(run_dir / "run.json", run_meta, findings)
    report_path = write_report(run_dir / "report.html", dict(run_meta, discovered=discovered),
                               findings, [h.to_dict() for h in hosts_info], stages, tools,
                               scope.blocked)

    open_result = {}
    if options.get("open_report", True):
        open_result = open_report(report_path, force_server=bool(options.get("serve")))
        if open_result.get("ok"):
            log("")
            log("Report opened with: %s" % open_result.get("method"))
            if open_result.get("report_url"):
                log("If nothing opened, tap this: %s" % open_result["report_url"])
            elif open_result.get("via") == "file":
                log("If the page looks empty in the browser: huntkit serve")
        else:
            log("")
            log("Could not open the browser automatically.")
            if open_result.get("report_url"):
                log("Open this URL on the phone: %s" % open_result["report_url"])
            log("Report file: %s" % report_path)

    log("")
    log("Done in %s - %d finding(s): %d critical, %d high, %d medium, %d low, %d info"
        % (run_meta["duration"], counts["total"], counts["critical"], counts["high"],
           counts["medium"], counts["low"], counts["info"]))
    log("Report: %s" % report_path)
    log("Findings: %s" % (run_dir / "findings.json"))

    return RunResult(run_id=run_id, run_dir=run_dir, report_path=report_path, findings=findings,
                     hosts=hosts_info, stages=stages, counts=counts, open_result=open_result,
                     run_meta=run_meta)
