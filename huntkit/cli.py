"""Command line interface. Plain English output, no colors."""

from __future__ import annotations

import argparse
import json
import os
import platform
import shutil
import sys
from pathlib import Path

from . import __version__
from .browser import open_page, open_report, start_server, stop_server
from .config import DEFAULTS, config_path, ensure_dirs, handle as cfg_handle, home, load, runs_dir, save
from .external import TOOLS, External
from .findings import SEVERITY_AR, SEVERITY_ORDER, FindingStore
from .report import write_report
from .scope import Scope
from .util import read_json, log


def _latest_run() -> Path | None:
    base = runs_dir()
    if not base.exists():
        return None
    runs = sorted([p for p in base.iterdir() if p.is_dir()])
    return runs[-1] if runs else None


def _run_dir(run_id: str | None) -> Path | None:
    if run_id:
        candidate = runs_dir() / run_id
        return candidate if candidate.exists() else None
    return _latest_run()


def cmd_init(args) -> int:
    ensure_dirs()
    cfg = load()
    if args.handle:
        cfg["handle"] = args.handle.strip()
    if args.program is not None:
        cfg["program"] = args.program.strip()
    if args.rate:
        cfg["rate"] = float(args.rate)
    save(cfg)
    log("huntkit %s" % __version__)
    log("Data folder: %s" % home())
    log("Researcher handle: %s" % (cfg.get("handle") or "(not set)"))
    log("Program: %s" % (cfg.get("program") or "(not set)"))
    log("Rate: %s requests/second per host" % cfg.get("rate"))
    if not cfg.get("handle"):
        log("")
        log("Set your handle before scanning: huntkit init --handle YOUR-HANDLE")
    log("")
    log("Next: huntkit scope add example.com --program \"Program name\"")
    return 0


def cmd_scope(args) -> int:
    scope = Scope.load()
    if args.action == "add":
        if not args.pattern:
            log("Usage: huntkit scope add example.com [--program NAME] [--allow-private]")
            return 2
        try:
            entry = scope.add(args.pattern, program=args.program or "", allow_private=args.allow_private)
        except ValueError as exc:
            log("Refused: %s" % exc)
            return 2
        log("Added to scope: %s (%s)" % (entry.pattern, entry.kind))
        if entry.allow_private:
            log("Private/loopback addresses are allowed for this entry.")
        log("Scope now: %s" % scope.describe())
        return 0
    if args.action == "remove":
        if not args.pattern:
            log("Usage: huntkit scope remove example.com")
            return 2
        ok = scope.remove(args.pattern)
        log("Removed." if ok else "Not found in scope: %s" % args.pattern)
        return 0
    if args.action == "clear":
        scope.clear()
        log("Scope cleared. Scanning is blocked until you add a target.")
        return 0
    if args.action == "import":
        if not args.file:
            log("Usage: huntkit scope import targets.txt --program NAME")
            return 2
        path = Path(args.file).expanduser()
        if not path.exists():
            log("File not found: %s" % path)
            return 2
        added = 0
        for line in path.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            try:
                scope.add(line, program=args.program or "")
                added += 1
            except ValueError as exc:
                log("Skipped %s: %s" % (line, exc))
        log("Imported %d entr(y/ies)." % added)
        log("Scope now: %s" % scope.describe())
        return 0
    # list
    if not scope.entries:
        log("Scope is empty. Add a target: huntkit scope add example.com")
        return 0
    log("Scope (%d):" % len(scope.entries))
    for e in scope.entries:
        log("  %-40s %-8s %s%s" % (e.pattern, e.kind, e.program or "-",
                                   "  [private allowed]" if e.allow_private else ""))
    return 0


def cmd_run(args) -> int:
    from .pipeline import run as run_pipeline
    scope = Scope.load()
    targets = list(args.target or [])
    if args.all:
        targets = [e.pattern for e in scope.entries]
    if not targets:
        log("Give a target: huntkit run --target example.com")
        log("Or run everything in scope: huntkit run --all")
        return 2
    options = {
        "rate": args.rate,
        "max_hosts": args.max_hosts,
        "max_requests": args.max_requests,
        "open_report": not args.no_open,
        "serve": args.serve,
        "sqlmap": args.sqlmap,
        "xss_deep": args.xss_deep,
        "ports_scan": bool(args.ports) or args.profile == "full",
        "ports": [int(p) for p in args.ports.split(",") if p.strip()] if args.ports else None,
    }
    if args.dry_run:
        handle = cfg_handle()
        log("Dry run - nothing is sent.")
        log("Researcher handle: %s" % (handle or "(not set - run would refuse)"))
        log("Scope: %s" % scope.describe())
        refused = 0
        for t in targets:
            from .pipeline import normalize_target
            hostname, _scheme = normalize_target(t)
            try:
                scope.guard_host(hostname)
            except Exception as exc:
                log("Would refuse: %s" % exc)
                refused += 1
                continue
            log("Would scan: %s (profile %s)" % (t, args.profile))
        return 0 if refused == 0 else 2
    exit_code = 0
    for target in targets:
        try:
            run_pipeline(target, profile=args.profile, options=options)
        except SystemExit as exc:
            log(str(exc))
            exit_code = 2
        except KeyboardInterrupt:
            log("Stopped by user.")
            return 130
    return exit_code


def cmd_report(args) -> int:
    run_dir = _run_dir(args.run)
    if not run_dir:
        log("No runs yet. Start one: huntkit run --target example.com")
        return 2
    data = read_json(run_dir / "run.json", {}) or {}
    meta = data.get("run", {}) if isinstance(data, dict) else {}
    findings = [f for f in (data.get("findings") if isinstance(data, dict) else []) or []]
    from .findings import Finding
    finding_objs = [Finding.from_dict(f) for f in findings]
    tools = External(run_dir, cfg_handle() or "unset").status()
    report_path = write_report(run_dir / "report.html", meta, finding_objs,
                               meta.get("hosts", []), meta.get("stages", []), tools,
                               meta.get("blocked", []))
    log("Report: %s" % report_path)
    if args.no_open:
        return 0
    result = open_report(report_path, force_server=args.serve)
    if result.get("ok"):
        log("Opened with: %s" % result.get("method"))
    if result.get("report_url"):
        log("URL: %s" % result["report_url"])
    return 0


def cmd_open_report(args) -> int:
    return cmd_report(args)


def cmd_open(args) -> int:
    run_dir = _run_dir(args.run)
    if not run_dir:
        log("No runs yet.")
        return 2
    store = FindingStore.load(run_dir / "findings.json")
    finding = store.get(args.finding)
    if not finding:
        log("Finding %s not found in %s" % (args.finding, run_dir.name))
        log("List them: huntkit findings")
        return 2
    log("%s  %s" % (finding.id, finding.title))
    log("URL: %s" % finding.url)
    if not finding.url.startswith(("http://", "https://")):
        log("This finding has no openable URL.")
        return 0
    result = open_page(finding.url)
    if result.get("ok"):
        log("Opened with: %s" % result.get("method"))
        return 0
    log("Could not open a browser automatically. Copy the URL above.")
    for attempt in result.get("attempts", []):
        log("  %s -> %s" % (attempt.get("method"), attempt.get("detail") or attempt.get("rc")))
    return 1


def cmd_findings(args) -> int:
    run_dir = _run_dir(args.run)
    if not run_dir:
        log("No runs yet.")
        return 2
    store = FindingStore.load(run_dir / "findings.json")
    items = store.all()
    if args.severity:
        wanted = [s.strip().lower() for s in args.severity.split(",")]
        items = [f for f in items if f.severity in wanted]
    if args.json:
        print(json.dumps([f.to_dict() for f in items], ensure_ascii=False, indent=2))
        return 0
    log("Run %s - %d finding(s)" % (run_dir.name, len(items)))
    short_conf = {"confirmed": "confirmed", "likely": "likely", "needs-verification": "manual-check"}
    for f in items:
        log("  %-8s %-8s %-12s %s" % (f.id, f.severity, short_conf.get(f.confidence, f.confidence),
                                      f.title[:64]))
        log("           %s" % f.url)
    if items:
        log("")
        log("Open one in the browser: huntkit open %s" % items[0].id)
    return 0


def cmd_tools(args) -> int:
    ext = External(home() / "logs", cfg_handle() or "unset")
    rows = ext.status()
    log("%-10s %-7s %s" % ("TOOL", "FOUND", "INSTALL IF MISSING"))
    for row in rows:
        log("%-10s %-7s %s" % (row["name"], "yes" if row["found"] else "no", row["install"]))
    log("")
    log("Missing tools are skipped, not faked. huntkit still runs its python checks.")
    return 0


def cmd_doctor(args) -> int:
    ensure_dirs()
    cfg = load()
    scope = Scope.load()
    ext = External(home() / "logs", cfg_handle() or "unset")
    log("huntkit doctor")
    log("  python          %s" % platform.python_version())
    log("  platform        %s" % platform.platform())
    log("  termux          %s" % ("yes" if os.environ.get("PREFIX", "").startswith("/data/data/com.termux") else "no"))
    try:
        uid = os.geteuid()
        log("  uid             %s%s" % (uid, " (root)" if uid == 0 else ""))
    except Exception:
        pass
    log("  data folder     %s" % home())
    log("  handle          %s" % (cfg.get("handle") or "(not set)"))
    log("  scope           %s" % scope.describe())
    openers = [name for name in ("termux-open-url", "am", "su", "xdg-open") if shutil.which(name)]
    log("  openers         %s" % (", ".join(openers) or "none - the report will be served on 127.0.0.1"))
    found = [r["name"] for r in ext.status() if r["found"]]
    log("  scanners        %s" % (", ".join(found) or "none - python checks only"))
    log("")
    log("Ready." if cfg.get("handle") and scope.entries else "Not ready yet - see the two lines above.")
    return 0


def cmd_serve(args) -> int:
    run_dir = _run_dir(args.run)
    if not run_dir:
        log("No runs yet.")
        return 2
    url, pid = start_server(run_dir)
    log("Serving %s on %s (pid %s)" % (run_dir.name, url, pid))
    log("Open: %sreport.html" % url)
    log("Stop with: huntkit stop")
    return 0


def cmd_stop(args) -> int:
    run_dir = _run_dir(None)
    stopped = False
    base = runs_dir()
    if base.exists():
        for d in base.iterdir():
            if d.is_dir() and (d / "server.pid").exists():
                stopped = stop_server(d) or stopped
    log("Server stopped." if stopped else "No report server was running.")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="huntkit",
        description="One command runs real scanners inside a declared scope, then opens a full "
                    "report on the phone with a link to every affected page.")
    parser.add_argument("--version", action="version", version="huntkit %s" % __version__)
    sub = parser.add_subparsers(dest="command")

    p = sub.add_parser("init", help="set your researcher handle and defaults")
    p.add_argument("--handle", help="your bug bounty handle (goes in every request header)")
    p.add_argument("--program", help="program name, for the report")
    p.add_argument("--rate", type=float, help="requests per second per host (default 5)")
    p.set_defaults(func=cmd_init)

    p = sub.add_parser("scope", help="declare what you are allowed to scan")
    p.add_argument("action", choices=["add", "list", "remove", "clear", "import"])
    p.add_argument("pattern", nargs="?", help="domain, host or CIDR")
    p.add_argument("--program", help="program name this target belongs to")
    p.add_argument("--allow-private", action="store_true",
                   help="allow loopback/private addresses (only for your own local apps)")
    p.add_argument("--file", help="file with one target per line (for import)")
    p.set_defaults(func=cmd_scope)

    p = sub.add_parser("run", help="run the full pipeline")
    p.add_argument("--target", action="append", help="target host or URL (repeatable)")
    p.add_argument("--all", action="store_true", help="run every entry in scope")
    p.add_argument("--profile", choices=["quick", "full"], default="quick")
    p.add_argument("--rate", type=float, help="requests per second per host")
    p.add_argument("--ports", help="comma list of ports to scan, e.g. 80,443,8080")
    p.add_argument("--max-hosts", type=int, help="cap on subdomains to probe")
    p.add_argument("--max-requests", type=int, help="hard cap on HTTP requests")
    p.add_argument("--sqlmap", action="store_true", help="also run sqlmap on URLs with parameters")
    p.add_argument("--xss-deep", action="store_true", help="also run dalfox on URLs with parameters")
    p.add_argument("--no-open", action="store_true", help="do not open the report")
    p.add_argument("--serve", action="store_true", help="serve the report on 127.0.0.1 and open that")
    p.add_argument("--dry-run", action="store_true", help="print the plan, send nothing")
    p.set_defaults(func=cmd_run)

    p = sub.add_parser("report", help="rebuild and open the report of a run")
    p.add_argument("--run", help="run id (default: latest)")
    p.add_argument("--no-open", action="store_true")
    p.add_argument("--serve", action="store_true")
    p.set_defaults(func=cmd_report)

    p = sub.add_parser("open-report", help="open the latest report")
    p.add_argument("--run", help="run id (default: latest)")
    p.add_argument("--no-open", action="store_true")
    p.add_argument("--serve", action="store_true")
    p.set_defaults(func=cmd_open_report)

    p = sub.add_parser("open", help="open the affected page of one finding")
    p.add_argument("finding", help="finding id, e.g. HK-3F9A1")
    p.add_argument("--run", help="run id (default: latest)")
    p.set_defaults(func=cmd_open)

    p = sub.add_parser("findings", help="list findings of a run")
    p.add_argument("--run", help="run id (default: latest)")
    p.add_argument("--severity", help="filter, e.g. high,critical")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_findings)

    p = sub.add_parser("tools", help="which scanners are installed")
    p.set_defaults(func=cmd_tools)

    p = sub.add_parser("doctor", help="check the environment")
    p.set_defaults(func=cmd_doctor)

    p = sub.add_parser("serve", help="serve the report on 127.0.0.1")
    p.add_argument("--run", help="run id (default: latest)")
    p.set_defaults(func=cmd_serve)

    p = sub.add_parser("stop", help="stop the report server")
    p.set_defaults(func=cmd_stop)

    return parser


def main(argv=None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if not getattr(args, "command", None):
        parser.print_help()
        return 0
    return args.func(args) or 0


if __name__ == "__main__":
    sys.exit(main())
