"""Wrappers for real scanners. A missing tool is reported as skipped, never faked."""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import urllib.parse
from dataclasses import dataclass
from pathlib import Path

from .util import log, truncate


@dataclass
class ToolSpec:
    name: str
    purpose: str
    install: str
    used_for: str


TOOLS = {
    "subfinder": ToolSpec("subfinder", "passive subdomain enumeration",
                          "pkg install golang && go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest",
                          "subdomains"),
    "httpx": ToolSpec("httpx", "fast live-host probing",
                      "pkg install golang && go install github.com/projectdiscovery/httpx/cmd/httpx@latest",
                      "probe"),
    "naabu": ToolSpec("naabu", "fast port scan",
                      "pkg install golang && go install github.com/projectdiscovery/naabu/v2/cmd/naabu@latest",
                      "ports"),
    "nmap": ToolSpec("nmap", "port and service scan", "pkg install nmap", "ports"),
    "katana": ToolSpec("katana", "web crawler",
                       "pkg install golang && go install github.com/projectdiscovery/katana/cmd/katana@latest",
                       "crawl"),
    "ffuf": ToolSpec("ffuf", "content and directory discovery", "pkg install ffuf", "content"),
    "nuclei": ToolSpec("nuclei", "template-based vulnerability scan",
                       "pkg install golang && go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest && nuclei -update-templates",
                       "checks"),
    "sqlmap": ToolSpec("sqlmap", "SQL injection confirmation", "pkg install sqlmap", "sqlmap"),
    "dalfox": ToolSpec("dalfox", "XSS verification",
                       "pkg install golang && go install github.com/hahwul/dalfox/v2@latest", "xss"),
}

ENV = dict(os.environ, TERM="dumb", NO_COLOR="1", CLICOLOR="0")


class External:
    def __init__(self, run_dir: Path, handle: str, rate: float = 5.0, timeout: int = 900):
        self.run_dir = Path(run_dir)
        self.logs = self.run_dir / "logs"
        self.logs.mkdir(parents=True, exist_ok=True)
        self.handle = handle or "unset"
        self.rate = max(1, int(rate))
        self.timeout = timeout
        self.paths: dict[str, str] = {}
        for name in TOOLS:
            found = shutil.which(name)
            if found:
                self.paths[name] = found

    # ------------------------------------------------------------ plumbing
    def available(self, name: str) -> bool:
        return name in self.paths

    def status(self) -> list[dict]:
        rows = []
        for name, spec in TOOLS.items():
            rows.append({
                "name": name,
                "purpose": spec.purpose,
                "used_for": spec.used_for,
                "found": self.available(name),
                "path": self.paths.get(name, ""),
                "install": spec.install,
            })
        return rows

    def _run(self, name: str, args: list[str], timeout: int | None = None) -> tuple[int, str, str]:
        path = self.paths.get(name)
        if not path:
            return 127, "", "%s not installed" % name
        cmd = [path] + args
        (self.logs / ("%s.cmd.log" % name)).write_text(" ".join(cmd) + "\n", encoding="utf-8")
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout or self.timeout,
                                  env=ENV, errors="replace")
        except subprocess.TimeoutExpired:
            (self.logs / ("%s.log" % name)).write_text("TIMEOUT after %ss\n" % (timeout or self.timeout),
                                                       encoding="utf-8")
            return 124, "", "timeout"
        except Exception as exc:
            return 1, "", "%s: %s" % (type(exc).__name__, exc)
        out = proc.stdout or ""
        errout = proc.stderr or ""
        (self.logs / ("%s.log" % name)).write_text(out + "\n--- stderr ---\n" + errout, encoding="utf-8")
        return proc.returncode, out, errout

    def attribution(self) -> list[str]:
        return ["-H", "User-Agent: huntkit/1.0 (bug bounty research; researcher: %s)" % self.handle,
                "-H", "X-Researcher: %s" % self.handle]

    # ------------------------------------------------------------ tools
    def run_subfinder(self, domain: str) -> list[str]:
        rc, out, _ = self._run("subfinder", ["-d", domain, "-silent", "-no-color", "-all", "-timeout", "10"],
                               timeout=300)
        hosts = []
        for line in out.splitlines():
            line = line.strip().lower()
            if line and " " not in line and "." in line:
                hosts.append(line.lstrip("*."))
        return sorted(set(hosts))

    def run_httpx(self, hosts: list[str]) -> list[dict]:
        if not hosts:
            return []
        inp = self.run_dir / "httpx.in"
        inp.write_text("\n".join(hosts) + "\n", encoding="utf-8")
        rc, out, err = self._run("httpx", ["-l", str(inp), "-silent", "-json", "-no-color",
                                           "-timeout", "8", "-rate-limit", str(self.rate),
                                           "-threads", "10"] + self.attribution(), timeout=600)
        rows = []
        for line in out.splitlines():
            line = line.strip()
            if not line.startswith("{"):
                continue
            try:
                rows.append(json.loads(line))
            except Exception:
                continue
        return rows

    def run_naabu(self, host: str, ports: list[int]) -> list[int]:
        port_arg = ",".join(str(p) for p in ports)
        rc, out, _ = self._run("naabu", ["-host", host, "-p", port_arg, "-silent", "-no-color"],
                               timeout=420)
        found = []
        for line in out.splitlines():
            m = re.search(r":(\d+)\s*$", line.strip())
            if m:
                found.append(int(m.group(1)))
        return sorted(set(found))

    def run_nmap(self, host: str, ports: list[int]) -> list[int]:
        port_arg = ",".join(str(p) for p in ports)
        rc, out, _ = self._run("nmap", ["-Pn", "-n", "--open", "-p", port_arg, "-oG", "-", host],
                               timeout=600)
        found = []
        for line in out.splitlines():
            if not line.startswith("Host:"):
                continue
            m = re.search(r"Ports:\s*(.*?)(?:\t|$)", line)
            if not m:
                continue
            for part in m.group(1).split(","):
                bits = part.split("/")
                if len(bits) > 1 and bits[1] == "open":
                    try:
                        found.append(int(bits[0]))
                    except ValueError:
                        pass
        return sorted(set(found))

    def run_katana(self, url: str, depth: int = 2) -> list[str]:
        rc, out, _ = self._run("katana", ["-u", url, "-silent", "-no-color", "-d", str(depth),
                                          "-jc", "-timeout", "8", "-rl", str(self.rate * 10),
                                          "-c", "5"] + self.attribution(), timeout=600)
        urls = []
        for line in out.splitlines():
            line = line.strip()
            if line.startswith("http"):
                urls.append(line)
        return sorted(set(urls))

    def run_ffuf(self, base_url: str, wordlist: Path, limit: int = 60) -> list[tuple]:
        out_file = self.run_dir / ("ffuf-%s.json" % re.sub(r"\W+", "_", base_url)[:40])
        rc, out, err = self._run("ffuf", ["-u", base_url.rstrip("/") + "/FUZZ", "-w", str(wordlist),
                                          "-mc", "200,204,301,302,401,403", "-s", "-of", "json",
                                          "-o", str(out_file), "-t", "8", "-rate", str(self.rate),
                                          "-timeout", "8"], timeout=600)
        hits = []
        try:
            data = json.loads(out_file.read_text(encoding="utf-8"))
            for row in data.get("results", []):
                hits.append((row.get("url", ""), row.get("status", 0), row.get("length", 0),
                             row.get("content-type", "")))
        except Exception:
            pass
        return hits

    def run_nuclei(self, urls: list[str], severity: str = "info,low,medium,high,critical") -> list[dict]:
        if not urls:
            return []
        inp = self.run_dir / "nuclei.in"
        inp.write_text("\n".join(urls) + "\n", encoding="utf-8")
        out_file = self.run_dir / "nuclei.jsonl"
        base = ["-l", str(inp), "-silent", "-no-color", "-severity", severity,
                "-rate-limit", str(self.rate), "-timeout", "10", "-retries", "1",
                "-o", str(out_file)] + self.attribution()
        rc, out, err = self._run("nuclei", base + ["-jsonl"], timeout=1800)
        if not out_file.exists() or out_file.stat().st_size == 0:
            self._run("nuclei", base + ["-json"], timeout=1800)
        rows = []
        text = ""
        try:
            text = out_file.read_text(encoding="utf-8", errors="replace")
        except Exception:
            text = out
        for line in text.splitlines():
            line = line.strip()
            if not line.startswith("{"):
                continue
            try:
                rows.append(json.loads(line))
            except Exception:
                continue
        return rows

    def run_sqlmap(self, url: str) -> dict:
        out_dir = self.run_dir / "sqlmap"
        rc, out, err = self._run("sqlmap", ["-u", url, "--batch", "--smart", "--level", "1",
                                            "--risk", "1", "--technique", "BEU", "--timeout", "10",
                                            "--retries", "1", "--flush-session", "--disable-coloring",
                                            "--output-dir", str(out_dir), "-v", "1"], timeout=900)
        params = re.findall(r"Parameter:\s*([^\s(]+)", out)
        types = re.findall(r"Type:\s*(.+)", out)
        return {"url": url, "vulnerable": bool(params), "params": sorted(set(params)),
                "types": [t.strip() for t in types][:10], "output": truncate(out + err, 3000)}

    def run_dalfox(self, url: str) -> dict:
        rc, out, err = self._run("dalfox", ["url", url, "--silence", "--no-color", "--timeout", "10",
                                            "--worker", "1", "--delay", "200"], timeout=900)
        text = out + err
        vulns = [ln.strip() for ln in text.splitlines() if "[VULN]" in ln or "Vulnerable" in ln]
        pocs = re.findall(r"https?://\S+", "\n".join(vulns))
        return {"url": url, "vulnerable": bool(vulns), "evidence": "\n".join(vulns[:5]),
                "pocs": pocs[:3], "output": truncate(text, 2000)}
