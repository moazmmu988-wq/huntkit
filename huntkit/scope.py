"""Scope is the safety gate. Every network operation must pass through it."""

from __future__ import annotations

import ipaddress
import socket
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlsplit

from .util import iso, read_json, write_json
from .config import scope_path

BLOCKED_ALWAYS = {
    ipaddress.ip_network("169.254.169.254/32"),
    ipaddress.ip_network("fd00:ec2::254/128"),
}


class ScopeViolation(Exception):
    pass


@dataclass
class ScopeEntry:
    pattern: str
    kind: str = "domain"
    program: str = ""
    allow_private: bool = False
    added: str = field(default_factory=iso)

    def to_dict(self) -> dict:
        return {
            "pattern": self.pattern,
            "kind": self.kind,
            "program": self.program,
            "allow_private": self.allow_private,
            "added": self.added,
        }

    @classmethod
    def from_dict(cls, d: dict) -> "ScopeEntry":
        return cls(
            pattern=str(d.get("pattern", "")).strip(),
            kind=str(d.get("kind", "domain")),
            program=str(d.get("program", "")),
            allow_private=bool(d.get("allow_private", False)),
            added=str(d.get("added", "")),
        )


def classify(pattern: str) -> str:
    p = pattern.strip().lower()
    if "/" in p:
        try:
            ipaddress.ip_network(p, strict=False)
            return "cidr"
        except ValueError:
            return "domain"
    try:
        ipaddress.ip_address(p)
        return "host"
    except ValueError:
        return "domain"


class Scope:
    def __init__(self, entries: list[ScopeEntry] | None = None, log_path: Path | None = None):
        self.entries = entries or []
        self.log_path = log_path
        self._dns_cache: dict[str, list[str]] = {}
        self.blocked: list[dict] = []

    # ---------- persistence ----------
    @classmethod
    def load(cls, log_path: Path | None = None) -> "Scope":
        raw = read_json(scope_path(), {}) or {}
        items = raw.get("entries", []) if isinstance(raw, dict) else []
        return cls([ScopeEntry.from_dict(i) for i in items if i.get("pattern")], log_path)

    def save(self) -> None:
        write_json(scope_path(), {"entries": [e.to_dict() for e in self.entries]})

    # ---------- editing ----------
    def add(self, pattern: str, program: str = "", allow_private: bool = False) -> ScopeEntry:
        p = pattern.strip().lower()
        if not p:
            raise ValueError("empty scope pattern")
        kind = classify(p)
        if kind == "domain":
            p = p.lstrip("*.").strip(".")
            if not p or "." not in p:
                raise ValueError("scope domain must look like example.com (got %r)" % pattern)
        for e in self.entries:
            if e.pattern == p and e.kind == kind:
                if program:
                    e.program = program
                e.allow_private = e.allow_private or allow_private
                self.save()
                return e
        entry = ScopeEntry(pattern=p, kind=kind, program=program, allow_private=allow_private)
        self.entries.append(entry)
        self.save()
        return entry

    def remove(self, pattern: str) -> bool:
        p = pattern.strip().lower().lstrip("*.").strip(".")
        before = len(self.entries)
        self.entries = [e for e in self.entries if e.pattern != p]
        if len(self.entries) != before:
            self.save()
            return True
        return False

    def clear(self) -> None:
        self.entries = []
        self.save()

    # ---------- matching ----------
    def match(self, host: str) -> ScopeEntry | None:
        h = (host or "").strip().lower().strip(".").strip("[]")
        if not h:
            return None
        try:
            ip = ipaddress.ip_address(h)
        except ValueError:
            ip = None
        for e in self.entries:
            if e.kind == "domain":
                if h == e.pattern or h.endswith("." + e.pattern):
                    return e
            elif e.kind == "host":
                if h == e.pattern:
                    return e
            elif e.kind == "cidr":
                if ip is None:
                    continue
                try:
                    if ip in ipaddress.ip_network(e.pattern, strict=False):
                        return e
                except ValueError:
                    continue
        return None

    def _record_block(self, reason: str, target: str) -> None:
        row = {"at": iso(), "target": target, "reason": reason}
        self.blocked.append(row)
        if self.log_path:
            try:
                self.log_path.parent.mkdir(parents=True, exist_ok=True)
                with self.log_path.open("a", encoding="utf-8") as fh:
                    fh.write("%s\t%s\t%s\n" % (row["at"], target, reason))
            except Exception:
                pass

    def resolve(self, host: str) -> list[str]:
        h = (host or "").strip().lower()
        if h in self._dns_cache:
            return self._dns_cache[h]
        addrs: list[str] = []
        try:
            for info in socket.getaddrinfo(h, None):
                addr = info[4][0]
                if addr not in addrs:
                    addrs.append(addr)
        except Exception:
            pass
        self._dns_cache[h] = addrs
        return addrs

    def _private_reason(self, ip: ipaddress._BaseAddress) -> str:
        for net in BLOCKED_ALWAYS:
            if ip.version == net.version and ip in net:
                return "metadata endpoint is never scanned"
        if ip.is_loopback:
            return "loopback address (add with --allow-private if this is your own local app)"
        if ip.is_private:
            return "private network address (add with --allow-private if this is your own local app)"
        if ip.is_link_local:
            return "link-local address"
        if ip.is_multicast or ip.is_reserved or ip.is_unspecified:
            return "reserved/multicast address"
        return ""

    def guard_host(self, host: str) -> ScopeEntry:
        h = (host or "").strip().lower().strip(".")
        if not h:
            self._record_block("empty host", h)
            raise ScopeViolation("empty host")
        entry = self.match(h)
        if entry is None:
            self._record_block("host is not in scope", h)
            raise ScopeViolation(
                "host %s is not in scope. Add it first: huntkit scope add %s" % (h, h)
            )
        if entry.kind != "cidr":
            ips = self.resolve(h)
            for raw in ips:
                try:
                    ip = ipaddress.ip_address(raw)
                except ValueError:
                    continue
                reason = self._private_reason(ip)
                if reason and not entry.allow_private:
                    self._record_block(reason, h)
                    raise ScopeViolation("%s resolves to %s: %s" % (h, raw, reason))
        return entry

    def guard_url(self, url: str) -> ScopeEntry:
        parts = urlsplit(url)
        if parts.scheme not in ("http", "https"):
            self._record_block("unsupported scheme", url)
            raise ScopeViolation("only http/https URLs are scanned (got %r)" % parts.scheme)
        return self.guard_host(parts.hostname or "")

    def allow_private(self) -> bool:
        return any(e.allow_private for e in self.entries)

    def describe(self) -> str:
        if not self.entries:
            return "empty"
        bits = []
        for e in self.entries:
            tag = {"domain": "domain+subdomains", "host": "exact host", "cidr": "CIDR"}[e.kind]
            extra = ", private allowed" if e.allow_private else ""
            bits.append("%s (%s%s)" % (e.pattern, tag, extra))
        return "; ".join(bits)
