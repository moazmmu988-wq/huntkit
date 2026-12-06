from __future__ import annotations

from dataclasses import asdict, dataclass, field

from .util import iso, read_json, short_hash, write_json

SEVERITY_ORDER = ["critical", "high", "medium", "low", "info"]
SEVERITY_RANK = {name: len(SEVERITY_ORDER) - i for i, name in enumerate(SEVERITY_ORDER)}

SEVERITY_AR = {
    "critical": "حرج",
    "high": "عالي",
    "medium": "متوسط",
    "low": "منخفض",
    "info": "معلومات",
}

CONFIDENCE_AR = {
    "confirmed": "مؤكد",
    "likely": "مرجّح",
    "needs-verification": "محتاج تأكيد يدوي",
}


def make_id(check: str, url: str) -> str:
    return "HK-" + short_hash("%s|%s" % (check, url), 5)


@dataclass
class Finding:
    id: str
    check: str
    title: str
    severity: str
    host: str
    url: str
    confidence: str = "needs-verification"
    evidence: str = ""
    reproduce: str = ""
    remediation: str = ""
    why: str = ""
    cvss: str = ""
    cvss_score: float = 0.0
    references: list = field(default_factory=list)
    tags: list = field(default_factory=list)
    source: str = "huntkit"
    found_at: str = field(default_factory=iso)

    def to_dict(self) -> dict:
        return asdict(self)

    @classmethod
    def from_dict(cls, d: dict) -> "Finding":
        known = {f for f in cls.__dataclass_fields__}  # type: ignore[attr-defined]
        return cls(**{k: v for k, v in d.items() if k in known})


def build(check: str, title: str, severity: str, host: str, url: str, **kw) -> Finding:
    return Finding(id=make_id(check, url), check=check, title=title, severity=severity,
                   host=host, url=url, **kw)


class FindingStore:
    def __init__(self):
        self._items: dict[str, Finding] = {}

    def add(self, finding: Finding) -> Finding:
        existing = self._items.get(finding.id)
        if existing is None:
            self._items[finding.id] = finding
            return finding
        # keep the higher severity and merge evidence once
        if SEVERITY_RANK.get(finding.severity, 0) > SEVERITY_RANK.get(existing.severity, 0):
            self._items[finding.id] = finding
            return finding
        return existing

    def add_many(self, items) -> None:
        for it in items or []:
            if it is not None:
                self.add(it)

    def all(self) -> list[Finding]:
        return sorted(self._items.values(),
                      key=lambda f: (SEVERITY_RANK.get(f.severity, 0), f.found_at), reverse=True)

    def get(self, finding_id: str) -> Finding | None:
        fid = finding_id.strip().upper()
        if fid in self._items:
            return self._items[fid]
        for f in self._items.values():
            if f.id.upper() == fid:
                return f
        return None

    def counts(self) -> dict:
        out = {s: 0 for s in SEVERITY_ORDER}
        for f in self._items.values():
            out[f.severity] = out.get(f.severity, 0) + 1
        out["total"] = len(self._items)
        return out

    def save(self, path) -> None:
        write_json(path, [f.to_dict() for f in self.all()])

    @classmethod
    def load(cls, path) -> "FindingStore":
        store = cls()
        for row in read_json(path, []) or []:
            try:
                store.add(Finding.from_dict(row))
            except Exception:
                continue
        return store
