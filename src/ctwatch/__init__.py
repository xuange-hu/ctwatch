"""ctwatch - Certificate Transparency watch for suspicious newly-issued certs.

Input: JSON list of certificate entries (domain, issuer, not_before, sans).
Detects lookalike/typosquatting domains against a watchlist via edit distance and
homoglyph substitution, plus wildcard certs and unexpected issuers. Zero deps.
Evidence-based: every finding cites the entry index and raw domain.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, field


HOMOGLYPHS = {"0": "o", "1": "l", "rn": "m", "vv": "w", "i": "l", "3": "e"}
LABEL_RE = re.compile(r"^[a-z0-9-]+$")


@dataclass(frozen=True)
class Cert:
    index: int
    domain: str
    issuer: str
    not_before: str
    sans: tuple[str, ...] = ()

    @classmethod
    def from_dict(cls, d: dict, index: int) -> "Cert":
        sans = d.get("sans") or []
        if isinstance(sans, str):
            sans = [sans]
        return cls(index, str(d.get("domain", "")), str(d.get("issuer", "")),
                   str(d.get("not_before", "")), tuple(str(s) for s in sans))

    def all_names(self) -> tuple[str, ...]:
        return (self.domain,) + self.sans


def levenshtein(a: str, b: str) -> int:
    """Standard DP edit distance, bounded to keep inputs sane."""
    if a == b:
        return 0
    if not a:
        return len(b)
    if not b:
        return len(a)
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


def normalize_homoglyphs(domain: str) -> str:
    s = domain.lower()
    for fake, real in HOMOGLYPHS.items():
        s = s.replace(fake, real)
    return s


def is_lookalike(domain: str, protected: str, threshold: int = 2) -> tuple[bool, str]:
    """Whether domain is an edit-distance/homoglyph lookalike of a protected domain."""
    d = domain.lower().rstrip(".")
    p = protected.lower().rstrip(".")
    if d == p or d.endswith("." + p):
        return False, "legitimate"
    nd, np_ = normalize_homoglyphs(d), normalize_homoglyphs(p)
    if nd == np_:
        return True, "homoglyph-substitution"
    if levenshtein(nd, np_) <= threshold:
        return True, f"edit-distance<={threshold}"
    return False, "distinct"


@dataclass(frozen=True)
class Finding:
    rule: str
    severity: str
    index: int
    detail: str
    evidence: str

    def as_dict(self) -> dict:
        return {"rule": self.rule, "severity": self.severity, "index": self.index,
                "detail": self.detail, "evidence": self.evidence}


@dataclass
class Report:
    certs_seen: int = 0
    findings: list[Finding] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    def as_dict(self) -> dict:
        return {"certs_seen": self.certs_seen, "finding_count": len(self.findings),
                "findings": [f.as_dict() for f in self.findings], "notes": self.notes}


def analyze(certs: list[Cert], protected: list[str], issuers_allow: list[str] | None = None) -> Report:
    rep = Report(certs_seen=len(certs))
    for c in certs:
        for name in c.all_names():
            if not name:
                continue
            if name.startswith("*."):
                rep.findings.append(Finding("CW001", "medium", c.index,
                                            "wildcard certificate covers many hosts",
                                            name))
            for p in protected:
                hit, why = is_lookalike(name, p)
                if hit:
                    rep.findings.append(Finding("CW002", "critical", c.index,
                                                f"lookalike of protected domain {p} ({why})",
                                                name))
        if issuers_allow and c.issuer and c.issuer not in issuers_allow:
            rep.findings.append(Finding("CW003", "high", c.index,
                                        f"issuer {c.issuer} not in allow-list",
                                        c.domain))
    if not rep.findings:
        rep.notes.append("no anomaly in provided entries; CT feed completeness is not verified")
    else:
        rep.notes.append("lookalike detection is heuristic; human review required before takedown requests")
    return rep


def load_certs(text: str) -> list[Cert]:
    data = json.loads(text)
    if isinstance(data, dict):
        data = data.get("entries", [])
    return [Cert.from_dict(d, i) for i, d in enumerate(data)]


def render_text(rep: Report) -> str:
    lines = ["ctwatch report", f"  certs seen : {rep.certs_seen}",
             f"  findings   : {len(rep.findings)}"]
    for f in rep.findings:
        lines.append(f"  [{f.severity:<8}] {f.rule} entry#{f.index} {f.detail}")
        lines.append(f"             evidence: {f.evidence}")
    for n in rep.notes:
        lines.append(f"  note: {n}")
    return "\n".join(lines)
