"""Normalised finding shape shared by every scanner parser."""

import hashlib
from dataclasses import asdict, dataclass, field

SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN")


def severity(value: str | None) -> str:
    value = (value or "").upper()
    if value == "NEGLIGIBLE":
        return "LOW"
    return value if value in SEVERITIES else "UNKNOWN"


@dataclass
class RawFinding:
    category: str
    rule_id: str
    title: str
    severity: str
    package: str | None = None
    installed_version: str | None = None
    fixed_version: str | None = None
    location: str | None = None
    line: int | None = None
    remediation: str | None = None
    tools: list[str] = field(default_factory=list)
    aliases: list[str] = field(default_factory=list)

    @property
    def fingerprint(self) -> str:
        if self.category == "vulnerability":
            # Location is excluded so Trivy and Grype reports of one issue merge.
            parts = [self.category, self.rule_id, (self.package or "").lower(), self.installed_version]
        else:
            parts = [self.category, self.rule_id, self.location, self.line, self.package]
        return hashlib.sha256("|".join(map(str, parts)).encode()).hexdigest()

    def to_dict(self) -> dict:
        data = asdict(self)
        data.pop("aliases")
        return data


def merge(findings: list[RawFinding]) -> list[RawFinding]:
    """Deduplicate by fingerprint, keeping the highest severity and every tool name."""
    merged: dict[str, RawFinding] = {}
    for item in findings:
        current = merged.get(item.fingerprint)
        if current is None:
            merged[item.fingerprint] = item
            continue
        if SEVERITIES.index(item.severity) < SEVERITIES.index(current.severity):
            current.severity = item.severity
        current.fixed_version = current.fixed_version or item.fixed_version
        current.tools = sorted(set(current.tools) | set(item.tools))
    return list(merged.values())
