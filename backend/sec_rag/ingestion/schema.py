"""Unified advisory schema that NVD and GHSA records get normalized into."""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass
class Advisory:
    id: str  # CVE-YYYY-NNNNN or GHSA-xxxx-xxxx-xxxx
    source: str  # "nvd" or "ghsa"
    summary: str
    description: str
    cvss_score: float | None
    cvss_severity: str | None
    cwe_ids: list[str] = field(default_factory=list)
    affected_packages: list[str] = field(default_factory=list)
    published: str | None = None
    references: list[str] = field(default_factory=list)
    aliases: list[str] = field(default_factory=list)  # e.g. GHSA record's linked CVE ID

    def to_metadata(self) -> dict:
        """Flat, Chroma-safe metadata (no None, no nested lists as raw values)."""
        return {
            "id": self.id,
            "source": self.source,
            "cvss_score": self.cvss_score if self.cvss_score is not None else -1.0,
            "cvss_severity": self.cvss_severity or "UNKNOWN",
            "cwe_ids": ",".join(self.cwe_ids),
            "affected_packages": ",".join(self.affected_packages),
            "published": self.published or "",
            "aliases": ",".join(self.aliases),
        }
