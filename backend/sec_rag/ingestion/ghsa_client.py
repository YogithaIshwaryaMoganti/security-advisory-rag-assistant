"""Client for the GitHub Security Advisory Database REST API
(https://docs.github.com/en/rest/security-advisories/global-advisories).

Public, no auth required for read access (60 req/hr unauthenticated).
Set GITHUB_TOKEN (no scopes needed, public data) to raise that to 5000/hr.
"""

from __future__ import annotations

import os

import httpx

from sec_rag.ingestion.schema import Advisory

GHSA_BASE_URL = "https://api.github.com/advisories"


def normalize_advisory(raw: dict) -> Advisory:
    cvss = raw.get("cvss") or {}
    cwe_ids = [c.get("cwe_id", "") for c in (raw.get("cwes") or [])]
    affected = []
    for vuln in raw.get("vulnerabilities") or []:
        pkg = (vuln.get("package") or {}).get("name")
        if pkg:
            affected.append(pkg)
    aliases = [raw["cve_id"]] if raw.get("cve_id") else []
    references = [r for r in (raw.get("references") or [])]
    return Advisory(
        id=raw["ghsa_id"],
        source="ghsa",
        summary=raw.get("summary", "")[:200],
        description=raw.get("description") or raw.get("summary", ""),
        cvss_score=cvss.get("score"),
        cvss_severity=raw.get("severity", "").upper() or None,
        cwe_ids=[c for c in cwe_ids if c],
        affected_packages=sorted(set(affected)),
        published=raw.get("published_at"),
        references=references,
        aliases=aliases,
    )


def fetch_advisories(
    affects: str | None = None,
    severity: str | None = None,
    limit: int = 40,
    token: str | None = None,
    timeout: float = 15.0,
) -> list[Advisory]:
    """Fetch GHSA advisories, optionally filtered by affected package name or severity."""
    token = token or os.environ.get("GITHUB_TOKEN")
    headers = {"Accept": "application/vnd.github+json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"

    params: dict = {"per_page": min(limit, 100), "type": "reviewed"}
    if affects:
        params["affects"] = affects
    if severity:
        params["severity"] = severity

    with httpx.Client(timeout=timeout) as client:
        resp = client.get(GHSA_BASE_URL, params=params, headers=headers)
        resp.raise_for_status()
        raw_advisories = resp.json()[:limit]

    return [normalize_advisory(a) for a in raw_advisories]
