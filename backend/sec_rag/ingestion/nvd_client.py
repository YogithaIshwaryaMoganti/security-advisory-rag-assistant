"""Client for the NVD CVE REST API 2.0 (https://nvd.nist.gov/developers/vulnerabilities).

No API key required for light usage (public endpoint, rate-limited to ~5 req/30s
without a key). Set NVD_API_KEY to raise that limit for larger pulls.
"""

from __future__ import annotations

import os
import time

import httpx

from sec_rag.ingestion.schema import Advisory

NVD_BASE_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"


def _extract_cvss(metrics: dict) -> tuple[float | None, str | None]:
    for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        entries = metrics.get(key)
        if entries:
            data = entries[0].get("cvssData", {})
            score = data.get("baseScore")
            severity = data.get("baseSeverity") or entries[0].get("baseSeverity")
            return score, severity
    return None, None


def _extract_description(descriptions: list[dict]) -> str:
    for d in descriptions:
        if d.get("lang") == "en":
            return d.get("value", "")
    return descriptions[0].get("value", "") if descriptions else ""


def _extract_cwe_ids(weaknesses: list[dict]) -> list[str]:
    ids = []
    for w in weaknesses:
        for desc in w.get("description", []):
            val = desc.get("value", "")
            if val.startswith("CWE-"):
                ids.append(val)
    return ids


def _extract_affected_packages(configurations: list[dict]) -> list[str]:
    packages = set()
    for config in configurations:
        for node in config.get("nodes", []):
            for match in node.get("cpeMatch", []):
                criteria = match.get("criteria", "")
                # cpe:2.3:a:vendor:product:version:...
                parts = criteria.split(":")
                if len(parts) > 4:
                    packages.add(f"{parts[3]}:{parts[4]}")
    return sorted(packages)


def normalize_cve(raw: dict) -> Advisory:
    cve = raw["cve"]
    score, severity = _extract_cvss(cve.get("metrics", {}))
    description = _extract_description(cve.get("descriptions", []))
    references = [r.get("url", "") for r in cve.get("references", [])]
    return Advisory(
        id=cve["id"],
        source="nvd",
        summary=description[:200],
        description=description,
        cvss_score=score,
        cvss_severity=severity,
        cwe_ids=_extract_cwe_ids(cve.get("weaknesses", [])),
        affected_packages=_extract_affected_packages(cve.get("configurations", [])),
        published=cve.get("published"),
        references=references,
    )


def fetch_cves_by_keyword(
    keyword: str,
    limit: int = 40,
    api_key: str | None = None,
    timeout: float = 15.0,
) -> list[Advisory]:
    """Fetch up to `limit` CVEs matching a free-text keyword (e.g. a product name)."""
    api_key = api_key or os.environ.get("NVD_API_KEY")
    headers = {"apiKey": api_key} if api_key else {}
    params = {"keywordSearch": keyword, "resultsPerPage": min(limit, 200)}

    with httpx.Client(timeout=timeout) as client:
        resp = client.get(NVD_BASE_URL, params=params, headers=headers)
        resp.raise_for_status()
        data = resp.json()

    vulns = data.get("vulnerabilities", [])[:limit]
    return [normalize_cve(v) for v in vulns]


def fetch_cves_by_id(cve_ids: list[str], api_key: str | None = None, timeout: float = 15.0) -> list[Advisory]:
    """Fetch specific CVEs by ID — used to seed the eval golden set with known records.

    Resilient to individual failures (a bad ID or a transient 429 doesn't abort
    the whole batch) and retries once on rate-limit with backoff.
    """
    api_key = api_key or os.environ.get("NVD_API_KEY")
    headers = {"apiKey": api_key} if api_key else {}
    results = []
    with httpx.Client(timeout=timeout) as client:
        for cve_id in cve_ids:
            for attempt in range(2):
                try:
                    resp = client.get(NVD_BASE_URL, params={"cveId": cve_id}, headers=headers)
                    resp.raise_for_status()
                    vulns = resp.json().get("vulnerabilities", [])
                    if vulns:
                        results.append(normalize_cve(vulns[0]))
                    break
                except httpx.HTTPStatusError as exc:
                    if exc.response.status_code == 429 and attempt == 0:
                        time.sleep(15)
                        continue
                    print(f"[nvd] failed to fetch {cve_id}: {exc}")
                    break
            # Stay comfortably under the unauthenticated ~5 req/30s limit.
            if not api_key:
                time.sleep(7)
    return results
