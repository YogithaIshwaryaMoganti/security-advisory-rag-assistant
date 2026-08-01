from sec_rag.ingestion.ghsa_client import normalize_advisory
from sec_rag.ingestion.nvd_client import normalize_cve

NVD_FIXTURE = {
    "cve": {
        "id": "CVE-2021-44228",
        "published": "2021-12-10T10:15:00.000",
        "descriptions": [
            {"lang": "es", "value": "Descripcion en espanol"},
            {"lang": "en", "value": "Apache Log4j2 JNDI features do not protect against attacker controlled LDAP."},
        ],
        "metrics": {
            "cvssMetricV31": [
                {"cvssData": {"baseScore": 10.0, "baseSeverity": "CRITICAL"}},
            ]
        },
        "weaknesses": [{"description": [{"value": "CWE-502"}]}],
        "configurations": [
            {
                "nodes": [
                    {
                        "cpeMatch": [
                            {"criteria": "cpe:2.3:a:apache:log4j:2.14.1:*:*:*:*:*:*:*"},
                        ]
                    }
                ]
            }
        ],
        "references": [{"url": "https://logging.apache.org/log4j/2.x/security.html"}],
    }
}

GHSA_FIXTURE = {
    "ghsa_id": "GHSA-jfh8-c2jp-5v3q",
    "cve_id": "CVE-2021-44228",
    "summary": "Log4Shell RCE",
    "description": "Full description of the Log4Shell vulnerability.",
    "severity": "critical",
    "cvss": {"score": 10.0},
    "cwes": [{"cwe_id": "CWE-502"}],
    "published_at": "2021-12-10T10:15:00Z",
    "references": ["https://github.com/advisories/GHSA-jfh8-c2jp-5v3q"],
    "vulnerabilities": [{"package": {"ecosystem": "maven", "name": "log4j-core"}}],
}


def test_normalize_cve_picks_english_description():
    advisory = normalize_cve(NVD_FIXTURE)
    assert advisory.id == "CVE-2021-44228"
    assert "JNDI" in advisory.description
    assert advisory.cvss_score == 10.0
    assert advisory.cvss_severity == "CRITICAL"
    assert advisory.cwe_ids == ["CWE-502"]
    assert advisory.affected_packages == ["apache:log4j"]


def test_normalize_advisory_links_cve_alias():
    advisory = normalize_advisory(GHSA_FIXTURE)
    assert advisory.id == "GHSA-jfh8-c2jp-5v3q"
    assert advisory.source == "ghsa"
    assert advisory.aliases == ["CVE-2021-44228"]
    assert advisory.cvss_severity == "CRITICAL"
    assert advisory.affected_packages == ["log4j-core"]
