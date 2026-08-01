"""One-time (rerunnable) generator for evals/golden_set.jsonl.

Fetches a curated list of well-known, real CVEs by ID (so the golden set is
recognizable, not arbitrary), ingests them into the vector store alongside
the keyword-search corpus, and writes ground-truth Q&A entries built from the
*actual* fetched NVD fields (CVSS score/severity) — not hand-typed guesses.

Run with: python -m evals.build_golden_set
"""

from __future__ import annotations

import json
from pathlib import Path

from sec_rag.ingestion.chunker import chunk_advisory
from sec_rag.ingestion.nvd_client import fetch_cves_by_id
from sec_rag.retrieval.vectorstore import AdvisoryVectorStore

OUTPUT_PATH = Path(__file__).parent / "golden_set.jsonl"

# Well-known CVEs spanning the products the ingestion pipeline already covers,
# so the golden set overlaps meaningfully with the rest of the corpus.
LEGENDARY_CVE_IDS = [
    "CVE-2021-44228",  # Log4Shell
    "CVE-2021-45046",  # Log4j RCE bypass
    "CVE-2014-0160",  # Heartbleed (OpenSSL)
    "CVE-2017-5638",  # Apache Struts2 RCE (Equifax breach)
    "CVE-2022-22965",  # Spring4Shell
    "CVE-2018-1002105",  # Kubernetes API server privilege escalation
    "CVE-2019-11043",  # nginx + php-fpm RCE
    "CVE-2019-5736",  # runc / Docker container breakout
    "CVE-2017-1000353",  # Jenkins RCE via deserialization
    "CVE-2015-1427",  # Elasticsearch Groovy sandbox RCE
    "CVE-2022-0543",  # Redis Lua sandbox escape
    "CVE-2019-9193",  # PostgreSQL COPY PROGRAM command execution
]


def _question_variants(advisory) -> list[dict]:
    entries = []
    if advisory.cvss_score is not None:
        entries.append(
            {
                "question": f"What is the CVSS score of {advisory.id}?",
                "expected_id": advisory.id,
                "expected_cvss_score": advisory.cvss_score,
                "expected_severity": advisory.cvss_severity,
            }
        )
    entries.append(
        {
            "question": f"What is {advisory.id} and what package does it affect?",
            "expected_id": advisory.id,
            "expected_cvss_score": advisory.cvss_score,
            "expected_severity": advisory.cvss_severity,
        }
    )
    return entries


def build() -> None:
    print(f"Fetching {len(LEGENDARY_CVE_IDS)} legendary CVEs from NVD (rate-limited, ~1 req/1.2s)...")
    advisories = fetch_cves_by_id(LEGENDARY_CVE_IDS)
    print(f"Fetched {len(advisories)}/{len(LEGENDARY_CVE_IDS)}")

    store = AdvisoryVectorStore()
    for advisory in advisories:
        chunks = chunk_advisory(advisory)
        ids = [c.chunk_id for c in chunks]
        texts = [c.text for c in chunks]
        metas = [c.metadata for c in chunks]
        store.add_chunks(ids, texts, metas)

    golden_entries = []
    for advisory in advisories:
        golden_entries.extend(_question_variants(advisory))

    with open(OUTPUT_PATH, "w") as f:
        f.writelines(json.dumps(entry) + "\n" for entry in golden_entries)

    print(f"Wrote {len(golden_entries)} golden Q&A entries to {OUTPUT_PATH}")


if __name__ == "__main__":
    build()
