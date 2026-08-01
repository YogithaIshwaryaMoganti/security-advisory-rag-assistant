"""Orchestrates end-to-end ingestion: fetch from NVD + GHSA, normalize, chunk, embed, store.

Run via: python -m sec_rag.ingestion.pipeline
"""

from __future__ import annotations

import os
import time

from sec_rag.ingestion.chunker import chunk_advisory
from sec_rag.ingestion.ghsa_client import fetch_advisories
from sec_rag.ingestion.nvd_client import fetch_cves_by_keyword
from sec_rag.ingestion.schema import Advisory
from sec_rag.retrieval.vectorstore import AdvisoryVectorStore

# Curated set of widely-used products, chosen to make the corpus recognizable
# and interview-relatable rather than an arbitrary random CVE sample.
NVD_KEYWORDS = [
    "log4j",
    "openssl",
    "apache struts",
    "spring framework",
    "kubernetes",
    "docker",
    "nginx",
    "postgresql",
    "redis",
    "jenkins",
    "elasticsearch",
]

GHSA_AFFECTS = [
    "org.apache.logging.log4j:log4j-core",  # Maven advisories need groupId:artifactId
    "django",
    "flask",
    "express",
    "requests",
    "axios",
    "lodash",
]


def _ingest_advisories(advisories: list[Advisory], store: AdvisoryVectorStore) -> int:
    ids, texts, metadatas = [], [], []
    for advisory in advisories:
        for chunk in chunk_advisory(advisory):
            ids.append(chunk.chunk_id)
            texts.append(chunk.text)
            metadatas.append(chunk.metadata)
    store.add_chunks(ids, texts, metadatas)
    return len(ids)


def run_ingestion(per_source_limit: int = 25) -> dict:
    store = AdvisoryVectorStore()
    nvd_api_key = os.environ.get("NVD_API_KEY")
    github_token = os.environ.get("GITHUB_TOKEN")

    total_advisories = 0
    total_chunks = 0

    print(f"[ingest] NVD keywords: {len(NVD_KEYWORDS)} (api_key={'set' if nvd_api_key else 'unset, throttled'})")
    for kw in NVD_KEYWORDS:
        try:
            advisories = fetch_cves_by_keyword(kw, limit=per_source_limit, api_key=nvd_api_key)
        except Exception as exc:  # noqa: BLE001 - one bad keyword shouldn't kill the whole run
            print(f"[ingest]   NVD '{kw}' failed: {exc}")
            continue
        n_chunks = _ingest_advisories(advisories, store)
        total_advisories += len(advisories)
        total_chunks += n_chunks
        print(f"[ingest]   NVD '{kw}': {len(advisories)} advisories, {n_chunks} chunks")
        if not nvd_api_key:
            time.sleep(6)  # stay under the ~5 req/30s unauthenticated limit

    print(f"[ingest] GHSA affects filters: {len(GHSA_AFFECTS)} (token={'set' if github_token else 'unset, throttled'})")
    for pkg in GHSA_AFFECTS:
        try:
            advisories = fetch_advisories(affects=pkg, limit=per_source_limit, token=github_token)
        except Exception as exc:  # noqa: BLE001 - one bad package shouldn't kill the whole run
            print(f"[ingest]   GHSA '{pkg}' failed: {exc}")
            continue
        n_chunks = _ingest_advisories(advisories, store)
        total_advisories += len(advisories)
        total_chunks += n_chunks
        print(f"[ingest]   GHSA '{pkg}': {len(advisories)} advisories, {n_chunks} chunks")

    summary = {
        "total_advisories_ingested": total_advisories,
        "total_chunks_stored": total_chunks,
        "vectorstore_count": store.count(),
    }
    print(f"[ingest] done: {summary}")
    return summary


if __name__ == "__main__":
    run_ingestion()
