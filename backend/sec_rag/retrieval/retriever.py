"""Hybrid retrieval: structured metadata filtering (CVE/GHSA ID, severity)
combined with vector similarity search over advisory text chunks.

Pure vector search treats "what's the fix for CVE-2021-44228" the same as any
other string; a real advisory assistant should recognize the explicit
identifier and filter to it directly rather than hoping semantic similarity
surfaces the right one among 500+ chunks.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from sec_rag.retrieval.vectorstore import AdvisoryVectorStore

_ID_PATTERN = re.compile(r"\b(CVE-\d{4}-\d{4,}|GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4})\b", re.IGNORECASE)
_SEVERITY_WORDS = {"critical": "CRITICAL", "high": "HIGH", "medium": "MEDIUM", "low": "LOW"}


@dataclass
class RetrievedChunk:
    id: str
    text: str
    metadata: dict
    distance: float


def extract_ids(query: str) -> list[str]:
    return [m.group(0).upper() for m in _ID_PATTERN.finditer(query)]


def extract_severity(query: str) -> str | None:
    lowered = query.lower()
    for word, severity in _SEVERITY_WORDS.items():
        if word in lowered:
            return severity
    return None


def _build_where(ids: list[str], severity: str | None) -> dict | None:
    clauses = []
    if ids:
        # An ID can appear as the advisory's own id, or as an alias (GHSA <-> CVE link).
        clauses.append({"$or": [{"id": {"$in": ids}}, {"aliases": {"$in": ids}}]})
    if severity:
        clauses.append({"cvss_severity": severity})

    if not clauses:
        return None
    if len(clauses) == 1:
        return clauses[0]
    return {"$and": clauses}


class HybridRetriever:
    def __init__(self, store: AdvisoryVectorStore):
        self._store = store

    def retrieve(self, query: str, top_k: int = 5) -> list[RetrievedChunk]:
        ids = extract_ids(query)
        severity = extract_severity(query)
        where = _build_where(ids, severity)

        hits = self._store.query(query, top_k=top_k, where=where)

        # Chroma's `aliases` filter above is an exact-match $in on a comma-joined
        # string field, which only matches single-alias chunks. Fall back to an
        # unfiltered search if the structured filter over-constrains to zero hits.
        if not hits and where:
            hits = self._store.query(query, top_k=top_k)

        return [
            RetrievedChunk(id=h["id"], text=h["text"], metadata=h["metadata"], distance=h["distance"])
            for h in hits
        ]
