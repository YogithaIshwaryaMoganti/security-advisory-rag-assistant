"""Splits advisory free-text into overlapping chunks for embedding.

Structured fields (CVSS, CWE, affected packages) are kept in metadata rather
than inlined into chunk text — retrieval combines a metadata filter with a
vector search over these text chunks (see sec_rag.retrieval.retriever).
"""

from __future__ import annotations

from dataclasses import dataclass

from sec_rag.ingestion.schema import Advisory

CHUNK_SIZE_WORDS = 150
CHUNK_OVERLAP_WORDS = 30


@dataclass
class Chunk:
    chunk_id: str
    advisory_id: str
    text: str
    metadata: dict


def _split_words(text: str, size: int, overlap: int) -> list[str]:
    words = text.split()
    if not words:
        return []
    if len(words) <= size:
        return [text]

    chunks = []
    start = 0
    step = max(size - overlap, 1)
    while start < len(words):
        chunk_words = words[start : start + size]
        chunks.append(" ".join(chunk_words))
        if start + size >= len(words):
            break
        start += step
    return chunks


def chunk_advisory(advisory: Advisory) -> list[Chunk]:
    text = advisory.description.strip() or advisory.summary.strip()
    if not text:
        return []

    pieces = _split_words(text, CHUNK_SIZE_WORDS, CHUNK_OVERLAP_WORDS)
    base_metadata = advisory.to_metadata()

    chunks = []
    for i, piece in enumerate(pieces):
        chunks.append(
            Chunk(
                chunk_id=f"{advisory.id}::chunk{i}",
                advisory_id=advisory.id,
                text=piece,
                metadata={**base_metadata, "chunk_index": i},
            )
        )
    return chunks
