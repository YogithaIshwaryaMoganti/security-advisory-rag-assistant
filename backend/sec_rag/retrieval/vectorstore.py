"""Chroma-backed vector store for advisory chunks.

Uses Chroma's bundled default embedding function (ONNX MiniLM-L6-v2) so the
project runs fully locally with zero embedding API cost or key. See
docs/architecture.md for the tradeoff discussion (Chroma vs pgvector,
local vs hosted embeddings).
"""

from __future__ import annotations

import os
from pathlib import Path

import chromadb

DEFAULT_DATA_DIR = Path(__file__).resolve().parents[2] / "data" / "chroma"
COLLECTION_NAME = "advisories"


class AdvisoryVectorStore:
    def __init__(self, data_dir: str | Path | None = None):
        data_dir = Path(data_dir) if data_dir else Path(os.environ.get("CHROMA_DATA_DIR", DEFAULT_DATA_DIR))
        data_dir.mkdir(parents=True, exist_ok=True)
        self._client = chromadb.PersistentClient(path=str(data_dir))
        self._collection = self._client.get_or_create_collection(COLLECTION_NAME)

    def add_chunks(self, ids: list[str], texts: list[str], metadatas: list[dict]) -> None:
        if not ids:
            return
        self._collection.upsert(ids=ids, documents=texts, metadatas=metadatas)

    def count(self) -> int:
        return self._collection.count()

    def query(
        self,
        query_text: str,
        top_k: int = 5,
        where: dict | None = None,
    ) -> list[dict]:
        """Returns list of {id, text, metadata, distance}, best match first."""
        result = self._collection.query(
            query_texts=[query_text],
            n_results=top_k,
            where=where or None,
        )
        hits = []
        ids = result.get("ids", [[]])[0]
        docs = result.get("documents", [[]])[0]
        metas = result.get("metadatas", [[]])[0]
        dists = result.get("distances", [[]])[0]
        for id_, doc, meta, dist in zip(ids, docs, metas, dists):
            hits.append({"id": id_, "text": doc, "metadata": meta, "distance": dist})
        return hits
