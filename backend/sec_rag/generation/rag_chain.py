"""Orchestrates retrieve -> prompt -> generate, with a trace span around each step."""

from __future__ import annotations

from dataclasses import dataclass

from sec_rag.generation.llm_client import LLMClient
from sec_rag.retrieval.retriever import HybridRetriever, RetrievedChunk
from sec_rag.tracing.tracer import current_trace_id, setup_tracing

SYSTEM_PROMPT = """You are a security advisory research assistant. Answer the user's \
question ONLY using the numbered advisory excerpts provided in the context. Cite the \
excerpt number(s) you used inline, like [1] or [1][3]. If the context does not contain \
enough information to answer, say so explicitly instead of guessing."""


@dataclass
class Source:
    citation_index: int
    advisory_id: str
    cvss_score: float | None
    cvss_severity: str
    distance: float


@dataclass
class RagAnswer:
    answer: str
    sources: list[Source]
    trace_id: str
    input_tokens: int
    output_tokens: int


def _build_context(chunks: list[RetrievedChunk]) -> tuple[str, list[Source]]:
    lines = []
    sources = []
    for i, chunk in enumerate(chunks, start=1):
        meta = chunk.metadata
        lines.append(
            f"[{i}] Advisory {meta.get('id')} (severity: {meta.get('cvss_severity')}, "
            f"CVSS: {meta.get('cvss_score')}, source: {meta.get('source')})\n{chunk.text}"
        )
        score = meta.get("cvss_score")
        sources.append(
            Source(
                citation_index=i,
                advisory_id=meta.get("id", ""),
                cvss_score=None if score is None or score < 0 else score,
                cvss_severity=meta.get("cvss_severity", "UNKNOWN"),
                distance=chunk.distance,
            )
        )
    return "\n\n".join(lines), sources


class RagChain:
    def __init__(self, retriever: HybridRetriever, llm: LLMClient):
        self._retriever = retriever
        self._llm = llm
        self._tracer = setup_tracing()

    def answer(self, query: str, top_k: int = 5) -> RagAnswer:
        with self._tracer.start_as_current_span("rag_query") as query_span:
            query_span.set_attribute("query", query)
            trace_id = current_trace_id()

            with self._tracer.start_as_current_span("retrieve") as retrieve_span:
                chunks = self._retriever.retrieve(query, top_k=top_k)
                retrieve_span.set_attribute("top_k", top_k)
                retrieve_span.set_attribute("chunks_returned", len(chunks))
                retrieve_span.set_attribute("advisory_ids", ",".join(c.metadata.get("id", "") for c in chunks))

            context, sources = _build_context(chunks)
            user_prompt = f"Context:\n{context}\n\nQuestion: {query}"

            with self._tracer.start_as_current_span("generate") as gen_span:
                response = self._llm.generate(system=SYSTEM_PROMPT, user=user_prompt)
                gen_span.set_attribute("input_tokens", response.input_tokens)
                gen_span.set_attribute("output_tokens", response.output_tokens)
                gen_span.set_attribute("model", response.model)

            return RagAnswer(
                answer=response.text,
                sources=sources,
                trace_id=trace_id,
                input_tokens=response.input_tokens,
                output_tokens=response.output_tokens,
            )
