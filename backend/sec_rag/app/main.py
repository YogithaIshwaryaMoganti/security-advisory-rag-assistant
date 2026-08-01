from __future__ import annotations

from functools import lru_cache

from dotenv import load_dotenv
from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel

from sec_rag.generation.llm_client import get_llm_client
from sec_rag.generation.rag_chain import RagChain
from sec_rag.retrieval.retriever import HybridRetriever
from sec_rag.retrieval.vectorstore import AdvisoryVectorStore
from sec_rag.tracing.tracer import get_trace

load_dotenv()

app = FastAPI(title="Security Advisory RAG Assistant")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:3000"],
    allow_methods=["*"],
    allow_headers=["*"],
)


@lru_cache
def get_chain() -> RagChain:
    store = AdvisoryVectorStore()
    retriever = HybridRetriever(store)
    llm = get_llm_client()
    return RagChain(retriever, llm)


class QueryRequest(BaseModel):
    query: str
    top_k: int = 5


class SourceOut(BaseModel):
    citation_index: int
    advisory_id: str
    cvss_score: float | None
    cvss_severity: str
    distance: float


class QueryResponse(BaseModel):
    answer: str
    sources: list[SourceOut]
    trace_id: str
    input_tokens: int
    output_tokens: int


@app.get("/health")
def health() -> dict:
    store = AdvisoryVectorStore()
    return {"status": "ok", "advisories_indexed": store.count()}


@app.post("/query", response_model=QueryResponse)
def query(request: QueryRequest) -> QueryResponse:
    try:
        chain = get_chain()
    except RuntimeError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc

    result = chain.answer(request.query, top_k=request.top_k)
    return QueryResponse(
        answer=result.answer,
        sources=[SourceOut(**vars(s)) for s in result.sources],
        trace_id=result.trace_id,
        input_tokens=result.input_tokens,
        output_tokens=result.output_tokens,
    )


@app.get("/trace/{trace_id}")
def trace(trace_id: str) -> dict:
    spans = get_trace(trace_id)
    if spans is None:
        raise HTTPException(status_code=404, detail="Trace not found (may have expired or server restarted)")
    return {"trace_id": trace_id, "spans": spans}
