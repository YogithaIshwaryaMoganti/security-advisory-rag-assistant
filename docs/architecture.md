# Architecture

## Overview

A retrieval-augmented Q&A system over real vulnerability advisory data (NVD CVEs +
GitHub Security Advisories), answering questions like *"what's the CVSS score of
CVE-2021-44228?"* or *"what critical kubernetes vulnerabilities exist?"* with
citations back to the source advisory.

```mermaid
flowchart LR
    subgraph Ingestion
        A[NVD API] --> C[Ingest Pipeline]
        B[GHSA API] --> C
        C --> D[Chunker]
        D --> E[Embedding - Chroma default ONNX MiniLM]
        E --> F[(Vector Store - Chroma)]
    end
    subgraph "Query Time"
        G[User Query] --> H[FastAPI Backend]
        H --> I[Hybrid Retriever]
        F --> I
        I --> J[LLM Generator - Anthropic Claude]
        J --> K[Cited Answer]
    end
    H --> L[Tracer - OpenTelemetry spans]
    subgraph Frontend
        M[Next.js Chat UI] --> H
    end
    subgraph Evals
        N[Golden Q&A set - 24 real CVEs] --> O[Eval Runner]
        O --> H
        O --> P[Eval Report]
    end
```

## Components

### Ingestion (`backend/sec_rag/ingestion/`)
Pulls from two live, public, ToS-clean APIs:
- **NVD REST API 2.0** — CVE records, fetched by keyword (product name) or by exact ID.
- **GitHub Security Advisory Database REST API** — GHSA records, fetched by affected
  package name. Maven-ecosystem lookups need `groupId:artifactId` (e.g.
  `org.apache.logging.log4j:log4j-core`); npm/pip lookups just take the package name.

Both sources are normalized into a single `Advisory` schema (`schema.py`) — CVSS
score/severity, CWE IDs, affected packages, and (for GHSA) a `cve_id` alias link, so a
query for a CVE ID also surfaces the corresponding GHSA writeup and vice versa.

Real corpus as ingested: **365 advisories → 575 chunks**, spanning log4j, OpenSSL,
Apache Struts, Spring, Kubernetes, Docker, nginx, PostgreSQL, Redis, Jenkins,
Elasticsearch, Django, Flask, Express, axios, lodash, requests.

### Chunking (`chunker.py`)
150-word chunks with 30-word overlap over the free-text description. Structured
fields (CVSS, CWE, affected packages) are **not** inlined into the chunk text — they
live in Chroma metadata instead, so they can be used as exact filters rather than
hoping the embedding model captures "CVSS 9.8" semantically.

### Vector store (`retrieval/vectorstore.py`) — Chroma, not pgvector
**Choice:** Chroma (embedded, persistent-on-disk, zero server process) over
pgvector/Postgres.
**Why:** no Docker/Postgres install required to run this locally — a real constraint
in this build environment — and Chroma's bundled ONNX MiniLM-L6-v2 embedding function
means zero embedding API cost or key.
**Tradeoff / production upgrade path:** at real scale (millions of chunks, concurrent
writes, need for SQL joins against other application tables) pgvector on managed
Postgres is the better choice — mature replication/backup story, and metadata filters
become real indexed SQL columns instead of Chroma's `where` clauses. This project is
sized for a portfolio-scale corpus (hundreds of advisories), where that tradeoff
doesn't yet bite.

### Retrieval (`retrieval/retriever.py`) — hybrid, not pure vector search
A query like `"what's the fix for CVE-2021-44228"` is parsed for an explicit
CVE/GHSA ID (regex) and a severity word (critical/high/medium/low). If found, these
become an exact metadata filter (`id`/`aliases` `$in`, `cvss_severity` `$eq`)
*combined with* the vector search — rather than trusting semantic similarity alone to
surface the one right advisory out of 575 chunks. Falls back to pure vector search if
the structured filter over-constrains to zero hits.

### Generation (`generation/`)
`LLMClient` is a `Protocol`, with `AnthropicLLMClient` as the only current
implementation — swapping providers is a one-function change (`get_llm_client`), not a
rewrite of the RAG chain. Requires the caller's **own personal** Anthropic API key
(`.env`, never committed) — deliberately never wired to any employer/enterprise
gateway credential.

### Tracing (`tracing/tracer.py`) — OpenTelemetry, not a bespoke logger
Every query produces a trace with `rag_query` → `retrieve` → `generate` spans,
carrying attributes (chunks returned, advisory IDs, token counts, model). Exported to
an in-process store here (`GET /trace/{trace_id}`), but the same instrumentation would
work against any OTLP collector (Jaeger, Honeycomb, Langfuse's OTel endpoint) by
swapping one exporter — not locked into a specific SaaS tracing product.

### Evals (`evals/`) — real numbers, not vibes
`golden_set.jsonl` holds 24 questions built from **12 real, well-known CVEs** (Log4Shell,
Heartbleed, the Equifax Struts RCE, Spring4Shell, etc.) fetched live from NVD — ground
truth (CVSS score/severity) comes from the actual API response, not hand-typed guesses.

Two tiers:
1. **Retrieval eval** (no LLM key needed) — recall@1, recall@5, MRR.
   **Current baseline: recall@1 = 0.875, recall@5 = 1.0, MRR = 0.915.**
2. **Full-pipeline eval** (needs `ANTHROPIC_API_KEY`) — checks whether the generated
   answer actually states the correct CVSS score/severity, plus latency and token cost.
   Runs automatically once a key is present; report notes when it was skipped.

### Frontend (`frontend/`)
Next.js/React chat UI: query box, generated answer, a citations panel with the
retrieved advisory IDs/scores, and a trace inspector that renders the actual span
timeline for the query that just ran.

## What would change at scale
- Vector store: Chroma → pgvector/Postgres (see above).
- Ingestion: currently a manual/on-demand script; at scale this becomes a scheduled
  job (e.g. daily delta pull) with incremental upsert instead of full re-ingestion.
- Tracing: swap the in-memory exporter for a real OTLP collector so traces survive a
  server restart and support multi-instance deployments.
- Rate limits: NVD's unauthenticated ~5 req/30s and GHSA's 60 req/hr are fine for a
  portfolio-scale pull; a production ingestion job would use both services' API keys.
