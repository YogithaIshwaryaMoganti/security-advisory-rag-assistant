# Security Advisory RAG Assistant

[![CI](https://github.com/YogithaIshwaryaMoganti/security-advisory-rag-assistant/actions/workflows/ci.yml/badge.svg)](https://github.com/YogithaIshwaryaMoganti/security-advisory-rag-assistant/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

Ask natural-language questions about real vulnerabilities — *"what's the CVSS score
of CVE-2021-44228?"*, *"what critical kubernetes vulnerabilities exist?"* — and get a
grounded, cited answer instead of manually cross-referencing NVD and GitHub Security
Advisories.

Retrieval-augmented generation (RAG) over a real, live-ingested corpus of **365
advisories / 575 chunks** from the NVD CVE database and the GitHub Advisory Database,
with a hybrid retriever (exact-ID + severity filtering combined with vector search),
OpenTelemetry tracing on every query, and an eval harness with real baseline numbers
(not hand-waved claims).

See [`docs/architecture.md`](docs/architecture.md) for the full design and tradeoffs,
and [`docs/eval-report.md`](docs/eval-report.md) for current eval numbers.

## Why this project

Most RAG portfolio projects are "chat with a PDF." This one:
- Uses **real, live public data** (NVD + GHSA APIs — no scraping, no ToS risk).
- Has **objective ground truth** to eval against (CVSS scores are a fact, not an
  opinion an LLM judge has to guess at).
- Ships with **tracing** (inspect the actual retrieval + generation spans for any
  query) and a **real eval report**, not just a working demo.

## Current eval baseline

| Metric | Value |
|---|---|
| Recall@1 | 0.875 |
| Recall@5 | 1.0 |
| Mean Reciprocal Rank | 0.915 |

(24 golden questions built from 12 real, well-known CVEs — Log4Shell, Heartbleed, the
Equifax Struts RCE, Spring4Shell, and others — with ground truth pulled live from NVD.
Full-pipeline answer-accuracy numbers appear once a personal `ANTHROPIC_API_KEY` is
configured; see `docs/eval-report.md`.)

## Stack

**Backend:** Python, FastAPI, Chroma (embedded vector store), Anthropic Claude
(pluggable via a provider-agnostic `LLMClient` interface), OpenTelemetry.
**Frontend:** Next.js, React.
**Data:** NVD CVE REST API 2.0, GitHub Security Advisory Database REST API.

## Running it locally

### Backend

```bash
cd backend
python3 -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"

cp ../.env.example .env
# Edit .env — add your OWN personal Anthropic API key (console.anthropic.com).
# Never use an employer/enterprise gateway key here.

# Populate the vector store from live NVD + GHSA data (~2-3 min, respects public rate limits):
python -m sec_rag.ingestion.pipeline
python -m evals.build_golden_set   # optional — seeds 12 well-known CVEs + the golden eval set

pytest                              # unit tests
python -m evals.run_evals           # eval harness → docs/eval-report.md

uvicorn sec_rag.app.main:app --reload --port 8420
```

### Frontend

```bash
cd frontend
npm install
npm run dev
```

Open http://localhost:3000.

## API

- `GET /health` — status + number of chunks indexed.
- `POST /query` — `{"query": "...", "top_k": 5}` → answer, cited sources, trace ID, token usage.
- `GET /trace/{trace_id}` — full span timeline for a given query.

## Project layout

```
docs/               architecture.md, eval-report.md
backend/sec_rag/     ingestion, retrieval, generation, tracing, FastAPI app
backend/evals/       golden set + eval runner
backend/tests/       unit tests (fixtures — no live API calls)
frontend/            Next.js chat UI
```

## License

MIT
