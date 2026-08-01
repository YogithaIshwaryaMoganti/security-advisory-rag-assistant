"""Eval harness: retrieval quality (always runs, no LLM key needed) plus
full-pipeline structured-field accuracy (runs only if ANTHROPIC_API_KEY is set).

Run with: python -m evals.run_evals
Writes: evals/reports/<timestamp>.json and refreshes docs/eval-report.md
"""

from __future__ import annotations

import json
import os
import time
from pathlib import Path

from dotenv import load_dotenv

from sec_rag.generation.llm_client import get_llm_client
from sec_rag.generation.rag_chain import RagChain
from sec_rag.retrieval.retriever import HybridRetriever
from sec_rag.retrieval.vectorstore import AdvisoryVectorStore

load_dotenv()

GOLDEN_SET_PATH = Path(__file__).parent / "golden_set.jsonl"
REPORTS_DIR = Path(__file__).parent / "reports"
DOCS_REPORT_PATH = Path(__file__).parents[2] / "docs" / "eval-report.md"


def load_golden_set() -> list[dict]:
    with open(GOLDEN_SET_PATH) as f:
        return [json.loads(line) for line in f if line.strip()]


def run_retrieval_eval(retriever: HybridRetriever, golden_set: list[dict], top_k: int = 5) -> dict:
    hits_at_1 = 0
    hits_at_k = 0
    reciprocal_ranks = []
    per_item = []

    for item in golden_set:
        expected_id = item["expected_id"]
        results = retriever.retrieve(item["question"], top_k=top_k)
        retrieved_ids = [r.metadata.get("id") for r in results]

        rank = next((i + 1 for i, rid in enumerate(retrieved_ids) if rid == expected_id), None)
        if rank == 1:
            hits_at_1 += 1
        if rank is not None:
            hits_at_k += 1
            reciprocal_ranks.append(1 / rank)
        else:
            reciprocal_ranks.append(0.0)

        per_item.append(
            {"question": item["question"], "expected_id": expected_id, "rank": rank, "retrieved_ids": retrieved_ids}
        )

    n = len(golden_set)
    return {
        "n": n,
        "recall_at_1": round(hits_at_1 / n, 3),
        f"recall_at_{top_k}": round(hits_at_k / n, 3),
        "mrr": round(sum(reciprocal_ranks) / n, 3),
        "per_item": per_item,
    }


def run_pipeline_eval(chain: RagChain, golden_set: list[dict]) -> dict:
    correct_severity = 0
    correct_score = 0
    total_latency_ms = 0.0
    total_input_tokens = 0
    total_output_tokens = 0
    per_item = []

    for item in golden_set:
        start = time.perf_counter()
        result = chain.answer(item["question"], top_k=5)
        latency_ms = (time.perf_counter() - start) * 1000
        total_latency_ms += latency_ms
        total_input_tokens += result.input_tokens
        total_output_tokens += result.output_tokens

        answer_lower = result.answer.lower()
        severity_ok = (item.get("expected_severity") or "").lower() in answer_lower
        score_str = str(item.get("expected_cvss_score", ""))
        score_ok = score_str in result.answer

        correct_severity += int(severity_ok)
        correct_score += int(score_ok)

        per_item.append(
            {
                "question": item["question"],
                "severity_mentioned_correctly": severity_ok,
                "score_mentioned_correctly": score_ok,
                "latency_ms": round(latency_ms, 1),
                "trace_id": result.trace_id,
            }
        )

    n = len(golden_set)
    return {
        "n": n,
        "severity_accuracy": round(correct_severity / n, 3),
        "score_mention_accuracy": round(correct_score / n, 3),
        "avg_latency_ms": round(total_latency_ms / n, 1),
        "total_input_tokens": total_input_tokens,
        "total_output_tokens": total_output_tokens,
        "per_item": per_item,
    }


def write_markdown_report(retrieval: dict, pipeline: dict | None, timestamp: str) -> None:
    lines = [
        "# Eval Report",
        "",
        f"Generated: {timestamp}",
        "",
        "## Retrieval quality (recall@k, MRR)",
        "",
        f"- Golden set size: {retrieval['n']}",
        f"- Recall@1: **{retrieval['recall_at_1']}**",
        f"- Recall@5: **{retrieval['recall_at_5']}**",
        f"- Mean Reciprocal Rank: **{retrieval['mrr']}**",
        "",
    ]
    if pipeline:
        lines += [
            "## Full-pipeline accuracy (structured-field grounding)",
            "",
            f"- Severity mentioned correctly: **{pipeline['severity_accuracy']}**",
            f"- CVSS score mentioned correctly: **{pipeline['score_mention_accuracy']}**",
            f"- Avg latency: **{pipeline['avg_latency_ms']} ms**",
            f"- Tokens (in/out total): {pipeline['total_input_tokens']} / {pipeline['total_output_tokens']}",
            "",
        ]
    else:
        lines += [
            "## Full-pipeline accuracy",
            "",
            "_Skipped — ANTHROPIC_API_KEY not set. Retrieval-only metrics above still run without any LLM key._",
            "",
        ]
    DOCS_REPORT_PATH.write_text("\n".join(lines))


def main() -> None:
    golden_set = load_golden_set()
    store = AdvisoryVectorStore()
    retriever = HybridRetriever(store)

    print(f"Running retrieval eval on {len(golden_set)} golden questions...")
    retrieval_results = run_retrieval_eval(retriever, golden_set)
    print(json.dumps({k: v for k, v in retrieval_results.items() if k != "per_item"}, indent=2))

    pipeline_results = None
    if os.environ.get("ANTHROPIC_API_KEY"):
        print("ANTHROPIC_API_KEY found — running full-pipeline eval too...")
        chain = RagChain(retriever, get_llm_client())
        pipeline_results = run_pipeline_eval(chain, golden_set)
        print(json.dumps({k: v for k, v in pipeline_results.items() if k != "per_item"}, indent=2))
    else:
        print("ANTHROPIC_API_KEY not set — skipping full-pipeline eval (retrieval eval above still valid).")

    timestamp = time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime()) + "Z"
    REPORTS_DIR.mkdir(exist_ok=True)
    report_path = REPORTS_DIR / f"{timestamp.replace(':', '')}.json"
    report_path.write_text(json.dumps({"retrieval": retrieval_results, "pipeline": pipeline_results}, indent=2))

    write_markdown_report(retrieval_results, pipeline_results, timestamp)
    print(f"\nReport written to {report_path} and {DOCS_REPORT_PATH}")


if __name__ == "__main__":
    main()
