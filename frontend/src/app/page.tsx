"use client";

import { useState } from "react";
import styles from "./page.module.css";
import { fetchTrace, queryAssistant, QueryResult, Span } from "@/lib/api";

const SEVERITY_COLORS: Record<string, string> = {
  CRITICAL: "#d1273f",
  HIGH: "#e2622b",
  MEDIUM: "#c9971c",
  LOW: "#3a8f5b",
  UNKNOWN: "#6b7280",
};

const EXAMPLE_QUERIES = [
  "What is the CVSS score of CVE-2021-44228?",
  "What critical kubernetes vulnerabilities exist?",
  "Tell me about the log4j remote code execution issue",
];

export default function Home() {
  const [query, setQuery] = useState("");
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<QueryResult | null>(null);
  const [trace, setTrace] = useState<Span[] | null>(null);
  const [traceLoading, setTraceLoading] = useState(false);

  async function runQuery(q: string) {
    if (!q.trim() || loading) return;
    setLoading(true);
    setError(null);
    setResult(null);
    setTrace(null);
    try {
      const data = await queryAssistant(q);
      setResult(data);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Something went wrong.");
    } finally {
      setLoading(false);
    }
  }

  async function loadTrace() {
    if (!result) return;
    setTraceLoading(true);
    try {
      const data = await fetchTrace(result.trace_id);
      setTrace(data.spans);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not load trace.");
    } finally {
      setTraceLoading(false);
    }
  }

  return (
    <div className={styles.page}>
      <main className={styles.main}>
        <h1 className={styles.title}>Security Advisory Assistant</h1>
        <p className={styles.subtitle}>
          Ask about real CVEs and GitHub Security Advisories — grounded, cited answers,
          retrieved live from a 365-advisory corpus.
        </p>

        <form
          className={styles.searchForm}
          onSubmit={(e) => {
            e.preventDefault();
            runQuery(query);
          }}
        >
          <input
            className={styles.input}
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="e.g. What's the CVSS score of CVE-2021-44228?"
          />
          <button className={styles.button} type="submit" disabled={loading}>
            {loading ? "Searching…" : "Ask"}
          </button>
        </form>

        <div className={styles.examples}>
          {EXAMPLE_QUERIES.map((ex) => (
            <button key={ex} className={styles.exampleChip} onClick={() => runQuery(ex)}>
              {ex}
            </button>
          ))}
        </div>

        {error && <div className={styles.error}>{error}</div>}

        {result && (
          <div className={styles.resultCard}>
            <p className={styles.answer}>{result.answer}</p>

            <div className={styles.sourcesHeader}>Sources</div>
            <ul className={styles.sourcesList}>
              {result.sources.map((s) => (
                <li key={s.citation_index} className={styles.sourceItem}>
                  <span className={styles.citationIndex}>[{s.citation_index}]</span>
                  <span className={styles.advisoryId}>{s.advisory_id}</span>
                  <span
                    className={styles.severityBadge}
                    style={{ backgroundColor: SEVERITY_COLORS[s.cvss_severity] ?? SEVERITY_COLORS.UNKNOWN }}
                  >
                    {s.cvss_severity}
                  </span>
                  {s.cvss_score !== null && <span className={styles.cvssScore}>CVSS {s.cvss_score}</span>}
                  <span className={styles.distance}>distance {s.distance.toFixed(3)}</span>
                </li>
              ))}
            </ul>

            <div className={styles.footerRow}>
              <span className={styles.tokens}>
                {result.input_tokens} in / {result.output_tokens} out tokens
              </span>
              <button className={styles.traceButton} onClick={loadTrace} disabled={traceLoading}>
                {traceLoading ? "Loading trace…" : "View trace"}
              </button>
            </div>

            {trace && (
              <div className={styles.traceBox}>
                {trace.map((span) => (
                  <div key={span.span_id} className={styles.spanRow}>
                    <span className={styles.spanName}>{span.name}</span>
                    <span className={styles.spanDuration}>{span.duration_ms} ms</span>
                    <span className={styles.spanAttrs}>
                      {Object.entries(span.attributes)
                        .map(([k, v]) => `${k}=${v}`)
                        .join("  ")}
                    </span>
                  </div>
                ))}
              </div>
            )}
          </div>
        )}
      </main>
    </div>
  );
}
