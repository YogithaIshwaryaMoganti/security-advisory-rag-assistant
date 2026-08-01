const API_BASE = process.env.NEXT_PUBLIC_API_URL ?? "http://localhost:8420";

export interface Source {
  citation_index: number;
  advisory_id: string;
  cvss_score: number | null;
  cvss_severity: string;
  distance: number;
}

export interface QueryResult {
  answer: string;
  sources: Source[];
  trace_id: string;
  input_tokens: number;
  output_tokens: number;
}

export interface Span {
  name: string;
  duration_ms: number;
  attributes: Record<string, unknown>;
  span_id: string;
  parent_span_id: string | null;
}

export interface TraceResult {
  trace_id: string;
  spans: Span[];
}

async function handle<T>(res: Response): Promise<T> {
  if (!res.ok) {
    const body = await res.json().catch(() => ({}));
    throw new Error(body.detail ?? `Request failed with status ${res.status}`);
  }
  return res.json() as Promise<T>;
}

export function queryAssistant(query: string, topK = 5): Promise<QueryResult> {
  return fetch(`${API_BASE}/query`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ query, top_k: topK }),
  }).then((res) => handle<QueryResult>(res));
}

export function fetchTrace(traceId: string): Promise<TraceResult> {
  return fetch(`${API_BASE}/trace/${traceId}`).then((res) => handle<TraceResult>(res));
}

export function fetchHealth(): Promise<{ status: string; advisories_indexed: number }> {
  return fetch(`${API_BASE}/health`).then((res) => handle(res));
}
