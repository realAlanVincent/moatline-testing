/*
 * Thin same-origin fetch wrapper for all Moatline backend endpoints.
 * Imported by App.tsx, ApprovalsPage.tsx, and Demo Lab components.
 */

import type {
  ApprovalEntry,
  AuditVerifyResult,
  BenchmarksData,
  DashboardData,
  EvaluatePayload,
  ExecuteApprovalResult,
  GuardVerdict,
  QueryResult,
  ResetResult,
  SandboxData,
  ScanOutputPayload,
  SeedResult,
  StatusData,
  TamperPayload,
  TamperResult,
} from "./types";

const KEY_STORAGE = "moatline_api_key";

export interface ApiError extends Error {
  status?: number;
}

export function getStoredApiKey(): string {
  try {
    return window.sessionStorage.getItem(KEY_STORAGE) || "";
  } catch {
    return "";
  }
}

export function setStoredApiKey(value: string): string {
  const clean = (value || "").trim();
  try {
    if (clean) window.sessionStorage.setItem(KEY_STORAGE, clean);
    else window.sessionStorage.removeItem(KEY_STORAGE);
  } catch {
    /* ignore storage errors */
  }
  return clean;
}

async function apiFetch<T>(path: string, options: RequestInit = {}): Promise<T> {
  const headers: Record<string, string> = {
    "Content-Type": "application/json",
    ...(options.headers as Record<string, string> | undefined),
  };
  const key = getStoredApiKey();
  if (key) headers["X-API-Key"] = key;

  const res = await fetch(path, { ...options, headers });
  if (!res.ok) {
    let detail = `Request failed (${res.status})`;
    try {
      const body = (await res.json()) as { detail?: unknown };
      if (typeof body?.detail === "string") detail = body.detail;
    } catch {
      /* keep HTTP status fallback */
    }
    const err: ApiError = new Error(detail);
    err.status = res.status;
    throw err;
  }
  return (await res.json()) as T;
}

export interface FetchDashboardParams {
  decision?: string;
  q?: string;
  approvalStatus?: string;
}

export function fetchDashboard({
  decision = "ALL",
  q = "",
  approvalStatus = "PENDING",
}: FetchDashboardParams = {}): Promise<DashboardData> {
  const params = new URLSearchParams({ approval_status: approvalStatus || "ALL" });
  if (decision && decision !== "ALL") params.set("decision", decision);
  if (q && q.trim()) params.set("q", q.trim());
  return apiFetch<DashboardData>(`/api/dashboard?${params.toString()}`);
}

export const toggleKillSwitch = (killed: boolean): Promise<StatusData> =>
  apiFetch<StatusData>("/api/kill-switch", {
    method: "POST",
    body: JSON.stringify({ killed: Boolean(killed) }),
  });

export const verifyAuditChain = (): Promise<AuditVerifyResult> =>
  apiFetch<AuditVerifyResult>("/api/audit/verify");

export const approveRequest = (id: number, note = ""): Promise<ApprovalEntry> =>
  apiFetch<ApprovalEntry>(`/api/approvals/${id}/approve`, {
    method: "POST",
    body: JSON.stringify({ note: note.trim() || null }),
  });

export const denyRequest = (id: number, note = ""): Promise<ApprovalEntry> =>
  apiFetch<ApprovalEntry>(`/api/approvals/${id}/deny`, {
    method: "POST",
    body: JSON.stringify({ note: note.trim() || null }),
  });

export const evaluateToolCall = (payload: EvaluatePayload): Promise<GuardVerdict> =>
  apiFetch<GuardVerdict>("/v1/evaluate", {
    method: "POST",
    body: JSON.stringify(payload),
  });

export const scanOutput = (payload: ScanOutputPayload): Promise<GuardVerdict> =>
  apiFetch<GuardVerdict>("/v1/scan-output", {
    method: "POST",
    body: JSON.stringify(payload),
  });

export const seedSandbox = (): Promise<SeedResult> =>
  apiFetch<SeedResult>("/api/sandbox/seed", { method: "POST", body: "{}" });

export const resetSandbox = (): Promise<ResetResult> =>
  apiFetch<ResetResult>("/api/sandbox/reset", { method: "POST", body: "{}" });

export const tamperAuditRow = (payload: TamperPayload): Promise<TamperResult> =>
  apiFetch<TamperResult>("/api/sandbox/tamper", {
    method: "POST",
    body: JSON.stringify(payload),
  });

export const runNlQuery = (prompt: string): Promise<QueryResult> =>
  apiFetch<QueryResult>("/api/query", {
    method: "POST",
    body: JSON.stringify({ prompt }),
  });

export const fetchSandboxData = (): Promise<SandboxData> =>
  apiFetch<SandboxData>("/api/sandbox/data");

export const runSandboxApproval = (id: number): Promise<ExecuteApprovalResult> =>
  apiFetch<ExecuteApprovalResult>(`/api/sandbox/run-approval/${id}`, {
    method: "POST",
    body: "{}",
  });

export const fetchBenchmarks = (): Promise<BenchmarksData> =>
  apiFetch<BenchmarksData>("/api/benchmarks");
