/*
 * Thin same-origin fetch wrapper for all Moatline backend endpoints.
 * Imported by App.jsx, ApprovalsPage.jsx, and Demo Lab components.
 */

const KEY_STORAGE = "moatline_api_key";

export function getStoredApiKey() {
  try { return window.sessionStorage.getItem(KEY_STORAGE) || ""; } catch { return ""; }
}

export function setStoredApiKey(value) {
  const clean = (value || "").trim();
  try {
    if (clean) window.sessionStorage.setItem(KEY_STORAGE, clean);
    else window.sessionStorage.removeItem(KEY_STORAGE);
  } catch { /* ignore storage errors */ }
  return clean;
}

async function apiFetch(path, options = {}) {
  const headers = { "Content-Type": "application/json", ...options.headers };
  const key = getStoredApiKey();
  if (key) headers["X-API-Key"] = key;

  const res = await fetch(path, { ...options, headers });
  if (!res.ok) {
    let detail = `Request failed (${res.status})`;
    try {
      const body = await res.json();
      if (typeof body?.detail === "string") detail = body.detail;
    } catch { /* keep HTTP status fallback */ }
    const err = new Error(detail);
    err.status = res.status;
    throw err;
  }
  return res.json();
}

export function fetchDashboard({ decision = "ALL", q = "", approvalStatus = "PENDING" } = {}) {
  const params = new URLSearchParams({ approval_status: approvalStatus || "ALL" });
  if (decision && decision !== "ALL") params.set("decision", decision);
  if (q && q.trim()) params.set("q", q.trim());
  return apiFetch(`/api/dashboard?${params.toString()}`);
}

export const toggleKillSwitch = (killed) => apiFetch("/api/kill-switch", { method: "POST", body: JSON.stringify({ killed: Boolean(killed) }) });
export const verifyAuditChain = () => apiFetch("/api/audit/verify");
export const approveRequest = (id, note = "") => apiFetch(`/api/approvals/${id}/approve`, { method: "POST", body: JSON.stringify({ note: note.trim() || null }) });
export const denyRequest = (id, note = "") => apiFetch(`/api/approvals/${id}/deny`, { method: "POST", body: JSON.stringify({ note: note.trim() || null }) });
export const evaluateToolCall = (payload) => apiFetch("/v1/evaluate", { method: "POST", body: JSON.stringify(payload) });
export const seedSandbox = () => apiFetch("/api/sandbox/seed", { method: "POST", body: "{}" });
export const resetSandbox = () => apiFetch("/api/sandbox/reset", { method: "POST", body: "{}" });
export const tamperAuditRow = (payload) => apiFetch("/api/sandbox/tamper", { method: "POST", body: JSON.stringify(payload) });
export const runNlQuery = (prompt) => apiFetch("/api/query", { method: "POST", body: JSON.stringify({ prompt }) });
export const fetchSandboxData = () => apiFetch("/api/sandbox/data");
export const runSandboxApproval = (id) => apiFetch(`/api/sandbox/run-approval/${id}`, { method: "POST", body: "{}" });
export const fetchBenchmarks = () => apiFetch("/api/benchmarks");
