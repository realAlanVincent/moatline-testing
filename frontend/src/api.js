/*
 * Tiny same-origin fetch wrapper for all Moatline backend API endpoints.
 * Imported by App.jsx, ApprovalsPage.jsx, and Demo Lab components.
 */

const API_KEY_STORAGE = "moatline_api_key";

export function getStoredApiKey() {
  try {
    return window.sessionStorage.getItem(API_KEY_STORAGE) || "";
  } catch {
    return "";
  }
}

export function setStoredApiKey(value) {
  try {
    const clean = (value || "").trim();
    if (clean) window.sessionStorage.setItem(API_KEY_STORAGE, clean);
    else window.sessionStorage.removeItem(API_KEY_STORAGE);
    return clean;
  } catch {
    return "";
  }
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
    } catch {
      // keep default HTTP status message
    }
    if (res.status === 401 && typeof window !== "undefined") {
      window.dispatchEvent(new CustomEvent("moatline:auth-required", { detail: { detail } }));
    }
    throw new Error(detail);
  }
  return res.json();
}

export function fetchStatus() {
  return apiFetch("/api/status");
}

export function fetchDashboard({ decision = "ALL", q = "", approvalStatus = "PENDING" } = {}) {
  const params = new URLSearchParams({ approval_status: approvalStatus || "ALL" });
  if (decision && decision !== "ALL") params.set("decision", decision);
  if (q && q.trim()) params.set("q", q.trim());
  return apiFetch(`/api/dashboard?${params.toString()}`);
}

export function toggleKillSwitch(killed) {
  return apiFetch("/api/kill-switch", { method: "POST", body: JSON.stringify({ killed: Boolean(killed) }) });
}

export function fetchStats() {
  return apiFetch("/api/stats");
}

export function fetchLogs({ limit = 100, decision = "ALL", q = "" } = {}) {
  const params = new URLSearchParams({ limit: String(limit) });
  if (decision && decision !== "ALL") params.set("decision", decision);
  if (q && q.trim()) params.set("q", q.trim());
  return apiFetch(`/api/logs?${params.toString()}`);
}

export function verifyAuditChain() {
  return apiFetch("/api/audit/verify");
}

export function fetchApprovals(status = "ALL") {
  const suffix = status && status !== "ALL" ? `?status=${encodeURIComponent(status)}` : "";
  return apiFetch(`/api/approvals${suffix}`);
}

export function approveRequest(id, note = "") {
  return apiFetch(`/api/approvals/${id}/approve`, { method: "POST", body: JSON.stringify({ note: note.trim() || null }) });
}

export function denyRequest(id, note = "") {
  return apiFetch(`/api/approvals/${id}/deny`, { method: "POST", body: JSON.stringify({ note: note.trim() || null }) });
}

export function evaluateToolCall(payload) {
  return apiFetch("/v1/evaluate", { method: "POST", body: JSON.stringify(payload) });
}

export function scanToolOutput(payload) {
  return apiFetch("/v1/scan-output", { method: "POST", body: JSON.stringify(payload) });
}

export function seedSandbox() {
  return apiFetch("/api/sandbox/seed", { method: "POST", body: "{}" });
}

export function resetSandbox() {
  return apiFetch("/api/sandbox/reset", { method: "POST", body: "{}" });
}

export function tamperAuditRow(payload) {
  return apiFetch("/api/sandbox/tamper", { method: "POST", body: JSON.stringify(payload) });
}

export function runNlQuery(prompt) {
  return apiFetch("/api/query", { method: "POST", body: JSON.stringify({ prompt }) });
}
