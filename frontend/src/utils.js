/*
 * Shared formatting helpers for timestamps, truncated SHA-256 hashes, JSON, and badge tones.
 * Imported by pages and UI components across frontend/src/.
 */

export function formatTime(isoString) {
  if (!isoString) return "—";
  const d = new Date(isoString);
  if (Number.isNaN(d.getTime())) return String(isoString);
  return d.toLocaleString(undefined, {
    month: "short",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
    hour12: false,
  });
}

export function shortHash(hash, chars = 8) {
  if (!hash) return "—";
  const str = String(hash);
  if (str === "GENESIS" || str.length <= chars * 2 + 1) return str;
  return `${str.slice(0, chars)}…${str.slice(-chars)}`;
}

export function prettyJson(raw) {
  if (!raw) return "";
  if (typeof raw === "object") return JSON.stringify(raw, null, 2);
  try {
    return JSON.stringify(JSON.parse(raw), null, 2);
  } catch {
    return String(raw);
  }
}

export function statusTone(value) {
  const norm = String(value || "").toUpperCase();
  if (["ALLOWED", "APPROVED", "CONSUMED", "ACTIVE"].includes(norm)) return "emerald";
  if (["BLOCKED", "DENIED", "HALTED", "TAMPERED"].includes(norm)) return "crimson";
  if (["REQUIRE_APPROVAL", "PENDING"].includes(norm)) return "amber";
  return "slate";
}

export function impactClass(decision) {
  const norm = String(decision || "").toUpperCase();
  if (["ALLOWED", "EXECUTED", "APPROVED"].includes(norm)) return "impact-allowed";
  if (["BLOCKED", "DENIED"].includes(norm)) return "impact-blocked";
  if (["REQUIRE_APPROVAL", "PENDING"].includes(norm)) return "impact-pending";
  return "";
}

export function riskTone(score) {
  const n = Number(score ?? 0);
  if (n >= 75) return "crimson";
  if (n >= 50) return "amber";
  return "emerald";
}

const LAYER_LABELS = {
  hybrid_ai: "Hybrid AI",
  presidio_ner: "Presidio NER",
  deterministic_regex: "Fast Regex",
  sql_ast: "SQL AST",
  tool_policy: "Tool Policy",
  kill_switch: "Kill Switch",
  hitl_grant: "HITL Grant",
  hitl_review: "HITL Review",
};

export function layerLabel(layer) {
  if (!layer) return "Deterministic";
  return LAYER_LABELS[String(layer)] || "Deterministic";
}

export function parseBreakdown(raw) {
  if (!raw) return {};
  if (typeof raw === "object") return Array.isArray(raw) ? {} : raw;
  try {
    const parsed = JSON.parse(raw);
    return parsed && typeof parsed === "object" && !Array.isArray(parsed) ? parsed : {};
  } catch {
    return {};
  }
}
