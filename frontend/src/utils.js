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
