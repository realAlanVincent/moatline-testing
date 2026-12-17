/*
 * Searchable tamper-evident audit log table displaying SHA-256 chain links and red integrity alerts.
 * Rendered by App.tsx when the Audit Log tab is active.
 */

import { Crosshair, RefreshCw, ScrollText, Search, ShieldAlert, ShieldCheck } from "lucide-react";
import type { Dispatch, SetStateAction } from "react";
import { Badge } from "../components/Badge";
import type { AuditFilters, AuditLogEntry, AuditVerifyResult } from "../types";
import { formatTime, layerLabel, riskTone, shortHash, statusTone } from "../utils";

const DECISION_FILTERS = [
  { value: "ALL", label: "All" },
  { value: "ALLOWED", label: "Allowed" },
  { value: "BLOCKED", label: "Blocked" },
  { value: "REQUIRE_APPROVAL", label: "Paused" },
  { value: "APPROVED", label: "Approved" },
] as const;

interface AuditLogPageProps {
  logs: AuditLogEntry[];
  loading: boolean;
  filters: AuditFilters;
  onChangeFilters: Dispatch<SetStateAction<AuditFilters>>;
  chainResult: AuditVerifyResult | null;
  verifying: boolean;
  onRefresh: () => void;
  onVerifyChain: () => void;
  onSelectLog: (log: AuditLogEntry) => void;
}

export default function AuditLogPage({
  logs,
  loading,
  filters,
  onChangeFilters,
  chainResult,
  verifying,
  onRefresh,
  onVerifyChain,
  onSelectLog,
}: AuditLogPageProps) {
  const isBroken = Boolean(chainResult && !chainResult.valid);
  const brokenId = chainResult?.broken_id ?? null;
  const tamperedIds = chainResult?.tampered_ids ?? (brokenId !== null ? [brokenId] : []);
  const tamperedSet = new Set<number>(tamperedIds);

  function jumpToRow() {
    if (!brokenId) return;
    const match = logs.find((r) => r.id === brokenId);
    if (match) onSelectLog(match);
    document.getElementById(`audit-row-${brokenId}`)?.scrollIntoView({ behavior: "smooth", block: "center" });
  }

  return (
    <>
      <div className="page-head">
        <div>
          <h1 className="page-title">Audit Log</h1>
          <p className="page-sub">Tamper-evident SHA-256 hash chain starting from <code className="mono">GENESIS</code>.</p>
        </div>
        <button type="button" className="btn" onClick={onVerifyChain} disabled={verifying}>
          <ShieldCheck size={14} className={verifying ? "spin-icon" : ""} />
          <span>{verifying ? "Verifying..." : "Verify Chain"}</span>
        </button>
      </div>

      {isBroken && (
        <div className="banner banner-crimson impact-blocked" role="alert">
          <div style={{ display: "flex", alignItems: "center", gap: "8px", flexWrap: "wrap" }}>
            <ShieldAlert size={18} />
            <span>
              <strong>CHAIN INTEGRITY VIOLATION DETECTED</strong> at{" "}
              {tamperedIds.length > 1 ? "rows " : "row "}
              <code className="mono">{tamperedIds.map((id) => `#${id}`).join(", ")}</code> — stored SHA-256 hash does not match row contents.
            </span>
          </div>
          <div style={{ display: "flex", gap: "8px", flexWrap: "wrap" }}>
            <button type="button" className="btn btn-sm btn-crimson-solid" onClick={jumpToRow}>
              <Crosshair size={13} /><span>Inspect Row #{brokenId}</span>
            </button>
            <button type="button" className="btn btn-sm" onClick={onVerifyChain} disabled={verifying}>Re-Verify</button>
          </div>
        </div>
      )}

      <div className="panel" style={{ display: "flex", gap: "10px", flexWrap: "wrap", alignItems: "center", padding: "14px 16px" }}>
        <div style={{ position: "relative", flex: "1 1 220px", display: "flex", alignItems: "center" }}>
          <Search size={14} style={{ position: "absolute", left: "11px", color: "var(--text-muted)" }} />
          <input
            id="audit-search"
            name="q"
            type="search"
            className="input"
            style={{ width: "100%", paddingLeft: "32px" }}
            placeholder="Search prompt, SQL, rule, or tool..."
            value={filters.q}
            onChange={(e) => onChangeFilters((prev) => ({ ...prev, q: e.target.value }))}
            aria-label="Search audit logs"
          />
        </div>

        <div className="segmented" role="group" aria-label="Filter by decision">
          {DECISION_FILTERS.map((d) => (
            <button
              key={d.value}
              type="button"
              className={`seg-btn ${filters.decision === d.value ? "active" : ""}`}
              onClick={() => onChangeFilters((prev) => ({ ...prev, decision: d.value }))}
            >
              {d.label}
            </button>
          ))}
        </div>

        <button type="button" className="btn" onClick={onRefresh} disabled={loading}>
          <RefreshCw size={14} className={loading ? "spin-icon" : ""} /><span>Refresh</span>
        </button>
      </div>

      <div className="table-wrap">
        <table className="data-table">
          <thead>
            <tr>
              <th>#ID</th>
              <th>Decision</th>
              <th>Risk</th>
              <th>Layer</th>
              <th>Protocol / Tool</th>
              <th>Rule Triggered</th>
              <th>Hash Link (prev → curr)</th>
              <th>Prompt / SQL</th>
              <th>Time</th>
            </tr>
          </thead>
          <tbody>
            {logs.length === 0 ? (
              <tr>
                <td colSpan={9}>
                  <div className="empty-box">
                    <ScrollText size={24} className="subtle" />
                    <strong>No matching audit entries</strong>
                    <span className="muted" style={{ fontSize: "0.84rem" }}>Adjust active filters or evaluate a tool call to log events.</span>
                  </div>
                </td>
              </tr>
            ) : (
              logs.map((row) => {
                const isTampered = isBroken && tamperedSet.has(row.id);
                const isDownstream = isBroken && !isTampered && brokenId !== null && row.id > brokenId;
                const rowClass = isTampered ? "row-tampered" : isDownstream ? "row-broken" : "";
                return (
                  <tr key={row.id} id={`audit-row-${row.id}`} className={rowClass} onClick={() => onSelectLog(row)}>
                    <td className="mono">#{row.id}</td>
                    <td>
                      <div style={{ display: "flex", gap: "6px", flexWrap: "wrap", alignItems: "center" }}>
                        <Badge tone={statusTone(row.decision)}>{row.decision}</Badge>
                        {isTampered && <Badge tone="crimson">TAMPERED</Badge>}
                        {isDownstream && <Badge tone="amber">CHAIN BROKEN</Badge>}
                      </div>
                    </td>
                    <td><Badge tone={riskTone(row.risk_score)}>{row.risk_score ?? 0}/100</Badge></td>
                    <td><Badge tone="blue">{layerLabel(row.detection_layer)}</Badge></td>
                    <td className="mono">{row.protocol} · {row.tool_name}</td>
                    <td className="mono">{row.rule_triggered}</td>
                    <td className="mono muted" style={{ fontSize: "0.76rem", whiteSpace: "nowrap" }}>
                      {row.prev_hash === "GENESIS" ? "GENESIS" : shortHash(row.prev_hash, 5)} → {shortHash(row.curr_hash, 5)}
                    </td>
                    <td><div className="cell-truncate">{row.user_prompt || row.generated_sql || "—"}</div></td>
                    <td className="mono muted">{formatTime(row.timestamp)}</td>
                  </tr>
                );
              })
            )}
          </tbody>
        </table>
      </div>
    </>
  );
}
