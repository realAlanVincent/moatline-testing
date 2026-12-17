/*
 * Rogue database tamper demo displaying recent audit rows in a table with a one-click Tamper button per row.
 * Rendered inside LabPage.tsx to demonstrate SHA-256 audit chain tamper detection.
 */

import { ShieldAlert } from "lucide-react";
import { useState } from "react";
import { type ApiError, tamperAuditRow } from "../api";
import type { AuditLogEntry, AuditVerifyResult, NotifyFn, TamperResult } from "../types";
import { shortHash, statusTone } from "../utils";
import { Badge } from "./Badge";

interface TamperTesterProps {
  recentLogs: AuditLogEntry[];
  chainResult: AuditVerifyResult | null;
  onComplete: () => Promise<void> | void;
  onViewAudit: () => void;
  onNotify: NotifyFn;
}

export default function TamperTester({
  recentLogs,
  chainResult,
  onComplete,
  onViewAudit,
  onNotify,
}: TamperTesterProps) {
  const [busyId, setBusyId] = useState<number | null>(null);
  const [diff, setDiff] = useState<TamperResult | null>(null);

  const isBroken = Boolean(chainResult && !chainResult.valid);
  const tamperedSet = new Set<number>(
    isBroken ? (chainResult?.tampered_ids ?? (chainResult?.broken_id ? [chainResult.broken_id] : [])) : []
  );

  async function handleTamper(logId: number) {
    setBusyId(logId);
    try {
      const res = await tamperAuditRow({ log_id: logId, field: "decision" });
      setDiff(res);
      await onComplete();
      onNotify(`Tampered audit row #${res.log_id} — Verify Chain now catches it!`, "crimson");
    } catch (err) {
      const apiErr = err as ApiError;
      onNotify(apiErr.message || "Tamper demo failed", "crimson");
    } finally {
      setBusyId(null);
    }
  }

  return (
    <section className="panel" style={{ display: "grid", gap: "12px" }}>
      <div>
        <div style={{ display: "flex", alignItems: "center", gap: "8px" }}>
          <Badge tone="slate">Step 3</Badge>
          <strong>Tamper-Evident Chain Demo</strong>
        </div>
        <p className="page-sub">
          Click <strong>Tamper</strong> on any row below to edit its decision directly in the database without updating SHA-256 hashes.
        </p>
      </div>

      {recentLogs.length === 0 ? (
        <div className="muted" style={{ fontSize: "0.84rem" }}>
          Seed traffic or run a test above first to create audit rows.
        </div>
      ) : (
        <div className="table-wrap" style={{ maxHeight: "320px", overflowY: "auto" }}>
          <table className="data-table">
            <thead>
              <tr>
                <th>#ID</th>
                <th>Decision</th>
                <th>Protocol / Tool</th>
                <th>Rule Triggered</th>
                <th>Hash Link</th>
                <th>Prompt / SQL</th>
                <th style={{ textAlign: "right" }}>Action</th>
              </tr>
            </thead>
            <tbody>
              {recentLogs.slice(0, 12).map((row) => {
                const isTampered = tamperedSet.has(row.id);
                return (
                  <tr key={row.id} className={isTampered ? "row-tampered" : ""} style={{ cursor: "default" }}>
                    <td className="mono">#{row.id}</td>
                    <td>
                      <div style={{ display: "flex", gap: "6px", flexWrap: "wrap", alignItems: "center" }}>
                        <Badge tone={statusTone(row.decision)}>{row.decision}</Badge>
                        {isTampered && <Badge tone="crimson">TAMPERED</Badge>}
                      </div>
                    </td>
                    <td className="mono">{row.protocol} · {row.tool_name}</td>
                    <td className="mono">{row.rule_triggered}</td>
                    <td className="mono muted" style={{ fontSize: "0.76rem", whiteSpace: "nowrap" }}>
                      {row.prev_hash === "GENESIS" ? "GENESIS" : shortHash(row.prev_hash, 5)} → {shortHash(row.curr_hash, 5)}
                    </td>
                    <td><div className="cell-truncate">{row.user_prompt || row.generated_sql || "—"}</div></td>
                    <td style={{ textAlign: "right" }}>
                      <button
                        type="button"
                        className="btn btn-sm btn-crimson"
                        onClick={() => handleTamper(row.id)}
                        disabled={busyId !== null || isTampered}
                      >
                        <ShieldAlert size={13} className={busyId === row.id ? "spin-icon" : ""} />
                        <span>{busyId === row.id ? "..." : isTampered ? "Tampered" : "Tamper"}</span>
                      </button>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}

      {diff && isBroken && (
        <div key={diff.log_id} className="banner banner-crimson impact-blocked" style={{ display: "grid", gap: "8px" }}>
          <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", flexWrap: "wrap", gap: "8px" }}>
            <strong>
              Mutated Row #{diff.log_id} ({diff.field}) · Stored Hash Unchanged:{" "}
              <code className="mono">{shortHash(diff.stored_hash)}</code>
            </strong>
            <button type="button" className="btn btn-sm" onClick={onViewAudit}>
              Inspect in Audit Log
            </button>
          </div>
          <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(220px, 1fr))", gap: "10px" }}>
            <div>
              <div className="kpi-label">Before (Original)</div>
              <pre className="code-box">{diff.previous_value || "(empty)"}</pre>
            </div>
            <div>
              <div className="kpi-label">After (Rogue DB Edit)</div>
              <pre className="code-box">{diff.new_value}</pre>
            </div>
          </div>
        </div>
      )}
    </section>
  );
}
