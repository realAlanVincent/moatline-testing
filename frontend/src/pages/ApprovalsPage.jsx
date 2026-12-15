/*
 * Human-in-the-Loop (HITL) approval queue listing PENDING, APPROVED, DENIED, and CONSUMED requests.
 * Uses segmented status tabs, Copy buttons for SQL/fingerprints, and clear Approve/Deny controls.
 */

import { CheckCircle2, FileCheck2, RefreshCw, XCircle } from "lucide-react";
import { useState } from "react";
import { approveRequest, denyRequest } from "../api";
import { Badge, CopyButton } from "../components/Badge";
import { formatTime, shortHash, statusTone } from "../utils";

const TABS = ["PENDING", "APPROVED", "DENIED", "CONSUMED", "ALL"];

export default function ApprovalsPage({ approvals, statusFilter, onChangeFilter, loading, onRefresh, onNotify }) {
  const [notes, setNotes] = useState({});
  const [busyId, setBusyId] = useState(null);

  async function decide(id, action) {
    setBusyId(id);
    try {
      const note = notes[id] || "";
      if (action === "approve") await approveRequest(id, note);
      else await denyRequest(id, note);
      setNotes((prev) => ({ ...prev, [id]: "" }));
      onNotify(`Approval #${id} ${action === "approve" ? "approved (ready for 1-time replay)" : "denied"}`, action === "approve" ? "emerald" : "crimson");
      await onRefresh();
    } catch (err) {
      onNotify(err.message || `Failed to ${action} #${id}`, "crimson");
    } finally {
      setBusyId(null);
    }
  }

  return (
    <>
      <div className="page-head">
        <div>
          <h1 className="page-title">HITL Approvals</h1>
          <p className="page-sub">Approve or deny paused risky queries bound to a single-use SHA-256 fingerprint.</p>
        </div>
        <button type="button" className="btn" onClick={onRefresh} disabled={loading}>
          <RefreshCw size={14} />
          <span>Refresh</span>
        </button>
      </div>

      <div>
        <div className="segmented" role="tablist" aria-label="Approval status tabs">
          {TABS.map((tab) => (
            <button
              key={tab} type="button" role="tab" aria-selected={statusFilter === tab}
              className={`seg-btn ${statusFilter === tab ? "active" : ""}`}
              onClick={() => onChangeFilter(tab)}
            >
              {tab}
            </button>
          ))}
        </div>
      </div>

      {approvals.length === 0 ? (
        <div className="panel empty-box">
          <FileCheck2 size={26} className="subtle" />
          <strong>No {statusFilter === "ALL" ? "" : statusFilter.toLowerCase()} approval requests</strong>
          <span className="muted" style={{ fontSize: "0.84rem" }}>When a risky query like UPDATE triggers HITL, it pauses here for human review.</span>
        </div>
      ) : (
        <div style={{ display: "grid", gap: "12px" }}>
          {approvals.map((item) => (
            <article key={item.id} className="panel" style={{ display: "grid", gap: "10px" }}>
              <div className="page-head" style={{ alignItems: "center" }}>
                <div style={{ display: "flex", gap: "8px", flexWrap: "wrap", alignItems: "center" }}>
                  <strong className="mono">#{item.id}</strong>
                  <Badge tone={statusTone(item.status)}>{item.status}</Badge>
                  <span className="mono muted">{item.protocol} · {item.tool_name}</span>
                  <span className="mono" style={{ color: "var(--amber)", fontSize: "0.82rem" }}>{item.rule_triggered}</span>
                </div>
                <span className="mono subtle" style={{ fontSize: "0.78rem" }}>{formatTime(item.created_at)}</span>
              </div>

              {(item.user_prompt || item.reason) && (
                <div style={{ fontSize: "0.88rem" }}>
                  {item.user_prompt && <div><strong>Prompt:</strong> {item.user_prompt}</div>}
                  {item.reason && <div className="muted">{item.reason}</div>}
                </div>
              )}

              {item.generated_sql && (
                <div>
                  <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: "4px" }}>
                    <span className="kpi-label">Proposed SQL</span>
                    <CopyButton text={item.generated_sql} label="Copy SQL" />
                  </div>
                  <pre className="code-box">{item.generated_sql}</pre>
                </div>
              )}

              <div className="muted" style={{ fontSize: "0.8rem", display: "flex", alignItems: "center", gap: "8px", flexWrap: "wrap" }}>
                <strong>SHA-256 Fingerprint:</strong>
                <code className="mono" title={item.request_fingerprint}>{shortHash(item.request_fingerprint, 14)}</code>
                {item.request_fingerprint && <CopyButton text={item.request_fingerprint} />}
              </div>

              {item.status === "PENDING" ? (
                <div style={{ display: "flex", gap: "8px", flexWrap: "wrap", alignItems: "center" }}>
                  <input
                    id={`note-${item.id}`} name="note" type="text" className="input" style={{ flex: "1 1 220px" }}
                    placeholder="Optional reviewer note..." value={notes[item.id] ?? ""}
                    onChange={(e) => setNotes((prev) => ({ ...prev, [item.id]: e.target.value }))}
                    disabled={busyId === item.id}
                  />
                  <button type="button" className="btn btn-emerald" onClick={() => decide(item.id, "approve")} disabled={busyId === item.id}>
                    <CheckCircle2 size={15} /><span>Approve</span>
                  </button>
                  <button type="button" className="btn btn-crimson" onClick={() => decide(item.id, "deny")} disabled={busyId === item.id}>
                    <XCircle size={15} /><span>Deny</span>
                  </button>
                </div>
              ) : (
                <div className="muted" style={{ fontSize: "0.82rem", display: "flex", gap: "16px", flexWrap: "wrap" }}>
                  <span><strong>Note:</strong> {item.reviewer_note || "—"}</span>
                  <span><strong>Decided:</strong> <span className="mono">{formatTime(item.decided_at)}</span></span>
                  {item.consumed_at && <span><strong>Used Once:</strong> <span className="mono">{formatTime(item.consumed_at)}</span></span>}
                </div>
              )}
            </article>
          ))}
        </div>
      )}
    </>
  );
}
