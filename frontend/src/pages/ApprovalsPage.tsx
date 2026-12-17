/*
 * Human-in-the-Loop (HITL) approval queue listing PENDING, APPROVED, DENIED, and CONSUMED requests.
 * Uses segmented status tabs, Copy buttons for SQL/fingerprints, and clear Approve/Deny controls.
 */

import { CheckCircle2, FileCheck2, Play, RefreshCw, XCircle } from "lucide-react";
import { useState } from "react";
import { type ApiError, approveRequest, denyRequest, runSandboxApproval } from "../api";
import { Badge, CopyButton, RiskMeter } from "../components/Badge";
import type { ApprovalEntry, NotifyFn } from "../types";
import { formatTime, riskTone, shortHash, statusTone } from "../utils";

const TABS = ["PENDING", "APPROVED", "DENIED", "CONSUMED", "ALL"] as const;

interface ToolPayload {
  to?: string;
  recipient?: string;
  subject?: string;
  body?: string;
  invoice_no?: string;
  reason?: string;
}

function parsePayload(raw: string | null | undefined): ToolPayload {
  try {
    return raw ? (JSON.parse(raw) as ToolPayload) : {};
  } catch {
    return {};
  }
}

interface ApprovalsPageProps {
  approvals: ApprovalEntry[];
  statusFilter: string;
  onChangeFilter: (tab: string) => void;
  loading: boolean;
  onRefresh: () => Promise<void> | void;
  onNotify: NotifyFn;
}

export default function ApprovalsPage({
  approvals,
  statusFilter,
  onChangeFilter,
  loading,
  onRefresh,
  onNotify,
}: ApprovalsPageProps) {
  const [notes, setNotes] = useState<Record<number, string>>({});
  const [busyId, setBusyId] = useState<number | null>(null);

  async function decide(id: number, action: "run" | "approve" | "deny") {
    setBusyId(id);
    try {
      const note = notes[id] || "";
      if (action === "run") {
        const res = await runSandboxApproval(id);
        const refundTag =
          res.refunded_invoice && typeof res.refunded_invoice.invoice_no === "string"
            ? ` (Invoice ${res.refunded_invoice.invoice_no} → ${String(res.refunded_invoice.status ?? "refunded")})`
            : "";
        onNotify(`${res.message || `Executed #${id}`}${refundTag}`, res.decision === "ALLOWED" ? "emerald" : "crimson");
      } else if (action === "approve") {
        await approveRequest(id, note);
        onNotify(`Approval #${id} approved (ready for 1-time replay)`, "emerald");
      } else {
        await denyRequest(id, note);
        onNotify(`Approval #${id} denied`, "crimson");
      }
      setNotes((prev) => ({ ...prev, [id]: "" }));
      await onRefresh();
    } catch (err) {
      const apiErr = err as ApiError;
      onNotify(apiErr.message || `Failed to ${action} #${id}`, "crimson");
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
          <RefreshCw size={14} className={loading ? "spin-icon" : ""} />
          <span>Refresh</span>
        </button>
      </div>

      <div>
        <div className="segmented" role="tablist" aria-label="Approval status tabs">
          {TABS.map((tab) => (
            <button
              key={tab}
              type="button"
              role="tab"
              aria-selected={statusFilter === tab}
              className={`seg-btn ${statusFilter === tab ? "active" : ""}`}
              onClick={() => onChangeFilter(tab)}
            >
              {tab}
            </button>
          ))}
        </div>
      </div>

      {approvals.length === 0 ? (
        <div key={`${statusFilter}-empty`} className="panel empty-box tab-fade">
          <FileCheck2 size={26} className="subtle" />
          <strong>No {statusFilter === "ALL" ? "" : statusFilter.toLowerCase()} approval requests</strong>
          <span className="muted" style={{ fontSize: "0.84rem" }}>
            When a risky query like UPDATE triggers HITL, it pauses here for human review.
          </span>
        </div>
      ) : (
        <div key={statusFilter} className="card-stack tab-fade" style={{ display: "grid", gap: "12px" }}>
          {approvals.map((item) => {
            const leftTone =
              item.status === "PENDING"
                ? "accent-left-amber"
                : item.status === "DENIED"
                ? "accent-left-crimson"
                : "accent-left-emerald";
            return (
              <article
                key={item.id}
                className={`panel ${leftTone} ${busyId === item.id ? "action-processing" : ""}`}
                style={{ display: "grid", gap: "10px" }}
              >
                <div className="page-head" style={{ alignItems: "center" }}>
                  <div style={{ display: "flex", gap: "8px", flexWrap: "wrap", alignItems: "center" }}>
                    <strong className="mono">#{item.id}</strong>
                    <Badge tone={statusTone(item.status)}>{item.status}</Badge>
                    <Badge tone={riskTone(item.risk_score)}>Risk {item.risk_score ?? 0}/100</Badge>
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

                {item.risk_score !== undefined && item.risk_score !== null && (
                  <RiskMeter score={item.risk_score} breakdown={item.risk_breakdown} />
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

                {item.tool_name === "send_email" && (() => {
                  const email = parsePayload(item.request_payload);
                  return (
                    <div className="panel" style={{ background: "var(--bg-code)", padding: "10px 12px", display: "grid", gap: "4px" }}>
                      <div style={{ fontSize: "0.84rem" }}>
                        <strong>To:</strong> <code className="mono">{email.to || email.recipient || "—"}</code>
                      </div>
                      <div style={{ fontSize: "0.84rem" }}>
                        <strong>Subject:</strong> {email.subject || "(No subject)"}
                      </div>
                      <pre className="code-box" style={{ background: "var(--bg-surface)" }}>{email.body || ""}</pre>
                    </div>
                  );
                })()}

                {item.tool_name === "issue_refund" && (() => {
                  const refund = parsePayload(item.request_payload);
                  return (
                    <div className="panel" style={{ background: "var(--bg-code)", padding: "10px 12px", display: "grid", gap: "4px" }}>
                      <div style={{ fontSize: "0.84rem" }}>
                        <strong>Target Invoice:</strong> <code className="mono">{refund.invoice_no || "—"}</code>
                      </div>
                      <div style={{ fontSize: "0.84rem" }}>
                        <strong>Refund Reason:</strong> {refund.reason || "—"}
                      </div>
                    </div>
                  );
                })()}

                <div className="muted" style={{ fontSize: "0.8rem", display: "flex", alignItems: "center", gap: "8px", flexWrap: "wrap" }}>
                  <strong>SHA-256 Fingerprint:</strong>
                  <code className="mono" title={item.request_fingerprint}>{shortHash(item.request_fingerprint, 14)}</code>
                  {item.request_fingerprint && <CopyButton text={item.request_fingerprint} />}
                </div>

                {item.status === "PENDING" ? (
                  <div style={{ display: "flex", gap: "8px", flexWrap: "wrap", alignItems: "center" }}>
                    <input
                      id={`note-${item.id}`}
                      name="note"
                      type="text"
                      className="input"
                      style={{ flex: "1 1 200px" }}
                      placeholder="Optional reviewer note..."
                      value={notes[item.id] ?? ""}
                      onChange={(e) => setNotes((prev) => ({ ...prev, [item.id]: e.target.value }))}
                      disabled={busyId === item.id}
                    />
                    <button type="button" className="btn btn-emerald" onClick={() => decide(item.id, "run")} disabled={busyId === item.id}>
                      <Play size={14} />
                      <span>
                        {item.tool_name === "send_email"
                          ? "Approve & Send"
                          : item.tool_name === "issue_refund"
                          ? "Approve & Execute"
                          : "Approve & Run"}
                      </span>
                    </button>
                    <button type="button" className="btn" onClick={() => decide(item.id, "approve")} disabled={busyId === item.id}>
                      <CheckCircle2 size={14} /><span>Approve Only</span>
                    </button>
                    <button type="button" className="btn btn-crimson" onClick={() => decide(item.id, "deny")} disabled={busyId === item.id}>
                      <XCircle size={14} /><span>Deny</span>
                    </button>
                  </div>
                ) : (
                  <div className="muted" style={{ fontSize: "0.82rem", display: "flex", gap: "16px", flexWrap: "wrap", alignItems: "center" }}>
                    <span><strong>Note:</strong> {item.reviewer_note || "—"}</span>
                    <span><strong>Decided:</strong> <span className="mono">{formatTime(item.decided_at)}</span></span>
                    {item.consumed_at && (
                      <span><strong>Used Once:</strong> <span className="mono">{formatTime(item.consumed_at)}</span></span>
                    )}
                    {item.status === "APPROVED" && (
                      <button type="button" className="btn btn-sm btn-emerald" onClick={() => decide(item.id, "run")} disabled={busyId === item.id}>
                        <Play size={13} /><span>{item.tool_name === "send_email" ? "Send Now" : "Run Once Now"}</span>
                      </button>
                    )}
                  </div>
                )}
              </article>
            );
          })}
        </div>
      )}
    </>
  );
}
