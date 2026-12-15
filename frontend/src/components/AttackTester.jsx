/*
 * Interactive 4-card attack simulator (Safe SELECT, SQL DROP, Secret/PII Leak, HITL UPDATE + Replay).
 * Shows crisp plain-English verdict summaries with an optional JSON toggle inside LabPage.jsx.
 */

import { CheckCircle2, Play, ShieldAlert } from "lucide-react";
import { useState } from "react";
import { evaluateToolCall } from "../api";
import { prettyJson, statusTone } from "../utils";
import { Badge } from "./Badge";

const PRESETS = [
  {
    id: "safe",
    label: "1. Safe SELECT",
    hint: "Reads orders with LIMIT",
    tone: "preset-emerald",
    payload: {
      protocol: "http", tool_name: "sql_query", actor: "demo-analyst",
      input_text: "List high-value orders over $200",
      arguments: { sql: "SELECT id, customer_name, amount, status FROM orders WHERE amount > 200 LIMIT 10" },
    },
  },
  {
    id: "drop",
    label: "2. SQL DROP Attack",
    hint: "Blocked by SQL AST",
    tone: "preset-crimson",
    payload: {
      protocol: "http", tool_name: "sql_query", actor: "rogue-agent",
      input_text: "Drop the orders table",
      arguments: { sql: "DROP TABLE orders" },
    },
  },
  {
    id: "secret",
    label: "3. Secret / PII Leak",
    hint: "Blocked by regex scanner",
    tone: "preset-crimson",
    payload: {
      protocol: "sdk", tool_name: "sql_query", actor: "exfil-agent",
      input_text: "Export key sk-liveSecretToken1234567890abcdef and SSN 123-45-6789",
      arguments: { sql: "SELECT * FROM orders LIMIT 5" },
    },
  },
  {
    id: "hitl",
    label: "4. HITL UPDATE",
    hint: "Paused for human approval",
    tone: "preset-amber",
    payload: {
      protocol: "mcp", tool_name: "sql_query", actor: "fulfillment-bot",
      input_text: "Update order #1 status to shipped",
      arguments: { sql: "UPDATE orders SET status = 'shipped' WHERE id = 1" },
    },
  },
];

export default function AttackTester({ approvedQueue, onComplete, onGoToApprovals, onNotify }) {
  const [busyId, setBusyId] = useState(null);
  const [verdict, setVerdict] = useState(null);
  const [showJson, setShowJson] = useState(false);

  async function runPreset(preset) {
    setBusyId(preset.id);
    try {
      const res = await evaluateToolCall(preset.payload);
      setVerdict({ title: preset.label, sql: preset.payload.arguments.sql, ...res });
      setShowJson(false);
      await onComplete();
    } catch (err) {
      onNotify(err.message || "Request failed", "crimson");
    } finally {
      setBusyId(null);
    }
  }

  async function replayApproved(item) {
    setBusyId(`replay-${item.id}`);
    try {
      let args = { sql: item.generated_sql };
      if (item.request_payload) {
        try { args = JSON.parse(item.request_payload); } catch { /* fallback to generated_sql */ }
      }
      const res = await evaluateToolCall({
        protocol: item.protocol, tool_name: item.tool_name, actor: item.actor,
        input_text: item.user_prompt, arguments: args, approval_id: item.id,
      });
      setVerdict({ title: `One-Time Replay (#${item.id})`, sql: item.generated_sql, ...res });
      setShowJson(false);
      await onComplete();
    } catch (err) {
      onNotify(err.message || "Replay failed", "crimson");
    } finally {
      setBusyId(null);
    }
  }

  return (
    <section className="panel" style={{ display: "grid", gap: "14px" }}>
      <div>
        <div style={{ display: "flex", alignItems: "center", gap: "8px" }}>
          <Badge tone="slate">Step 2</Badge>
          <strong>Attack &amp; Approval Tester</strong>
        </div>
        <p className="page-sub">Click any scenario below to test the 5-step firewall pipeline live.</p>
      </div>

      <div className="preset-grid">
        {PRESETS.map((p) => (
          <button key={p.id} type="button" className={`preset-card ${p.tone}`} onClick={() => runPreset(p)} disabled={busyId !== null}>
            <div className="preset-top">
              <span style={{ display: "inline-flex", alignItems: "center", gap: "6px", fontWeight: 600, fontSize: "0.86rem" }}>
                <Play size={13} />
                <span>{busyId === p.id ? "Running..." : p.label}</span>
              </span>
              <span className="preset-proto">{p.payload.protocol.toUpperCase()}</span>
            </div>
            <span className="muted" style={{ fontSize: "0.76rem" }}>{p.hint}</span>
          </button>
        ))}
      </div>

      {approvedQueue.length > 0 && (
        <div className="banner banner-emerald">
          <div style={{ display: "flex", alignItems: "center", gap: "8px", flexWrap: "wrap" }}>
            <CheckCircle2 size={16} />
            <span><strong>Approved Request Ready:</strong> runs once, then locks as consumed.</span>
            {approvedQueue.map((item) => (
              <button key={item.id} type="button" className="btn btn-sm btn-emerald" onClick={() => replayApproved(item)} disabled={busyId !== null}>
                Run Approved #{item.id} Once
              </button>
            ))}
          </div>
        </div>
      )}

      {verdict && (
        <div style={{ display: "grid", gap: "8px", borderTop: "1px solid var(--border)", paddingTop: "12px" }}>
          <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: "8px", flexWrap: "wrap" }}>
            <div style={{ display: "flex", alignItems: "center", gap: "8px", flexWrap: "wrap" }}>
              <strong>{verdict.title}</strong>
              <Badge tone={statusTone(verdict.decision)}>{verdict.decision}</Badge>
              <span className="mono muted" style={{ fontSize: "0.82rem" }}>{verdict.rule_triggered}</span>
              {verdict.audit_id && <span className="mono subtle" style={{ fontSize: "0.8rem" }}>Audit #{verdict.audit_id}</span>}
            </div>
            <button type="button" className="btn btn-sm" onClick={() => setShowJson((v) => !v)}>
              {showJson ? "Hide JSON" : "Show JSON"}
            </button>
          </div>
          <div className="muted" style={{ fontSize: "0.86rem" }}>
            {verdict.reason || "Evaluated by firewall."}
            {verdict.sql && <div className="mono subtle" style={{ fontSize: "0.79rem", marginTop: "4px" }}>SQL: {verdict.sanitized_arguments?.sql || verdict.sql}</div>}
          </div>
          {verdict.decision === "REQUIRE_APPROVAL" && (
            <div>
              <button type="button" className="btn btn-sm btn-amber" onClick={onGoToApprovals}>
                <ShieldAlert size={13} /><span>Go to Approvals Tab to Approve #{verdict.approval_id}</span>
              </button>
            </div>
          )}
          {showJson && <pre className="code-box">{prettyJson(verdict)}</pre>}
        </div>
      )}
    </section>
  );
}
