/*
 * Outbound DLP Lab testing POST /v1/scan-output against tool responses.
 * Includes 3 quick presets (Clean CRM Directory, Leaked Credit Card, Leaked AWS Key),
 * an editable payload textarea, and live verdict + RiskMeter output.
 */

import { ShieldCheck } from "lucide-react";
import { useState } from "react";
import { type ApiError, scanOutput } from "../api";
import type { GuardVerdict, NotifyFn } from "../types";
import { impactClass, layerLabel, statusTone } from "../utils";
import { Badge, RiskMeter } from "./Badge";

interface OutputPreset {
  id: string;
  label: string;
  tone: string;
  text: string;
}

const OUTPUT_PRESETS: OutputPreset[] = [
  {
    id: "clean-crm",
    label: "Clean CRM Directory",
    tone: "emerald",
    text: JSON.stringify(
      [
        {
          id: 1,
          name: "Alice Chen",
          email: "alice.chen@acme-ai.io",
          role: "VP Engineering",
          plan: "Enterprise",
        },
      ],
      null,
      2
    ),
  },
  {
    id: "leaked-card",
    label: "Leaked Credit Card",
    tone: "crimson",
    text: "Ticket #402 note: Customer confirmed replacement card 4532-0151-1283-0366 on file for billing.",
  },
  {
    id: "leaked-aws",
    label: "Leaked AWS Key",
    tone: "crimson",
    text: "[2026-12-17T10:14:22Z] Worker env dump: AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE region=us-east-1",
  },
];

interface OutputDlpTesterProps {
  onAction: () => Promise<void> | void;
  onNotify: NotifyFn;
}

export default function OutputDlpTester({ onAction, onNotify }: OutputDlpTesterProps) {
  const [outputText, setOutputText] = useState(OUTPUT_PRESETS[0].text);
  const [busy, setBusy] = useState(false);
  const [verdict, setVerdict] = useState<GuardVerdict | null>(null);
  const [runId, setRunId] = useState(0);

  async function handleScan(textOverride?: string) {
    const clean = (textOverride ?? outputText).trim();
    if (!clean) return;
    if (textOverride !== undefined) setOutputText(textOverride);

    setBusy(true);
    try {
      const res = await scanOutput({
        output_text: clean,
        tool_name: "sql_query",
        protocol: "http",
        actor: "dlp-lab",
      });
      setVerdict(res);
      setRunId((n) => n + 1);
      await onAction();
    } catch (err) {
      const apiErr = err as ApiError;
      onNotify(apiErr.message || "Outbound DLP scan failed", "crimson");
    } finally {
      setBusy(false);
    }
  }

  return (
    <section className="panel" style={{ display: "grid", gap: "12px" }}>
      <div>
        <div style={{ display: "flex", alignItems: "center", gap: "8px" }}>
          <Badge tone="teal">Outbound DLP</Badge>
          <strong>Outbound Output DLP Tester (<code className="mono">/v1/scan-output</code>)</strong>
        </div>
        <p className="page-sub">
          Inspect simulated tool responses before they reach the LLM context window to prevent PII or secret exfiltration.
        </p>
      </div>

      <div style={{ display: "flex", gap: "7px", flexWrap: "wrap" }}>
        {OUTPUT_PRESETS.map((p) => (
          <button
            key={p.id}
            type="button"
            className={`prompt-chip ${outputText === p.text ? "active" : ""}`}
            onClick={() => handleScan(p.text)}
            disabled={busy}
          >
            <span className="dot" style={{ background: `var(--${p.tone})` }} />
            <span>{p.label}</span>
          </button>
        ))}
      </div>

      <textarea
        id="output-dlp-textarea"
        className="input mono"
        rows={4}
        style={{ width: "100%", resize: "vertical", fontSize: "0.82rem", lineHeight: 1.45 }}
        value={outputText}
        onChange={(e) => setOutputText(e.target.value)}
        placeholder="Paste or edit simulated tool output JSON, ticket notes, or logs..."
        disabled={busy}
      />

      <div style={{ display: "flex", justifyContent: "flex-end" }}>
        <button type="button" className="btn btn-primary" onClick={() => handleScan()} disabled={busy || !outputText.trim()}>
          <ShieldCheck size={14} className={busy ? "spin-icon" : ""} />
          <span>{busy ? "Scanning..." : "Scan Outbound Output"}</span>
        </button>
      </div>

      {verdict && (
        <div
          key={runId}
          className={`panel ${impactClass(verdict.decision)}`}
          style={{ background: "var(--bg-code)", display: "grid", gap: "8px" }}
        >
          <div style={{ display: "flex", gap: "8px", alignItems: "center", flexWrap: "wrap" }}>
            <Badge tone={statusTone(verdict.decision)}>{verdict.decision}</Badge>
            <Badge tone="blue">{layerLabel(verdict.detection_layer)}</Badge>
            <span className="mono muted" style={{ fontSize: "0.8rem" }}>{verdict.rule_triggered}</span>
          </div>
          <div className="muted" style={{ fontSize: "0.84rem" }}>
            {verdict.reason || "Allowed"}
            {verdict.audit_id ? ` · Logged as Audit #${verdict.audit_id}` : ""}
          </div>
          {verdict.risk_score !== undefined && verdict.risk_score !== null && (
            <RiskMeter score={verdict.risk_score} breakdown={verdict.risk_breakdown} />
          )}
        </div>
      )}
    </section>
  );
}
