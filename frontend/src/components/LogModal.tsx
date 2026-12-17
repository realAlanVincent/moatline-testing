/*
 * Modal dialog inspecting an audit row's prompt, SQL, payload, and SHA-256 link with Copy buttons.
 * Opened when clicking any row in OverviewPage or AuditLogPage.
 */

import { ArrowDown, X } from "lucide-react";
import { useEffect } from "react";
import type { AuditLogEntry, AuditVerifyResult, BadgeTone } from "../types";
import { formatTime, layerLabel, prettyJson, riskTone, shortHash, statusTone } from "../utils";
import { Badge, CopyButton, RiskMeter } from "./Badge";

interface LogModalProps {
  entry: AuditLogEntry | null;
  chainResult: AuditVerifyResult | null;
  onClose: () => void;
}

export default function LogModal({ entry, chainResult, onClose }: LogModalProps) {
  useEffect(() => {
    if (!entry) return undefined;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") onClose();
    };
    document.addEventListener("keydown", onKey);
    return () => document.removeEventListener("keydown", onKey);
  }, [entry, onClose]);

  if (!entry) return null;

  const broken = Boolean(chainResult && !chainResult.valid);
  const brokenId = chainResult?.broken_id ?? null;
  const tamperedIds = chainResult?.tampered_ids ?? (brokenId !== null ? [brokenId] : []);
  const isTampered = broken && tamperedIds.includes(entry.id);
  const isDownstream = broken && !isTampered && brokenId !== null && entry.id > brokenId;
  const chainTone: BadgeTone = isTampered ? "crimson" : isDownstream ? "amber" : "emerald";
  const chainLabel = isTampered ? "HASH MISMATCH" : isDownstream ? "DOWNSTREAM INVALID" : "INTACT";

  return (
    <div className="modal-backdrop" onClick={onClose} role="presentation">
      <div
        className="modal-card"
        onClick={(e) => e.stopPropagation()}
        role="dialog"
        aria-modal="true"
        aria-label={`Audit #${entry.id}`}
      >
        <div className="page-head" style={{ alignItems: "center" }}>
          <div style={{ display: "flex", alignItems: "center", gap: "8px", flexWrap: "wrap" }}>
            <strong className="mono" style={{ fontSize: "1rem" }}>Audit #{entry.id}</strong>
            <Badge tone={statusTone(entry.decision)}>{entry.decision}</Badge>
            <Badge tone={chainTone}>{chainLabel}</Badge>
          </div>
          <button type="button" className="btn btn-sm" onClick={onClose} aria-label="Close modal">
            <X size={15} />
          </button>
        </div>

        <div
          className="panel"
          style={{
            padding: "12px 14px",
            display: "grid",
            gridTemplateColumns: "repeat(auto-fit, minmax(160px, 1fr))",
            gap: "8px",
            fontSize: "0.82rem",
          }}
        >
          <div>
            <div className="kpi-label">Time</div>
            <div className="mono">{formatTime(entry.timestamp)}</div>
          </div>
          <div>
            <div className="kpi-label">Tool</div>
            <div className="mono">{entry.protocol} · {entry.tool_name}</div>
          </div>
          <div>
            <div className="kpi-label">Rule</div>
            <div className="mono">{entry.rule_triggered}</div>
          </div>
          <div>
            <div className="kpi-label">Latency</div>
            <div className="mono">{Number(entry.latency_ms ?? 0).toFixed(2)} ms</div>
          </div>
          <div>
            <div className="kpi-label">Risk Score</div>
            <div><Badge tone={riskTone(entry.risk_score)}>{entry.risk_score ?? 0}/100</Badge></div>
          </div>
          <div>
            <div className="kpi-label">Detection Layer</div>
            <div><Badge tone="blue">{layerLabel(entry.detection_layer)}</Badge></div>
          </div>
        </div>

        <div className="panel" style={{ padding: "12px 14px", display: "grid", gap: "8px" }}>
          <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: "8px", flexWrap: "wrap" }}>
            <span className="kpi-label">Explainable Risk Breakdown</span>
            <span className="subtle" style={{ fontSize: "0.74rem" }}>
              <code className="mono">risk_score</code> &amp; <code className="mono">detection_layer</code> protected by SHA-256 hash
            </span>
          </div>
          <RiskMeter score={entry.risk_score ?? 0} breakdown={entry.risk_breakdown} />
        </div>

        <div style={{ display: "grid", gap: "6px" }}>
          <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
            <span className="kpi-label">SHA-256 Chain Link</span>
            <CopyButton text={entry.curr_hash} label="Copy curr_hash" />
          </div>
          <div className="code-box" style={{ display: "grid", gap: "4px" }}>
            <div>
              <span className="subtle">prev:</span>{" "}
              {entry.prev_hash === "GENESIS" ? "GENESIS" : shortHash(entry.prev_hash, 14)}
            </div>
            <div style={{ display: "flex", alignItems: "center", gap: "4px" }} className="subtle">
              <ArrowDown size={12} /> links into #{entry.id}
            </div>
            <div>
              <span className="subtle">curr:</span> {shortHash(entry.curr_hash, 14)}
            </div>
          </div>
        </div>

        <div>
          <div className="kpi-label" style={{ marginBottom: "4px" }}>User Prompt / Input</div>
          <pre className="code-box">{entry.user_prompt || "(empty)"}</pre>
        </div>

        <div>
          <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: "4px" }}>
            <span className="kpi-label">SQL Statement</span>
            {entry.generated_sql && <CopyButton text={entry.generated_sql} label="Copy SQL" />}
          </div>
          <pre className="code-box">{entry.generated_sql || "(none)"}</pre>
        </div>

        {entry.request_payload && (
          <div>
            <div className="kpi-label" style={{ marginBottom: "4px" }}>Request Payload</div>
            <pre className="code-box">{prettyJson(entry.request_payload)}</pre>
          </div>
        )}
      </div>
    </div>
  );
}
