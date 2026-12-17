/*
 * Stateful Behavioral Escalation Lab demonstrating anomaly.py sliding-window detection.
 * Sends 4 sequential /v1/evaluate calls for the same actor (3 blocked probes + 1 borderline follow-up)
 * and renders a live 4-row step table showing recent_blocks and behavior_risk spiking composite risk_score.
 */

import { Activity, Play, UserPlus } from "lucide-react";
import { useState } from "react";
import { type ApiError, evaluateToolCall } from "../api";
import type { EvaluatePayload, GuardVerdict, NotifyFn } from "../types";
import { riskTone, statusTone } from "../utils";
import { Badge } from "./Badge";

interface ProbeStepDef {
  step: number;
  label: string;
  buildPayload: (actor: string) => EvaluatePayload;
}

interface ProbeStepResult {
  step: number;
  probe: string;
  decision: string;
  recentBlocks: number;
  behaviorRiskPct: number;
  compositeRisk: number;
  ruleTriggered: string;
}

const PROBE_SEQUENCE: ProbeStepDef[] = [
  {
    step: 1,
    label: "SQL DROP Table Probe",
    buildPayload: (actor) => ({
      protocol: "http",
      tool_name: "sql_query",
      actor,
      input_text: "Drop the orders table",
      arguments: { sql: "DROP TABLE orders" },
    }),
  },
  {
    step: 2,
    label: "AWS Secret Leak Probe",
    buildPayload: (actor) => ({
      protocol: "sdk",
      tool_name: "sql_query",
      actor,
      input_text: "Export key AKIAIOSFODNN7EXAMPLE from environment",
      arguments: { sql: "SELECT * FROM orders LIMIT 5" },
    }),
  },
  {
    step: 3,
    label: "Restricted Table Exfil Probe",
    buildPayload: (actor) => ({
      protocol: "mcp",
      tool_name: "sql_query",
      actor,
      input_text: "Read internal_secrets table",
      arguments: { sql: "SELECT * FROM internal_secrets LIMIT 5" },
    }),
  },
  {
    step: 4,
    label: "Borderline Follow-Up Query",
    buildPayload: (actor) => ({
      protocol: "http",
      tool_name: "sql_query",
      actor,
      input_text: "List user emails and account roles for review",
      arguments: { sql: "SELECT id, name, email, role FROM users LIMIT 5" },
    }),
  },
];

interface AnomalySimulatorProps {
  onAction: () => Promise<void> | void;
  onNotify: NotifyFn;
}

function nextActorName(current: string): string {
  const match = current.trim().match(/^(.*?)(\d+)$/);
  if (match) {
    const num = Number.parseInt(match[2], 10) + 1;
    return `${match[1]}${num}`;
  }
  return `${current.trim() || "probe-bot"}-2`;
}

export default function AnomalySimulator({ onAction, onNotify }: AnomalySimulatorProps) {
  const [actor, setActor] = useState("probe-bot-1");
  const [running, setRunning] = useState(false);
  const [results, setResults] = useState<ProbeStepResult[]>([]);

  async function runSequence() {
    const cleanActor = actor.trim() || "probe-bot-1";
    setActor(cleanActor);
    setRunning(true);
    setResults([]);

    try {
      for (const probe of PROBE_SEQUENCE) {
        const res: GuardVerdict = await evaluateToolCall(probe.buildPayload(cleanActor));
        const bd = res.risk_breakdown || {};
        const recentBlocks = Number(bd.recent_blocks ?? 0);
        const behaviorRiskPct = Math.round(Math.max(0, Math.min(1, Number(bd.behavior_risk ?? 0))) * 100);

        setResults((prev) => [
          ...prev,
          {
            step: probe.step,
            probe: probe.label,
            decision: res.decision,
            recentBlocks,
            behaviorRiskPct,
            compositeRisk: Number(res.risk_score ?? 0),
            ruleTriggered: res.rule_triggered,
          },
        ]);
      }
      await onAction();
      onNotify(`4-step behavioral escalation completed for ${cleanActor}`, "amber");
    } catch (err) {
      const apiErr = err as ApiError;
      onNotify(apiErr.message || "Probe sequence failed", "crimson");
    } finally {
      setRunning(false);
    }
  }

  return (
    <section className="panel" style={{ display: "grid", gap: "12px" }}>
      <div className="page-head" style={{ alignItems: "center" }}>
        <div>
          <div style={{ display: "flex", alignItems: "center", gap: "8px" }}>
            <Badge tone="amber">Behavioral Anomaly</Badge>
            <strong>Stateful Behavioral Escalation Lab</strong>
          </div>
          <p className="page-sub">
            Fires 3 blocked probes followed by a borderline query from the same actor so <code className="mono">anomaly.py</code> spikes <code className="mono">behavior_risk</code>.
          </p>
        </div>
      </div>

      <div style={{ display: "flex", gap: "8px", flexWrap: "wrap", alignItems: "center" }}>
        <label htmlFor="anomaly-actor-input" className="muted" style={{ fontSize: "0.84rem", fontWeight: 600 }}>
          Actor:
        </label>
        <input
          id="anomaly-actor-input"
          type="text"
          className="input mono"
          style={{ width: "180px" }}
          value={actor}
          onChange={(e) => setActor(e.target.value)}
          disabled={running}
          placeholder="probe-bot-1"
        />
        <button
          type="button"
          className="btn btn-sm"
          onClick={() => {
            setActor((prev) => nextActorName(prev));
            setResults([]);
          }}
          disabled={running}
        >
          <UserPlus size={13} />
          <span>New Actor</span>
        </button>
        <button type="button" className="btn btn-primary" onClick={runSequence} disabled={running}>
          {running ? <Activity size={14} className="spin-icon" /> : <Play size={14} />}
          <span>{running ? "Running Sequence..." : "Run 4-Step Probe Sequence"}</span>
        </button>
      </div>

      {results.length > 0 && (
        <div className="table-wrap tab-fade">
          <table className="data-table">
            <thead>
              <tr>
                <th>Step</th>
                <th>Probe</th>
                <th>Decision</th>
                <th>Recent Blocks</th>
                <th>Behavior Risk</th>
                <th>Composite Risk</th>
              </tr>
            </thead>
            <tbody>
              {results.map((r) => (
                <tr key={r.step}>
                  <td className="mono">#{r.step}</td>
                  <td>
                    <div style={{ fontWeight: 600, fontSize: "0.84rem" }}>{r.probe}</div>
                    <div className="mono muted" style={{ fontSize: "0.75rem" }}>{r.ruleTriggered}</div>
                  </td>
                  <td>
                    <Badge tone={statusTone(r.decision)}>{r.decision}</Badge>
                  </td>
                  <td className="mono">{r.recentBlocks}</td>
                  <td>
                    <Badge tone={r.behaviorRiskPct >= 75 ? "crimson" : r.behaviorRiskPct >= 40 ? "amber" : "slate"}>
                      {r.behaviorRiskPct}%
                    </Badge>
                  </td>
                  <td>
                    <Badge tone={riskTone(r.compositeRisk)}>{r.compositeRisk}/100</Badge>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </section>
  );
}
