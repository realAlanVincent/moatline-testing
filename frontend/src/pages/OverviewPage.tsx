/*
 * Overview dashboard showing 4 icon-enhanced KPI cards, a decision ratio bar, and recent audit activity.
 * Rendered by App.tsx when the Overview tab is active.
 */

import { Activity, Clock, ShieldAlert, ShieldCheck } from "lucide-react";
import { Badge, CountUp } from "../components/Badge";
import type { AuditLogEntry, AuditVerifyResult, StatsData, StatusData, TabId } from "../types";
import { formatTime, riskTone, statusTone } from "../utils";

interface OverviewPageProps {
  stats: StatsData | null;
  recentLogs: AuditLogEntry[];
  status: StatusData | null;
  chainResult: AuditVerifyResult | null;
  loading: boolean;
  onNavigate: (tab: TabId) => void;
  onSelectLog: (log: AuditLogEntry) => void;
}

export default function OverviewPage({
  stats,
  recentLogs,
  status,
  chainResult,
  loading,
  onNavigate,
  onSelectLog,
}: OverviewPageProps) {
  const total = stats?.total_logs ?? 0;
  const allowed = stats?.allowed ?? 0;
  const blocked = stats?.blocked ?? 0;
  const pending = stats?.pending_approvals ?? 0;
  const paused = stats?.require_approval ?? 0;
  const pct = (n: number) => (total > 0 ? Math.round((n / total) * 100) : 0);
  const killed = Boolean(status?.killed);
  const broken = Boolean(chainResult && !chainResult.valid);

  const gates = [
    { step: "Step 1", name: "Kill Switch", state: killed ? "HALTED" : "ARMED", tone: "gate-rose", alert: killed },
    { step: "Step 2", name: "Fast Regex", state: "Secrets & Keys", tone: "gate-violet", alert: false },
    { step: "Step 3", name: "Hybrid AI + NER", state: `TF-IDF · ${status?.ml_model || "tfidf-fallback"} (CPU) · spaCy`, tone: "gate-amber", alert: false },
    { step: "Step 4", name: "HITL + sqlglot AST", state: `${pending} Pending · ${status?.database_backend || "local db"}`, tone: "gate-sky", alert: false },
    { step: "Step 5", name: "SHA-256 Chain", state: broken ? "TAMPERED" : "INTACT", tone: "gate-emerald", alert: broken },
  ];

  return (
    <>
      <div className="page-head">
        <div>
          <h1 className="page-title">Security Overview</h1>
          <p className="page-sub">Real-time firewall decisions, pending human reviews, and recent activity.</p>
        </div>
      </div>

      <section className="kpi-grid">
        <div className="kpi-card kpi-indigo">
          <div className="kpi-head">
            <span className="kpi-label">Total Requests</span>
            <span className="kpi-icon kpi-icon-indigo"><Activity size={16} /></span>
          </div>
          <span className="kpi-value" style={{ color: "var(--indigo)" }}>
            {loading && !stats ? "—" : <CountUp value={total} />}
          </span>
          <span className="kpi-hint">
            {stats
              ? `${Number(stats.avg_latency_ms).toFixed(1)} ms avg · Avg Risk: ${Math.round(Number(stats.avg_risk_score ?? 0))}/100`
              : "Waiting for traffic"}
          </span>
        </div>

        <div className="kpi-card kpi-emerald">
          <div className="kpi-head">
            <span className="kpi-label">Allowed</span>
            <span className="kpi-icon kpi-icon-emerald"><ShieldCheck size={16} /></span>
          </div>
          <span className="kpi-value" style={{ color: "var(--emerald)" }}>
            {loading && !stats ? "—" : <CountUp value={allowed} />}
          </span>
          <span className="kpi-hint">{pct(allowed)}% pass rate</span>
        </div>

        <div className="kpi-card kpi-crimson">
          <div className="kpi-head">
            <span className="kpi-label">Blocked</span>
            <span className="kpi-icon kpi-icon-crimson"><ShieldAlert size={16} /></span>
          </div>
          <span className="kpi-value" style={{ color: "var(--crimson)" }}>
            {loading && !stats ? "—" : <CountUp value={blocked} />}
          </span>
          <span className="kpi-hint">{stats ? `${stats.block_rate}% block rate` : "0% block rate"}</span>
        </div>

        <button type="button" className="kpi-card kpi-amber clickable" onClick={() => onNavigate("approvals")}>
          <div className="kpi-head">
            <span className="kpi-label">Pending Approvals</span>
            <span className="kpi-icon kpi-icon-amber"><Clock size={16} /></span>
          </div>
          <span className="kpi-value" style={{ color: pending > 0 ? "var(--amber)" : "var(--text-primary)" }}>
            {loading && !stats ? "—" : <CountUp value={pending} />}
          </span>
          <span className="kpi-hint">{pending > 0 ? "Click to approve or deny →" : "Queue is clear"}</span>
        </button>
      </section>

      <section className="panel" style={{ display: "grid", gap: "12px" }}>
        <div style={{ display: "flex", justifyContent: "space-between", gap: "12px", flexWrap: "wrap", alignItems: "center" }}>
          <strong style={{ fontSize: "0.94rem" }}>Live 5-Step Security Pipeline</strong>
          <Badge tone={killed || broken ? "crimson" : "emerald"} pulse={!killed && !broken}>
            {killed ? "GATEWAY HALTED" : broken ? "CHAIN VIOLATION" : "ENFORCING TRAFFIC"}
          </Badge>
        </div>
        <div className="pipeline-grid">
          {gates.map((g) => (
            <div key={g.step} className={`gate-card ${g.tone} ${g.alert ? "gate-alert" : ""}`}>
              <span className="gate-step">{g.step}</span>
              <strong style={{ fontSize: "0.86rem" }}>{g.name}</strong>
              <span className="mono muted" style={{ fontSize: "0.75rem" }}>{g.state}</span>
            </div>
          ))}
        </div>
      </section>

      <section className="panel">
        <div style={{ display: "flex", justifyContent: "space-between", gap: "12px", flexWrap: "wrap", fontSize: "0.84rem" }}>
          <strong>Decision Breakdown</strong>
          <span className="muted mono">Allow {pct(allowed)}% · Block {pct(blocked)}% · Pause {pct(paused)}%</span>
        </div>
        <div className="ratio-bar" aria-label="Decision ratio bar">
          <div className="ratio-allow" style={{ width: `${pct(allowed)}%` }} />
          <div className="ratio-block" style={{ width: `${pct(blocked)}%` }} />
          <div className="ratio-pending" style={{ width: `${pct(paused)}%` }} />
        </div>
        <div className="legend-row">
          <span className="legend-item"><span className="dot" style={{ background: "var(--emerald)" }} />Allowed ({allowed})</span>
          <span className="legend-item"><span className="dot" style={{ background: "var(--crimson)" }} />Blocked ({blocked})</span>
          <span className="legend-item"><span className="dot" style={{ background: "var(--amber)" }} />Paused ({paused})</span>
        </div>
      </section>

      <section style={{ display: "grid", gap: "10px" }}>
        <div className="page-head" style={{ alignItems: "center" }}>
          <strong style={{ fontSize: "0.96rem" }}>Recent Activity</strong>
          <button type="button" className="btn btn-sm" onClick={() => onNavigate("audit")}>View Full Audit Log</button>
        </div>

        <div className="table-wrap">
          <table className="data-table">
            <thead>
              <tr><th>#ID</th><th>Decision</th><th>Risk</th><th>Protocol / Tool</th><th>Prompt / SQL</th><th>Rule</th><th>Time</th></tr>
            </thead>
            <tbody>
              {recentLogs.length === 0 ? (
                <tr>
                  <td colSpan={7}>
                    <div className="empty-box">
                      <Activity size={24} className="subtle" />
                      <strong>No events recorded yet</strong>
                      <span className="muted" style={{ fontSize: "0.84rem" }}>Run requests in Demo Lab or send calls to POST /v1/evaluate.</span>
                    </div>
                  </td>
                </tr>
              ) : (
                recentLogs.slice(0, 10).map((row) => (
                  <tr key={row.id} onClick={() => onSelectLog(row)}>
                    <td className="mono">#{row.id}</td>
                    <td><Badge tone={statusTone(row.decision)}>{row.decision}</Badge></td>
                    <td><Badge tone={riskTone(row.risk_score)}>{row.risk_score ?? 0}/100</Badge></td>
                    <td className="mono">{row.protocol} · {row.tool_name}</td>
                    <td><div className="cell-truncate">{row.user_prompt || row.generated_sql || "—"}</div></td>
                    <td className="mono">{row.rule_triggered}</td>
                    <td className="mono muted">{formatTime(row.timestamp)}</td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </section>
    </>
  );
}
