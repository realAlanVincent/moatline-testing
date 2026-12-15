/*
 * Sandbox Demo Lab page combining Seed/Reset controls, 4-button AttackTester, TamperTester, and optional NL-to-SQL.
 * Completely hidden from navigation when sandbox_enabled is false (Zero-Trust mode).
 */

import { Sparkles } from "lucide-react";
import { useState } from "react";
import { runNlQuery } from "../api";
import AttackTester from "../components/AttackTester";
import { Badge } from "../components/Badge";
import SeedResetBar from "../components/SeedResetBar";
import TamperTester from "../components/TamperTester";
import { statusTone } from "../utils";

export default function LabPage({
  stats,
  chainResult,
  recentLogs,
  approvedQueue,
  seeding,
  resetting,
  onSeed,
  onReset,
  onRefresh,
  onNavigate,
  onNotify,
}) {
  const [nlPrompt, setNlPrompt] = useState("Show all orders over $500");
  const [nlBusy, setNlBusy] = useState(false);
  const [nlResult, setNlResult] = useState(null);

  async function handleNlSubmit(e) {
    e.preventDefault();
    if (!nlPrompt.trim()) return;
    setNlBusy(true);
    try {
      const res = await runNlQuery(nlPrompt.trim());
      setNlResult(res);
      await onRefresh();
    } catch (err) {
      onNotify(err.message || "NL-to-SQL query failed", "amber");
    } finally {
      setNlBusy(false);
    }
  }

  return (
    <>
      <div className="page-head">
        <div>
          <h1 className="page-title">Demo Lab</h1>
          <p className="page-sub">Seed sample traffic, test attacks, approve &amp; replay updates, and demo tamper detection.</p>
        </div>
      </div>

      <SeedResetBar
        totalLogs={stats?.total_logs ?? 0}
        chainValid={chainResult?.valid ?? true}
        seeding={seeding}
        resetting={resetting}
        onSeed={onSeed}
        onReset={onReset}
      />

      <AttackTester
        approvedQueue={approvedQueue}
        onComplete={onRefresh}
        onGoToApprovals={() => onNavigate("approvals")}
        onNotify={onNotify}
      />

      <TamperTester
        recentLogs={recentLogs}
        chainResult={chainResult}
        onComplete={onRefresh}
        onViewAudit={() => onNavigate("audit")}
        onNotify={onNotify}
      />

      <section className="panel" style={{ display: "grid", gap: "10px" }}>
        <div>
          <strong>Natural-Language SQL Playground (<code className="mono">/api/query</code>)</strong>
          <p className="page-sub">Optional: asks Groq to write SQL from plain English, then runs it through the firewall.</p>
        </div>
        <form onSubmit={handleNlSubmit} style={{ display: "flex", gap: "8px", flexWrap: "wrap" }}>
          <input
            id="nl-query-input"
            name="prompt"
            type="text"
            className="input"
            style={{ flex: "1 1 260px" }}
            value={nlPrompt}
            onChange={(e) => setNlPrompt(e.target.value)}
            placeholder="e.g. Show all orders over $500"
            aria-label="Natural language SQL prompt"
          />
          <button type="submit" className="btn btn-primary" disabled={nlBusy}>
            <Sparkles size={14} />
            <span>{nlBusy ? "Running..." : "Run NL Query"}</span>
          </button>
        </form>
        {nlResult && (
          <div style={{ display: "grid", gap: "6px", borderTop: "1px solid var(--border)", paddingTop: "10px" }}>
            <div style={{ display: "flex", gap: "8px", alignItems: "center", flexWrap: "wrap" }}>
              <Badge tone={statusTone(nlResult.decision)}>{nlResult.decision}</Badge>
              <span className="mono muted">{nlResult.rule_triggered}</span>
              <span className="muted" style={{ fontSize: "0.84rem" }}>· {nlResult.rows?.length ?? 0} row(s) returned</span>
            </div>
            {nlResult.generated_sql && <pre className="code-box">{nlResult.generated_sql}</pre>}
          </div>
        )}
      </section>
    </>
  );
}
