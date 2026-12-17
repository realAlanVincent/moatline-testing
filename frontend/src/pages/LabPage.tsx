/*
 * Demo Lab page combining Seed/Reset controls, the AI Assistant (SQL + Email + Refund),
 * Attack Simulator, Behavioral Anomaly Simulator, Outbound DLP Tester, and Audit Chain Tamper Lab.
 * Rendered by App.tsx when the Demo Lab tab is active.
 */

import AiAssistant from "../components/AiAssistant";
import AnomalySimulator from "../components/AnomalySimulator";
import AttackTester from "../components/AttackTester";
import OutputDlpTester from "../components/OutputDlpTester";
import SeedResetBar from "../components/SeedResetBar";
import TamperTester from "../components/TamperTester";
import type { AuditLogEntry, AuditVerifyResult, NotifyFn, StatsData, TabId } from "../types";

interface LabPageProps {
  stats: StatsData | null;
  chainResult: AuditVerifyResult | null;
  recentLogs: AuditLogEntry[];
  seeding: boolean;
  resetting: boolean;
  onSeed: () => void;
  onReset: () => void;
  onRefresh: () => Promise<void> | void;
  onNavigate: (tab: TabId) => void;
  onNotify: NotifyFn;
}

export default function LabPage({
  stats,
  chainResult,
  recentLogs,
  seeding,
  resetting,
  onSeed,
  onReset,
  onRefresh,
  onNavigate,
  onNotify,
}: LabPageProps) {
  return (
    <>
      <div className="page-head">
        <div>
          <h1 className="page-title">Demo Lab</h1>
          <p className="page-sub">
            Query Postgres with AI, draft emails, simulate attacks, approve &amp; run grants, and demo tamper detection.
          </p>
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

      <AiAssistant onComplete={onRefresh} onNotify={onNotify} onViewDatabase={() => onNavigate("database")} />
      <AttackTester onComplete={onRefresh} onGoToApprovals={() => onNavigate("approvals")} onNotify={onNotify} />
      <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(420px, 1fr))", gap: "16px", alignItems: "start" }}>
        <AnomalySimulator onAction={onRefresh} onNotify={onNotify} />
        <OutputDlpTester onAction={onRefresh} onNotify={onNotify} />
      </div>
      <TamperTester
        recentLogs={recentLogs}
        chainResult={chainResult}
        onComplete={onRefresh}
        onViewAudit={() => onNavigate("audit")}
        onNotify={onNotify}
      />
    </>
  );
}
