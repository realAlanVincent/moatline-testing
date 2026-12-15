/*
 * Demo Lab page combining Seed/Reset controls, the AI Assistant (SQL + Email), 4-card AttackTester, and TamperTester.
 * Rendered by App.jsx when the Demo Lab tab is active.
 */

import AiAssistant from "../components/AiAssistant";
import AttackTester from "../components/AttackTester";
import SeedResetBar from "../components/SeedResetBar";
import TamperTester from "../components/TamperTester";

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
  return (
    <>
      <div className="page-head">
        <div>
          <h1 className="page-title">Demo Lab</h1>
          <p className="page-sub">Query Postgres with AI, draft emails, simulate attacks, approve &amp; replay grants, and demo tamper detection.</p>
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

      <AiAssistant
        onComplete={onRefresh}
        onNotify={onNotify}
        onViewDatabase={() => onNavigate("database")}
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
    </>
  );
}
