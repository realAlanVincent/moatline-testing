/*
 * Root React component coordinating the console tabs, API calls, and toasts.
 * Mounted by main.tsx and connects TopBar, Sidebar, Pages, and LogModal.
 */

import { useCallback, useEffect, useState } from "react";
import {
  type ApiError,
  fetchBenchmarks,
  fetchDashboard,
  fetchSandboxData,
  getStoredApiKey,
  resetSandbox,
  seedSandbox,
  setStoredApiKey,
  toggleKillSwitch,
  verifyAuditChain,
} from "./api";
import LogModal from "./components/LogModal";
import Sidebar from "./components/Sidebar";
import TopBar from "./components/TopBar";
import ApprovalsPage from "./pages/ApprovalsPage";
import AuditLogPage from "./pages/AuditLogPage";
import BenchmarksPage from "./pages/BenchmarksPage";
import DatabasePage from "./pages/DatabasePage";
import LabPage from "./pages/LabPage";
import OverviewPage from "./pages/OverviewPage";
import type {
  ApprovalEntry,
  AuditFilters,
  AuditLogEntry,
  AuditVerifyResult,
  BenchmarksData,
  RiskTone,
  SandboxData,
  StatsData,
  StatusData,
  TabId,
} from "./types";

interface BusyState {
  load: boolean;
  verify: boolean;
  kill: boolean;
  seed: boolean;
  reset: boolean;
}

interface ToastState {
  message: string;
  tone: RiskTone;
}

export default function App() {
  const [activeTab, setActiveTab] = useState<TabId>("overview");
  const [apiKey, setApiKey] = useState<string>(getStoredApiKey);
  const [authBanner, setAuthBanner] = useState<string>("");
  const [status, setStatus] = useState<StatusData | null>(null);
  const [stats, setStats] = useState<StatsData | null>(null);
  const [logs, setLogs] = useState<AuditLogEntry[]>([]);
  const [approvals, setApprovals] = useState<ApprovalEntry[]>([]);
  const [chainResult, setChainResult] = useState<AuditVerifyResult | null>(null);
  const [sandboxData, setSandboxData] = useState<SandboxData | null>(null);
  const [benchmarksData, setBenchmarksData] = useState<BenchmarksData | null>(null);
  const [selectedLog, setSelectedLog] = useState<AuditLogEntry | null>(null);
  const [filters, setFilters] = useState<AuditFilters>({ q: "", decision: "ALL" });
  const [approvalFilter, setApprovalFilter] = useState<string>("PENDING");
  const [busy, setBusy] = useState<BusyState>({
    load: true,
    verify: false,
    kill: false,
    seed: false,
    reset: false,
  });
  const [toast, setToast] = useState<ToastState | null>(null);

  const notify = useCallback((message: string, tone: RiskTone = "emerald") => {
    setToast({ message, tone });
    window.setTimeout(() => setToast(null), 3000);
  }, []);

  const refreshAll = useCallback(async () => {
    setBusy((b) => ({ ...b, load: true }));
    try {
      const data = await fetchDashboard({
        decision: filters.decision,
        q: filters.q,
        approvalStatus: approvalFilter,
      });
      setStatus(data.status);
      setStats(data.stats);
      setLogs(data.logs);
      setApprovals(data.approvals);
      setChainResult(data.chain);
      if (activeTab === "database") setSandboxData(await fetchSandboxData());
      if (activeTab === "benchmarks") setBenchmarksData(await fetchBenchmarks());
    } catch (err) {
      const apiErr = err as ApiError;
      if (apiErr.status === 401) setAuthBanner(apiErr.message);
      else setStatus({ status: "offline", killed: false, auth_required: false });
    } finally {
      setBusy((b) => ({ ...b, load: false }));
    }
  }, [filters, approvalFilter, activeTab]);

  useEffect(() => {
    let active = true;
    fetchDashboard({
      decision: filters.decision,
      q: filters.q,
      approvalStatus: approvalFilter,
    })
      .then((data) => {
        if (!active) return;
        setStatus(data.status);
        setStats(data.stats);
        setLogs(data.logs);
        setApprovals(data.approvals);
        setChainResult(data.chain);
      })
      .catch((err: unknown) => {
        if (!active) return;
        const apiErr = err as ApiError;
        if (apiErr.status === 401) setAuthBanner(apiErr.message);
        else setStatus({ status: "offline", killed: false, auth_required: false });
      })
      .finally(() => {
        if (active) setBusy((b) => ({ ...b, load: false }));
      });
    return () => {
      active = false;
    };
  }, [filters, approvalFilter]);

  useEffect(() => {
    if (activeTab !== "database") return undefined;
    let active = true;
    fetchSandboxData()
      .then((d) => {
        if (active) setSandboxData(d);
      })
      .catch(() => {});
    return () => {
      active = false;
    };
  }, [activeTab]);

  useEffect(() => {
    if (activeTab !== "benchmarks") return undefined;
    let active = true;
    fetchBenchmarks()
      .then((d) => {
        if (active) setBenchmarksData(d);
      })
      .catch(() => {});
    return () => {
      active = false;
    };
  }, [activeTab]);

  useEffect(() => {
    if (status?.status !== "offline") return undefined;
    const timer = window.setInterval(refreshAll, 2000);
    return () => window.clearInterval(timer);
  }, [status?.status, refreshAll]);

  async function runAction<T>(
    key: keyof BusyState,
    fn: () => Promise<T>,
    onSuccess?: (res: T) => void | Promise<void>
  ) {
    setBusy((b) => ({ ...b, [key]: true }));
    try {
      const res = await fn();
      await onSuccess?.(res);
    } catch (err) {
      const apiErr = err as ApiError;
      if (apiErr.status === 401) setAuthBanner(apiErr.message);
      notify(apiErr.message || "Action failed", "crimson");
    } finally {
      setBusy((b) => ({ ...b, [key]: false }));
    }
  }

  const handleVerifyChain = () =>
    runAction("verify", verifyAuditChain, (res) => {
      setChainResult(res);
      const ids = res.tampered_ids?.length
        ? res.tampered_ids.map((id) => `#${id}`).join(", ")
        : `#${res.broken_id}`;
      notify(
        res.valid ? `Chain intact (${res.total_logs} rows)` : `Tamper detected at ${ids}`,
        res.valid ? "emerald" : "crimson"
      );
    });

  const handleToggleKillSwitch = (next: boolean) =>
    runAction(
      "kill",
      () => toggleKillSwitch(next),
      async (updated) => {
        setStatus(updated);
        notify(
          updated.killed ? "Global Kill Switch ENGAGED" : "Global Kill Switch DISENGAGED",
          updated.killed ? "crimson" : "emerald"
        );
        await refreshAll();
      }
    );

  const handleSeed = () =>
    runAction("seed", seedSandbox, async (res) => {
      await refreshAll();
      notify(
        `Seeded ${res.seeded_count} events (${res.pending_approvals_created} pending HITL)`,
        "emerald"
      );
    });

  const handleReset = () =>
    runAction("reset", resetSandbox, async () => {
      setSelectedLog(null);
      await refreshAll();
      notify("Sandbox database reset cleanly", "emerald");
    });

  function handleSaveApiKey(nextKey: string) {
    const saved = setStoredApiKey(nextKey);
    setApiKey(saved);
    setAuthBanner("");
    notify(saved ? "X-API-Key saved to sessionStorage" : "X-API-Key cleared", "emerald");
  }

  return (
    <div className="app-shell">
      <Sidebar
        activeTab={activeTab}
        onSelectTab={setActiveTab}
        stats={stats}
        onRefresh={refreshAll}
        refreshing={busy.load}
      />
      <div className="workspace-col">
        <TopBar
          activeTab={activeTab}
          status={status}
          chainResult={chainResult}
          verifying={busy.verify}
          killUpdating={busy.kill}
          apiKey={apiKey}
          onVerifyChain={handleVerifyChain}
          onToggleKillSwitch={handleToggleKillSwitch}
          onSaveApiKey={handleSaveApiKey}
        />
        <main className="main-content">
          {status?.killed && (
            <div className="banner banner-crimson" role="alert">
              <span>
                <strong>GLOBAL KILL SWITCH ENGAGED</strong> — All agent tool calls and queries are
                blocked until resumed.
              </span>
              <button
                type="button"
                className="btn btn-sm btn-emerald"
                onClick={() => handleToggleKillSwitch(false)}
                disabled={busy.kill}
              >
                Resume Gateway
              </button>
            </div>
          )}
          {status?.status === "offline" && (
            <div className="banner banner-crimson" role="alert">
              <span>Gateway unreachable — reconnecting automatically...</span>
              <button type="button" className="btn btn-sm" onClick={refreshAll}>
                Retry
              </button>
            </div>
          )}
          {authBanner && (
            <div className="banner banner-amber" role="alert">
              <span>{authBanner} — set your X-API-Key in the top bar.</span>
              <button type="button" className="btn btn-sm" onClick={() => setAuthBanner("")}>
                Dismiss
              </button>
            </div>
          )}
          <div key={activeTab} className="page-stage">
            {activeTab === "overview" && (
              <OverviewPage
                stats={stats}
                recentLogs={logs}
                status={status}
                chainResult={chainResult}
                loading={busy.load}
                onNavigate={setActiveTab}
                onSelectLog={setSelectedLog}
              />
            )}
            {activeTab === "approvals" && (
              <ApprovalsPage
                approvals={approvals}
                statusFilter={approvalFilter}
                onChangeFilter={setApprovalFilter}
                loading={busy.load}
                onRefresh={refreshAll}
                onNotify={notify}
              />
            )}
            {activeTab === "audit" && (
              <AuditLogPage
                logs={logs}
                loading={busy.load}
                filters={filters}
                onChangeFilters={setFilters}
                chainResult={chainResult}
                verifying={busy.verify}
                onRefresh={refreshAll}
                onVerifyChain={handleVerifyChain}
                onSelectLog={setSelectedLog}
              />
            )}
            {activeTab === "database" && (
              <DatabasePage
                data={sandboxData}
                loading={busy.load}
                onRefresh={refreshAll}
                onGoToLab={() => setActiveTab("lab")}
              />
            )}
            {activeTab === "lab" && (
              <LabPage
                stats={stats}
                chainResult={chainResult}
                recentLogs={logs}
                seeding={busy.seed}
                resetting={busy.reset}
                onSeed={handleSeed}
                onReset={handleReset}
                onRefresh={refreshAll}
                onNavigate={setActiveTab}
                onNotify={notify}
              />
            )}
            {activeTab === "benchmarks" && (
              <BenchmarksPage data={benchmarksData} loading={busy.load} onRefresh={refreshAll} />
            )}
          </div>
        </main>
      </div>
      <LogModal entry={selectedLog} chainResult={chainResult} onClose={() => setSelectedLog(null)} />
      {toast && (
        <div className={`toast banner-${toast.tone}`} role="status">
          {toast.message}
        </div>
      )}
    </div>
  );
}
