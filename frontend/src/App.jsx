/*
 * Root React component orchestrating the 4-tab layout, API loading, toast alerts, and audit modal.
 * Mounted by main.jsx and connects TopBar, Sidebar, Pages, and LogModal.
 */

import { useCallback, useEffect, useState } from "react";
import {
  fetchApprovals, fetchLogs, fetchStats, fetchStatus, getStoredApiKey,
  resetSandbox, seedSandbox, setStoredApiKey, toggleKillSwitch, verifyAuditChain,
} from "./api";
import LogModal from "./components/LogModal";
import Sidebar from "./components/Sidebar";
import TopBar from "./components/TopBar";
import ApprovalsPage from "./pages/ApprovalsPage";
import AuditLogPage from "./pages/AuditLogPage";
import LabPage from "./pages/LabPage";
import OverviewPage from "./pages/OverviewPage";

export default function App() {
  const [theme, setTheme] = useState(() => {
    try { return window.localStorage.getItem("moatline_theme") === "light" ? "light" : "dark"; } catch { return "dark"; }
  });
  const [activeTab, setActiveTab] = useState("overview");
  const [apiKey, setApiKey] = useState(getStoredApiKey);
  const [authBanner, setAuthBanner] = useState("");
  const [status, setStatus] = useState(null);
  const [stats, setStats] = useState(null);
  const [logs, setLogs] = useState([]);
  const [approvals, setApprovals] = useState([]);
  const [approvedQueue, setApprovedQueue] = useState([]);
  const [chainResult, setChainResult] = useState(null);
  const [selectedLog, setSelectedLog] = useState(null);
  const [filters, setFilters] = useState({ q: "", decision: "ALL" });
  const [approvalFilter, setApprovalFilter] = useState("PENDING");
  const [busy, setBusy] = useState({ load: true, verify: false, kill: false, seed: false, reset: false });
  const [toast, setToast] = useState(null);

  const notify = useCallback((message, tone = "emerald") => {
    setToast({ message, tone });
    window.setTimeout(() => setToast(null), 3000);
  }, []);

  const fetchAllData = useCallback(async () => {
    const st = await Promise.allSettled([fetchStatus()]).then((r) => r[0]);
    if (st.status !== "fulfilled") {
      return { st, stat: st, lg: st, app: st, appOk: st, ch: st };
    }
    const [stat, lg, app, appOk, ch] = await Promise.allSettled([
      fetchStats(),
      fetchLogs({ limit: 100, decision: filters.decision, q: filters.q }),
      fetchApprovals(approvalFilter),
      fetchApprovals("APPROVED"),
      verifyAuditChain(),
    ]);
    return { st, stat, lg, app, appOk, ch };
  }, [filters, approvalFilter]);

  const applyData = useCallback(({ st, stat, lg, app, appOk, ch }) => {
    setStatus(
      st.status === "fulfilled"
        ? st.value
        : { status: "offline", killed: false, sandbox_enabled: false, auth_required: false }
    );
    if (stat.status === "fulfilled") setStats(stat.value);
    if (lg.status === "fulfilled") setLogs(lg.value);
    if (app.status === "fulfilled") setApprovals(app.value);
    if (appOk.status === "fulfilled") setApprovedQueue(appOk.value);
    if (ch.status === "fulfilled") setChainResult(ch.value);
    setBusy((b) => ({ ...b, load: false }));
  }, []);

  const refreshAll = useCallback(async () => {
    setBusy((b) => ({ ...b, load: true }));
    applyData(await fetchAllData());
  }, [fetchAllData, applyData]);

  useEffect(() => {
    document.documentElement.dataset.theme = theme;
    try { window.localStorage.setItem("moatline_theme", theme); } catch { /* ignore storage error */ }
  }, [theme]);

  useEffect(() => {
    let cancelled = false;
    fetchAllData().then((data) => { if (!cancelled) applyData(data); });
    return () => { cancelled = true; };
  }, [fetchAllData, applyData]);

  useEffect(() => {
    if (status?.status !== "offline") return undefined;
    const timer = window.setInterval(() => { refreshAll(); }, 2000);
    return () => window.clearInterval(timer);
  }, [status?.status, refreshAll]);

  useEffect(() => {
    const onAuth = (e) => setAuthBanner(e.detail?.detail || "Invalid or missing X-API-Key");
    window.addEventListener("moatline:auth-required", onAuth);
    return () => window.removeEventListener("moatline:auth-required", onAuth);
  }, []);

  async function handleVerifyChain() {
    setBusy((b) => ({ ...b, verify: true }));
    try {
      const res = await verifyAuditChain();
      setChainResult(res);
      const tampered = res.tampered_ids?.length ? res.tampered_ids.map((id) => `#${id}`).join(", ") : `#${res.broken_id}`;
      notify(res.valid ? `Chain intact (${res.total_logs} rows)` : `Tamper detected at ${tampered}`, res.valid ? "emerald" : "crimson");
    } catch (err) {
      notify(err.message || "Chain verification failed", "crimson");
    } finally {
      setBusy((b) => ({ ...b, verify: false }));
    }
  }

  async function handleToggleKillSwitch(nextKilled) {
    setBusy((b) => ({ ...b, kill: true }));
    try {
      const updated = await toggleKillSwitch(nextKilled);
      setStatus(updated);
      notify(updated.killed ? "Global Kill Switch ENGAGED" : "Global Kill Switch DISENGAGED", updated.killed ? "crimson" : "emerald");
      await refreshAll();
    } catch (err) {
      notify(err.message || "Failed to update kill switch", "crimson");
    } finally {
      setBusy((b) => ({ ...b, kill: false }));
    }
  }

  async function runSandboxAction(kind) {
    setBusy((b) => ({ ...b, [kind]: true }));
    try {
      if (kind === "seed") {
        const res = await seedSandbox();
        await refreshAll();
        notify(`Seeded ${res.seeded_count} events (${res.pending_approvals_created} pending HITL)`, "emerald");
      } else {
        await resetSandbox();
        setSelectedLog(null);
        await refreshAll();
        notify("Sandbox database reset cleanly", "emerald");
      }
    } catch (err) {
      notify(err.message || `Sandbox ${kind} failed`, "crimson");
    } finally {
      setBusy((b) => ({ ...b, [kind]: false }));
    }
  }

  function handleSaveApiKey(nextKey) {
    const saved = setStoredApiKey(nextKey);
    setApiKey(saved);
    setAuthBanner("");
    notify(saved ? "X-API-Key saved to sessionStorage" : "X-API-Key cleared", "emerald");
  }

  const sandboxEnabled = Boolean(status?.sandbox_enabled);
  const currentTab = activeTab === "lab" && !sandboxEnabled ? "overview" : activeTab;

  return (
    <div className="app-shell">
      <Sidebar
        activeTab={currentTab}
        onSelectTab={setActiveTab}
        stats={stats}
        sandboxEnabled={sandboxEnabled}
        onRefresh={refreshAll}
        refreshing={busy.load}
      />
      <div className="workspace-col">
        <TopBar
          activeTab={currentTab}
          status={status}
          chainResult={chainResult}
          verifying={busy.verify}
          killUpdating={busy.kill}
          apiKey={apiKey}
          theme={theme}
          onVerifyChain={handleVerifyChain}
          onToggleKillSwitch={handleToggleKillSwitch}
          onSaveApiKey={handleSaveApiKey}
          onToggleTheme={() => setTheme((t) => (t === "dark" ? "light" : "dark"))}
        />
        <main className="main-content">
          {status?.killed && (
            <div className="banner banner-crimson" role="alert">
              <span><strong>GLOBAL KILL SWITCH ENGAGED</strong> — All agent tool calls and queries are blocked until resumed.</span>
              <button type="button" className="btn btn-sm btn-emerald" onClick={() => handleToggleKillSwitch(false)} disabled={busy.kill}>
                Resume Gateway
              </button>
            </div>
          )}
          {status?.status === "offline" && (
            <div className="banner banner-crimson" role="alert">
              <span>Gateway unreachable — reconnecting automatically...</span>
              <button type="button" className="btn btn-sm" onClick={refreshAll}>Retry</button>
            </div>
          )}
          {authBanner && (
            <div className="banner banner-amber" role="alert">
              <span>{authBanner} — set your X-API-Key in the top bar.</span>
              <button type="button" className="btn btn-sm" onClick={() => setAuthBanner("")}>Dismiss</button>
            </div>
          )}
          {currentTab === "overview" && (
            <OverviewPage stats={stats} recentLogs={logs} loading={busy.load} onNavigate={setActiveTab} onSelectLog={setSelectedLog} />
          )}
          {currentTab === "approvals" && (
            <ApprovalsPage approvals={approvals} statusFilter={approvalFilter} onChangeFilter={setApprovalFilter} loading={busy.load} onRefresh={refreshAll} onNotify={notify} />
          )}
          {currentTab === "audit" && (
            <AuditLogPage logs={logs} loading={busy.load} filters={filters} onChangeFilters={setFilters} chainResult={chainResult} verifying={busy.verify} onRefresh={refreshAll} onVerifyChain={handleVerifyChain} onSelectLog={setSelectedLog} />
          )}
          {currentTab === "lab" && sandboxEnabled && (
            <LabPage stats={stats} chainResult={chainResult} recentLogs={logs} approvedQueue={approvedQueue} seeding={busy.seed} resetting={busy.reset} onSeed={() => runSandboxAction("seed")} onReset={() => runSandboxAction("reset")} onRefresh={refreshAll} onNavigate={setActiveTab} onNotify={notify} />
          )}
        </main>
      </div>
      <LogModal entry={selectedLog} chainResult={chainResult} onClose={() => setSelectedLog(null)} />
      {toast && <div className={`toast banner-${toast.tone}`} role="status">{toast.message}</div>}
    </div>
  );
}
