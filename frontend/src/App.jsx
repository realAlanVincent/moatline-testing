/*
 * Root React component orchestrating the 5-tab layout, API loading, toast alerts, and audit modal.
 * Mounted by main.jsx and connects TopBar, Sidebar, Pages, and LogModal.
 */

import { useCallback, useEffect, useState } from "react";
import {
  fetchDashboard, fetchSandboxData, getStoredApiKey,
  resetSandbox, seedSandbox, setStoredApiKey, toggleKillSwitch, verifyAuditChain,
} from "./api";
import LogModal from "./components/LogModal";
import Sidebar from "./components/Sidebar";
import TopBar from "./components/TopBar";
import ApprovalsPage from "./pages/ApprovalsPage";
import AuditLogPage from "./pages/AuditLogPage";
import DatabasePage from "./pages/DatabasePage";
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
  const [sandboxData, setSandboxData] = useState(null);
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
    try {
      const data = await fetchDashboard({ decision: filters.decision, q: filters.q, approvalStatus: approvalFilter });
      return { ok: true, data };
    } catch {
      return { ok: false, data: null };
    }
  }, [filters, approvalFilter]);

  const applyData = useCallback(({ ok, data }) => {
    if (!ok || !data) {
      setStatus({ status: "offline", killed: false, auth_required: false });
    } else {
      setStatus(data.status);
      setStats(data.stats);
      setLogs(data.logs);
      setApprovals(data.approvals);
      setApprovedQueue(data.approved_queue);
      setChainResult(data.chain);
    }
    setBusy((b) => ({ ...b, load: false }));
  }, []);

  const refreshSandboxData = useCallback(async () => {
    try { setSandboxData(await fetchSandboxData()); } catch { /* ignore when offline */ }
  }, []);

  const refreshAll = useCallback(async () => {
    setBusy((b) => ({ ...b, load: true }));
    applyData(await fetchAllData());
    if (activeTab === "database") await refreshSandboxData();
  }, [fetchAllData, applyData, activeTab, refreshSandboxData]);

  useEffect(() => {
    if (activeTab !== "database") return undefined;
    let cancelled = false;
    fetchSandboxData().then((data) => { if (!cancelled) setSandboxData(data); }).catch(() => { /* ignore when offline */ });
    return () => { cancelled = true; };
  }, [activeTab]);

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

  return (
    <div className="app-shell">
      <Sidebar activeTab={activeTab} onSelectTab={setActiveTab} stats={stats} onRefresh={refreshAll} refreshing={busy.load} />
      <div className="workspace-col">
        <TopBar
          activeTab={activeTab} status={status} chainResult={chainResult} verifying={busy.verify}
          killUpdating={busy.kill} apiKey={apiKey} theme={theme}
          onVerifyChain={handleVerifyChain} onToggleKillSwitch={handleToggleKillSwitch}
          onSaveApiKey={handleSaveApiKey} onToggleTheme={() => setTheme((t) => (t === "dark" ? "light" : "dark"))}
        />
        <main className="main-content">
          {status?.killed && (
            <div className="banner banner-crimson" role="alert">
              <span><strong>GLOBAL KILL SWITCH ENGAGED</strong> — All agent tool calls and queries are blocked until resumed.</span>
              <button type="button" className="btn btn-sm btn-emerald" onClick={() => handleToggleKillSwitch(false)} disabled={busy.kill}>Resume Gateway</button>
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
          {activeTab === "overview" && <OverviewPage stats={stats} recentLogs={logs} loading={busy.load} onNavigate={setActiveTab} onSelectLog={setSelectedLog} />}
          {activeTab === "approvals" && <ApprovalsPage approvals={approvals} statusFilter={approvalFilter} onChangeFilter={setApprovalFilter} loading={busy.load} onRefresh={refreshAll} onNotify={notify} />}
          {activeTab === "audit" && <AuditLogPage logs={logs} loading={busy.load} filters={filters} onChangeFilters={setFilters} chainResult={chainResult} verifying={busy.verify} onRefresh={refreshAll} onVerifyChain={handleVerifyChain} onSelectLog={setSelectedLog} />}
          {activeTab === "database" && <DatabasePage data={sandboxData} loading={busy.load} onRefresh={refreshAll} onGoToLab={() => setActiveTab("lab")} />}
          {activeTab === "lab" && <LabPage stats={stats} chainResult={chainResult} recentLogs={logs} approvedQueue={approvedQueue} seeding={busy.seed} resetting={busy.reset} onSeed={() => runSandboxAction("seed")} onReset={() => runSandboxAction("reset")} onRefresh={refreshAll} onNavigate={setActiveTab} onNotify={notify} />}
        </main>
      </div>
      <LogModal entry={selectedLog} chainResult={chainResult} onClose={() => setSelectedLog(null)} />
      {toast && <div className={`toast banner-${toast.tone}`} role="status">{toast.message}</div>}
    </div>
  );
}
