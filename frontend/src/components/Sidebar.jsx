/*
 * 4-tab navigation sidebar: Overview, Approvals, Audit Log, and Sandbox-only Demo Lab.
 * Rendered by App.jsx; hides Demo Lab completely in Zero-Trust mode.
 */

import { Activity, FileCheck2, FlaskConical, RefreshCw, ScrollText } from "lucide-react";
import { MoatlineLogo } from "./Badge";

export default function Sidebar({ activeTab, onSelectTab, stats, sandboxEnabled, onRefresh, refreshing }) {
  const consoleTabs = [
    { id: "overview", label: "Overview", icon: Activity, count: null, amber: false },
    {
      id: "approvals",
      label: "Approvals",
      icon: FileCheck2,
      count: stats?.pending_approvals > 0 ? stats.pending_approvals : null,
      amber: true,
    },
    { id: "audit", label: "Audit Log", icon: ScrollText, count: stats?.total_logs ?? 0, amber: false },
  ];

  function renderBtn(tab) {
    const Icon = tab.icon;
    const active = activeTab === tab.id;
    return (
      <button
        key={tab.id}
        type="button"
        className={`nav-item ${active ? "active" : ""}`}
        onClick={() => onSelectTab(tab.id)}
        aria-current={active ? "page" : undefined}
      >
        <span className="nav-item-left">
          <Icon size={16} aria-hidden="true" />
          <span>{tab.label}</span>
        </span>
        {tab.count !== null && (
          <span className={`nav-count ${tab.amber ? "nav-count-amber" : ""}`}>{tab.count}</span>
        )}
      </button>
    );
  }

  return (
    <aside className="sidebar" aria-label="Main navigation">
      <div className="sidebar-brand">
        <div className="brand-lockup">
          <MoatlineLogo size={30} />
          <div>
            <div className="brand-name">moatline</div>
            <div className="brand-sub">{sandboxEnabled ? "Sandbox Mode" : "Zero-Trust Mode"}</div>
          </div>
        </div>
      </div>

      <nav className="sidebar-nav">
        <div className="nav-section">Console</div>
        {consoleTabs.map(renderBtn)}

        {sandboxEnabled && (
          <>
            <div className="nav-section" style={{ marginTop: "10px" }}>Testing</div>
            {renderBtn({ id: "lab", label: "Demo Lab", icon: FlaskConical, count: "SANDBOX", amber: false })}
          </>
        )}
      </nav>

      <div className="sidebar-footer">
        <span>SHA-256 Chain</span>
        <button type="button" className="btn btn-sm" onClick={onRefresh} disabled={refreshing}>
          <RefreshCw size={13} />
          <span>{refreshing ? "Syncing" : "Refresh"}</span>
        </button>
      </div>
    </aside>
  );
}
