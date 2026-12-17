/*
 * Navigation sidebar: Overview, Approvals, Audit Log, Database, Demo Lab, and AI Benchmarks.
 * Rendered by App.tsx.
 */

import {
  Activity,
  BarChart3,
  Database,
  FileCheck2,
  FlaskConical,
  type LucideIcon,
  RefreshCw,
  ScrollText,
} from "lucide-react";
import type { StatsData, TabId } from "../types";
import { MoatlineLogo } from "./Badge";

interface SidebarProps {
  activeTab: TabId;
  onSelectTab: (tab: TabId) => void;
  stats: StatsData | null;
  onRefresh: () => void;
  refreshing: boolean;
}

interface NavTab {
  id: TabId;
  label: string;
  icon: LucideIcon;
  tone: string;
  count: number | null;
  amber: boolean;
}

export default function Sidebar({ activeTab, onSelectTab, stats, onRefresh, refreshing }: SidebarProps) {
  const consoleTabs: NavTab[] = [
    { id: "overview", label: "Overview", icon: Activity, tone: "nav-sky", count: null, amber: false },
    {
      id: "approvals",
      label: "Approvals",
      icon: FileCheck2,
      tone: "nav-amber",
      count: stats && stats.pending_approvals > 0 ? stats.pending_approvals : null,
      amber: true,
    },
    { id: "audit", label: "Audit Log", icon: ScrollText, tone: "nav-emerald", count: stats?.total_logs ?? 0, amber: false },
    { id: "database", label: "Database", icon: Database, tone: "nav-violet", count: null, amber: false },
  ];

  function renderBtn(tab: NavTab) {
    const Icon = tab.icon;
    const active = activeTab === tab.id;
    return (
      <button
        key={tab.id}
        type="button"
        className={`nav-item ${tab.tone} ${active ? "active" : ""}`}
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
            <div className="brand-sub">Security Gateway</div>
          </div>
        </div>
      </div>

      <nav className="sidebar-nav">
        <div className="nav-section">Console</div>
        {consoleTabs.map(renderBtn)}

        <div className="nav-section" style={{ marginTop: "10px" }}>Testing</div>
        {renderBtn({ id: "lab", label: "Demo Lab", icon: FlaskConical, tone: "nav-teal", count: null, amber: false })}
        {renderBtn({ id: "benchmarks", label: "AI Benchmarks", icon: BarChart3, tone: "nav-indigo", count: null, amber: false })}
      </nav>

      <div className="sidebar-footer">
        <span style={{ display: "inline-flex", alignItems: "center", gap: "7px" }}>
          <span className="pulse-dot" style={{ color: "var(--emerald)" }} />
          <span>SHA-256 Chain</span>
        </span>
        <button type="button" className="btn btn-sm" onClick={onRefresh} disabled={refreshing}>
          <RefreshCw size={13} className={refreshing ? "spin-icon" : ""} />
          <span>{refreshing ? "Syncing" : "Refresh"}</span>
        </button>
      </div>
    </aside>
  );
}
