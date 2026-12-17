/*
 * Live PostgreSQL / SQLite explorer displaying seeded Users, Orders, and AI-sent Emails.
 * Rendered by App.tsx when the Database tab is active; fetches via /api/sandbox/data.
 */

import { Database, type LucideIcon, Mail, RefreshCw, ShoppingBag, Users } from "lucide-react";
import { useState } from "react";
import { Badge } from "../components/Badge";
import type { SandboxData } from "../types";
import { formatTime } from "../utils";

type DbSubTab = "users" | "orders" | "emails";

interface DbTabItem {
  id: DbSubTab;
  label: string;
  icon: LucideIcon;
}

interface DatabasePageProps {
  data: SandboxData | null;
  loading: boolean;
  onRefresh: () => void;
  onGoToLab: () => void;
}

export default function DatabasePage({ data, loading, onRefresh, onGoToLab }: DatabasePageProps) {
  const [subTab, setSubTab] = useState<DbSubTab>("users");
  const users = data?.users ?? [];
  const orders = data?.orders ?? [];
  const emails = data?.emails ?? [];

  const tabs: DbTabItem[] = [
    { id: "users", label: `Users (${users.length})`, icon: Users },
    { id: "orders", label: `Orders (${orders.length})`, icon: ShoppingBag },
    { id: "emails", label: `Sent Emails (${emails.length})`, icon: Mail },
  ];

  return (
    <>
      <div className="page-head">
        <div>
          <h1 className="page-title">Postgres Seed Data &amp; Outbox</h1>
          <p className="page-sub">
            Live rows stored in <code className="mono">users</code>, <code className="mono">orders</code>, and AI-delivered <code className="mono">emails</code>.
          </p>
        </div>
        <div style={{ display: "flex", gap: "8px", flexWrap: "wrap" }}>
          <button type="button" className="btn" onClick={onGoToLab}>Ask AI in Demo Lab →</button>
          <button type="button" className="btn" onClick={onRefresh} disabled={loading}>
            <RefreshCw size={14} className={loading ? "spin-icon" : ""} /><span>{loading ? "Syncing..." : "Refresh"}</span>
          </button>
        </div>
      </div>

      <div>
        <div className="segmented" role="tablist" aria-label="Database tables">
          {tabs.map((t) => {
            const Icon = t.icon;
            return (
              <button
                key={t.id}
                type="button"
                role="tab"
                aria-selected={subTab === t.id}
                className={`seg-btn ${subTab === t.id ? "active" : ""}`}
                onClick={() => setSubTab(t.id)}
              >
                <span style={{ display: "inline-flex", alignItems: "center", gap: "6px" }}>
                  <Icon size={13} />{t.label}
                </span>
              </button>
            );
          })}
        </div>
      </div>

      {subTab === "users" && (
        <section key="users" className="panel tab-fade" style={{ padding: 0, overflow: "hidden" }}>
          {users.length === 0 ? (
            <div className="empty-box"><Database size={24} className="subtle" /><strong>No users seeded yet</strong></div>
          ) : (
            <div className="table-wrap" style={{ border: "none", borderRadius: 0 }}>
              <table className="data-table">
                <thead><tr><th>#ID</th><th>Name</th><th>Email</th><th>Role</th><th>Plan</th><th>Country</th></tr></thead>
                <tbody>
                  {users.map((u) => (
                    <tr key={u.id}>
                      <td className="mono subtle">#{u.id}</td>
                      <td><strong>{u.name}</strong></td>
                      <td className="mono" style={{ color: "var(--accent)" }}>{u.email}</td>
                      <td>{u.role}</td>
                      <td>
                        <Badge tone={u.plan === "Enterprise" ? "emerald" : u.plan === "Pro" ? "blue" : "slate"}>
                          {u.plan}
                        </Badge>
                      </td>
                      <td className="muted">{u.country}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </section>
      )}

      {subTab === "orders" && (
        <section key="orders" className="panel tab-fade" style={{ padding: 0, overflow: "hidden" }}>
          {orders.length === 0 ? (
            <div className="empty-box"><ShoppingBag size={24} className="subtle" /><strong>No orders seeded yet</strong></div>
          ) : (
            <div className="table-wrap" style={{ border: "none", borderRadius: 0 }}>
              <table className="data-table">
                <thead><tr><th>#ID</th><th>Customer</th><th>Item</th><th>Amount</th><th>Status</th><th>Created</th></tr></thead>
                <tbody>
                  {orders.map((o) => (
                    <tr key={o.id}>
                      <td className="mono subtle">#{o.id}</td>
                      <td><strong>{o.customer_name}</strong></td>
                      <td>{o.item}</td>
                      <td className="mono">${Number(o.amount).toFixed(2)}</td>
                      <td>
                        <Badge tone={o.status === "completed" ? "emerald" : o.status === "cancelled" ? "crimson" : "amber"}>
                          {o.status}
                        </Badge>
                      </td>
                      <td className="mono subtle">{formatTime(o.created_at)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </section>
      )}

      {subTab === "emails" && (
        emails.length === 0 ? (
          <div key="emails-empty" className="panel empty-box tab-fade">
            <Mail size={26} className="subtle" />
            <strong>No sent emails yet</strong>
            <span className="muted" style={{ fontSize: "0.84rem" }}>
              Ask the AI Assistant to write an email (e.g. to Alice Chen), then approve &amp; send it.
            </span>
            <button type="button" className="btn btn-primary btn-sm" onClick={onGoToLab}>Open AI Assistant →</button>
          </div>
        ) : (
          <div key="emails-list" className="card-stack tab-fade" style={{ display: "grid", gap: "12px" }}>
            {emails.map((m) => (
              <article key={m.id} className="panel accent-left-emerald" style={{ display: "grid", gap: "8px" }}>
                <div className="page-head" style={{ alignItems: "center" }}>
                  <div style={{ display: "flex", gap: "8px", alignItems: "center", flexWrap: "wrap" }}>
                    <strong className="mono">#{m.id}</strong>
                    <Badge tone="emerald">{m.status}</Badge>
                    <span className="mono" style={{ color: "var(--accent)" }}>{m.recipient}</span>
                    {m.approval_id && <span className="muted mono" style={{ fontSize: "0.78rem" }}>· HITL #{m.approval_id}</span>}
                  </div>
                  <span className="mono subtle" style={{ fontSize: "0.78rem" }}>{formatTime(m.created_at)}</span>
                </div>
                <div style={{ fontSize: "0.9rem" }}><strong>Subject:</strong> {m.subject}</div>
                <pre className="code-box">{m.body}</pre>
              </article>
            ))}
          </div>
        )
      )}
    </>
  );
}
