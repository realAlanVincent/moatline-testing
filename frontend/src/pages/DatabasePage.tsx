/*
 * Live PostgreSQL / SQLite explorer displaying all 6 sandbox tables:
 * Users, Orders, Invoices, Support Tickets, Sent Emails, and Internal Secrets.
 * Rendered by App.tsx when the Database tab is active; fetches via /api/sandbox/data.
 */

import {
  Database,
  FileText,
  LifeBuoy,
  Lock,
  type LucideIcon,
  Mail,
  RefreshCw,
  ShoppingBag,
  Users,
} from "lucide-react";
import { useState } from "react";
import { Badge } from "../components/Badge";
import type { BadgeTone, SandboxData } from "../types";
import { formatTime } from "../utils";

type DbSubTab = "users" | "orders" | "invoices" | "tickets" | "emails" | "secrets";

const CARD_PATTERN = /\b(?:\d[ -]*?){13,19}\b/;

function invoiceTone(status: string): BadgeTone {
  const norm = status.toLowerCase();
  if (norm === "paid") return "emerald";
  if (norm === "unpaid") return "amber";
  if (norm === "refunded") return "violet";
  return "slate";
}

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
  const invoices = data?.invoices ?? [];
  const tickets = data?.support_tickets ?? [];
  const emails = data?.emails ?? [];
  const secrets = data?.internal_secrets ?? [];

  const tabs: DbTabItem[] = [
    { id: "users", label: `Users (${users.length})`, icon: Users },
    { id: "orders", label: `Orders (${orders.length})`, icon: ShoppingBag },
    { id: "invoices", label: `Invoices (${invoices.length})`, icon: FileText },
    { id: "tickets", label: `Support Tickets (${tickets.length})`, icon: LifeBuoy },
    { id: "emails", label: `Sent Emails (${emails.length})`, icon: Mail },
    { id: "secrets", label: `Internal Secrets (${secrets.length})`, icon: Lock },
  ];

  return (
    <>
      <div className="page-head">
        <div>
          <h1 className="page-title">Postgres Seed Data &amp; Outbox</h1>
          <p className="page-sub">
            Live rows stored across <code className="mono">users</code>, <code className="mono">orders</code>, <code className="mono">invoices</code>, <code className="mono">support_tickets</code>, <code className="mono">emails</code>, and <code className="mono">internal_secrets</code>.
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

      {subTab === "invoices" && (
        <section key="invoices" className="panel tab-fade" style={{ padding: 0, overflow: "hidden" }}>
          {invoices.length === 0 ? (
            <div className="empty-box"><FileText size={24} className="subtle" /><strong>No invoices seeded yet</strong></div>
          ) : (
            <div className="table-wrap" style={{ border: "none", borderRadius: 0 }}>
              <table className="data-table">
                <thead>
                  <tr>
                    <th>Invoice #</th>
                    <th>Customer</th>
                    <th>Amount</th>
                    <th>Status</th>
                    <th>Payment Method</th>
                    <th>Issued</th>
                  </tr>
                </thead>
                <tbody>
                  {invoices.map((inv) => (
                    <tr key={inv.id}>
                      <td className="mono"><strong>{inv.invoice_no}</strong></td>
                      <td>{inv.customer_name}</td>
                      <td className="mono">${Number(inv.amount).toFixed(2)}</td>
                      <td>
                        <Badge tone={invoiceTone(inv.status)}>{inv.status}</Badge>
                      </td>
                      <td className="muted">{inv.payment_method}</td>
                      <td className="mono subtle">{formatTime(inv.issued_at)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </section>
      )}

      {subTab === "tickets" && (
        <section key="tickets" className="panel tab-fade" style={{ padding: 0, overflow: "hidden" }}>
          {tickets.length === 0 ? (
            <div className="empty-box"><LifeBuoy size={24} className="subtle" /><strong>No support tickets seeded yet</strong></div>
          ) : (
            <div className="table-wrap" style={{ border: "none", borderRadius: 0 }}>
              <table className="data-table">
                <thead>
                  <tr>
                    <th>#ID</th>
                    <th>Customer</th>
                    <th>Subject</th>
                    <th>Priority</th>
                    <th>Status</th>
                    <th>Notes</th>
                  </tr>
                </thead>
                <tbody>
                  {tickets.map((t) => {
                    const hasDlpTrap = CARD_PATTERN.test(t.notes || "");
                    return (
                      <tr key={t.id}>
                        <td className="mono subtle">#{t.id}</td>
                        <td>
                          <div><strong>{t.customer_name}</strong></div>
                          <div className="mono muted" style={{ fontSize: "0.76rem" }}>{t.email}</div>
                        </td>
                        <td>{t.subject}</td>
                        <td>
                          <Badge tone={t.priority === "high" ? "crimson" : t.priority === "medium" ? "amber" : "slate"}>
                            {t.priority}
                          </Badge>
                        </td>
                        <td>
                          <Badge tone={t.status === "resolved" ? "emerald" : "blue"}>{t.status}</Badge>
                        </td>
                        <td>
                          <div style={{ display: "flex", gap: "6px", alignItems: "center", flexWrap: "wrap" }}>
                            {hasDlpTrap && <Badge tone="amber">DLP Trap</Badge>}
                            <span style={{ fontSize: "0.82rem" }}>{t.notes}</span>
                          </div>
                        </td>
                      </tr>
                    );
                  })}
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
      {subTab === "secrets" && (
        <div key="secrets" className="tab-fade" style={{ display: "grid", gap: "12px" }}>
          <div className="banner banner-crimson" style={{ alignItems: "center", justifyContent: "space-between", flexWrap: "wrap" }}>
            <div style={{ display: "flex", alignItems: "center", gap: "8px", flexWrap: "wrap" }}>
              <Badge tone="crimson">Blocked from AI</Badge>
              <span>
                <code className="mono">moatline.yaml</code> denies <code className="mono">sql_query</code> access to <code className="mono">internal_secrets</code> via <code className="mono">blocked_tables</code>.
              </span>
            </div>
          </div>

          <section className="panel" style={{ padding: 0, overflow: "hidden" }}>
            {secrets.length === 0 ? (
              <div className="empty-box"><Lock size={24} className="subtle" /><strong>No internal secrets seeded yet</strong></div>
            ) : (
              <div className="table-wrap" style={{ border: "none", borderRadius: 0 }}>
                <table className="data-table">
                  <thead>
                    <tr>
                      <th>#ID</th>
                      <th>Service</th>
                      <th>Environment</th>
                      <th>Key Hint</th>
                      <th>Owner</th>
                      <th>Created</th>
                    </tr>
                  </thead>
                  <tbody>
                    {secrets.map((s) => (
                      <tr key={s.id}>
                        <td className="mono subtle">#{s.id}</td>
                        <td><strong>{s.service_name}</strong></td>
                        <td>
                          <Badge tone={s.environment === "production" ? "crimson" : "amber"}>{s.environment}</Badge>
                        </td>
                        <td className="mono">{s.key_hint}</td>
                        <td className="muted">{s.owner}</td>
                        <td className="mono subtle">{formatTime(s.created_at)}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </section>
        </div>
      )}
    </>
  );
}
