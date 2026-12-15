/*
 * Glassmorphic top bar with live ACTIVE/HALTED badge, Verify Chain button, theme switch, API key input, and Kill Switch.
 * Rendered at the top of the workspace column in App.jsx.
 */

import { KeyRound, Moon, Power, ShieldAlert, ShieldCheck, Sun } from "lucide-react";
import { useState } from "react";
import { Badge } from "./Badge";

const TITLES = { overview: "Security Overview", approvals: "HITL Approvals", audit: "Audit Log", database: "Database & Emails", lab: "Demo Lab" };

export default function TopBar({
  activeTab, status, chainResult, verifying, killUpdating,
  apiKey, theme, onVerifyChain, onToggleKillSwitch, onSaveApiKey, onToggleTheme,
}) {
  const [showKeyInput, setShowKeyInput] = useState(false);
  const [draftKey, setDraftKey] = useState(apiKey || "");

  const online = status?.status === "ok";
  const killed = Boolean(status?.killed);
  const authNeeded = Boolean(status?.auth_required);

  const healthTone = !online ? "slate" : killed ? "crimson" : "emerald";
  const healthLabel = status === null ? "CONNECTING" : !online ? "OFFLINE" : killed ? "HALTED" : "ACTIVE";

  const tamperedCount = chainResult?.tampered_ids?.length ?? (chainResult?.broken_id ? 1 : 0);
  const chainTone = !chainResult ? "slate" : chainResult.valid ? "emerald" : "crimson";
  const chainLabel = verifying
    ? "Verifying..."
    : !chainResult
    ? "Verify Chain"
    : chainResult.valid
    ? `Chain Intact (${chainResult.total_logs})`
    : tamperedCount > 1
    ? `Tampered (${tamperedCount} rows)`
    : `Tampered #${chainResult.broken_id}`;

  function handleSaveKey(e) {
    e.preventDefault();
    onSaveApiKey(draftKey);
    setShowKeyInput(false);
  }

  return (
    <header className="topbar">
      <div className="topbar-group">
        <strong style={{ fontSize: "0.98rem", letterSpacing: "-0.01em" }}>{TITLES[activeTab] || "moatline"}</strong>
        <Badge tone={healthTone} pulse={online && !killed}>{healthLabel}</Badge>
      </div>

      <div className="topbar-group">
        <button
          type="button"
          className={`btn btn-sm ${chainTone === "crimson" ? "btn-crimson" : chainTone === "emerald" ? "btn-emerald" : ""}`}
          onClick={onVerifyChain}
          disabled={!online || verifying}
          title="Recompute SHA-256 hashes from GENESIS"
        >
          {chainResult && !chainResult.valid ? <ShieldAlert size={14} /> : <ShieldCheck size={14} />}
          <span>{chainLabel}</span>
        </button>

        {(authNeeded || apiKey || showKeyInput) && (
          showKeyInput ? (
            <form onSubmit={handleSaveKey} className="topbar-group" style={{ gap: "6px" }}>
              <input
                id="api-key-input" name="api_key" type="password" className="input mono"
                style={{ width: "165px", padding: "5px 8px" }} placeholder="X-API-Key..."
                value={draftKey} onChange={(e) => setDraftKey(e.target.value)} aria-label="Operator API Key" autoFocus
              />
              <button type="submit" className="btn btn-sm btn-primary">Save</button>
              <button type="button" className="btn btn-sm" onClick={() => setShowKeyInput(false)}>Cancel</button>
            </form>
          ) : (
            <button
              type="button" className={`btn btn-sm ${authNeeded && !apiKey ? "btn-amber" : ""}`}
              onClick={() => { setDraftKey(apiKey || ""); setShowKeyInput(true); }} title="Set X-API-Key"
            >
              <KeyRound size={14} />
              <span>{apiKey ? "Key Set" : "API Key"}</span>
            </button>
          )
        )}

        <button
          type="button" className="btn btn-sm" onClick={onToggleTheme}
          title={theme === "dark" ? "Switch to Light Mode" : "Switch to Dark Mode"}
          aria-label={theme === "dark" ? "Switch to Light Mode" : "Switch to Dark Mode"}
        >
          {theme === "dark" ? <Sun size={14} /> : <Moon size={14} />}
        </button>

        <button
          type="button"
          className={`btn btn-sm ${killed ? "btn-crimson-solid" : "btn-crimson"}`}
          onClick={() => onToggleKillSwitch(!killed)}
          disabled={!online || killUpdating}
        >
          <Power size={14} />
          <span>{killed ? "Kill Switch: ON" : "Kill Switch"}</span>
        </button>
      </div>
    </header>
  );
}
