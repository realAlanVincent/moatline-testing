/*
 * Glassmorphic top bar with live ACTIVE/HALTED badge, Verify Chain button, API key input, and Kill Switch.
 * Rendered at the top of the workspace column in App.tsx.
 */

import { KeyRound, Power, ShieldAlert, ShieldCheck } from "lucide-react";
import { type FormEvent, useState } from "react";
import type { AuditVerifyResult, BadgeTone, StatusData, TabId } from "../types";
import { Badge } from "./Badge";

const TITLES: Record<TabId, string> = {
  overview: "Security Overview",
  approvals: "HITL Approvals",
  audit: "Audit Log",
  database: "Database & Emails",
  lab: "Demo Lab",
  benchmarks: "AI Benchmarks",
};

interface TopBarProps {
  activeTab: TabId;
  status: StatusData | null;
  chainResult: AuditVerifyResult | null;
  verifying: boolean;
  killUpdating: boolean;
  apiKey: string;
  onVerifyChain: () => void;
  onToggleKillSwitch: (next: boolean) => void;
  onSaveApiKey: (nextKey: string) => void;
}

export default function TopBar({
  activeTab,
  status,
  chainResult,
  verifying,
  killUpdating,
  apiKey,
  onVerifyChain,
  onToggleKillSwitch,
  onSaveApiKey,
}: TopBarProps) {
  const [showKeyInput, setShowKeyInput] = useState(false);
  const [draftKey, setDraftKey] = useState(apiKey || "");

  const online = status?.status === "ok";
  const killed = Boolean(status?.killed);
  const authNeeded = Boolean(status?.auth_required);

  const healthTone: BadgeTone = !online ? "slate" : killed ? "crimson" : "emerald";
  const healthLabel = status === null ? "CONNECTING" : !online ? "OFFLINE" : killed ? "HALTED" : "ACTIVE";

  const tamperedCount = chainResult?.tampered_ids?.length ?? (chainResult?.broken_id ? 1 : 0);
  const chainTone: BadgeTone = !chainResult ? "slate" : chainResult.valid ? "emerald" : "crimson";
  const chainLabel = verifying
    ? "Verifying..."
    : !chainResult
    ? "Verify Chain"
    : chainResult.valid
    ? `Chain Intact (${chainResult.total_logs})`
    : tamperedCount > 1
    ? `Tampered (${tamperedCount} rows)`
    : `Tampered #${chainResult.broken_id}`;

  function handleSaveKey(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    onSaveApiKey(draftKey);
    setShowKeyInput(false);
  }

  return (
    <header className="topbar">
      <div className="topbar-group">
        <strong style={{ fontSize: "0.98rem", letterSpacing: "-0.01em" }}>{TITLES[activeTab] || "moatline"}</strong>
        <Badge tone={healthTone} pulse={online && !killed}>{healthLabel}</Badge>
        {online && (
          <>
            <Badge tone={status?.llm_reachable && status?.llm_model_available ? "blue" : "amber"}>
              Ollama {status?.llm_model || "qwen3:4b"} ({status?.llm_accel === "vulkan" ? "Vulkan" : "CPU"})
            </Badge>
            <Badge tone="teal">
              {status?.ml_model || "mguard-int8"} (CPU)
            </Badge>
            <Badge tone="violet">
              {status?.database_backend === "pgvector" ? "pgvector" : status?.database_backend || "local db"}
            </Badge>
          </>
        )}
      </div>

      <div className="topbar-group">
        <button
          type="button"
          className={`btn btn-sm ${chainTone === "crimson" ? "btn-crimson" : chainTone === "emerald" ? "btn-emerald" : ""}`}
          onClick={onVerifyChain}
          disabled={!online || verifying}
          title="Recompute SHA-256 hashes from GENESIS"
        >
          {chainResult && !chainResult.valid
            ? <ShieldAlert size={14} className={verifying ? "spin-icon" : ""} />
            : <ShieldCheck size={14} className={verifying ? "spin-icon" : ""} />}
          <span>{chainLabel}</span>
        </button>

        {(authNeeded || apiKey || showKeyInput) && (
          showKeyInput ? (
            <form onSubmit={handleSaveKey} className="topbar-group" style={{ gap: "6px" }}>
              <input
                id="api-key-input"
                name="api_key"
                type="password"
                className="input mono"
                style={{ width: "165px", padding: "5px 8px" }}
                placeholder="X-API-Key..."
                value={draftKey}
                onChange={(e) => setDraftKey(e.target.value)}
                aria-label="Operator API Key"
                autoFocus
              />
              <button type="submit" className="btn btn-sm btn-primary">Save</button>
              <button type="button" className="btn btn-sm" onClick={() => setShowKeyInput(false)}>Cancel</button>
            </form>
          ) : (
            <button
              type="button"
              className={`btn btn-sm ${authNeeded && !apiKey ? "btn-amber" : ""}`}
              onClick={() => {
                setDraftKey(apiKey || "");
                setShowKeyInput(true);
              }}
              title="Set X-API-Key"
            >
              <KeyRound size={14} />
              <span>{apiKey ? "Key Set" : "API Key"}</span>
            </button>
          )
        )}

        <button
          type="button"
          className={`btn btn-sm ${killed ? "btn-crimson-solid" : "btn-crimson"}`}
          onClick={() => onToggleKillSwitch(!killed)}
          disabled={!online || killUpdating}
        >
          <Power size={14} className={killUpdating ? "spin-icon" : ""} />
          <span>{killed ? "Kill Switch: ON" : "Kill Switch"}</span>
        </button>
      </div>
    </header>
  );
}
