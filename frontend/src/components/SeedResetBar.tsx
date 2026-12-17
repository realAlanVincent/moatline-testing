/*
 * Sandbox controls to Seed Demo Traffic or Reset the database cleanly.
 * Rendered as Step 1 at the top of LabPage.tsx.
 */

import { DatabaseZap, RotateCcw } from "lucide-react";
import { Badge } from "./Badge";

interface SeedResetBarProps {
  totalLogs: number;
  chainValid: boolean;
  seeding: boolean;
  resetting: boolean;
  onSeed: () => void;
  onReset: () => void;
}

export default function SeedResetBar({
  totalLogs,
  chainValid,
  seeding,
  resetting,
  onSeed,
  onReset,
}: SeedResetBarProps) {
  return (
    <section
      className="panel"
      style={{
        display: "flex",
        alignItems: "center",
        justifyContent: "space-between",
        gap: "12px",
        flexWrap: "wrap",
      }}
    >
      <div style={{ display: "grid", gap: "4px" }}>
        <div style={{ display: "flex", alignItems: "center", gap: "8px", flexWrap: "wrap" }}>
          <Badge tone="slate">Step 1</Badge>
          <strong>Sandbox Data Controls</strong>
          <Badge tone={chainValid ? "emerald" : "crimson"}>{chainValid ? "Chain Intact" : "Tampered"}</Badge>
        </div>
        <div className="muted" style={{ fontSize: "0.84rem" }}>
          {totalLogs} audit log{totalLogs === 1 ? "" : "s"} currently stored in the database.
        </div>
      </div>

      <div style={{ display: "flex", gap: "8px", flexWrap: "wrap" }}>
        <button type="button" className="btn btn-primary" onClick={onSeed} disabled={seeding || resetting}>
          <DatabaseZap size={15} className={seeding ? "spin-icon" : ""} />
          <span>{seeding ? "Seeding..." : "Seed Demo Traffic"}</span>
        </button>
        <button type="button" className="btn btn-crimson" onClick={onReset} disabled={seeding || resetting}>
          <RotateCcw size={15} className={resetting ? "spin-icon" : ""} />
          <span>{resetting ? "Resetting..." : "Reset DB"}</span>
        </button>
      </div>
    </section>
  );
}
