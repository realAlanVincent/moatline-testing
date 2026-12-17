/*
 * Reusable semantic Badge pill, CopyButton, RiskMeter, CountUp, and Moatline shield SVG logo.
 * Imported by TopBar, Sidebar, LogModal, and page views.
 */

import { Check, Copy } from "lucide-react";
import { type MouseEvent, type ReactNode, useEffect, useState } from "react";
import type { BadgeTone, RiskBreakdown } from "../types";
import { parseBreakdown, riskTone } from "../utils";

interface MoatlineLogoProps {
  size?: number;
}

export function MoatlineLogo({ size = 28 }: MoatlineLogoProps) {
  return (
    <svg className="logo-glow" width={size} height={size} viewBox="0 0 32 32" fill="none" aria-hidden="true">
      <rect width="32" height="32" rx="8" fill="#f0f9ff" stroke="#bae6fd" strokeWidth="1" />
      <path
        d="M16 4.5L6.5 8.2v6.9c0 6.1 4.1 11.4 9.5 12.9 5.4-1.5 9.5-6.8 9.5-12.9V8.2L16 4.5z"
        fill="#ffffff"
        stroke="#0284c7"
        strokeWidth="1.75"
        strokeLinejoin="round"
      />
      <path d="M11.5 19.5v-5.8a4.5 4.5 0 0 1 9 0v5.8" stroke="#059669" strokeWidth="1.9" strokeLinecap="round" />
      <path d="M9.75 19.5h12.5" stroke="#0f172a" strokeWidth="1.75" strokeLinecap="round" />
      <circle cx="16" cy="14.2" r="1.6" fill="#059669" />
    </svg>
  );
}

interface BadgeProps {
  tone?: BadgeTone;
  pulse?: boolean;
  children: ReactNode;
}

export function Badge({ tone = "slate", pulse = false, children }: BadgeProps) {
  return (
    <span className={`badge badge-${tone}`}>
      {pulse && <span className="pulse-dot" />}
      {children}
    </span>
  );
}

interface CountUpProps {
  value?: number;
  duration?: number;
}

export function CountUp({ value = 0, duration = 520 }: CountUpProps) {
  const target = Number(value) || 0;
  const [display, setDisplay] = useState(0);

  useEffect(() => {
    let raf = 0;
    const start = performance.now();
    const tick = (now: number) => {
      const progress = Math.min(1, (now - start) / duration);
      const eased = 1 - Math.pow(1 - progress, 3);
      setDisplay(Math.round(target * eased));
      if (progress < 1) raf = window.requestAnimationFrame(tick);
    };
    raf = window.requestAnimationFrame(tick);
    return () => window.cancelAnimationFrame(raf);
  }, [target, duration]);

  return <>{display}</>;
}

interface CopyButtonProps {
  text?: string | null;
  label?: string;
}

export function CopyButton({ text, label = "Copy" }: CopyButtonProps) {
  const [copied, setCopied] = useState(false);

  async function onCopy(e: MouseEvent<HTMLButtonElement>) {
    e.stopPropagation();
    try {
      await navigator.clipboard.writeText(String(text || ""));
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1400);
    } catch {
      // ignore clipboard errors
    }
  }

  return (
    <button type="button" className={`btn btn-sm ${copied ? "copy-pop" : ""}`} onClick={onCopy} disabled={!text}>
      {copied ? <Check size={12} /> : <Copy size={12} />}
      <span>{copied ? "Copied" : label}</span>
    </button>
  );
}

interface RiskMeterProps {
  score?: number;
  breakdown?: RiskBreakdown | string | null;
  compact?: boolean;
}

export function RiskMeter({ score = 0, breakdown = null, compact = false }: RiskMeterProps) {
  const clamped = Math.max(0, Math.min(100, Math.round(Number(score ?? 0))));
  const tone = riskTone(clamped);
  const bd = parseBreakdown(breakdown);
  const hasBreakdown = Object.keys(bd).length > 0;
  const pct = (val: unknown) => `${Math.round(Math.max(0, Math.min(1, Number(val ?? 0))) * 100)}%`;
  const hasDeberta = bd.ml_deberta !== null && bd.ml_deberta !== undefined;
  const mlModelLabel =
    typeof bd.ml_model === "string" && bd.ml_model.startsWith("local:")
      ? bd.ml_model.includes("tfidf")
        ? "TF-IDF"
        : bd.ml_model.includes("v2")
        ? "mGuard v2"
        : "ONNX Transformer"
      : typeof bd.ml_model === "string" && bd.ml_model
      ? bd.ml_model
      : "ONNX Transformer";
  const piiEntities = Array.isArray(bd.pii_entities) ? bd.pii_entities : [];
  const recentBlocks = Number(bd.recent_blocks ?? 0);

  return (
    <div className="risk-meter">
      <div className="risk-meter-head">
        <Badge tone={tone}>Risk {clamped}/100</Badge>
        <div className="risk-bar-track" aria-label={`Risk score ${clamped} out of 100`}>
          <div className="risk-bar-fill" style={{ width: `${clamped}%`, background: `var(--${tone})` }} />
        </div>
      </div>

      {!compact && hasBreakdown && (
        <div className="risk-pills">
          <span className="risk-pill">TF-IDF: {pct(bd.ml_tfidf)}</span>
          <span className="risk-pill">
            {mlModelLabel}: {hasDeberta ? pct(bd.ml_deberta) : "Skipped (fast-path)"}
          </span>
          <span className="risk-pill">
            PII NER: {pct(bd.pii_risk)}
            {piiEntities.length > 0 && ` (${piiEntities.join(", ")})`}
          </span>
          <span className="risk-pill">
            Behavior: {pct(bd.behavior_risk)}
            {recentBlocks > 0 && ` (${recentBlocks} recent ${recentBlocks === 1 ? "block" : "blocks"})`}
          </span>
        </div>
      )}
    </div>
  );
}
