/*
 * Reusable semantic Badge pill, CopyButton, and Moatline shield SVG logo.
 * Imported by TopBar, Sidebar, LogModal, and all 4 page views.
 */

import { Check, Copy } from "lucide-react";
import { useEffect, useState } from "react";

export function MoatlineLogo({ size = 28 }) {
  return (
    <svg className="logo-glow" width={size} height={size} viewBox="0 0 32 32" fill="none" aria-hidden="true">
      <rect width="32" height="32" rx="8" fill="#f0f9ff" stroke="#bae6fd" strokeWidth="1" />
      <path
        d="M16 4.5L6.5 8.2v6.9c0 6.1 4.1 11.4 9.5 12.9 5.4-1.5 9.5-6.8 9.5-12.9V8.2L16 4.5z"
        fill="#ffffff" stroke="#0284c7" strokeWidth="1.75" strokeLinejoin="round"
      />
      <path d="M11.5 19.5v-5.8a4.5 4.5 0 0 1 9 0v5.8" stroke="#059669" strokeWidth="1.9" strokeLinecap="round" />
      <path d="M9.75 19.5h12.5" stroke="#0f172a" strokeWidth="1.75" strokeLinecap="round" />
      <circle cx="16" cy="14.2" r="1.6" fill="#059669" />
    </svg>
  );
}

export function Badge({ tone = "slate", pulse = false, children }) {
  return (
    <span className={`badge badge-${tone}`}>
      {pulse && <span className="pulse-dot" />}
      {children}
    </span>
  );
}

export function CountUp({ value = 0, duration = 520 }) {
  const target = Number(value) || 0;
  const [display, setDisplay] = useState(0);

  useEffect(() => {
    let raf = 0;
    const start = performance.now();
    const tick = (now) => {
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

export function CopyButton({ text, label = "Copy" }) {
  const [copied, setCopied] = useState(false);

  async function onCopy(e) {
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
