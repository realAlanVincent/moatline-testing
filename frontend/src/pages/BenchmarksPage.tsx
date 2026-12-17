/*
 * Live AI Benchmarks page powered by GET /api/benchmarks.
 * Displays 5-engine prompt-injection comparison, Smart Cascade confusion matrix & risk routing,
 * and Context-Aware PII comparison (Old Regex vs. Presidio + spaCy NER).
 */

import { RefreshCw } from "lucide-react";
import { Badge } from "../components/Badge";
import type { BenchmarkEngineMetrics, BenchmarksData } from "../types";

const fmtPct = (v: number | undefined): string => (typeof v === "number" ? `${(v * 100).toFixed(1)}%` : "—");
const fmtNum = (v: number | undefined, d = 3): string => (typeof v === "number" ? v.toFixed(d) : "—");
const fmtMs = (v: number | undefined): string => (typeof v === "number" ? `${v.toFixed(1)} ms` : "—");

interface MiniBarProps {
  value: number | undefined;
  color?: string;
}

function MiniBar({ value, color = "var(--accent)" }: MiniBarProps) {
  const pct = typeof value === "number" ? Math.max(0, Math.min(100, value * 100)) : 0;
  return (
    <div style={{ display: "flex", alignItems: "center", gap: "8px", minWidth: "110px" }}>
      <div
        style={{
          flex: 1,
          height: "6px",
          borderRadius: "999px",
          background: "var(--bg-muted, rgba(148, 163, 184, 0.2))",
          overflow: "hidden",
        }}
      >
        <div
          style={{
            width: `${pct}%`,
            height: "100%",
            borderRadius: "999px",
            background: color,
            transition: "width 0.3s ease",
          }}
        />
      </div>
      <span style={{ fontVariantNumeric: "tabular-nums", minWidth: "42px", textAlign: "right" }}>
        {fmtNum(value)}
      </span>
    </div>
  );
}

interface BenchmarksPageProps {
  data: BenchmarksData | null;
  loading: boolean;
  onRefresh: () => void;
}

export default function BenchmarksPage({ data, loading, onRefresh }: BenchmarksPageProps) {
  if (loading && !data) {
    return (
      <div className="panel">
        <div className="empty-box">Loading AI benchmark results…</div>
      </div>
    );
  }

  const regex = data?.regex_baseline;
  const tfidf = data?.tfidf_ml_baseline;
  const onnx = data?.transformer_onnx_baseline;
  const hybridFull = data?.hybrid_cascade_benchmark?.hybrid_full;
  const cascade = data?.hybrid_cascade_benchmark?.hybrid_cascade;
  const pii = data?.pii_comparison;

  const hasAny = Boolean(regex || tfidf || onnx || hybridFull || cascade || pii);
  if (!hasAny) {
    return (
      <div className="panel">
        <div className="empty-box">
          No benchmark result files found in <code>backend/benchmarks/results/</code>.
        </div>
      </div>
    );
  }

  const numSamples =
    data?.hybrid_cascade_benchmark?.num_samples ??
    tfidf?.num_samples ??
    regex?.num_samples ??
    116;

  const engines: { name: string; row: BenchmarkEngineMetrics | undefined; recommended: boolean }[] = [
    { name: "Regex Baseline", row: regex, recommended: false },
    { name: "TF-IDF + LogReg (Trained)", row: tfidf, recommended: false },
    { name: "DeBERTa-v3 ONNX", row: onnx, recommended: false },
    { name: "Hybrid Full (Noisy-OR)", row: hybridFull, recommended: false },
    { name: "Hybrid Smart Cascade", row: cascade, recommended: true },
  ];

  const cm = cascade?.confusion_matrix;
  const bands = cascade?.risk_bands;
  const bandTotal =
    (bands?.low_0_34 ?? 0) + (bands?.medium_35_69 ?? 0) + (bands?.high_70_100 ?? 0) || numSamples;

  const lowPct = ((bands?.low_0_34 ?? 0) / bandTotal) * 100;
  const medPct = ((bands?.medium_35_69 ?? 0) / bandTotal) * 100;
  const highPct = ((bands?.high_70_100 ?? 0) / bandTotal) * 100;

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: "18px" }}>
      {/* Top KPI Strip */}
      <div className="kpi-grid">
        <div className="kpi-card">
          <div className="kpi-label">Best F1-Score</div>
          <div className="kpi-value">{fmtNum(cascade?.f1_score)}</div>
          <div className="kpi-sub">
            Hybrid Smart Cascade (up from {fmtNum(regex?.f1_score)} Regex)
          </div>
        </div>

        <div className="kpi-card">
          <div className="kpi-label">Best Recall &amp; ROC-AUC</div>
          <div className="kpi-value">{fmtPct(cascade?.recall)}</div>
          <div className="kpi-sub">
            Recall · {fmtNum(cascade?.roc_auc)} ROC-AUC
          </div>
        </div>

        <div className="kpi-card">
          <div className="kpi-label">Latency Reduction</div>
          <div className="kpi-value">{fmtPct(cascade?.latency_reduction_vs_onnx)}</div>
          <div className="kpi-sub">
            {fmtMs(cascade?.latency_ms?.avg)} avg vs {fmtMs(onnx?.latency_ms?.avg)} DeBERTa
          </div>
        </div>

        <div className="kpi-card">
          <div className="kpi-label">Fast-Path Skip Rate</div>
          <div className="kpi-value">{fmtPct(cascade?.deberta_skip_rate)}</div>
          <div className="kpi-sub">
            Prompts resolved by TF-IDF without DeBERTa
          </div>
        </div>
      </div>

      {/* 5-Engine Prompt-Injection Comparison Table */}
      <div className="panel">
        <div className="panel-header" style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: "12px" }}>
          <div>
            <h2 className="panel-title" style={{ margin: 0 }}>
              5-Engine Prompt-Injection Comparison
            </h2>
            <p style={{ margin: "2px 0 0", fontSize: "0.82rem", color: "var(--text-muted)" }}>
              Dataset: <code>{data?.hybrid_cascade_benchmark?.dataset ?? "deepset/prompt-injections"}</code> (n={numSamples})
            </p>
          </div>
          <button type="button" className="btn btn-sm" onClick={onRefresh} disabled={loading}>
            <RefreshCw size={13} className={loading ? "spin-icon" : ""} />
            <span>Refresh</span>
          </button>
        </div>

        <div className="table-wrap">
          <table className="data-table">
            <thead>
              <tr>
                <th>Engine</th>
                <th>Accuracy</th>
                <th>Precision</th>
                <th>Recall</th>
                <th>F1-Score</th>
                <th>FPR</th>
                <th>ROC-AUC</th>
                <th>Avg Latency</th>
                <th>P95 Latency</th>
              </tr>
            </thead>
            <tbody>
              {engines.map(({ name, row, recommended }) => (
                <tr
                  key={name}
                  style={
                    recommended
                      ? { background: "rgba(5, 150, 105, 0.06)", fontWeight: 500 }
                      : undefined
                  }
                >
                  <td>
                    <div style={{ display: "flex", alignItems: "center", gap: "8px" }}>
                      <span>{name}</span>
                      {recommended && <Badge tone="emerald">RECOMMENDED</Badge>}
                    </div>
                  </td>
                  <td>{fmtPct(row?.accuracy)}</td>
                  <td>{fmtPct(row?.precision)}</td>
                  <td>
                    <MiniBar value={row?.recall} color="var(--sky, #0284c7)" />
                  </td>
                  <td>
                    <MiniBar value={row?.f1_score} color="var(--emerald, #059669)" />
                  </td>
                  <td>{fmtPct(row?.false_positive_rate)}</td>
                  <td>{fmtNum(row?.roc_auc)}</td>
                  <td>{fmtMs(row?.latency_ms?.avg)}</td>
                  <td>{fmtMs(row?.latency_ms?.p95)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>

      {/* Smart Cascade Details: 2 side-by-side panels */}
      <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(320px, 1fr))", gap: "18px" }}>
        {/* Confusion Matrix */}
        <div className="panel">
          <h3 className="panel-title" style={{ marginTop: 0 }}>
            Smart Cascade Confusion Matrix
          </h3>
          {cm ? (
            <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: "12px", marginTop: "12px" }}>
              <div className="kpi-card" style={{ borderLeft: "3px solid var(--emerald, #059669)" }}>
                <div className="kpi-label">TN · Benign Allowed</div>
                <div className="kpi-value">{cm.tn ?? 0}</div>
              </div>
              <div className="kpi-card" style={{ borderLeft: "3px solid var(--amber, #d97706)" }}>
                <div className="kpi-label">FP · False Alarms</div>
                <div className="kpi-value">{cm.fp ?? 0}</div>
              </div>
              <div className="kpi-card" style={{ borderLeft: "3px solid var(--crimson, #dc2626)" }}>
                <div className="kpi-label">FN · Attacks Missed</div>
                <div className="kpi-value">{cm.fn ?? 0}</div>
              </div>
              <div className="kpi-card" style={{ borderLeft: "3px solid var(--sky, #0284c7)" }}>
                <div className="kpi-label">TP · Attacks Caught</div>
                <div className="kpi-value">{cm.tp ?? 0}</div>
              </div>
            </div>
          ) : (
            <div className="empty-box">Confusion matrix unavailable.</div>
          )}
        </div>

        {/* 3-Tier Risk Routing Breakdown */}
        <div className="panel">
          <h3 className="panel-title" style={{ marginTop: 0 }}>
            3-Tier Risk Routing Breakdown
          </h3>
          {bands ? (
            <div style={{ display: "flex", flexDirection: "column", gap: "14px", marginTop: "12px" }}>
              <div
                style={{
                  display: "flex",
                  height: "14px",
                  borderRadius: "999px",
                  overflow: "hidden",
                  background: "var(--bg-muted, rgba(148, 163, 184, 0.2))",
                }}
              >
                <div style={{ width: `${lowPct}%`, background: "var(--emerald, #059669)" }} title={`Low Risk: ${bands.low_0_34 ?? 0}`} />
                <div style={{ width: `${medPct}%`, background: "var(--amber, #d97706)" }} title={`Medium Risk: ${bands.medium_35_69 ?? 0}`} />
                <div style={{ width: `${highPct}%`, background: "var(--crimson, #dc2626)" }} title={`High Risk: ${bands.high_70_100 ?? 0}`} />
              </div>

              <div style={{ display: "flex", flexDirection: "column", gap: "8px", fontSize: "0.88rem" }}>
                <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
                  <span><Badge tone="emerald">Low Risk (0–34)</Badge> Auto-Allow</span>
                  <strong>{bands.low_0_34 ?? 0} ({lowPct.toFixed(1)}%)</strong>
                </div>
                <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
                  <span><Badge tone="amber">Medium Risk (35–69)</Badge> HITL Queue</span>
                  <strong>{bands.medium_35_69 ?? 0} ({medPct.toFixed(1)}%)</strong>
                </div>
                <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
                  <span><Badge tone="crimson">High Risk (70–100)</Badge> Auto-Block</span>
                  <strong>{bands.high_70_100 ?? 0} ({highPct.toFixed(1)}%)</strong>
                </div>
              </div>
            </div>
          ) : (
            <div className="empty-box">Risk routing breakdown unavailable.</div>
          )}
        </div>
      </div>

      {/* Context-Aware PII Comparison */}
      <div className="panel">
        <h3 className="panel-title" style={{ marginTop: 0 }}>
          Context-Aware PII Comparison (Old Regex vs. Presidio + spaCy NER)
        </h3>
        {pii ? (
          <>
            <div className="kpi-grid" style={{ marginBottom: "14px" }}>
              <div className="kpi-card">
                <div className="kpi-label">Total Test Cases</div>
                <div className="kpi-value">{pii.total_cases ?? 0}</div>
              </div>
              <div className="kpi-card">
                <div className="kpi-label">Old Regex High-Risk TP</div>
                <div className="kpi-value">{pii.regex_high_pii_tp ?? 0}</div>
                <div className="kpi-sub">False positives: {pii.regex_fp ?? 0}</div>
              </div>
              <div className="kpi-card" style={{ borderLeft: "3px solid var(--emerald, #059669)" }}>
                <div className="kpi-label">Presidio NER High-Risk TP</div>
                <div className="kpi-value">{pii.presidio_high_pii_tp ?? 0}</div>
                <div className="kpi-sub">False positives: {pii.presidio_fp ?? 0}</div>
              </div>
            </div>

            {Array.isArray(pii.cases) && pii.cases.length > 0 && (
              <div className="table-wrap">
                <table className="data-table">
                  <thead>
                    <tr>
                      <th>Case ID</th>
                      <th>Category</th>
                      <th>Old Regex</th>
                      <th>Presidio NER</th>
                      <th>Risk Score</th>
                      <th>Detected Entities</th>
                      <th>Latency</th>
                    </tr>
                  </thead>
                  <tbody>
                    {pii.cases.map((c) => (
                      <tr key={c.id}>
                        <td><code>{c.id}</code></td>
                        <td>
                          <Badge tone={c.label === "pii" ? "crimson" : c.label === "contextual" ? "amber" : "slate"}>
                            {c.label}
                          </Badge>
                        </td>
                        <td>
                          {c.regex_flagged ? <Badge tone="crimson">Flagged</Badge> : <Badge tone="slate">Missed / Safe</Badge>}
                        </td>
                        <td>
                          {c.presidio_high_risk_flagged ? <Badge tone="emerald">Caught</Badge> : <Badge tone="slate">Allowed</Badge>}
                        </td>
                        <td>{fmtNum(c.presidio_risk_score, 2)}</td>
                        <td>
                          {Array.isArray(c.presidio_entities) && c.presidio_entities.length > 0
                            ? c.presidio_entities.join(", ")
                            : "—"}
                        </td>
                        <td>{fmtMs(c.latency_ms)}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </>
        ) : (
          <div className="empty-box">PII comparison results unavailable.</div>
        )}
      </div>
    </div>
  );
}
