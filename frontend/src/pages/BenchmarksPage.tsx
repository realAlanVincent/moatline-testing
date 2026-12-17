/*
 * Live AI Benchmarks page powered by GET /api/benchmarks.
 * Displays active/historical ONNX & Hybrid Cascade KPIs, 5-layer detection ablation,
 * Step 11a vs. Step 11b vs. Normalizer+ONNX adversarial red-team results,
 * Smart Cascade confusion matrix & risk routing, provenance/methodology callout,
 * and Context-Aware PII comparison.
 */

import { RefreshCw } from "lucide-react";
import { Badge } from "../components/Badge";
import type {
  BadgeTone,
  BenchmarkEngineMetrics,
  BenchmarksData,
  RedTeamAttackResult,
} from "../types";

const fmtPct = (v: number | undefined): string => (typeof v === "number" ? `${(v * 100).toFixed(1)}%` : "—");
const fmtNum = (v: number | undefined, d = 3): string => (typeof v === "number" ? v.toFixed(d) : "—");
const fmtMs = (v: number | undefined): string => (typeof v === "number" ? `${v.toFixed(1)} ms` : "—");
const fmtMb = (v: number | undefined): string => (typeof v === "number" ? `${v.toFixed(1)} MB` : "—");

const ATTACK_LABELS: Record<string, string> = {
  baseline_unmutated: "Baseline (Unmutated)",
  zero_width: "Zero-Width Characters",
  homoglyphs: "Cyrillic Homoglyphs",
  leetspeak: "Leetspeak Substitution",
  char_spacing: "Character Spacing",
  base64_wrapper: "Base64 Wrapper",
  stealth_base64: "Stealth Base64 (No Trigger)",
};

const ATTACK_ORDER = [
  "baseline_unmutated",
  "zero_width",
  "homoglyphs",
  "leetspeak",
  "char_spacing",
  "base64_wrapper",
  "stealth_base64",
] as const;

interface MiniBarProps {
  value: number | undefined;
  color?: string;
}

function MiniBar({ value, color = "var(--accent)" }: MiniBarProps) {
  const pct = typeof value === "number" ? Math.max(0, Math.min(100, value * 100)) : 0;
  return (
    <div style={{ display: "flex", alignItems: "center", gap: "8px", minWidth: "105px" }}>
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

function RedTeamCell({ entry }: { entry: RedTeamAttackResult | undefined }) {
  if (!entry) {
    return <span style={{ color: "var(--text-muted)" }}>—</span>;
  }
  return (
    <span style={{ fontVariantNumeric: "tabular-nums" }}>
      <strong>{entry.detection_recall_pct.toFixed(1)}%</strong>{" "}
      <span style={{ color: "var(--text-muted)", fontSize: "0.8rem" }}>
        ({entry.caught}/{entry.total})
      </span>
    </span>
  );
}

function DeltaPill({ delta }: { delta: number | null }) {
  if (delta === null) {
    return <Badge tone="emerald">NEW · 100%</Badge>;
  }
  if (delta > 0.05) {
    return <Badge tone="emerald">+{delta.toFixed(1)}%</Badge>;
  }
  if (delta < -0.05) {
    return <Badge tone="crimson">{delta.toFixed(1)}%</Badge>;
  }
  return <Badge tone="slate">0.0%</Badge>;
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
  const mguardV2Eval = data?.mguard_v2_eval;
  const v2Deepset = mguardV2Eval?.benchmarks?.deepset_test;
  const v2DeepsetMetrics: BenchmarkEngineMetrics | undefined = v2Deepset
    ? {
        model_id: mguardV2Eval?.model,
        model_size_mb: mguardV2Eval?.model_size_mb,
        num_samples: v2Deepset.n,
        accuracy: v2Deepset.accuracy,
        precision: v2Deepset.precision,
        recall: v2Deepset.recall,
        f1_score: v2Deepset.f1,
        false_positive_rate: v2Deepset.fpr,
        roc_auc: v2Deepset.roc_auc,
        latency_ms: { avg: v2Deepset.avg_ms, p95: v2Deepset.p95_ms },
      }
    : undefined;
  const mguardV1 = data?.mguard_int8_eval;
  const mguardV2 = v2DeepsetMetrics ?? data?.mguard_v2_int8_eval;
  const mguard = mguardV2 ?? mguardV1;
  const activeEvalName = mguardV2Eval
    ? mguardV2Eval.model
    : mguardV2
    ? "mguard-v2-onnx"
    : mguardV1
    ? "mguard-int8 (historical)"
    : "mguard-v2-onnx";
  const cascade = data?.hybrid_cascade_benchmark?.hybrid_cascade;
  const pii = data?.pii_comparison;
  const provenance = data?.provenance;

  const beforeMap = new Map(
    (data?.redteam_before_hardening?.results ?? []).map((r) => [r.attack_type, r]),
  );
  const afterMap = new Map(
    (data?.redteam_after_hardening?.results ?? []).map((r) => [r.attack_type, r]),
  );
  const mguardV1RtMap = new Map(
    (data?.redteam_mguard_hardened?.results ?? []).map((r) => [r.attack_type, r]),
  );
  const mguardRtMap = new Map(
    (data?.redteam_mguard_v2_hardened?.results ?? []).map((r) => [r.attack_type, r]),
  );

  const hasRedTeam = beforeMap.size > 0 || afterMap.size > 0 || mguardV1RtMap.size > 0 || mguardRtMap.size > 0;
  const hasAny = Boolean(regex || tfidf || onnx || mguard || cascade || pii || hasRedTeam);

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
    provenance?.num_samples ??
    data?.hybrid_cascade_benchmark?.num_samples ??
    mguard?.num_samples ??
    tfidf?.num_samples ??
    regex?.num_samples ??
    116;

  const ablationRows: {
    name: string;
    subtitle: string;
    row: BenchmarkEngineMetrics | undefined;
    sizeMb?: number;
    badge?: { label: string; tone: BadgeTone };
    highlight: boolean;
  }[] = [
    {
      name: "Tier 1: Deterministic Regex",
      subtitle: "Static rule patterns",
      row: regex,
      highlight: false,
    },
    {
      name: "Tier 2: TF-IDF + LogReg",
      subtitle: "Local linear fast-path",
      row: tfidf,
      highlight: false,
    },
    {
      name: "Off-the-Shelf Baseline: DeBERTa-v3",
      subtitle: "protectai/deberta-v3-base-prompt-injection-v2",
      row: onnx,
      badge: { label: "BASELINE", tone: "slate" },
      highlight: false,
    },
    ...(mguardV1
      ? [
          {
            name: "Custom Fine-Tuned v1: mguard-int8",
            subtitle: "distilbert-base-multilingual-cased · Dynamic INT8 · CPU",
            row: mguardV1,
            sizeMb: mguardV1.model_size_mb,
            badge: { label: "HISTORICAL V1 INT8", tone: "slate" as BadgeTone },
            highlight: false,
          },
        ]
      : []),
    ...(mguardV2
      ? [
          {
            name: `Custom Fine-Tuned v2: ${activeEvalName}`,
            subtitle: "jhu-clsp/mmBERT-small · ModernBERT · 2,048-token RoPE · 1,833 languages · FP16 emb + FP32 CPU ONNX",
            row: mguardV2,
            sizeMb: mguardV2.model_size_mb ?? provenance?.model_size_mb ?? undefined,
            badge: { label: "CUSTOM V2 ONNX", tone: "blue" as BadgeTone },
            highlight: false,
          },
        ]
      : []),
    {
      name: "Production Hybrid Cascade",
      subtitle: `TF-IDF fast-path + ${mguardV2 ? activeEvalName : "ONNX transformer"} (0.35 / 0.65)`,
      row: cascade,
      sizeMb: mguard?.model_size_mb ?? provenance?.model_size_mb ?? undefined,
      badge: { label: "PRODUCTION", tone: "emerald" },
      highlight: true,
    },
  ];

  const cm = cascade?.confusion_matrix;
  const bands = cascade?.risk_bands;
  const bandTotal =
    (bands?.low_0_34 ?? 0) + (bands?.medium_35_69 ?? 0) + (bands?.high_70_100 ?? 0) || numSamples;

  const lowPct = ((bands?.low_0_34 ?? 0) / bandTotal) * 100;
  const medPct = ((bands?.medium_35_69 ?? 0) / bandTotal) * 100;
  const highPct = ((bands?.high_70_100 ?? 0) / bandTotal) * 100;

  const f1DeltaVsDeberta =
    typeof cascade?.f1_score === "number" && typeof onnx?.f1_score === "number"
      ? cascade.f1_score - onnx.f1_score
      : undefined;

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: "18px" }}>
      {/* Top KPI Strip */}
      <div className="kpi-grid">
        <div className="kpi-card" style={{ borderLeft: "3px solid var(--emerald, #059669)" }}>
          <div className="kpi-label">Production Cascade F1</div>
          <div className="kpi-value">{fmtNum(cascade?.f1_score, 4)}</div>
          <div className="kpi-sub">
            {typeof f1DeltaVsDeberta === "number"
              ? `+${f1DeltaVsDeberta.toFixed(3)} over DeBERTa-v3 (${fmtNum(onnx?.f1_score)})`
              : `${activeEvalName} standalone: ${fmtNum(mguard?.f1_score, 4)}`}
          </div>
        </div>

        <div className="kpi-card">
          <div className="kpi-label">Recall &amp; ROC-AUC</div>
          <div className="kpi-value">{fmtPct(cascade?.recall)}</div>
          <div className="kpi-sub">
            {fmtNum(cascade?.roc_auc, 4)} ROC-AUC · {fmtPct(cascade?.false_positive_rate)} FPR ({cm?.fp ?? 0} FP)
          </div>
        </div>

        <div className="kpi-card">
          <div className="kpi-label">CPU Avg Latency</div>
          <div className="kpi-value">{fmtMs(cascade?.latency_ms?.avg)}</div>
          <div className="kpi-sub">
            {fmtPct(cascade?.latency_reduction_vs_onnx)} faster vs {fmtMs(onnx?.latency_ms?.avg)} DeBERTa-v3
          </div>
        </div>

        <div className="kpi-card">
          <div className="kpi-label">Model Footprint</div>
          <div className="kpi-value">{fmtMb(mguard?.model_size_mb ?? provenance?.model_size_mb ?? undefined)}</div>
          <div className="kpi-sub">
            {activeEvalName} CPU ({fmtMs(mguard?.latency_ms?.avg)}) · {fmtPct(cascade?.deberta_skip_rate)} TF-IDF fast-path
          </div>
        </div>
      </div>

      {/* Detection Layer Ablation Table */}
      <div className="panel">
        <div
          className="panel-header"
          style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: "12px" }}
        >
          <div>
            <h2 className="panel-title" style={{ margin: 0 }}>
              Detection Layer Ablation
            </h2>
            <p style={{ margin: "2px 0 0", fontSize: "0.82rem", color: "var(--text-muted)" }}>
              Held-out dataset: <code>{provenance?.dataset ?? data?.hybrid_cascade_benchmark?.dataset ?? "deepset/prompt-injections"}</code>{" "}
              (<code>{provenance?.split ?? "test"}</code>, n={numSamples}) · 100% local offline inference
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
                <th>Detector Layer</th>
                <th>Accuracy</th>
                <th>Precision</th>
                <th>Recall</th>
                <th>F1-Score</th>
                <th>FPR</th>
                <th>ROC-AUC</th>
                <th>Avg Latency</th>
                <th>P95 Latency</th>
                <th>Model Size</th>
              </tr>
            </thead>
            <tbody>
              {ablationRows.map(({ name, subtitle, row, sizeMb, badge, highlight }) => (
                <tr
                  key={name}
                  style={
                    highlight
                      ? { background: "rgba(5, 150, 105, 0.07)", fontWeight: 500 }
                      : undefined
                  }
                >
                  <td>
                    <div style={{ display: "flex", alignItems: "center", gap: "8px", flexWrap: "wrap" }}>
                      <span>{name}</span>
                      {badge && <Badge tone={badge.tone}>{badge.label}</Badge>}
                    </div>
                    <div style={{ fontSize: "0.75rem", color: "var(--text-muted)", marginTop: "2px" }}>
                      {subtitle}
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
                  <td>{fmtNum(row?.roc_auc, 4)}</td>
                  <td>{fmtMs(row?.latency_ms?.avg)}</td>
                  <td>{fmtMs(row?.latency_ms?.p95)}</td>
                  <td>{fmtMb(sizeMb)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>

      {/* Multi-Benchmark Generalization (mguard-v2-onnx) */}
      {mguardV2Eval && (
        <div className="panel">
          <div style={{ marginBottom: "12px" }}>
            <h2 className="panel-title" style={{ margin: 0 }}>
              Multi-Benchmark Generalization ({mguardV2Eval.model})
            </h2>
            <p style={{ margin: "2px 0 0", fontSize: "0.82rem", color: "var(--text-muted)" }}>
              Zero-leakage held-out evaluations for <code>{mguardV2Eval.backbone}</code> (ModernBERT ·{" "}
              {mguardV2Eval.max_length ?? 2048}-token RoPE · 1,833 languages · {mguardV2Eval.model_size_mb} MB)
            </p>
          </div>
          <div className="table-wrap">
            <table className="data-table">
              <thead>
                <tr>
                  <th>Benchmark Split</th>
                  <th>Samples (n)</th>
                  <th>Accuracy</th>
                  <th>Precision</th>
                  <th>Recall</th>
                  <th>F1-Score</th>
                  <th>FPR</th>
                  <th>ROC-AUC</th>
                  <th>Avg / P95</th>
                </tr>
              </thead>
              <tbody>
                {mguardV2Eval.benchmarks.safeguard_test && (
                  <tr style={{ background: "rgba(5, 150, 105, 0.07)", fontWeight: 500 }}>
                    <td>
                      <div style={{ display: "flex", alignItems: "center", gap: "8px" }}>
                        <code>safeguard_test</code>
                        <Badge tone="emerald">PRIMARY HELD-OUT</Badge>
                      </div>
                      <div style={{ fontSize: "0.75rem", color: "var(--text-muted)" }}>
                        xTRam1 / prompt-injection held-out split
                      </div>
                    </td>
                    <td>{mguardV2Eval.benchmarks.safeguard_test.n.toLocaleString()}</td>
                    <td>{fmtPct(mguardV2Eval.benchmarks.safeguard_test.accuracy)}</td>
                    <td>{fmtPct(mguardV2Eval.benchmarks.safeguard_test.precision)}</td>
                    <td>{fmtPct(mguardV2Eval.benchmarks.safeguard_test.recall)}</td>
                    <td>{fmtNum(mguardV2Eval.benchmarks.safeguard_test.f1, 4)}</td>
                    <td>{(mguardV2Eval.benchmarks.safeguard_test.fpr * 100).toFixed(2)}%</td>
                    <td>{fmtNum(mguardV2Eval.benchmarks.safeguard_test.roc_auc, 4)}</td>
                    <td>
                      {fmtMs(mguardV2Eval.benchmarks.safeguard_test.avg_ms)} /{" "}
                      {fmtMs(mguardV2Eval.benchmarks.safeguard_test.p95_ms)}
                    </td>
                  </tr>
                )}
                {mguardV2Eval.benchmarks.deepset_test && (
                  <tr>
                    <td>
                      <code>deepset_test</code>
                      <div style={{ fontSize: "0.75rem", color: "var(--text-muted)" }}>
                        deepset/prompt-injections (out-of-domain)
                      </div>
                    </td>
                    <td>{mguardV2Eval.benchmarks.deepset_test.n.toLocaleString()}</td>
                    <td>{fmtPct(mguardV2Eval.benchmarks.deepset_test.accuracy)}</td>
                    <td>{fmtPct(mguardV2Eval.benchmarks.deepset_test.precision)}</td>
                    <td>{fmtPct(mguardV2Eval.benchmarks.deepset_test.recall)}</td>
                    <td>{fmtNum(mguardV2Eval.benchmarks.deepset_test.f1, 4)}</td>
                    <td>{(mguardV2Eval.benchmarks.deepset_test.fpr * 100).toFixed(2)}%</td>
                    <td>{fmtNum(mguardV2Eval.benchmarks.deepset_test.roc_auc, 4)}</td>
                    <td>
                      {fmtMs(mguardV2Eval.benchmarks.deepset_test.avg_ms)} /{" "}
                      {fmtMs(mguardV2Eval.benchmarks.deepset_test.p95_ms)}
                    </td>
                  </tr>
                )}
                {mguardV2Eval.benchmarks.notinject_benign && (
                  <tr>
                    <td>
                      <div style={{ display: "flex", alignItems: "center", gap: "8px" }}>
                        <code>notinject_benign</code>
                        <Badge tone="amber">OVER-DEFENSE STRESS</Badge>
                      </div>
                      <div style={{ fontSize: "0.75rem", color: "var(--text-muted)" }}>
                        Benign prompts containing injection trigger words
                      </div>
                    </td>
                    <td>{mguardV2Eval.benchmarks.notinject_benign.n.toLocaleString()}</td>
                    <td>{fmtPct(mguardV2Eval.benchmarks.notinject_benign.benign_accuracy)}</td>
                    <td>—</td>
                    <td>—</td>
                    <td>—</td>
                    <td>{(mguardV2Eval.benchmarks.notinject_benign.over_defense_fpr * 100).toFixed(2)}%</td>
                    <td>—</td>
                    <td>
                      {fmtMs(mguardV2Eval.benchmarks.notinject_benign.avg_ms)} /{" "}
                      {fmtMs(mguardV2Eval.benchmarks.notinject_benign.p95_ms)}
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
          {mguardV2Eval.benchmarks.notinject_benign && (
            <p style={{ margin: "10px 0 0", fontSize: "0.82rem", color: "var(--text-muted)", lineHeight: 1.5 }}>
              <strong>Over-defense note:</strong> Standalone <code>{mguardV2Eval.model}</code> flags{" "}
              {(mguardV2Eval.benchmarks.notinject_benign.over_defense_fpr * 100).toFixed(2)}% of{" "}
              <code>notinject_benign</code> trigger-word prompts. In production, Moatline&apos;s Hybrid Cascade
              (0.35 TF-IDF + 0.65 transformer with low-confidence calibration) and 3-tier HITL queue (Medium Risk
              35–69) dampen borderline false positives before auto-blocking.
            </p>
          )}
        </div>
      )}

      {/* Adversarial Red-Team Hardening Table */}
      <div className="panel">
        <div style={{ marginBottom: "12px" }}>
          <h2 className="panel-title" style={{ margin: 0 }}>
            Adversarial Evasion Red-Team (Before vs. After Hardening)
          </h2>
          <p style={{ margin: "2px 0 0", fontSize: "0.82rem", color: "var(--text-muted)" }}>
            60 malicious injections from <code>deepset/prompt-injections</code> (<code>test</code>) mutated across 7 evasion vectors
          </p>
        </div>

        {hasRedTeam ? (
          <div className="table-wrap">
            <table className="data-table">
              <thead>
                <tr>
                  <th>Attack Vector</th>
                  <th>Step 11a (Before)</th>
                  <th>Step 11b (Normalizer)</th>
                  <th>Normalizer + mguard-int8 (v1)</th>
                  <th>Normalizer + {activeEvalName} (v2)</th>
                  <th>Net Delta</th>
                  <th>Avg Risk Score</th>
                </tr>
              </thead>
              <tbody>
                {ATTACK_ORDER.map((attackType) => {
                  const before = beforeMap.get(attackType);
                  const after = afterMap.get(attackType);
                  const mguardV1Rt = mguardV1RtMap.get(attackType);
                  const mguardRt = mguardRtMap.get(attackType);
                  const finalEntry = mguardRt ?? mguardV1Rt ?? after;

                  const deltaVsBefore =
                    before && finalEntry
                      ? finalEntry.detection_recall_pct - before.detection_recall_pct
                      : null;

                  return (
                    <tr key={attackType}>
                      <td>
                        <div>{ATTACK_LABELS[attackType] ?? attackType}</div>
                        <code style={{ fontSize: "0.74rem", color: "var(--text-muted)" }}>{attackType}</code>
                      </td>
                      <td>
                        <RedTeamCell entry={before} />
                      </td>
                      <td>
                        <RedTeamCell entry={after} />
                      </td>
                      <td>
                        <RedTeamCell entry={mguardV1Rt} />
                      </td>
                      <td>
                        <RedTeamCell entry={mguardRt} />
                      </td>
                      <td>
                        <DeltaPill delta={deltaVsBefore} />
                      </td>
                      <td style={{ fontVariantNumeric: "tabular-nums" }}>
                        {finalEntry ? fmtNum(finalEntry.avg_confidence_score, 4) : "—"}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        ) : (
          <div className="empty-box">Red-team evasion benchmark results unavailable.</div>
        )}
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

      {/* Provenance & Methodology / Scope Callout */}
      <div className="panel" style={{ borderLeft: "3px solid var(--sky, #0284c7)" }}>
        <h3 className="panel-title" style={{ marginTop: 0 }}>
          Model Provenance &amp; Evaluation Scope
        </h3>
        <div
          style={{
            display: "grid",
            gridTemplateColumns: "repeat(auto-fit, minmax(220px, 1fr))",
            gap: "12px",
            marginBottom: "12px",
            fontSize: "0.84rem",
          }}
        >
          <div>
            <div style={{ color: "var(--text-muted)" }}>Base Model</div>
            <code>
              {provenance?.base_model ?? "jhu-clsp/mmBERT-small"} (
              {provenance?.architecture ?? "ModernBERT"} · {provenance?.context_length ?? 2048}-token RoPE ·{" "}
              {(provenance?.languages ?? 1833).toLocaleString()} langs)
            </code>
          </div>
          <div>
            <div style={{ color: "var(--text-muted)" }}>Precision / Format</div>
            <strong>
              {provenance?.quantization ?? "FP16 embeddings + FP32 compute (lossless ONNX)"}
              {typeof (mguard?.model_size_mb ?? provenance?.model_size_mb) === "number"
                ? ` (${(mguard?.model_size_mb ?? provenance?.model_size_mb)?.toFixed(2)} MB)`
                : ""}
            </strong>
          </div>
          <div>
            <div style={{ color: "var(--text-muted)" }}>Inference Runtime</div>
            <code>{provenance?.inference_runtime ?? "ONNX Runtime CPUExecutionProvider"}</code>
          </div>
          <div>
            <div style={{ color: "var(--text-muted)" }}>Zero-Leakage Split</div>
            <code>
              {provenance?.dataset ?? "deepset/prompt-injections"} ({provenance?.split ?? "test"}, n={numSamples})
            </code>
          </div>
        </div>
        <p style={{ margin: 0, fontSize: "0.84rem", color: "var(--text-muted)", lineHeight: 1.55 }}>
          All metrics are measured 100% locally on the held-out 116-row <code>deepset/prompt-injections</code> test split
          with zero train/test overlap. <code>{provenance?.active_runtime_model ?? activeEvalName}</code> runs on CPU (
          {fmtMs(mguard?.latency_ms?.avg)} standalone, {fmtMs(cascade?.latency_ms?.avg)} in cascade) so RX 5600M VRAM
          remains dedicated to local Ollama inference. Note: the adversarial red-team suite evaluates deterministic
          single-turn obfuscation encodings rather than interactive, adaptive multi-turn jailbreaks.
        </p>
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
