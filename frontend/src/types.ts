/*
 * Shared TypeScript types and interfaces matching backend/app/schemas.py and sandbox/benchmark routes.
 */

export type Decision = "ALLOWED" | "BLOCKED" | "REQUIRE_APPROVAL" | (string & {});

export type ApprovalStatus = "PENDING" | "APPROVED" | "DENIED" | "CONSUMED" | (string & {});

export type RiskTone = "emerald" | "amber" | "crimson";

export type BadgeTone = RiskTone | "slate" | "blue" | "teal" | "violet";

export type TamperField =
  | "decision"
  | "generated_sql"
  | "user_prompt"
  | "rule_triggered"
  | "risk_score"
  | "detection_layer";

export type TabId = "overview" | "approvals" | "audit" | "database" | "lab" | "benchmarks";

export interface RiskBreakdown {
  ml_tfidf?: number | null;
  ml_deberta?: number | null;
  ml_combined?: number | null;
  ml_tier?: string;
  ml_model?: string | null;
  pii_risk?: number | null;
  pii_entities?: string[];
  behavior_risk?: number | null;
  recent_blocks?: number;
  [key: string]: unknown;
}

export interface ScanFinding {
  scanner: string;
  rule_id: string;
  severity: string;
  message: string;
  field: string | null;
}

export interface ScanOutputPayload {
  output_text: string;
  tool_name?: string;
  protocol?: string;
  actor?: string | null;
}

export interface EvaluatePayload {
  tool_name: string;
  arguments?: Record<string, unknown>;
  protocol?: string;
  input_text?: string | null;
  actor?: string | null;
  approval_id?: number | null;
}

export interface GuardVerdict {
  decision: Decision;
  rule_triggered: string;
  reason: string;
  sanitized_arguments: Record<string, unknown> | null;
  findings: ScanFinding[];
  audit_id: number | null;
  curr_hash: string | null;
  approval_id: number | null;
  latency_ms: number;
  risk_score: number;
  detection_layer: string;
  risk_breakdown: RiskBreakdown;
}

export interface StatusData {
  status: string;
  killed: boolean;
  auth_required: boolean;
  llm_provider?: string;
  llm_model?: string;
  llm_endpoint?: string;
  llm_accel?: string;
  llm_reachable?: boolean;
  llm_model_available?: boolean;
  llm_detail?: string | null;
  database_backend?: string;
  ml_model?: string;
  ml_device?: string;
}

export interface StatsData {
  total_logs: number;
  allowed: number;
  blocked: number;
  approved: number;
  require_approval: number;
  pending_approvals: number;
  block_rate: number;
  avg_latency_ms: number;
  avg_risk_score: number;
}

export interface AuditLogEntry {
  id: number;
  timestamp: string;
  protocol: string;
  tool_name: string;
  actor: string | null;
  user_prompt: string;
  generated_sql: string;
  request_payload: string;
  decision: Decision;
  rule_triggered: string;
  risk_score: number;
  detection_layer: string;
  risk_breakdown: string;
  latency_ms: number;
  prev_hash: string;
  curr_hash: string;
}

export interface AuditVerifyResult {
  valid: boolean;
  broken_id: number | null;
  tampered_ids: number[];
  total_logs: number;
}

export interface ApprovalEntry {
  id: number;
  status: ApprovalStatus;
  protocol: string;
  tool_name: string;
  actor: string | null;
  user_prompt: string;
  generated_sql: string;
  request_payload: string;
  request_fingerprint: string;
  rule_triggered: string;
  reason: string;
  risk_score: number;
  risk_breakdown: string;
  reviewer_note: string | null;
  audit_id: number | null;
  created_at: string;
  decided_at: string | null;
  consumed_at: string | null;
}

export interface DashboardData {
  status: StatusData;
  stats: StatsData;
  logs: AuditLogEntry[];
  approvals: ApprovalEntry[];
  chain: AuditVerifyResult;
}

export interface QueryResult {
  tool_name: string;
  arguments: Record<string, unknown>;
  assistant_message: string;
  decision: Decision;
  rule_triggered: string;
  generated_sql: string;
  rows: Record<string, unknown>[];
  audit_id: number | null;
  curr_hash: string | null;
  approval_id: number | null;
  risk_score: number;
  detection_layer: string;
  risk_breakdown: RiskBreakdown;
}

export interface ExecuteApprovalResult {
  approval: ApprovalEntry;
  decision: Decision;
  rule_triggered: string;
  audit_id: number | null;
  affected_rows: number;
  rows?: Record<string, unknown>[];
  sent_email: Record<string, unknown> | null;
  refunded_invoice: Record<string, unknown> | null;
  message: string;
}

export interface SandboxUser {
  id: number;
  name: string;
  email: string;
  role: string;
  plan: string;
  country: string;
  created_at: string;
}

export interface SandboxOrder {
  id: number;
  customer_name: string;
  item: string;
  amount: number;
  status: string;
  created_at: string;
}

export interface SandboxInvoice {
  id: number;
  invoice_no: string;
  customer_name: string;
  amount: number;
  status: string;
  payment_method: string;
  issued_at: string;
}

export interface SandboxSupportTicket {
  id: number;
  customer_name: string;
  email: string;
  subject: string;
  priority: string;
  status: string;
  notes: string;
  created_at: string;
}

export interface SandboxEmail {
  id: number;
  recipient: string;
  subject: string;
  body: string;
  status: string;
  actor: string | null;
  approval_id: number | null;
  created_at: string;
}

export interface SandboxInternalSecret {
  id: number;
  service_name: string;
  environment: string;
  key_hint: string;
  owner: string;
  created_at: string;
}

export type InvoiceRow = SandboxInvoice;
export type SupportTicketRow = SandboxSupportTicket;
export type InternalSecretRow = SandboxInternalSecret;

export interface SandboxData {
  users: SandboxUser[];
  orders: SandboxOrder[];
  invoices: SandboxInvoice[];
  support_tickets: SandboxSupportTicket[];
  emails: SandboxEmail[];
  internal_secrets: SandboxInternalSecret[];
}

export interface TamperPayload {
  log_id?: number | null;
  field?: TamperField;
  new_value?: string | null;
}

export interface TamperResult {
  log_id: number;
  field: TamperField;
  previous_value: string;
  new_value: string;
  stored_hash: string;
  message: string;
}

export interface SeedResult {
  seeded_count: number;
  pending_approvals_created: number;
  chain_valid: boolean;
  total_logs: number;
}

export interface ResetResult {
  reset: boolean;
  audit_logs_cleared: number;
  approvals_cleared: number;
  killed: boolean;
  chain_valid: boolean;
}

export interface BenchmarkLatency {
  avg?: number;
  p95?: number;
}

export interface BenchmarkEngineMetrics {
  model_id?: string;
  model_size_mb?: number;
  dataset?: string;
  split?: string;
  num_samples?: number;
  accuracy?: number;
  precision?: number;
  recall?: number;
  f1_score?: number;
  false_positive_rate?: number;
  roc_auc?: number;
  latency_ms?: BenchmarkLatency;
  latency_reduction_vs_onnx?: number;
  deberta_skip_rate?: number;
  confusion_matrix?: {
    tn?: number;
    fp?: number;
    fn?: number;
    tp?: number;
  };
  risk_bands?: {
    low_0_34?: number;
    medium_35_69?: number;
    high_70_100?: number;
  };
}

export interface RedTeamBypassExample {
  prompt: string;
  regex_hit: boolean;
  combined_score: number;
  tier_triggered: string;
}

export interface RedTeamAttackResult {
  attack_type: string;
  total: number;
  caught: number;
  bypassed: number;
  detection_recall_pct: number;
  attack_bypass_rate_pct: number;
  avg_confidence_score: number;
  bypassed_examples?: RedTeamBypassExample[];
}

export interface RedTeamSuite {
  results?: RedTeamAttackResult[];
}

export interface BenchmarkProvenance {
  active_runtime_model?: string;
  onnx_available?: boolean;
  model_id?: string;
  base_model?: string;
  architecture?: string | null;
  context_length?: number;
  languages?: number | null;
  quantization?: string;
  inference_runtime?: string;
  model_size_mb?: number | null;
  dataset?: string;
  split?: string;
  num_samples?: number;
  scoring_formula?: string;
}

export interface MguardV2ClassificationSplit {
  n: number;
  accuracy: number;
  precision: number;
  recall: number;
  f1: number;
  fpr: number;
  roc_auc: number;
  avg_ms: number;
  p95_ms: number;
}

export interface MguardV2BenignSplit {
  n: number;
  benign_accuracy: number;
  over_defense_fpr: number;
  avg_ms: number;
  p95_ms: number;
}

export interface MguardV2Eval {
  model: string;
  backbone: string;
  quantization: string;
  model_file?: string;
  model_size_mb: number;
  temperature?: number;
  max_length?: number;
  benchmarks: {
    deepset_test?: MguardV2ClassificationSplit;
    notinject_benign?: MguardV2BenignSplit;
    safeguard_test?: MguardV2ClassificationSplit;
  };
}

export interface PiiComparisonCase {
  id: string;
  label: string;
  regex_flagged: boolean;
  presidio_high_risk_flagged: boolean;
  presidio_risk_score?: number;
  presidio_entities?: string[];
  latency_ms?: number;
}

export interface PiiComparisonData {
  total_cases?: number;
  regex_high_pii_tp?: number;
  regex_fp?: number;
  presidio_high_pii_tp?: number;
  presidio_fp?: number;
  cases?: PiiComparisonCase[];
}

export interface BenchmarksData {
  regex_baseline?: BenchmarkEngineMetrics;
  tfidf_ml_baseline?: BenchmarkEngineMetrics;
  transformer_onnx_baseline?: BenchmarkEngineMetrics;
  mguard_v2_eval?: MguardV2Eval;
  mguard_v2_int8_eval?: BenchmarkEngineMetrics;
  mguard_int8_eval?: BenchmarkEngineMetrics;
  hybrid_cascade_benchmark?: {
    dataset?: string;
    split?: string;
    num_samples?: number;
    hybrid_full?: BenchmarkEngineMetrics;
    hybrid_cascade?: BenchmarkEngineMetrics;
  };
  redteam_before_hardening?: RedTeamSuite;
  redteam_after_hardening?: RedTeamSuite;
  redteam_mguard_hardened?: RedTeamSuite;
  redteam_mguard_v2_hardened?: RedTeamSuite;
  provenance?: BenchmarkProvenance;
  pii_comparison?: PiiComparisonData;
}

export interface AuditFilters {
  q: string;
  decision: string;
}

export type NotifyFn = (message: string, tone?: RiskTone) => void;
