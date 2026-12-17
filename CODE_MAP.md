# Moatline Code Map (Viva Cheat Sheet)

A 1-page plain-English guide to every source file in `backend/app/`, `api/`, and `frontend/src/` and how a request flows end to end.

---

## How a Request Flows (File to File)

1. **UI -> API (`frontend/src/api.js` -> `backend/app/routes/evaluate.py`):** A user or AI agent sends `POST /v1/evaluate` (with optional `X-API-Key` checked by `auth.py`).
2. **Multi-Gate Firewall Pipeline (`backend/app/firewall/engine.py`):** Runs sequential security gates using a SQLAlchemy session from `db.py` and active YAML policy from `config.py`:
   - **Gate 1 (`firewall/kill_switch.py`):** Checks `system_state` in `models.py`; if `kill_switch` is `true`, blocks immediately (`KILL_SWITCH_ACTIVE`).
   - **Gate 2 (`firewall/scanner.py`):** Fast deterministic regex pre-filter for high-confidence leaked secrets (AWS/API keys, private keys, Bearer tokens).
   - **Gate 3 (`firewall/approvals.py`):** If `approval_id` is supplied, checks the SHA-256 `{tool_name, arguments}` fingerprint and atomically transitions `APPROVED -> CONSUMED` (one-time replay).
   - **Gate 4 (`firewall/ml_scanner.py`, `firewall/pii_scanner.py`, `firewall/anomaly.py`):** Hybrid AI Risk Engine combining TF-IDF + ONNX DeBERTa-v3 prompt-injection cascade, Presidio/spaCy NER PII detection, and per-actor behavioral anomaly scoring into `risk_score` and `detection_layer`.
   - **Gate 5 (`firewall/sql_ast.py`):** Checks tool allowlists, parses SQL into a `sqlglot` AST, allows `SELECT` only on allowlisted tables, blocks mutations/writable CTEs/system catalogs/dangerous functions, enforces `LIMIT`, or creates a `PENDING` HITL approval row.
   - **Gate 6 (`firewall/audit.py`):** Hashes the decision (signing `risk_score` and `detection_layer`) with the previous row's hash starting from `GENESIS` and inserts into `audit_logs`.
3. **Console, Benchmarks & Tamper Verification (`frontend/src/App.jsx` -> `routes/control.py` & `routes/audit.py`):** The React console loads live state in one `GET /api/dashboard` call, offline evaluation metrics via `GET /api/benchmarks`, and **Verify Chain** checks every SHA-256 link from `GENESIS` to flag all tampered rows in red.

---

## Backend (`backend/app/` & `api/`)

| File | Responsibility |
| --- | --- |
| `api/index.py` | Vercel Python serverless entrypoint exporting the FastAPI `app` from `backend/app/main.py`. |
| `backend/app/__init__.py` | Marks `app` as a Python package. |
| `backend/app/main.py` | Creates the FastAPI app, attaches CORS middleware, mounts all routers, optionally serves static SPA (`MOATLINE_STATIC_DIR`), and initializes the DB on startup. |
| `backend/app/config.py` | Loads environment settings (`.env` / env vars) and parses/validates `moatline.yaml`. |
| `backend/app/auth.py` | Enforces optional `X-API-Key` header verification using constant-time `hmac.compare_digest`. |
| `backend/app/db.py` | Creates the SQLAlchemy engine/session factory, yields request sessions (`get_db`), creates missing tables, and seeds demo `orders` and `users`. |
| `backend/app/models.py` | Defines the 6 SQLAlchemy ORM tables: `SystemState`, `Order`, `User`, `EmailMessage`, `AuditLog`, and `ApprovalRequest`. |
| `backend/app/schemas.py` | Defines Pydantic request/response models shared across all FastAPI endpoints. |
| `backend/app/firewall/__init__.py` | Marks `app.firewall` as a Python subpackage. |
| `backend/app/firewall/kill_switch.py` | Reads and toggles the persistent `kill_switch` boolean in `system_state`. |
| `backend/app/firewall/scanner.py` | Fast regex pre-filter for high-confidence leaked secrets and outbound secret scanning. |
| `backend/app/firewall/ml_scanner.py` | Two-tier TF-IDF + ONNX DeBERTa-v3 prompt-injection Smart Cascade (`tfidf_logreg.joblib` + `protectai/deberta-v3-base-prompt-injection-v2`). |
| `backend/app/firewall/pii_scanner.py` | Microsoft Presidio + spaCy `en_core_web_sm` contextual NER scanner for PII entities and risk scoring. |
| `backend/app/firewall/anomaly.py` | Tracks per-actor request velocity and recent block rates to compute behavioral anomaly risk. |
| `backend/app/firewall/sql_ast.py` | Parses SQL via `sqlglot` AST to enforce allowed operations, tables, schemas, safe functions, and `LIMIT` caps. |
| `backend/app/firewall/approvals.py` | Creates `PENDING` HITL approvals with canonical SHA-256 fingerprints and atomically consumes `APPROVED` grants once. |
| `backend/app/firewall/audit.py` | Appends SHA-256 hash-chained records (signing `risk_score` & `detection_layer`) from `GENESIS` and scans all rows to return every `tampered_ids` mismatch. |
| `backend/app/firewall/engine.py` | Orchestrates the multi-gate evaluation pipeline and outbound output scanning. |
| `backend/app/routes/__init__.py` | Marks `app.routes` as a Python subpackage. |
| `backend/app/routes/health.py` | Serves unauthenticated `/healthz` liveness and `/readyz` DB/policy readiness probes. |
| `backend/app/routes/evaluate.py` | Exposes `POST /v1/evaluate` and `POST /v1/scan-output` over the firewall engine. |
| `backend/app/routes/control.py` | Serves `/api/status`, `/api/dashboard`, `/api/benchmarks`, `/api/kill-switch`, sanitized `/api/policy`, and `/api/stats`. |
| `backend/app/routes/audit.py` | Serves filtered `/api/logs` queries and full chain verification at `/api/audit/verify`. |
| `backend/app/routes/approvals.py` | Lists `/api/approvals` and handles operator `/approve` and `/deny` actions logged to the audit chain. |
| `backend/app/routes/sandbox.py` | Exposes `/api/sandbox/data` (users, orders, emails) and `/api/sandbox/{seed,tamper,reset}` lifecycle routes. |
| `backend/app/routes/assistant.py` | Serves `/api/query` (Groq SQL + `send_email`) and `/api/sandbox/run-approval/{id}` (1-click approve & execute). |

---

## Frontend (`frontend/src/`)

| File | Responsibility |
| --- | --- |
| `frontend/src/main.jsx` | Mounts React `App` and loads the 4 modular light-mode stylesheets. |
| `frontend/src/App.jsx` | Root component holding active tab state, `/api/dashboard` refreshes, kill-switch banner, toasts, and layout. |
| `frontend/src/api.js` | Thin `fetch` wrapper attaching optional `X-API-Key` headers for dashboard, benchmark, control, approval, and lab calls. |
| `frontend/src/utils.js` | Formats timestamps, truncates SHA-256 hashes, pretty-prints JSON, and maps decisions to badge colors. |
| `frontend/src/components/Badge.jsx` | Renders semantic `Badge` pills, `CopyButton`, and the glowing Moatline SVG logo. |
| `frontend/src/components/TopBar.jsx` | Top bar showing `ACTIVE/HALTED` status, **Verify Chain**, optional **API Key**, and **Kill Switch**. |
| `frontend/src/components/Sidebar.jsx` | Left navigation sidebar for the 6 tabs (`Overview`, `Approvals`, `Audit Log`, `Database`, `Demo Lab`, `AI Benchmarks`). |
| `frontend/src/components/LogModal.jsx` | Modal inspecting a clicked audit row's prompt, SQL, risk score, detection layer, JSON payload, and `prev_hash -> curr_hash` link with Copy buttons. |
| `frontend/src/components/SeedResetBar.jsx` | Step 1 sandbox action bar with **Seed Demo Traffic**, **Reset DB**, and chain integrity badge. |
| `frontend/src/components/AiAssistant.jsx` | Interactive AI Assistant (`/api/query`) rendering returned SQL rows as tables, AI-drafted emails, and 1-click **Approve & Send/Run** controls. |
| `frontend/src/components/AttackTester.jsx` | Step 2 4-card attack simulator (`Safe SELECT`, `SQL DROP`, `Secret/PII Leak`, `HITL UPDATE`) with plain-English verdicts. |
| `frontend/src/components/TamperTester.jsx` | Step 3 table with per-row **Tamper** buttons (locks once tampered) and a Before/After diff banner. |
| `frontend/src/pages/OverviewPage.jsx` | Displays KPI cards, average risk score, CSS decision breakdown bar, and the 10-row recent activity table. |
| `frontend/src/pages/ApprovalsPage.jsx` | Displays `PENDING/APPROVED/DENIED/CONSUMED` requests with SQL/email previews, fingerprint, **Approve & Run**, and **Approve/Deny** actions. |
| `frontend/src/pages/AuditLogPage.jsx` | Searchable audit table with segmented decision filters, risk/layer badges, hash links, and a red alert banner highlighting all tampered rows. |
| `frontend/src/pages/DatabasePage.jsx` | Live Postgres/SQLite viewer displaying seeded `users`, `orders`, and delivered AI `emails`. |
| `frontend/src/pages/LabPage.jsx` | Assembles `SeedResetBar`, `AiAssistant`, `AttackTester`, and `TamperTester`. |
| `frontend/src/pages/BenchmarksPage.jsx` | Visualizes `/api/benchmarks` results: prompt-injection cascade comparison, latency savings, and Presidio vs regex PII evaluation. |
| `frontend/src/styles/theme.css` | Defines calm light-mode CSS custom properties, typography, and reset rules. |
| `frontend/src/styles/layout.css` | Defines the sidebar, frosted glass top bar, dot grid, main container, and responsive rules. |
| `frontend/src/styles/ui.css` | Styles cards, CSS ratio bars, segmented controls, preset cards, badges, buttons, tables, banners, and modal dialogs. |
| `frontend/src/styles/animations.css` | Keyframe animations: calm page reveals, soft pipeline sweeps, CountUp, and tactile action feedback. |
