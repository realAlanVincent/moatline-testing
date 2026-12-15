# Moatline Code Map (Viva Cheat Sheet)

A 1-page plain-English guide to every source file in `backend/app/` and `frontend/src/` and how a request flows end to end.

---

## How a Request Flows (File to File)

1. **UI -> API (`frontend/src/api.js` -> `backend/app/routes/evaluate.py`):** A user or AI agent sends `POST /v1/evaluate` (with optional `X-API-Key` checked by `auth.py`).
2. **Firewall Pipeline (`backend/app/firewall/engine.py`):** Runs 5 sequential checks using a SQLAlchemy session from `db.py` and active YAML policy from `config.py`:
   - **Step 1 (`firewall/kill_switch.py`):** Checks `system_state` in `models.py`; if `kill_switch` is `true`, blocks immediately (`KILL_SWITCH_ACTIVE`).
   - **Step 2 (`firewall/scanner.py`):** Runs regex scans for prompt injection, AWS/API keys, private keys, SSNs, and Bearer tokens.
   - **Step 3 (`firewall/approvals.py`):** If `approval_id` is supplied, checks the SHA-256 `{tool_name, arguments}` fingerprint and atomically transitions `APPROVED -> CONSUMED` (one-time replay).
   - **Step 4 (`firewall/sql_ast.py`):** Checks tool allowlists, parses SQL into a `sqlglot` AST, allows `SELECT` only on allowlisted tables, blocks mutations/writable CTEs/system catalogs/dangerous functions, enforces `LIMIT`, or creates a `PENDING` HITL approval row.
   - **Step 5 (`firewall/audit.py`):** Hashes the decision with the previous row's hash starting from `GENESIS` and inserts into `audit_logs`.
3. **Console & Tamper Verification (`frontend/src/App.jsx` -> `routes/control.py` & `routes/audit.py`):** The React console loads stats, approvals, and logs, and clicking **Verify Chain** recomputes every SHA-256 link from `GENESIS` to highlight any tampered row in red.

---

## Backend (`backend/app/`)

| File | Responsibility |
| --- | --- |
| `backend/app/__init__.py` | Marks `app` as a Python package. |
| `backend/app/main.py` | Creates the FastAPI app, attaches CORS middleware, mounts all routers, and initializes the DB on startup. |
| `backend/app/config.py` | Loads environment settings (`.env` / env vars) and parses/validates `moatline.yaml` or `moatline.sandbox.yaml`. |
| `backend/app/auth.py` | Enforces optional `X-API-Key` header verification using constant-time `hmac.compare_digest`. |
| `backend/app/db.py` | Creates the SQLAlchemy engine/session factory, yields request sessions (`get_db`), migrates/initializes tables, and seeds demo `orders`. |
| `backend/app/models.py` | Defines the 4 SQLAlchemy ORM tables: `SystemState`, `Order`, `AuditLog`, and `ApprovalRequest`. |
| `backend/app/schemas.py` | Defines Pydantic request/response models shared across all FastAPI endpoints. |
| `backend/app/firewall/__init__.py` | Marks `app.firewall` as a Python subpackage. |
| `backend/app/firewall/kill_switch.py` | Reads and toggles the persistent `kill_switch` boolean in `system_state`. |
| `backend/app/firewall/scanner.py` | Scans inbound prompts/arguments and outbound responses with regexes for prompt injection, secrets, and PII. |
| `backend/app/firewall/sql_ast.py` | Parses SQL via `sqlglot` AST to enforce allowed operations, tables, schemas, safe functions, and `LIMIT` caps. |
| `backend/app/firewall/approvals.py` | Creates `PENDING` HITL approvals with canonical SHA-256 fingerprints and atomically consumes `APPROVED` grants once. |
| `backend/app/firewall/audit.py` | Appends SHA-256 hash-chained records from `GENESIS` and verifies chain integrity across all rows. |
| `backend/app/firewall/engine.py` | Orchestrates the 5-step evaluation pipeline (`kill switch -> scanner -> HITL replay -> tool/SQL AST -> audit chain`) and output scanning. |
| `backend/app/routes/__init__.py` | Marks `app.routes` as a Python subpackage. |
| `backend/app/routes/health.py` | Serves unauthenticated `/healthz` liveness and `/readyz` DB/policy readiness probes. |
| `backend/app/routes/evaluate.py` | Exposes `POST /v1/evaluate` and `POST /v1/scan-output` over the firewall engine. |
| `backend/app/routes/control.py` | Serves `/api/status`, `/api/kill-switch`, sanitized `/api/policy`, and dashboard `/api/stats`. |
| `backend/app/routes/audit.py` | Serves filtered `/api/logs` queries and full chain verification at `/api/audit/verify`. |
| `backend/app/routes/approvals.py` | Lists `/api/approvals` and handles operator `/approve` and `/deny` actions logged to the audit chain. |
| `backend/app/routes/sandbox.py` | Exposes sandbox-only `/api/sandbox/{seed,tamper,reset}` and `/api/query` routes (returns `403` in Zero-Trust mode). |

---

## Frontend (`frontend/src/`)

| File | Responsibility |
| --- | --- |
| `frontend/src/main.jsx` | Mounts the React `App` component and loads the 3 dark-theme stylesheets. |
| `frontend/src/App.jsx` | Root component holding active tab state, API data refreshes, toast alerts, and the 4-tab console layout. |
| `frontend/src/api.js` | Thin `fetch` wrapper attaching optional `X-API-Key` headers for every backend endpoint. |
| `frontend/src/utils.js` | Formats timestamps, truncates SHA-256 hashes, pretty-prints JSON, and maps decisions to badge colors. |
| `frontend/src/components/Badge.jsx` | Renders semantic status pills (`ACTIVE`, `HALTED`, `ALLOWED`, `BLOCKED`, `PENDING`) and the Moatline SVG logo. |
| `frontend/src/components/TopBar.jsx` | Top bar showing `ACTIVE/HALTED` status, **Verify Chain** button, optional **API Key** input, and **Kill Switch** toggle. |
| `frontend/src/components/Sidebar.jsx` | Left navigation sidebar for the 4 tabs (`Overview`, `Approvals`, `Audit Log`, and sandbox-only `Demo Lab`). |
| `frontend/src/components/LogModal.jsx` | Modal inspecting a clicked audit row's prompt, SQL, JSON payload, and `prev_hash -> curr_hash` link. |
| `frontend/src/components/SeedResetBar.jsx` | Sandbox action bar with **Seed Demo Traffic** and **Reset DB** buttons. |
| `frontend/src/components/AttackTester.jsx` | One-click test buttons (`Safe SELECT`, `SQL DROP Attack`, `Secret/PII Leak`, `HITL UPDATE` + one-time replay). |
| `frontend/src/components/TamperTester.jsx` | Simulates rogue DB row mutation without updating hashes and displays a Before/After comparison. |
| `frontend/src/pages/OverviewPage.jsx` | Displays 4 KPI stat cards, a CSS decision ratio bar, and the 10-row recent activity table. |
| `frontend/src/pages/ApprovalsPage.jsx` | Displays `PENDING/APPROVED/DENIED/CONSUMED` requests with proposed SQL, fingerprint, and **Approve/Deny** buttons. |
| `frontend/src/pages/AuditLogPage.jsx` | Searchable audit table showing short hash links and a red alert banner highlighting any tampered row. |
| `frontend/src/pages/LabPage.jsx` | Assembles `SeedResetBar`, `AttackTester`, `TamperTester`, and optional NL-to-SQL playground (hidden in Zero-Trust mode). |
| `frontend/src/styles/theme.css` | Defines dark-theme CSS custom properties, typography, and reset rules. |
| `frontend/src/styles/layout.css` | Defines the sidebar, sticky top bar, main container, and mobile responsive rules. |
| `frontend/src/styles/ui.css` | Styles cards, CSS ratio bars, badges, buttons, tables, forms, banners, and modal dialogs. |
