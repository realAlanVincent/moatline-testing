# moatline

A clean, modular AI agent security firewall and tamper-evident audit console.

`moatline` inspects agent tool calls before execution through a 5-step pipeline (**Kill Switch → Threat Scanner → HITL Replay → Tool & SQL AST Firewall → SHA-256 Audit Chain**) and surfaces live controls in a 4-tab React dashboard with dark and light modes.

---

## Core Security Features

1. **Global Kill Switch:** Single persistent boolean in `system_state` that immediately blocks all tool evaluations and output scans when toggled ON.
2. **Input & Output Threat Scanner:** Regex scanner blocking prompt injection (`ignore previous instructions`, system prompt extraction, jailbreaks) and leaked secrets/PII (AWS keys, API keys, private keys, SSNs, Bearer tokens).
3. **SQL AST Firewall (`sqlglot`):** Parses SQL into an AST (never brittle regex) to allow `SELECT` only on allowlisted tables, block `DROP`/`DELETE`/`UPDATE`/writable CTEs/system catalogs/dangerous functions, and enforce a safe `LIMIT`.
4. **Human-in-the-Loop (HITL) Approval:** Risky statements (such as `UPDATE` in sandbox policy) pause as `PENDING` with a canonical SHA-256 fingerprint of `{tool_name, arguments}`. Approving in the UI lets the exact request replay **once** (`APPROVED` → `CONSUMED`).
5. **Tamper-Evident SHA-256 Audit Log:** Every decision is hashed with the previous row's hash starting from `GENESIS`. One-click **Verify Chain** scans all rows and highlights every corrupted row ID if modified directly in the database.

---

## Project Layout

- `backend/app/` — One-file-one-job FastAPI backend (`config.py`, `auth.py`, `db.py`, `models.py`, `schemas.py`, `main.py`, `firewall/`, `routes/`).
- `api/index.py` & `vercel.json` — All-in-one Vercel deployment config (Vite frontend + FastAPI Python serverless backend).
- `frontend/src/` — Clean 4-tab React + Vite console (`Overview`, `Approvals`, `Audit Log`, and sandbox-only `Demo Lab`).
- `moatline.yaml` — Zero-Trust production policy (`sandbox.enabled: false`, `tools.default_action: deny`).
- `moatline.sandbox.yaml` — Sandbox demo policy (`sandbox.enabled: true`, `sql_query` allowlisted over `orders`, `UPDATE` intercepted for HITL).
- `CODE_MAP.md` — 1-page file-by-file architecture cheat sheet.

---

## Quickstart (`start.py`)

### Prerequisites
- Python `>=3.11` with `backend/.venv` (`python3 -m venv backend/.venv && backend/.venv/bin/pip install -r backend/requirements.txt`)
- Node.js & npm with `frontend/node_modules` (`cd frontend && npm install`)
- PostgreSQL (local `moatline-db` Docker container or `DATABASE_URL` in `backend/.env`), or SQLite (`sqlite:///./moatline.db`)

### Run Locally
```bash
# Sandbox mode (Demo Lab enabled — default)
python3 start.py

# Zero-Trust production mode (Demo Lab hidden, /api/sandbox/* returns 403)
python3 start.py --zero-trust
```
Open **`http://localhost:5173`**. Vite proxies `/api` and `/v1` to FastAPI on `:8000`.

---

## Vercel Deployment (All-in-One)

Deploy both the React UI and FastAPI backend in one Vercel project backed by Supabase PostgreSQL:

1. Import the repository on Vercel with **Root Directory** `./` and **Application Preset** `Other` (`vercel.json` builds `frontend/dist` and routes `/api/*`, `/v1/*`, `/healthz`, `/readyz` to `api/index.py` in region `sin1`).
2. Set Environment Variables:
   - `DATABASE_URL` — PostgreSQL connection string (e.g. Supabase pooler)
   - `MOATLINE_CONFIG` — `moatline.sandbox.yaml` (Demo Lab ON) or `moatline.yaml` (Zero-Trust)
   - `GROQ_API_KEY` *(optional, for `/api/query`)*
   - `MOATLINE_API_KEY` *(optional, enforces `X-API-Key`)*

---

## Docker Compose

Copy `.env.example` to `.env` to customize Postgres credentials, CORS origins, `MOATLINE_API_KEY`, or `GROQ_API_KEY`:

```bash
cp .env.example .env

# Zero-Trust Production Stack (Console on :3000, Gateway on :8000)
docker compose up -d --build

# Sandbox Demo Stack (enables Demo Lab + /api/sandbox/*)
docker compose -f docker-compose.yml -f docker-compose.sandbox.yml up -d --build
```

---

## API Endpoints

| Endpoint | Auth (`X-API-Key`) | Purpose |
| --- | --- | --- |
| `GET /healthz` | Public | Fast liveness probe (`{"status": "ok"}`) |
| `GET /readyz` | Public | Readiness probe verifying policy + DB `SELECT 1` |
| `POST /v1/evaluate` | When configured | Run 5-step firewall evaluation on a tool call |
| `POST /v1/scan-output` | When configured | Scan outbound tool output for secrets/PII |
| `GET /api/status` | Public | Gateway health, `killed`, `sandbox_enabled`, `auth_required` |
| `GET /api/dashboard` | Public | Combined status, stats, logs, approvals, and chain verification |
| `POST /api/kill-switch` | When configured | Toggle global kill switch ON/OFF |
| `GET /api/policy` | Public | Sanitized active policy YAML (keys redacted) |
| `GET /api/stats` | Public | Counts for Overview KPI cards & breakdown bar |
| `GET /api/logs` | Public | Searchable, newest-first audit log entries |
| `GET /api/audit/verify` | Public | Verify SHA-256 chain integrity from `GENESIS` (`tampered_ids`) |
| `GET /api/approvals` | Public | List HITL approvals (`PENDING`, `APPROVED`, `DENIED`, `CONSUMED`) |
| `POST /api/approvals/{id}/approve\|deny` | When configured | Approve or deny a `PENDING` HITL request |
| `POST /api/sandbox/seed\|tamper\|reset` | When configured (`403` in Zero-Trust) | Seed traffic, simulate DB tamper (`409` if already tampered), or reset DB |
| `POST /api/query` | When configured (`403` in Zero-Trust) | Optional Groq NL-to-SQL sandbox query |

---

## Tests, Lint & Build

```bash
PYTHONPATH=backend backend/.venv/bin/pytest -q
npm --prefix frontend run lint
npm --prefix frontend run build
```
