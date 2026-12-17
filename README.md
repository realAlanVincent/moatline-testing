# moatline

A clean, modular AI agent security firewall and tamper-evident audit console.

`moatline` inspects agent tool calls before execution through a multi-gate runtime pipeline (**Kill Switch → Fast Secret Filter → HITL Replay → Hybrid AI Risk Engine → Tool Allowlist & `sqlglot` AST → SHA-256 Audit Chain**) and surfaces live controls, risk telemetry, and offline ML benchmarks in a 6-tab React dashboard.

---

## Core Security Pipeline

1. **Global Kill Switch:** Single persistent boolean in `system_state` that immediately blocks all tool evaluations and output scans when toggled ON.
2. **Fast Secret Filter:** Deterministic regex pre-filter catching high-confidence leaked secrets (AWS keys, API keys, private keys, Bearer tokens) in `<0.1 ms`.
3. **Human-in-the-Loop (HITL) Replay:** Risky statements (such as `UPDATE` or `send_email` in sandbox policy) pause as `PENDING` with a canonical SHA-256 fingerprint of `{tool_name, arguments}`. Approving in the UI lets the exact request replay **once** (`APPROVED` → `CONSUMED`).
4. **Hybrid AI Risk Engine:**
   - **Prompt Injection Smart Cascade (`ml_scanner.py`):** Tier-1 TF-IDF + Logistic Regression (`tfidf_logreg.joblib`) fast-paths obvious benign/malicious prompts and escalates gray-zone prompts (`0.10 ≤ p < 0.75`) to Tier-2 ONNX Runtime `protectai/deberta-v3-base-prompt-injection-v2`.
   - **Contextual PII NER (`pii_scanner.py`):** Microsoft Presidio + spaCy `en_core_web_sm` NER detects credit cards, SSNs, IBANs, IP addresses, and contextual entities with risk-band scoring.
   - **Actor Behavioral Anomaly (`anomaly.py`):** Tracks per-actor request velocity and recent block rates to flag anomalous burst or probing behavior.
5. **Tool Allowlist & SQL AST Firewall (`sqlglot`):** Parses SQL into an AST (never brittle regex) to allow `SELECT` only on allowlisted tables, block `DROP`/`DELETE`/`UPDATE`/writable CTEs/system catalogs/dangerous functions, and enforce a safe `LIMIT`.
6. **Tamper-Evident SHA-256 Audit Log:** Every decision—including `risk_score` and `detection_layer`—is hashed with the previous row's hash starting from `GENESIS`. One-click **Verify Chain** scans all rows and highlights every corrupted row ID if modified directly in the database.

---

## Prompt Injection Benchmark (`deepset/prompt-injections`, n=116)

Evaluated on the held-out test split (`56` benign, `60` prompt injections) using `backend/benchmarks/`:

| Detector | Accuracy | Precision | Recall | F1 Score | ROC-AUC | Avg Latency |
| --- | --- | --- | --- | --- | --- | --- |
| Regex Baseline | 48.3% | 0.0% | 0.0% | 0.000 | — | 0.06 ms |
| TF-IDF + LogReg | 87.9% | 97.9% | 78.3% | 0.870 | 0.974 | 4.96 ms |
| ONNX DeBERTa-v3 | 67.2% | 100.0% | 36.7% | 0.537 | 0.902 | 156.36 ms |
| **Hybrid Smart Cascade** | **92.2%** | **98.1%** | **86.7%** | **0.920** | **0.981** | **63.65 ms** *(59.3% faster vs ONNX)* |

The Smart Cascade skips DeBERTa-v3 on `52.6%` of inputs via TF-IDF fast-paths while cutting average latency by `59.3%` compared to running ONNX on every request. Live benchmark charts are viewable in the **AI Benchmarks** tab (`GET /api/benchmarks`).

---

## Project Layout

- `backend/app/` — One-file-one-job FastAPI backend (`config.py`, `auth.py`, `db.py`, `models.py`, `schemas.py`, `main.py`, `firewall/`, `routes/`).
- `backend/benchmarks/` — Offline training/evaluation scripts, saved TF-IDF artifact (`artifacts/tfidf_logreg.joblib`), and JSON benchmark summaries (`results/*.json`).
- `Dockerfile.hf` — All-in-one single-container build for free Hugging Face Spaces (16 GB RAM, port `7860`, pre-cached ONNX DeBERTa-v3 + spaCy `en_core_web_sm` + built React SPA).
- `api/index.py` & `vercel.json` — Vercel deployment config (Vite frontend + FastAPI Python serverless backend).
- `frontend/src/` — 6-tab React + Vite console (`Overview`, `Approvals`, `Audit Log`, `Database`, `Demo Lab`, and `AI Benchmarks`).
- `moatline.yaml` — Gateway policy (`tools.default_action: deny`, `sql_query` allowlisted over `orders`/`users`/`emails`, `send_email` & `UPDATE` intercepted for HITL).
- `CODE_MAP.md` — 1-page file-by-file architecture cheat sheet.

---

## Quickstart (`start.py`)

### Prerequisites
- Python `>=3.11` with `backend/.venv`:
  ```bash
  python3 -m venv backend/.venv
  backend/.venv/bin/pip install -r backend/requirements.txt
  backend/.venv/bin/python -m spacy download en_core_web_sm
  ```
- Node.js & npm with `frontend/node_modules` (`cd frontend && npm install`)
- PostgreSQL (local `moatline-db` Docker container or `DATABASE_URL` in `backend/.env`), or SQLite (`sqlite:///./moatline.db`)

### Run Locally
```bash
python3 start.py
```
Open **`http://localhost:5173`**. Vite proxies `/api` and `/v1` to FastAPI on `:8000`.

---

## Free Hugging Face Spaces Deployment (`Dockerfile.hf` + Supabase)

Deploy both the React console and the full Hybrid AI FastAPI gateway in a single free Hugging Face Space (CPU Basic — 16 GB RAM):

1. Create a new **Docker** Space on Hugging Face (select **Blank** template).
2. Push this repository (or connect it) and ensure `Dockerfile.hf` is used (rename/copy to `Dockerfile` in the Space or set `app_file` / Space `Dockerfile` accordingly).
3. Set Space **Secrets / Variables**:
   - `DATABASE_URL` — PostgreSQL connection string (e.g., Supabase Session Pooler URI)
   - `GROQ_API_KEY` *(optional, for `/api/query`)*
   - `MOATLINE_API_KEY` *(optional, enforces `X-API-Key`)*
4. The container builds `frontend/dist`, pre-downloads `en_core_web_sm` and `protectai/deberta-v3-base-prompt-injection-v2` (ONNX), sets `MOATLINE_STATIC_DIR=/app/frontend_dist`, and serves both UI and API on port `7860`.

---

## Docker Compose

Copy `.env.example` to `.env` to customize Postgres credentials, CORS origins, `MOATLINE_API_KEY`, or `GROQ_API_KEY`:

```bash
cp .env.example .env
docker compose up -d --build
```

---

## API Endpoints

| Endpoint | Auth (`X-API-Key`) | Purpose |
| --- | --- | --- |
| `GET /healthz` | Public | Fast liveness probe (`{"status": "ok"}`) |
| `GET /readyz` | Public | Readiness probe verifying policy + DB `SELECT 1` |
| `POST /v1/evaluate` | When configured | Run multi-gate firewall evaluation on a tool call |
| `POST /v1/scan-output` | When configured | Scan outbound tool output for secrets/PII |
| `GET /api/status` | Public | Gateway health, `killed`, `auth_required` |
| `GET /api/dashboard` | Public | Combined status, stats, logs, approvals, and chain verification |
| `GET /api/benchmarks` | Public | Saved offline ML & PII benchmark JSON summaries |
| `POST /api/kill-switch` | When configured | Toggle global kill switch ON/OFF |
| `GET /api/policy` | Public | Sanitized active policy YAML (keys redacted) |
| `GET /api/stats` | Public | Counts, average latency, and average risk score for Overview KPIs |
| `GET /api/logs` | Public | Searchable, newest-first audit log entries |
| `GET /api/audit/verify` | Public | Verify SHA-256 chain integrity from `GENESIS` (`tampered_ids`) |
| `GET /api/approvals` | Public | List HITL approvals (`PENDING`, `APPROVED`, `DENIED`, `CONSUMED`) |
| `POST /api/approvals/{id}/approve\|deny` | When configured | Approve or deny a `PENDING` HITL request |
| `POST /api/sandbox/seed\|tamper\|reset` | When configured | Seed traffic, simulate DB tamper (`409` if already tampered), or reset DB |
| `GET /api/sandbox/data` | When configured | Return seeded `users`, `orders`, and delivered `emails` |
| `POST /api/sandbox/run-approval/{id}` | When configured | Approve (if needed), consume single-use HITL grant, and execute SQL / send email |
| `POST /api/query` | When configured | Groq AI assistant (`sql_query` + `send_email`) enforced through firewall |

---

## Tests, Lint & Build

```bash
PYTHONPATH=backend backend/.venv/bin/pytest -q
npm --prefix frontend run lint
npm --prefix frontend run build
```
