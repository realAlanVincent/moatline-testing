# Moatline — Viva & Presentation Cheat Sheet

Use **[SLIDES.html](SLIDES.html)** first (open it in Chrome and press `F` for fullscreen, `←`/`→` for slides, or **Print / Save PDF**), then switch to the live Moatline dashboard for the 2-minute demo.

---

## 1. The 30-Second Explanation (Start With This)

> **"Sir, companies today want AI agents to automate database reports, customer support, and sending emails — but giving an LLM direct access to PostgreSQL or email APIs is dangerous. A single prompt injection or hallucination could run `DROP TABLE`, leak an API key, or email customers blindly. Moatline is a Zero-Trust Security Firewall that sits between the AI agent and the database/tools. Every single AI action passes through 5 checks — Kill Switch, Threat Scanner, Human-in-the-Loop Approval, an AST-based SQL Firewall, and a SHA-256 Tamper-Evident Audit Chain — before anything executes."**

---

## 2. Where Every Core Feature Lives in Code

If your Sir asks *"Show me where X happens in your code"*, open just these exact files:

1. **The 5-Step Pipeline (`backend/app/firewall/engine.py`)** — 1 function (`evaluate_request`) runs Step 1 → Step 5 in order.
2. **Global Kill Switch (`backend/app/firewall/kill_switch.py`)** — reads/writes one `kill_switch` key in `system_state`.
3. **Secret & Prompt-Injection Scanner (`backend/app/firewall/scanner.py`)** — runs compiled regexes on inputs and outputs.
4. **SQL AST Firewall (`backend/app/firewall/sql_ast.py`)** — uses `sqlglot` to parse SQL into a syntax tree and inspect operations, CTEs, functions, tables, and `LIMIT`.
5. **HITL Fingerprint & Replay (`backend/app/firewall/approvals.py`)** — hashes `{tool_name, arguments}` with SHA-256 and atomically flips `APPROVED -> CONSUMED` on single use.
6. **Tamper-Evident Audit Chain (`backend/app/firewall/audit.py`)** — hashes each log row with `prev_hash` starting from `GENESIS` and checks every row in `verify_chain()`.
7. **Policy Rules (`moatline.yaml`)** — defines allowed tools (`sql_query`, `send_email`), allowed tables (`orders`, `users`, `emails`), blocked tables (`audit_logs`, `pg_*`), and which rules pause for human approval.

---

## 3. Common Questions Your Sir Might Ask (& Confident Answers)

### Business & Concept Questions
1. **Who is this built for? Is it only for SQL?**
   - It's built for **any company automating internal workflows with AI agents** (support bots, analytics copilots, MCP agents). It uses `sql_query` and `send_email` as real examples, and `moatline.yaml` lets a company allow, block, or require human approval for *any* tool.

2. **Why not just use a system prompt like "Please don't run DROP TABLE"?**
   - System prompts are only suggestions — users can override them with prompt injection (*"Ignore previous instructions..."*) or the AI can hallucinate. Moatline enforces security **deterministically in code outside the LLM**, so even if the LLM tries to attack, the firewall stops it.

3. **Why did you allow `send_email` to draft first instead of sending immediately?**
   - Sending an email to real customers is a **high-impact external action**. In `moatline.yaml`, `send_email` has `action: require_approval`, so the AI writes the email, Moatline scans it for leaked keys/SSNs, and then a human manager approves it in 1 click before it enters the `emails` outbox.

---

### Technical & Security Questions

4. **Why use `sqlglot` (AST parsing) instead of regex to block `DROP` or `DELETE`?**
   - Regex is easy to trick using SQL comments (`/**/DROP`), nested subqueries, or PostgreSQL writable CTEs like `WITH d AS (DELETE FROM orders RETURNING *) SELECT * FROM d`. `sqlglot` parses the full query into an **Abstract Syntax Tree**, so we inspect the actual parsed operations, functions, and tables reliably.

5. **How do you stop an attacker from abusing an approved HITL request?**
   - Two protections in `firewall/approvals.py`:
     1. **SHA-256 Fingerprinting:** Every approval stores `SHA-256({tool_name, arguments})`. Changing even one character in the SQL or email recipient fails verification.
     2. **Atomic Single-Use (`APPROVED -> CONSUMED`):** A single atomic SQL `UPDATE ... WHERE status='APPROVED'` ensures a grant can only be executed **once** (no race-condition double replay).

6. **How does the Audit Log detect tampering? Is it a blockchain?**
   - It uses **cryptographic hash chaining** (the same hash-linking principle behind blockchains, stored directly in PostgreSQL without blockchain overhead). Row 1 links to `"GENESIS"`, and every row hashes `prev_hash + timestamp + tool + SQL + decision + rule` with SHA-256. If an insider edits even 1 letter of row #3 in Postgres, row #3's recomputed hash mismatches its stored `curr_hash`, and **Verify Chain** immediately flags the exact `tampered_ids`.

7. **What happens if two agents hit the firewall at the exact same millisecond? Won't the hash chain break?**
   - No! In `firewall/audit.py`, PostgreSQL takes a transaction-scoped advisory lock (`SELECT pg_advisory_xact_lock(...)`) combined with a retry loop on `prev_hash` unique constraint conflicts, so concurrent requests always append cleanly in strict serial order.

8. **What happens if the Kill Switch is turned ON?**
   - `kill_switch.py` stores `"true"` in the shared `system_state` table in Postgres (not just local RAM), so even across multiple serverless instances on Vercel, **every** tool evaluation and output scan immediately blocks (`KILL_SWITCH_ACTIVE`) on the next request.

9. **What stops an AI agent from reading `audit_logs` or `system_state` via SQL?**
   - `moatline.yaml` explicitly puts `audit_logs`, `approval_requests`, `system_state`, `pg_catalog.*`, and `information_schema.*` in `blocked_tables`, and `sql_ast.py` checks every table reference across joins, CTEs, and subqueries against `allowed_tables`.

10. **What if the AI outputs a secret that was stored inside the database?**
    - `firewall/engine.py` also provides `scan_outbound_output()`, which runs after `SELECT` execution in `/api/query` (`routes/assistant.py`) before returning rows to the user/LLM. If an AWS key, API key, private key, or SSN appears in the result, it blocks the response.

11. **What if the AI (Groq) tries to query something when `GROQ_API_KEY` is missing or fails?**
    - The core firewall (`POST /v1/evaluate` and all 4 Attack Tester presets) works **100% deterministically without any LLM**. Groq is only used in `/api/query` to translate natural English into a tool call, which still passes through the exact same firewall.

---

## 4. Quick 2-Minute Live Demo Checklist

1. Open **Database** tab → show 10 seeded `users` (with emails) and 10 `orders`.
2. Open **Demo Lab → AI Assistant** → click **"Show me the first 10 users and their emails"** → point out the generated `SELECT ... LIMIT 10` and the live 10 rows table.
3. Click **"Send a thank-you email to Alice Chen for her Cloud GPU order"** → point out AI drafted the email using Alice's email (`alice.chen@acme-ai.io`), and Moatline paused it (`REQUIRE_APPROVAL`).
4. Click **Approve & Send Email** → switch to **Database → Sent Emails** to show it was safely delivered.
5. In **Demo Lab → Attack Tester**, click **SQL DROP Attack** and **Secret / PII Leak** → show both blocked.
6. In **Demo Lab → Tamper Tester**, click **Tamper** on any log → click **Verify Chain** in the top bar → show the red alert catching the exact row ID, then click **Reset DB**.
7. Flip **Kill Switch** ON in the top bar → show the `HALTED` state blocking requests immediately, then turn it OFF.
