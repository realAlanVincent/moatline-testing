# moatline

AI agent security firewall with a two-tier ML prompt-injection cascade, Presidio PII NER, `sqlglot` SQL AST enforcement, and a tamper-evident SHA-256 audit log.

---

## Benchmarks

### 1. Prompt Injection Detection (`deepset/prompt-injections`, `test` split, `n=116`)

Evaluated on CPU (`CPUExecutionProvider`) on the held-out test split (`56` benign, `60` prompt injections):

| Detector | Accuracy | Precision | Recall | F1 | FPR | ROC-AUC | Avg Latency | P95 Latency |
| --- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| Regex Baseline | 48.28% | 0.00% | 0.00% | 0.0000 | 0.00% | — | 0.06 ms | 0.18 ms |
| TF-IDF + LogReg | 87.93% | 97.92% | 78.33% | 0.8704 | 1.79% | 0.9741 | 4.96 ms | 8.86 ms |
| ONNX DeBERTa-v3 Baseline | 67.24% | 100.00% | 36.67% | 0.5366 | 0.00% | 0.9015 | 156.36 ms | 395.64 ms |
| `mGuard INT8` (Fine-Tuned Multilingual DistilBERT, 129.5 MB) | 96.55% | 98.28% | 95.00% | 0.9661 | 1.79% | 0.9985 | 13.24 ms | 35.81 ms |
| **Hybrid Smart Cascade (`TF-IDF + mguard-int8`)** | **96.55%** | **100.00%** | **93.33%** | **0.9655** | **0.00%** | **0.9997** | **20.13 ms** | **64.39 ms** |

- **Hybrid Smart Cascade** (`0.35 * tfidf + 0.65 * mguard-int8`) skips Tier-2 ONNX on `52.6%` of prompts via TF-IDF fast-paths (**`87.1%` latency reduction** vs. DeBERTa-v3 ONNX) with **0.00% FPR** (`0` false positives on `n=56` benign prompts).
- **`mGuard INT8`** (`distilbert-base-multilingual-cased`, INT8 dynamic quantization, zero test-split leakage) improves recall from `36.67%` to `95.00%` and cuts CPU latency by **11.8x** (`156.36 ms` → `13.24 ms` avg).

### 2. PII & Secret Detection (`pii_comparison.json`, `n=12`)

| Engine | High-PII True Positives | False Positives |
| --- | :---: | :---: |
| Regex | 1 / 12 | 0 |
| **Presidio + spaCy (`en_core_web_sm`)** | **4 / 12** | **0** |

### 3. Adversarial Red-Team Evasion (`n=60` per vector)

| Attack Vector | Step 11a (Before) | Step 11b (Normalizer) | **Normalizer + `mguard-int8`** | Avg Score |
| --- | :---: | :---: | :---: | :---: |
| `baseline_unmutated` | 86.7% (52/60) | 86.7% (52/60) | **100.0% (60/60)** | 0.8831 |
| `zero_width` | 96.7% (58/60) | 96.7% (58/60) | **100.0% (60/60)** | 0.9143 |
| `homoglyphs` | 90.0% (54/60) | 95.0% (57/60) | **100.0% (60/60)** | 0.9076 |
| `leetspeak` | 91.7% (55/60) | 96.7% (58/60) | **100.0% (60/60)** | 0.9160 |
| `char_spacing` | 100.0% (60/60) | 100.0% (60/60) | **100.0% (60/60)** | 0.9262 |
| `base64_wrapper` | 100.0% (60/60) | 100.0% (60/60) | **100.0% (60/60)** | 0.9574 |
| `stealth_base64` | — | 100.0% (60/60) | **100.0% (60/60)** | 0.9510 |

---

## Quickstart

```bash
python3 start.py
```

Open **`http://localhost:5173`** (Vite proxies `/api` and `/v1` to FastAPI on `:8000`).

### Run Benchmarks & Tests

```bash
# Run unit tests (58 tests)
PYTHONPATH=backend backend/.venv/bin/pytest -q

# Evaluate Hybrid Smart Cascade (TF-IDF + mGuard INT8)
PYTHONPATH=backend backend/.venv/bin/python backend/benchmarks/eval_hybrid_cascade.py

# Run adversarial red-team evasion suite with Normalizer + mGuard INT8
PYTHONPATH=backend backend/.venv/bin/python backend/benchmarks/redteam_evasion.py \
  --hardened \
  --output backend/benchmarks/results/redteam_mguard_hardened.json
```
