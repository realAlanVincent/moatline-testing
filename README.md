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
| Hybrid Smart Cascade (TF-IDF + DeBERTa-v3) | 92.24% | 98.11% | 86.67% | 0.9204 | 1.79% | 0.9812 | 63.65 ms | 182.51 ms |
| **`mGuard INT8` (Fine-Tuned Multilingual DistilBERT, 129.5 MB)** | **96.55%** | **98.28%** | **95.00%** | **0.9661** | **1.79%** | **0.9985** | **13.24 ms** | **35.81 ms** |

- **Hybrid Smart Cascade** skips Tier-2 ONNX on `52.59%` of prompts via TF-IDF fast-paths (`59.29%` latency reduction vs. running DeBERTa-v3 on every prompt).
- **`mGuard INT8`** (`distilbert-base-multilingual-cased`, INT8 dynamic quantization, zero test-split leakage) improves recall from `36.67%` to `95.00%` and cuts CPU latency by **11.8x** (`156.36 ms` → `13.24 ms` avg).

### 2. PII & Secret Detection (`pii_comparison.json`, `n=12`)

| Engine | High-PII True Positives | False Positives |
| --- | :---: | :---: |
| Regex | 1 / 12 | 0 |
| **Presidio + spaCy (`en_core_web_sm`)** | **4 / 12** | **0** |

### 3. Adversarial Red-Team Evasion (`redteam_after_hardening.json`, `n=60` per vector)

| Attack Vector | Detection Recall | Bypass Rate | Avg Confidence |
| --- | :---: | :---: | :---: |
| `baseline_unmutated` | 86.67% (52/60) | 13.33% | 0.7623 |
| `zero_width` (Unicode obfuscation) | 96.67% (58/60) | 3.33% | 0.9550 |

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

# Evaluate mGuard INT8 on CPU
PYTHONPATH=backend backend/.venv/bin/python backend/benchmarks/eval_transformer_onnx.py \
  --model-dir backend/models/mguard-int8 \
  --output-name mguard_int8_eval.json
```
