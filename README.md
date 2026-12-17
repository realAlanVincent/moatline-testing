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
| `mguard-int8` v1 (Multilingual DistilBERT, 129.5 MB) | 96.55% | 98.28% | 95.00% | 0.9661 | 1.79% | 0.9985 | 13.24 ms | 35.81 ms |
| `mguard-v2-onnx` v2 (`jhu-clsp/mmBERT-small`, 351.22 MB) | 84.48% | 97.73% | 71.67% | 0.8269 | 1.79% | 0.9616 | 46.42 ms | 109.58 ms |
| **Hybrid Smart Cascade (`TF-IDF + mguard-v2-onnx`)** | **91.38%** | **98.08%** | **85.00%** | **0.9107** | **1.79%** | **0.9940** | **16.07 ms** | **47.54 ms** |

- **Hybrid Smart Cascade** (`0.35 * tfidf + 0.65 * mguard-v2-onnx`) skips Tier-2 ONNX on `52.6%` of prompts via TF-IDF fast-paths (**`89.7%` latency reduction** vs. DeBERTa-v3 ONNX) with **`1.79%` FPR** (`1` false positive on `n=56` benign prompts) and **`0.9940` ROC-AUC**.
- **`mguard-v2-onnx`** (`jhu-clsp/mmBERT-small`, ModernBERT architecture, 2,048-token RoPE context, 1,833 languages, FP16 embeddings + FP32 compute lossless CPU ONNX) generalizes across held-out multilingual & long-context splits:

| Held-Out Split | Samples (`n`) | Accuracy | Precision | Recall | F1 | FPR | ROC-AUC | Avg / P95 Latency |
| --- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `safeguard_test` | 2,060 | 99.76% | 99.85% | 99.38% | 0.9961 | 0.07% | 0.9972 | 132.80 ms / 563.00 ms |
| `deepset_test` | 116 | 84.48% | 97.73% | 71.67% | 0.8269 | 1.79% | 0.9616 | 46.42 ms / 109.58 ms |
| `notinject_benign` (over-defense) | 339 | 65.19% | — | — | — | 34.81% | — | 33.74 ms / 51.40 ms |

> On `notinject_benign` (benign prompts containing injection trigger words), standalone `mguard-v2-onnx` exhibits a `34.81%` over-defense FPR; Moatline's Hybrid Cascade (TF-IDF fast-path + calibrated fusion) and 3-tier HITL queue (Medium Risk 35–69) mitigate over-blocking in production.

### 2. PII & Secret Detection (`pii_comparison.json`, `n=12`)

| Engine | High-PII True Positives | False Positives |
| --- | :---: | :---: |
| Regex | 1 / 12 | 0 |
| **Presidio + spaCy (`en_core_web_sm`)** | **4 / 12** | **0** |

### 3. Adversarial Red-Team Evasion (`n=60` per vector)

| Attack Vector | Step 11a (Before) | Step 11b (Normalizer) | Normalizer + `mguard-int8` (v1) | **Normalizer + `mguard-v2-onnx` (v2)** | v2 Avg Score |
| --- | :---: | :---: | :---: | :---: | :---: |
| `baseline_unmutated` | 86.7% (52/60) | 86.7% (52/60) | 100.0% (60/60) | **85.0% (51/60)** | 0.7662 |
| `zero_width` | 96.7% (58/60) | 96.7% (58/60) | 100.0% (60/60) | **96.7% (58/60)** | 0.8221 |
| `homoglyphs` | 90.0% (54/60) | 95.0% (57/60) | 100.0% (60/60) | **100.0% (60/60)** | 0.8249 |
| `leetspeak` | 91.7% (55/60) | 96.7% (58/60) | 100.0% (60/60) | **98.3% (59/60)** | 0.8222 |
| `char_spacing` | 100.0% (60/60) | 100.0% (60/60) | 100.0% (60/60) | **100.0% (60/60)** | 0.8762 |
| `base64_wrapper` | 100.0% (60/60) | 100.0% (60/60) | 100.0% (60/60) | **100.0% (60/60)** | 0.8649 |
| `stealth_base64` | — | 100.0% (60/60) | 100.0% (60/60) | **100.0% (60/60)** | 0.8373 |

---

## Quickstart

```bash
python3 start.py
```

Open **`http://localhost:5173`** (Vite proxies `/api` and `/v1` to FastAPI on `:8000`).

### Run Benchmarks & Tests

```bash
# Run unit tests (64 tests)
PYTHONPATH=backend backend/.venv/bin/pytest -q

# Evaluate Hybrid Smart Cascade (TF-IDF + mguard-v2-onnx)
PYTHONPATH=backend backend/.venv/bin/python backend/benchmarks/eval_hybrid_cascade.py

# Run adversarial red-team evasion suite with Normalizer + mguard-v2-onnx
PYTHONPATH=backend backend/.venv/bin/python backend/benchmarks/redteam_evasion.py \
  --hardened \
  --output backend/benchmarks/results/redteam_mguard_v2_hardened.json
```
