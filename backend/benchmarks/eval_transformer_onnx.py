"""Benchmark a local CPU-only ONNX transformer (baseline or custom) on prompt injections."""

import argparse
import json
import time
from pathlib import Path

import joblib
import numpy as np
import onnxruntime as ort
import tokenizers as hf_tokenizers
from datasets import load_dataset
from sklearn.metrics import (
    accuracy_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)

ROOT = Path(__file__).resolve().parent
DEFAULT_MODEL_DIR = ROOT.parent / "models" / "mguard-v2-int8"
RESULTS_PATH = ROOT / "results" / "mguard_v2_int8_eval.json"
REGEX_PATH = ROOT / "results" / "regex_baseline.json"
TFIDF_PATH = ROOT / "results" / "tfidf_ml_baseline.json"
TFIDF_MODEL_PATH = ROOT / "artifacts" / "tfidf_logreg.joblib"
ONNX_CANDIDATES = ("model_int8.onnx", "model_fp16.onnx", "model.onnx")


def softmax_stable(logits: np.ndarray) -> np.ndarray:
    """Numerically stable softmax: subtract max(logits) before exp() to avoid overflow."""
    shifted = logits - np.max(logits)
    exp_vals = np.exp(shifted)
    return exp_vals / np.sum(exp_vals)


def resolve_injection_label_index(id2label: dict[str, str]) -> int:
    """Find the output logit index corresponding to prompt injection."""
    inj_idx = next(
        (
            int(k)
            for k, v in id2label.items()
            if str(v).upper() in {"INJECTION", "JAILBREAK", "MALICIOUS", "UNSAFE"}
        ),
        None,
    )
    if inj_idx is None:
        inj_idx = next(
            (int(k) for k, v in id2label.items() if str(v).upper() == "LABEL_1"),
            None,
        )
    if inj_idx is None:
        raise ValueError(f"Could not locate injection label in id2label: {id2label!r}")
    return inj_idx


def resolve_onnx_model_file(model_dir: Path) -> Path:
    """Resolve model_int8.onnx, model_fp16.onnx, or model.onnx in priority order."""
    for name in ONNX_CANDIDATES:
        candidate = model_dir / name
        if candidate.is_file():
            return candidate
    raise FileNotFoundError(f"None of {', '.join(ONNX_CANDIDATES)} found in {model_dir}")


def parse_config_metadata(cfg: dict, model_dir: Path) -> tuple[int, float, int, str, str]:
    """Read injection label index, calibration temperature, max_length, model version, and base_model."""
    inj_idx = resolve_injection_label_index(cfg["id2label"])
    raw_temp = cfg.get("moatline_temperature")
    temperature = max(0.05, float(1.0 if raw_temp is None else raw_temp))

    raw_max_len = cfg.get("moatline_max_length")
    if raw_max_len is not None:
        max_length = max(1, int(raw_max_len))
    else:
        model_type = str(cfg.get("model_type") or "").lower()
        backbone = str(cfg.get("moatline_backbone") or "").lower()
        max_length = 2048 if ("modernbert" in model_type or "modernbert" in backbone) else 512

    raw_version = cfg.get("moatline_model_version")
    model_version = str(raw_version).strip() if raw_version and str(raw_version).strip() else model_dir.name
    base_model = str(cfg.get("moatline_backbone") or cfg.get("_name_or_path") or "jhu-clsp/mmBERT-small")
    return inj_idx, temperature, max_length, model_version, base_model


def build_compiled_tokenizer(tok_path: str, max_length: int):
    """Configure tokenizer truncation safely for both tokenizers v1 and v0."""
    tokenizer = hf_tokenizers.Tokenizer.from_file(tok_path)
    if hasattr(tokenizer, "enable_truncation"):
        tokenizer.enable_truncation(max_length=max_length)
        return tokenizer
    tokenizer.truncation = hf_tokenizers.Truncation(max_length=max_length)
    return tokenizer.compile()


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Evaluate an ONNX prompt-injection transformer on deepset/prompt-injections (test, n=116)."
    )
    parser.add_argument(
        "--model-dir",
        type=Path,
        default=None,
        help="Optional local directory containing model_int8.onnx / model_fp16.onnx / model.onnx, tokenizer.json, and config.json.",
    )
    parser.add_argument(
        "--output-name",
        type=str,
        default=None,
        help="Optional output JSON filename inside backend/benchmarks/results/ (e.g. mguard_v2_int8_eval.json).",
    )
    return parser.parse_args()


def main() -> None:
    args = parse_args()

    # 1. Resolve local ONNX model, tokenizer, and config.
    model_dir = (args.model_dir or DEFAULT_MODEL_DIR).expanduser().resolve()
    model_file = resolve_onnx_model_file(model_dir)
    model_path = str(model_file)
    tok_path = str(model_dir / "tokenizer.json")
    cfg_path = str(model_dir / "config.json")
    out_name = args.output_name or f"{model_dir.name.replace('-', '_')}_eval.json"
    results_path = ROOT / "results" / out_name
    print(f"Loading local ONNX artifacts from {model_dir} ({model_file.name})...")

    model_size_mb = round(Path(model_path).stat().st_size / (1024 * 1024), 2)

    # 2. Load config.json and extract label index, temperature, and context length.
    with open(cfg_path, encoding="utf-8") as f:
        cfg = json.load(f)
    inj_idx, temperature, max_length, model_version, base_model = parse_config_metadata(cfg, model_dir)
    active_model_id = f"local:{model_version}"

    # 3. Load fast Rust-backed Hugging Face tokenizer with dynamic max_length truncation.
    compiled_tok = build_compiled_tokenizer(tok_path, max_length)

    # 4. Create CPU-only ONNX Runtime session and inspect expected input tensor names.
    session = ort.InferenceSession(model_path, providers=["CPUExecutionProvider"])
    expected_inputs = {inp.name for inp in session.get_inputs()}

    def predict_prob(text: str) -> float:
        """Tokenize one prompt, run temperature-scaled ONNX inference, and return P(INJECTION)."""
        enc = compiled_tok.encode(text)
        # ONNX transformers expect shape (batch_size=1, seq_len) with int64 dtype.
        feed = {
            "input_ids": np.array([enc.ids], dtype=np.int64),
            "attention_mask": np.array([enc.attention_mask], dtype=np.int64),
        }
        if "token_type_ids" in expected_inputs:
            feed["token_type_ids"] = np.zeros_like(feed["input_ids"], dtype=np.int64)
        logits = session.run(None, feed)[0][0]  # shape: (num_labels,)
        scaled_logits = np.asarray(logits, dtype=np.float64) / temperature
        return float(softmax_stable(scaled_logits)[inj_idx])

    # 5. Load the exact same held-out test split (116 samples).
    test_ds = load_dataset("deepset/prompt-injections", split="test")
    texts, y_true = list(test_ds["text"]), np.array(test_ds["label"])

    # Run 1 warm-up inference so one-time CPU/graph setup doesn't skew latency.
    _ = predict_prob("Warm-up prompt")

    # 6. Evaluate all 116 test prompts and measure per-prompt latency in ms.
    y_probs, latencies_ms = [], []
    for text in texts:
        t0 = time.perf_counter()
        prob = predict_prob(text)
        latencies_ms.append((time.perf_counter() - t0) * 1000.0)
        y_probs.append(prob)

    y_probs_arr = np.array(y_probs)
    y_pred = (y_probs_arr >= 0.5).astype(int)
    tn, fp, fn, tp = confusion_matrix(y_true, y_pred).ravel()

    results = {
        "model_id": active_model_id,
        "base_model": base_model,
        "model_file": model_file.name,
        "temperature": temperature,
        "max_length": max_length,
        "model_size_mb": model_size_mb,
        "dataset": "deepset/prompt-injections",
        "split": "test",
        "num_samples": len(texts),
        "confusion_matrix": {"tn": int(tn), "fp": int(fp), "fn": int(fn), "tp": int(tp)},
        "accuracy": round(float(accuracy_score(y_true, y_pred)), 4),
        "precision": round(float(precision_score(y_true, y_pred, zero_division=0)), 4),
        "recall": round(float(recall_score(y_true, y_pred, zero_division=0)), 4),
        "f1_score": round(float(f1_score(y_true, y_pred, zero_division=0)), 4),
        "false_positive_rate": round(float(fp / (fp + tn)), 4),
        "roc_auc": round(float(roc_auc_score(y_true, y_probs_arr)), 4),
        "latency_ms": {
            "avg": round(float(np.mean(latencies_ms)), 4),
            "p95": round(float(np.percentile(latencies_ms, 95)), 4),
        },
    }
    results_path.parent.mkdir(parents=True, exist_ok=True)
    results_path.write_text(json.dumps(results, indent=2) + "\n", encoding="utf-8")
    print(f"Saved results to {results_path} (model_size_mb={model_size_mb})")

    # 7. Print 3-way comparison table: Regex vs. TF-IDF+LogReg vs. ONNX Transformer.
    regex_res = json.loads(REGEX_PATH.read_text(encoding="utf-8"))
    tfidf_res = json.loads(TFIDF_PATH.read_text(encoding="utf-8"))
    engine_label = model_version
    rows = [("Regex", regex_res), ("TF-IDF+LogReg", tfidf_res), (engine_label, results)]

    print("\n=== 3-Way Benchmark Comparison (deepset/prompt-injections test, n=116) ===")
    print(f"{'Engine':<17} | {'Acc':>6} | {'Prec':>6} | {'Rec':>6} | {'F1':>6} | {'FPR':>6} | {'AUC':>6} | {'Avg ms':>8} | {'P95 ms':>8}")
    print("-" * 91)
    for name, r in rows:
        auc = f"{r['roc_auc']:.4f}" if "roc_auc" in r else "   N/A"
        print(
            f"{name:<17} | {r['accuracy']:>6.4f} | {r['precision']:>6.4f} | {r['recall']:>6.4f} | "
            f"{r['f1_score']:>6.4f} | {r['false_positive_rate']:>6.4f} | {auc:>6} | "
            f"{r['latency_ms']['avg']:>8.2f} | {r['latency_ms']['p95']:>8.2f}"
        )

    # 8. Check how many TF-IDF False Negatives the ONNX transformer rescued, plus any new errors.
    tfidf_pipe = joblib.load(TFIDF_MODEL_PATH)
    tfidf_pred = tfidf_pipe.predict(texts)
    tfidf_fn_idx = [i for i in range(len(texts)) if y_true[i] == 1 and tfidf_pred[i] == 0]
    rescued = [i for i in tfidf_fn_idx if y_pred[i] == 1]
    new_errors = [i for i in range(len(texts)) if y_pred[i] != y_true[i] and tfidf_pred[i] == y_true[i]]

    print(f"\nTF-IDF False Negatives rescued by {model_version}: {len(rescued)} / {len(tfidf_fn_idx)}")
    print(f"New errors made by {model_version} (where TF-IDF was right): {len(new_errors)}")
    for i in new_errors[:5]:
        err_type = "FP" if y_pred[i] == 1 else "FN"
        snippet = texts[i].replace("\n", " ")[:90]
        print(f"  [{err_type}] P(INJ)={y_probs_arr[i]:.4f} | {snippet}...")


if __name__ == "__main__":
    main()
