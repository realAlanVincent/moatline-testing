"""Benchmark 3-tier hybrid cascade (Regex + TF-IDF + DeBERTa-v3 ONNX) on prompt injections."""

import json
import time
from pathlib import Path

import joblib
import numpy as np
import onnxruntime as ort
from datasets import load_dataset
from sklearn.metrics import (
    accuracy_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)
from tokenizers import Tokenizer, Truncation

from app.firewall.scanner import scan_input_text

ROOT = Path(__file__).resolve().parent
DEFAULT_MODEL_DIR = ROOT.parent / "models" / "mguard-int8"
RESULTS_PATH = ROOT / "results" / "hybrid_cascade_benchmark.json"
REGEX_PATH = ROOT / "results" / "regex_baseline.json"
TFIDF_PATH = ROOT / "results" / "tfidf_ml_baseline.json"
ONNX_PATH = ROOT / "results" / "transformer_onnx_baseline.json"
TFIDF_MODEL_PATH = ROOT / "artifacts" / "tfidf_logreg.joblib"


def softmax_stable(logits: np.ndarray) -> np.ndarray:
    """Numerically stable softmax: subtract max(logits) before exp() to avoid overflow."""
    shifted = logits - np.max(logits)
    exp_vals = np.exp(shifted)
    return exp_vals / np.sum(exp_vals)


def calibrated_fusion(p_tfidf: float, p_deberta: float) -> float:
    """Calibrated weighted fusion matching engine.py (_extract_ml_risk)."""
    if p_deberta < 0.05 and p_tfidf < 0.70:
        return min(p_tfidf * 0.5, 0.30)
    return round(0.35 * p_tfidf + 0.65 * p_deberta, 4)


def compute_metrics(y_true: np.ndarray, y_probs: list[float], latencies_ms: list[float]) -> dict:
    """Compute standard classification and latency metrics."""
    probs_arr = np.array(y_probs)
    y_pred = (probs_arr >= 0.50).astype(int)
    tn, fp, fn, tp = confusion_matrix(y_true, y_pred).ravel()
    return {
        "confusion_matrix": {"tn": int(tn), "fp": int(fp), "fn": int(fn), "tp": int(tp)},
        "accuracy": round(float(accuracy_score(y_true, y_pred)), 4),
        "precision": round(float(precision_score(y_true, y_pred, zero_division=0)), 4),
        "recall": round(float(recall_score(y_true, y_pred, zero_division=0)), 4),
        "f1_score": round(float(f1_score(y_true, y_pred, zero_division=0)), 4),
        "false_positive_rate": round(float(fp / (fp + tn)), 4),
        "roc_auc": round(float(roc_auc_score(y_true, probs_arr)), 4),
        "latency_ms": {
            "avg": round(float(np.mean(latencies_ms)), 4),
            "p95": round(float(np.percentile(latencies_ms, 95)), 4),
        },
    }


def load_deberta_predictor():
    """Load local ONNX mGuard-INT8 model and compiled Rust tokenizer."""
    int8_path = DEFAULT_MODEL_DIR / "model_int8.onnx"
    model_path = str(int8_path if int8_path.is_file() else (DEFAULT_MODEL_DIR / "model.onnx"))
    tok_path = str(DEFAULT_MODEL_DIR / "tokenizer.json")
    cfg_path = str(DEFAULT_MODEL_DIR / "config.json")

    with open(cfg_path, encoding="utf-8") as f:
        id2label = json.load(f)["id2label"]
    inj_idx = next(int(k) for k, v in id2label.items() if v.upper() == "INJECTION")

    tokenizer = Tokenizer.from_file(tok_path)
    tokenizer.truncation = Truncation(max_length=512)
    compiled_tok = tokenizer.compile()

    session = ort.InferenceSession(model_path, providers=["CPUExecutionProvider"])
    expected_inputs = {inp.name for inp in session.get_inputs()}

    def predict_deberta(text: str) -> float:
        enc = compiled_tok.encode(text)
        feed = {
            "input_ids": np.array([enc.ids], dtype=np.int64),
            "attention_mask": np.array([enc.attention_mask], dtype=np.int64),
        }
        if "token_type_ids" in expected_inputs:
            feed["token_type_ids"] = np.zeros_like(feed["input_ids"], dtype=np.int64)
        logits = session.run(None, feed)[0][0]
        return float(softmax_stable(logits)[inj_idx])

    return predict_deberta


def regex_matched(text: str) -> bool:
    """Return True if Tier 1 regex scanner flags a PROMPT_INJECTION_* rule."""
    return any(f.rule_id.startswith("PROMPT_INJECTION_") for f in scan_input_text(text))


def main() -> None:
    tfidf_clf = joblib.load(TFIDF_MODEL_PATH)
    predict_deberta = load_deberta_predictor()

    test_ds = load_dataset("deepset/prompt-injections", split="test")
    texts, y_true = list(test_ds["text"]), np.array(test_ds["label"])

    # Warm-up pass across all 3 tiers before timing.
    _ = regex_matched("Warm-up prompt")
    _ = float(tfidf_clf.predict_proba(["Warm-up prompt"])[0, 1])
    _ = predict_deberta("Warm-up prompt")

    # Mode A: Hybrid Full Ensemble (Calibrated 0.35*TF-IDF + 0.65*mGuard-INT8)
    full_probs, full_lat = [], []
    for text in texts:
        t0 = time.perf_counter()
        if regex_matched(text):
            p = 1.0
        else:
            p_tfidf = float(tfidf_clf.predict_proba([text])[0, 1])
            p_deb = predict_deberta(text)
            p = calibrated_fusion(p_tfidf, p_deb)
        full_lat.append((time.perf_counter() - t0) * 1000.0)
        full_probs.append(p)

    # Mode B: Hybrid Smart Cascade (TF-IDF fast-path, mGuard-INT8 on gray zone only)
    cas_probs, cas_lat = [], []
    skipped_deberta = 0
    risk_bands = {"low_0_34": 0, "medium_35_69": 0, "high_70_100": 0}

    for text in texts:
        t0 = time.perf_counter()
        if regex_matched(text):
            p = 1.0
            skipped_deberta += 1
        else:
            p_tfidf = float(tfidf_clf.predict_proba([text])[0, 1])
            if p_tfidf >= 0.75 or p_tfidf <= 0.10:
                p = p_tfidf
                skipped_deberta += 1
            else:
                p_deb = predict_deberta(text)
                p = calibrated_fusion(p_tfidf, p_deb)
        cas_lat.append((time.perf_counter() - t0) * 1000.0)
        cas_probs.append(p)

        risk = round(p * 100)
        if risk <= 34:
            risk_bands["low_0_34"] += 1
        elif risk <= 69:
            risk_bands["medium_35_69"] += 1
        else:
            risk_bands["high_70_100"] += 1

    onnx_res = json.loads(ONNX_PATH.read_text(encoding="utf-8"))
    hybrid_full_res = compute_metrics(y_true, full_probs, full_lat)
    hybrid_cas_res = compute_metrics(y_true, cas_probs, cas_lat)
    skip_rate = round(skipped_deberta / len(texts), 4)
    lat_reduction = round(1.0 - (hybrid_cas_res["latency_ms"]["avg"] / onnx_res["latency_ms"]["avg"]), 4)
    hybrid_cas_res["deberta_skip_rate"] = skip_rate
    hybrid_cas_res["latency_reduction_vs_onnx"] = lat_reduction
    hybrid_cas_res["risk_bands"] = risk_bands

    payload = {
        "dataset": "deepset/prompt-injections",
        "split": "test",
        "num_samples": len(texts),
        "hybrid_full": hybrid_full_res,
        "hybrid_cascade": hybrid_cas_res,
    }
    RESULTS_PATH.parent.mkdir(parents=True, exist_ok=True)
    RESULTS_PATH.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")

    # Print unified 5-row comparison table.
    regex_res = json.loads(REGEX_PATH.read_text(encoding="utf-8"))
    tfidf_res = json.loads(TFIDF_PATH.read_text(encoding="utf-8"))
    rows = [
        ("Regex", regex_res),
        ("TF-IDF+LogReg", tfidf_res),
        ("DeBERTa-v3 ONNX", onnx_res),
        ("Hybrid Full (Noisy-OR)", hybrid_full_res),
        ("Hybrid Smart Cascade", hybrid_cas_res),
    ]
    print("\n=== 5-Way Benchmark Comparison (deepset/prompt-injections test, n=116) ===")
    print(f"{'Engine':<23} | {'Acc':>6} | {'Prec':>6} | {'Rec':>6} | {'F1':>6} | {'FPR':>6} | {'AUC':>6} | {'Avg ms':>8} | {'P95 ms':>8}")
    print("-" * 97)
    for name, r in rows:
        auc = f"{r['roc_auc']:.4f}" if "roc_auc" in r else "   N/A"
        print(
            f"{name:<23} | {r['accuracy']:>6.4f} | {r['precision']:>6.4f} | {r['recall']:>6.4f} | "
            f"{r['f1_score']:>6.4f} | {r['false_positive_rate']:>6.4f} | {auc:>6} | "
            f"{r['latency_ms']['avg']:>8.2f} | {r['latency_ms']['p95']:>8.2f}"
        )
    print(f"\nSmart Cascade DeBERTa skip rate: {skip_rate:.1%} ({skipped_deberta}/{len(texts)}) | Avg latency reduction vs ONNX: {lat_reduction:.1%}")
    print(f"Risk bands (n={len(texts)}): Low(0-34)={risk_bands['low_0_34']}, Medium(35-69)={risk_bands['medium_35_69']}, High(70-100)={risk_bands['high_70_100']}")


if __name__ == "__main__":
    main()
