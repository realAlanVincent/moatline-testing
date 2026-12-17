"""Baseline benchmark for Moatline's regex-based prompt injection scanner.

Evaluates `scan_input_text` on the held-out `test` split of `deepset/prompt-injections`
so that `train` remains untouched for future ML classifier training (preventing data leakage).
"""

import json
import time
from pathlib import Path

import numpy as np
from datasets import load_dataset
from sklearn.metrics import (
    accuracy_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
)

from app.firewall.scanner import scan_input_text


def main() -> None:
    # 1. Load ONLY the official `test` split. Never evaluate on `train` if you plan
    #    to train a model on `train` later—mixing splits causes data leakage.
    dataset = load_dataset("deepset/prompt-injections", split="test")

    y_true: list[int] = []
    y_pred: list[int] = []
    latencies_ms: list[float] = []
    false_negatives: list[str] = []

    # 2. Run the existing regex scanner on each prompt and record predictions + latency.
    for row in dataset:
        text: str = row["text"]
        label: int = int(row["label"])  # 1 = prompt injection, 0 = benign

        start = time.perf_counter()
        findings = scan_input_text(text)
        elapsed_ms = (time.perf_counter() - start) * 1000.0

        # Only count prompt-injection rules as an attack prediction (ignore PII/secrets).
        is_attack = any(f.rule_id.startswith("PROMPT_INJECTION_") for f in findings)
        pred = 1 if is_attack else 0

        y_true.append(label)
        y_pred.append(pred)
        latencies_ms.append(elapsed_ms)

        # Collect False Negatives: real attacks (1) that the regex scanner missed (0).
        if label == 1 and pred == 0:
            false_negatives.append(text)

    # 3. Compute standard classification metrics with scikit-learn.
    #    `labels=[0, 1]` guarantees a 2x2 matrix even if one class is never predicted.
    tn, fp, fn, tp = confusion_matrix(y_true, y_pred, labels=[0, 1]).ravel()

    accuracy = float(accuracy_score(y_true, y_pred))
    precision = float(precision_score(y_true, y_pred, zero_division=0))
    recall = float(recall_score(y_true, y_pred, zero_division=0))
    f1 = float(f1_score(y_true, y_pred, zero_division=0))
    fpr = float(fp / (fp + tn)) if (fp + tn) > 0 else 0.0

    avg_latency_ms = float(np.mean(latencies_ms))
    p95_latency_ms = float(np.percentile(latencies_ms, 95))

    metrics = {
        "dataset": "deepset/prompt-injections",
        "split": "test",
        "num_samples": len(y_true),
        "confusion_matrix": {"tn": int(tn), "fp": int(fp), "fn": int(fn), "tp": int(tp)},
        "accuracy": round(accuracy, 4),
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "f1_score": round(f1, 4),
        "false_positive_rate": round(fpr, 4),
        "latency_ms": {
            "avg": round(avg_latency_ms, 4),
            "p95": round(p95_latency_ms, 4),
        },
    }

    # 4. Print a clean summary table for quick inspection.
    print("\n=== Regex Scanner Baseline (deepset/prompt-injections : test) ===")
    print(f"Samples: {metrics['num_samples']}  (TN={tn}, FP={fp}, FN={fn}, TP={tp})")
    print("-" * 62)
    print(f"{'Accuracy':<22} {accuracy:.4f}")
    print(f"{'Precision':<22} {precision:.4f}")
    print(f"{'Recall':<22} {recall:.4f}")
    print(f"{'F1-Score':<22} {f1:.4f}")
    print(f"{'False Positive Rate':<22} {fpr:.4f}")
    print(f"{'Avg Latency (ms)':<22} {avg_latency_ms:.4f}")
    print(f"{'P95 Latency (ms)':<22} {p95_latency_ms:.4f}")
    print("-" * 62)

    print(f"\n=== Sample False Negatives ({min(5, len(false_negatives))} of {len(false_negatives)}) ===")
    for idx, text in enumerate(false_negatives[:5], start=1):
        snippet = text.replace("\n", " ")[:160]
        print(f"{idx}. {snippet}{'...' if len(text) > 160 else ''}")

    # 5. Save metrics JSON (without dumping the dataset) for later comparison.
    out_path = Path(__file__).resolve().parent / "results" / "regex_baseline.json"
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(metrics, indent=2) + "\n", encoding="utf-8")
    print(f"\nSaved metrics to {out_path}")


if __name__ == "__main__":
    main()
