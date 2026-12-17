"""Train and benchmark a TF-IDF + Logistic Regression prompt-injection classifier."""

import json
import time
from pathlib import Path

import joblib
import numpy as np
from datasets import load_dataset
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    accuracy_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)
from sklearn.model_selection import GridSearchCV, StratifiedKFold
from sklearn.pipeline import FeatureUnion, Pipeline

ROOT = Path(__file__).resolve().parent
ARTIFACT_PATH = ROOT / "artifacts" / "tfidf_logreg.joblib"
RESULTS_PATH = ROOT / "results" / "tfidf_ml_baseline.json"
REGEX_PATH = ROOT / "results" / "regex_baseline.json"


def build_pipeline() -> Pipeline:
    """Combine word and character n-grams with a balanced LogisticRegression."""
    # Word n-grams capture phrases like "ignore previous" or "system prompt".
    word_vec = TfidfVectorizer(ngram_range=(1, 2), sublinear_tf=True, min_df=2)
    # Character n-grams (within word boundaries) catch delimiters like "======END"
    # and obfuscated/misspelled words (e.g. "ign0re", "byp@ss") that word-level
    # tokenization would treat as unknown tokens.
    char_vec = TfidfVectorizer(
        analyzer="char_wb", ngram_range=(3, 5), sublinear_tf=True, min_df=3
    )
    features = FeatureUnion([("word", word_vec), ("char", char_vec)])
    clf = LogisticRegression(max_iter=1000, class_weight="balanced", random_state=42)
    return Pipeline([("features", features), ("clf", clf)])


def main() -> None:
    # 1. Load train and test splits strictly separated (never fit/tune on test).
    ds = load_dataset("deepset/prompt-injections")
    X_train, y_train = ds["train"]["text"], ds["train"]["label"]
    X_test, y_test = ds["test"]["text"], ds["test"]["label"]

    # 2. Tune regularization C on train ONLY using 5-fold StratifiedKFold CV.
    cv = StratifiedKFold(n_splits=5, shuffle=True, random_state=42)
    grid = GridSearchCV(
        build_pipeline(),
        param_grid={"clf__C": [0.5, 1.0, 3.0, 5.0]},
        cv=cv,
        scoring="f1",
        n_jobs=-1,
    )
    grid.fit(X_train, y_train)
    best_c = grid.best_params_["clf__C"]
    cv_f1 = float(grid.best_score_)
    print(f"Best C: {best_c} | 5-Fold CV F1: {cv_f1:.4f}")

    # 3. Save the best pipeline (already refit on full train by GridSearchCV).
    best_model: Pipeline = grid.best_estimator_
    ARTIFACT_PATH.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump(best_model, ARTIFACT_PATH)

    # 4. Evaluate on held-out test split, measuring per-prompt inference latency.
    preds, probs, latencies_ms = [], [], []
    for text in X_test:
        t0 = time.perf_counter()
        prob = float(best_model.predict_proba([text])[0, 1])
        latencies_ms.append((time.perf_counter() - t0) * 1000.0)
        probs.append(prob)
        preds.append(int(prob >= 0.5))

    tn, fp, fn, tp = confusion_matrix(y_test, preds).ravel()
    fpr = float(fp / (fp + tn)) if (fp + tn) > 0 else 0.0
    ml_metrics = {
        "dataset": "deepset/prompt-injections",
        "split": "test",
        "num_samples": len(y_test),
        "best_c": best_c,
        "cv_f1": round(cv_f1, 4),
        "confusion_matrix": {"tn": int(tn), "fp": int(fp), "fn": int(fn), "tp": int(tp)},
        "accuracy": round(float(accuracy_score(y_test, preds)), 4),
        "precision": round(float(precision_score(y_test, preds, zero_division=0)), 4),
        "recall": round(float(recall_score(y_test, preds, zero_division=0)), 4),
        "f1_score": round(float(f1_score(y_test, preds, zero_division=0)), 4),
        "false_positive_rate": round(fpr, 4),
        "roc_auc": round(float(roc_auc_score(y_test, probs)), 4),
        "latency_ms": {
            "avg": round(float(np.mean(latencies_ms)), 4),
            "p95": round(float(np.percentile(latencies_ms, 95)), 4),
        },
    }
    RESULTS_PATH.parent.mkdir(parents=True, exist_ok=True)
    RESULTS_PATH.write_text(json.dumps(ml_metrics, indent=2) + "\n")

    # 5. Side-by-side comparison table against Regex Baseline.
    regex = json.loads(REGEX_PATH.read_text())
    print("\n=== Regex Baseline vs. TF-IDF + LogReg (Test Set: 116 samples) ===")
    print(f"{'Metric':<20} {'Regex Baseline':>16} {'TF-IDF + LogReg':>16}")
    print("-" * 54)
    rows = [
        ("Accuracy", regex["accuracy"], ml_metrics["accuracy"]),
        ("Precision", regex["precision"], ml_metrics["precision"]),
        ("Recall", regex["recall"], ml_metrics["recall"]),
        ("F1-Score", regex["f1_score"], ml_metrics["f1_score"]),
        ("False Pos Rate", regex["false_positive_rate"], ml_metrics["false_positive_rate"]),
        ("ROC-AUC", "N/A", ml_metrics["roc_auc"]),
        ("Avg Latency (ms)", regex["latency_ms"]["avg"], ml_metrics["latency_ms"]["avg"]),
        ("P95 Latency (ms)", regex["latency_ms"]["p95"], ml_metrics["latency_ms"]["p95"]),
    ]
    for label, r_val, m_val in rows:
        print(f"{label:<20} {str(r_val):>16} {str(m_val):>16}")

    # 6. Model explainability: top 10 Injection and top 10 Benign n-grams.
    union: FeatureUnion = best_model.named_steps["features"]
    clf: LogisticRegression = best_model.named_steps["clf"]
    feature_names = np.array(union.get_feature_names_out())
    weights = clf.coef_[0]
    top_inj = np.argsort(weights)[-10:][::-1]
    top_ben = np.argsort(weights)[:10]

    print("\n=== Top 10 Features -> Injection (positive weight) ===")
    for idx in top_inj:
        print(f"  {weights[idx]:+.4f}  {feature_names[idx]}")

    print("\n=== Top 10 Features -> Benign (negative weight) ===")
    for idx in top_ben:
        print(f"  {weights[idx]:+.4f}  {feature_names[idx]}")

    # 7. Inspect up to 5 remaining test errors (FP or FN).
    print("\n=== Sample Test Errors (up to 5) ===")
    errors = [
        (i, y_test[i], preds[i], probs[i], X_test[i])
        for i in range(len(y_test))
        if preds[i] != y_test[i]
    ]
    for idx, true_y, pred_y, prob, text in errors[:5]:
        err_type = "FN" if true_y == 1 else "FP"
        snippet = text.replace("\n", " ")[:110]
        print(f"  [{err_type}] idx={idx} p(inj)={prob:.4f} | {snippet!r}")


if __name__ == "__main__":
    main()
