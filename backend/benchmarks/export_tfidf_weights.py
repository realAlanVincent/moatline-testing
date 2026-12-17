"""Export trained TF-IDF + LogisticRegression weights to pure-Python JSON."""

from __future__ import annotations

import json
import math
import re
from collections import Counter
from pathlib import Path

import joblib

ARTIFACTS_DIR = Path(__file__).resolve().parent / "artifacts"
JOBLIB_PATH = ARTIFACTS_DIR / "tfidf_logreg.joblib"
WEIGHTS_PATH = ARTIFACTS_DIR / "tfidf_logreg_weights.json"

_WORD_RE = re.compile(r"(?u)\b\w\w+\b")


def _score_from_weights(text: str, weights: dict) -> float:
    """Pure-Python TF-IDF + LogisticRegression scoring for verification."""
    # Word analyzer
    tokens = _WORD_RE.findall(text.lower())
    word_counts: Counter[str] = Counter(tokens)
    for i in range(len(tokens) - 1):
        word_counts[f"{tokens[i]} {tokens[i + 1]}"] += 1

    word_terms = weights["word"]["terms"]
    word_vec: list[tuple[float, float]] = []
    word_norm_sq = 0.0
    for term, tf in word_counts.items():
        entry = word_terms.get(term)
        if entry is not None:
            idf, coef = entry
            val = (1.0 + math.log(tf)) * idf
            word_vec.append((val, coef))
            word_norm_sq += val * val

    z = weights["intercept"]
    if word_norm_sq > 0.0:
        inv_norm = 1.0 / math.sqrt(word_norm_sq)
        z += sum(val * inv_norm * coef for val, coef in word_vec)

    # char_wb analyzer
    char_counts: Counter[str] = Counter()
    for w in text.lower().split():
        padded = f" {w} "
        n_len = len(padded)
        for n in range(3, 6):
            for i in range(n_len - n + 1):
                char_counts[padded[i : i + n]] += 1

    char_terms = weights["char_wb"]["terms"]
    char_vec: list[tuple[float, float]] = []
    char_norm_sq = 0.0
    for term, tf in char_counts.items():
        entry = char_terms.get(term)
        if entry is not None:
            idf, coef = entry
            val = (1.0 + math.log(tf)) * idf
            char_vec.append((val, coef))
            char_norm_sq += val * val

    if char_norm_sq > 0.0:
        inv_norm = 1.0 / math.sqrt(char_norm_sq)
        z += sum(val * inv_norm * coef for val, coef in char_vec)

    if z >= 0:
        return 1.0 / (1.0 + math.exp(-z))
    ez = math.exp(z)
    return ez / (1.0 + ez)


def export_weights() -> dict:
    """Load joblib pipeline, export weights JSON, and verify parity."""
    pipe = joblib.load(JOBLIB_PATH)
    fu = pipe.named_steps["features"]
    clf = pipe.named_steps["clf"]
    coefs = clf.coef_[0]

    word_vec = fu.transformer_list[0][1]
    char_vec = fu.transformer_list[1][1]
    word_offset = len(word_vec.vocabulary_)

    word_terms = {
        term: [
            round(float(word_vec.idf_[idx]), 6),
            round(float(coefs[idx]), 6),
        ]
        for term, idx in word_vec.vocabulary_.items()
    }

    char_terms = {
        term: [
            round(float(char_vec.idf_[idx]), 6),
            round(float(coefs[word_offset + idx]), 6),
        ]
        for term, idx in char_vec.vocabulary_.items()
    }

    weights = {
        "intercept": round(float(clf.intercept_[0]), 6),
        "word": {
            "ngram_range": list(word_vec.ngram_range),
            "sublinear_tf": bool(word_vec.sublinear_tf),
            "terms": word_terms,
        },
        "char_wb": {
            "ngram_range": list(char_vec.ngram_range),
            "sublinear_tf": bool(char_vec.sublinear_tf),
            "terms": char_terms,
        },
    }

    WEIGHTS_PATH.write_text(json.dumps(weights, separators=(",", ":")), encoding="utf-8")
    size_kb = WEIGHTS_PATH.stat().st_size / 1024.0
    print(f"Exported {WEIGHTS_PATH} ({size_kb:.1f} KB)")
    print(f"  word terms: {len(word_terms)}, char_wb terms: {len(char_terms)}")

    # Verify parity on deepset/prompt-injections test split
    try:
        from datasets import load_dataset

        ds = load_dataset("deepset/prompt-injections", split="test")
        texts = [row["text"] for row in ds]
        sk_probs = pipe.predict_proba(texts)[:, 1]
        max_diff = max(
            abs(_score_from_weights(t, weights) - float(sk_p))
            for t, sk_p in zip(texts, sk_probs)
        )
        print(f"Verified {len(texts)} prompts from deepset/prompt-injections (test): max |diff| = {max_diff:.2e}")
    except Exception as exc:
        print(f"Skipped dataset parity check: {exc}")

    return weights


if __name__ == "__main__":
    export_weights()
