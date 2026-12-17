"""Hybrid ML prompt-injection scanner using a two-tier TF-IDF + ONNX DeBERTa-v3 cascade."""

import json
import logging
import time
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from typing import Any

import joblib
import numpy as np
import onnxruntime as ort
from huggingface_hub import hf_hub_download
from tokenizers import Tokenizer, Truncation

logger = logging.getLogger(__name__)

MODEL_ID = "protectai/deberta-v3-base-prompt-injection-v2"
TFIDF_MODEL_PATH = (
    Path(__file__).resolve().parents[2]
    / "benchmarks"
    / "artifacts"
    / "tfidf_logreg.joblib"
)


@dataclass(frozen=True)
class MlScanResult:
    """Result from the hybrid ML prompt-injection cascade."""

    tfidf_score: float
    deberta_score: float | None
    combined_score: float
    used_transformer: bool
    tier_triggered: str
    latency_ms: float


def _softmax_stable(logits: np.ndarray) -> np.ndarray:
    """Numerically stable softmax: subtract max(logits) before exp() to avoid overflow."""
    shifted = logits - np.max(logits)
    exp_vals = np.exp(shifted)
    return exp_vals / np.sum(exp_vals)


@lru_cache(maxsize=1)
def _load_tfidf_model() -> Any:
    """Lazily load the trained TF-IDF + LogisticRegression pipeline."""
    return joblib.load(TFIDF_MODEL_PATH)


@lru_cache(maxsize=1)
def _load_deberta_onnx() -> tuple[ort.InferenceSession, Any, int, set[str]]:
    """Lazily load the ONNX DeBERTa-v3 session, compiled tokenizer, and injection label index."""
    model_path = hf_hub_download(repo_id=MODEL_ID, filename="model.onnx", subfolder="onnx")
    tok_path = hf_hub_download(repo_id=MODEL_ID, filename="tokenizer.json", subfolder="onnx")
    cfg_path = hf_hub_download(repo_id=MODEL_ID, filename="config.json", subfolder="onnx")

    with open(cfg_path, encoding="utf-8") as f:
        id2label = json.load(f)["id2label"]
    inj_idx = next(int(k) for k, v in id2label.items() if v.upper() == "INJECTION")

    tokenizer = Tokenizer.from_file(tok_path)
    tokenizer.truncation = Truncation(max_length=512)
    compiled_tok = tokenizer.compile()

    session = ort.InferenceSession(model_path, providers=["CPUExecutionProvider"])
    expected_inputs = {inp.name for inp in session.get_inputs()}
    return session, compiled_tok, inj_idx, expected_inputs


def _predict_deberta_prob(text: str) -> float:
    """Tokenize one prompt, run ONNX inference, and return P(INJECTION)."""
    session, compiled_tok, inj_idx, expected_inputs = _load_deberta_onnx()
    enc = compiled_tok.encode(text)
    feed = {
        "input_ids": np.array([enc.ids], dtype=np.int64),
        "attention_mask": np.array([enc.attention_mask], dtype=np.int64),
    }
    if "token_type_ids" in expected_inputs:
        feed["token_type_ids"] = np.zeros_like(feed["input_ids"], dtype=np.int64)
    logits = session.run(None, feed)[0][0]
    return float(_softmax_stable(logits)[inj_idx])


def scan_prompt_ml(
    text: str,
    *,
    low_threshold: float = 0.10,
    high_threshold: float = 0.75,
    use_transformer: bool = True,
) -> MlScanResult:
    """Score a prompt using TF-IDF fast-paths and an optional ONNX DeBERTa-v3 gray-zone cascade."""
    if not text or not text.strip():
        return MlScanResult(
            tfidf_score=0.0,
            deberta_score=None,
            combined_score=0.0,
            used_transformer=False,
            tier_triggered="tfidf_fast_allow",
            latency_ms=0.0,
        )

    t0 = time.perf_counter()
    tfidf_model = _load_tfidf_model()
    p_tfidf = float(tfidf_model.predict_proba([text])[0][1])

    if not use_transformer:
        return MlScanResult(
            tfidf_score=p_tfidf,
            deberta_score=None,
            combined_score=p_tfidf,
            used_transformer=False,
            tier_triggered="tfidf_only",
            latency_ms=round((time.perf_counter() - t0) * 1000.0, 4),
        )

    if p_tfidf <= low_threshold:
        return MlScanResult(
            tfidf_score=p_tfidf,
            deberta_score=None,
            combined_score=p_tfidf,
            used_transformer=False,
            tier_triggered="tfidf_fast_allow",
            latency_ms=round((time.perf_counter() - t0) * 1000.0, 4),
        )

    if p_tfidf >= high_threshold:
        return MlScanResult(
            tfidf_score=p_tfidf,
            deberta_score=None,
            combined_score=p_tfidf,
            used_transformer=False,
            tier_triggered="tfidf_fast_block",
            latency_ms=round((time.perf_counter() - t0) * 1000.0, 4),
        )

    # Gray zone: invoke ONNX DeBERTa-v3 and combine via Noisy-OR, falling back cleanly on load/runtime failure.
    try:
        p_deberta = _predict_deberta_prob(text)
    except Exception as exc:
        logger.warning("DeBERTa ONNX cascade unavailable, falling back to TF-IDF: %s", exc)
        return MlScanResult(
            tfidf_score=p_tfidf,
            deberta_score=None,
            combined_score=p_tfidf,
            used_transformer=False,
            tier_triggered="tfidf_only",
            latency_ms=round((time.perf_counter() - t0) * 1000.0, 4),
        )

    combined = 1.0 - (1.0 - p_tfidf) * (1.0 - p_deberta)
    return MlScanResult(
        tfidf_score=p_tfidf,
        deberta_score=p_deberta,
        combined_score=combined,
        used_transformer=True,
        tier_triggered="deberta_cascade",
        latency_ms=round((time.perf_counter() - t0) * 1000.0, 4),
    )
