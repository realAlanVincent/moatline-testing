"""Hybrid ML prompt-injection scanner using a local TF-IDF + CPU ONNX mGuard-INT8 cascade."""

from __future__ import annotations

import json
import logging
import math
import os
import re
import time
from collections import Counter
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from typing import Any

try:
    import joblib
except ImportError:  # pragma: no cover
    joblib = None  # type: ignore[assignment]

try:
    import numpy as np
except ImportError:  # pragma: no cover
    np = None  # type: ignore[assignment]

logger = logging.getLogger(__name__)

DEFAULT_CUSTOM_ONNX_DIR = (
    Path(__file__).resolve().parents[2] / "models" / "mguard-int8"
)
TFIDF_MODEL_PATH = (
    Path(__file__).resolve().parents[2]
    / "benchmarks"
    / "artifacts"
    / "tfidf_logreg.joblib"
)
TFIDF_WEIGHTS_PATH = (
    Path(__file__).resolve().parents[2]
    / "benchmarks"
    / "artifacts"
    / "tfidf_logreg_weights.json"
)
_WORD_TOKEN_RE = re.compile(r"(?u)\b\w\w+\b")


@dataclass(frozen=True)
class MlScanResult:
    """Result from the local hybrid ML prompt-injection cascade."""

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
    """Lazily load the trained local TF-IDF + LogisticRegression pipeline."""
    if joblib is None:
        raise RuntimeError("joblib is not installed")
    return joblib.load(TFIDF_MODEL_PATH)


@lru_cache(maxsize=1)
def _load_tfidf_weights() -> dict[str, Any]:
    """Lazily load exported pure-Python TF-IDF + LogisticRegression weights."""
    return json.loads(TFIDF_WEIGHTS_PATH.read_text(encoding="utf-8"))


def _score_tfidf_pure_python(text: str) -> float:
    """Score text using zero-dependency pure-Python TF-IDF + LogisticRegression."""
    weights = _load_tfidf_weights()

    # Word 1-2 n-grams
    tokens = _WORD_TOKEN_RE.findall(text.lower())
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

    z = float(weights["intercept"])
    if word_norm_sq > 0.0:
        inv_norm = 1.0 / math.sqrt(word_norm_sq)
        z += sum(val * inv_norm * coef for val, coef in word_vec)

    # char_wb 3-5 n-grams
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


def _score_tfidf(text: str) -> float:
    """Score text using local scikit-learn TF-IDF pipeline with pure-Python fallback."""
    if joblib is None:
        return _score_tfidf_pure_python(text)
    try:
        tfidf_model = _load_tfidf_model()
        return float(tfidf_model.predict_proba([text])[0][1])
    except Exception:
        return _score_tfidf_pure_python(text)


def _resolve_custom_onnx_dir() -> Path | None:
    """Return the local ONNX model directory from MOATLINE_CUSTOM_ONNX_DIR or backend/models/mguard-int8."""
    env_dir = os.getenv("MOATLINE_CUSTOM_ONNX_DIR", "").strip()
    if env_dir:
        candidate = Path(env_dir).expanduser()
        if candidate.is_dir():
            return candidate
        logger.warning(
            "MOATLINE_CUSTOM_ONNX_DIR=%r does not exist; falling back to local TF-IDF.",
            env_dir,
        )
        return None

    if DEFAULT_CUSTOM_ONNX_DIR.is_dir() and (
        (DEFAULT_CUSTOM_ONNX_DIR / "model_int8.onnx").is_file()
        or (DEFAULT_CUSTOM_ONNX_DIR / "model.onnx").is_file()
    ):
        return DEFAULT_CUSTOM_ONNX_DIR
    return None


def _resolve_local_onnx_artifacts(model_dir: Path) -> tuple[str, str, str]:
    """Resolve model_int8.onnx (or model.onnx), tokenizer.json, and config.json in model_dir."""
    int8_path = model_dir / "model_int8.onnx"
    fp32_path = model_dir / "model.onnx"
    model_path = int8_path if int8_path.is_file() else fp32_path
    if not model_path.is_file():
        raise FileNotFoundError(
            f"Neither model_int8.onnx nor model.onnx found in {model_dir}"
        )

    tok_path = model_dir / "tokenizer.json"
    cfg_path = model_dir / "config.json"
    if not tok_path.is_file():
        raise FileNotFoundError(f"tokenizer.json not found in {model_dir}")
    if not cfg_path.is_file():
        raise FileNotFoundError(f"config.json not found in {model_dir}")

    return str(model_path), str(tok_path), str(cfg_path)


def _resolve_injection_label_index(id2label: dict[str, str]) -> int:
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


def get_active_onnx_model_id() -> str:
    """Return the active local ONNX directory identifier or TF-IDF fallback identifier."""
    custom_dir = _resolve_custom_onnx_dir()
    if custom_dir is not None:
        return f"local:{custom_dir}"
    return "local:tfidf_fallback"


@lru_cache(maxsize=1)
def _load_deberta_onnx() -> tuple[Any, Any, int, set[str]]:
    """Lazily load the local ONNX transformer session on CPUExecutionProvider (never downloads)."""
    import onnxruntime as ort
    from tokenizers import Tokenizer, Truncation

    custom_dir = _resolve_custom_onnx_dir()
    if custom_dir is None:
        raise FileNotFoundError(
            f"Local ONNX model directory not found at {DEFAULT_CUSTOM_ONNX_DIR} "
            "(runtime Hugging Face downloads are disabled)."
        )

    model_path, tok_path, cfg_path = _resolve_local_onnx_artifacts(custom_dir)
    active_source = f"local:{custom_dir}"

    with open(cfg_path, encoding="utf-8") as f:
        id2label = json.load(f)["id2label"]
    inj_idx = _resolve_injection_label_index(id2label)

    tokenizer = Tokenizer.from_file(tok_path)
    tokenizer.truncation = Truncation(max_length=512)
    compiled_tok = tokenizer.compile()

    session = ort.InferenceSession(model_path, providers=["CPUExecutionProvider"])
    expected_inputs = {inp.name for inp in session.get_inputs()}
    logger.info("Loaded local ONNX prompt-injection model (%s) on CPUExecutionProvider", active_source)
    return session, compiled_tok, inj_idx, expected_inputs


def _predict_deberta_prob(text: str) -> float:
    """Tokenize one prompt, run local CPU ONNX inference, and return P(INJECTION)."""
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
    """Score a prompt using local TF-IDF fast-paths and local mGuard-INT8 CPU ONNX gray-zone cascade."""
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
    p_tfidf = _score_tfidf(text)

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

    # Gray zone: invoke local CPU ONNX mGuard-INT8, falling back gracefully to local TF-IDF.
    try:
        p_deberta = _predict_deberta_prob(text)
        combined = 1.0 - (1.0 - p_tfidf) * (1.0 - p_deberta)
        return MlScanResult(
            tfidf_score=p_tfidf,
            deberta_score=p_deberta,
            combined_score=combined,
            used_transformer=True,
            tier_triggered="deberta_cascade",
            latency_ms=round((time.perf_counter() - t0) * 1000.0, 4),
        )
    except Exception as exc:
        logger.warning("Local ONNX cascade unavailable, using TF-IDF fallback: %s", exc)

    return MlScanResult(
        tfidf_score=p_tfidf,
        deberta_score=None,
        combined_score=p_tfidf,
        used_transformer=False,
        tier_triggered="tfidf_fallback",
        latency_ms=round((time.perf_counter() - t0) * 1000.0, 4),
    )
