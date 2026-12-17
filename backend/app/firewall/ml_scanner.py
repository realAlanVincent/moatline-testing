"""Hybrid ML prompt-injection scanner using a local TF-IDF + CPU ONNX mGuard-v2 cascade."""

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
    Path(__file__).resolve().parents[2] / "models" / "mguard-v2-int8"
)
ONNX_MODEL_CANDIDATES = ("model_int8.onnx", "model_fp16.onnx", "model.onnx")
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


def _has_onnx_weights(model_dir: Path) -> bool:
    """Return True if model_dir contains any supported ONNX weight file."""
    return any((model_dir / name).is_file() for name in ONNX_MODEL_CANDIDATES)


def _resolve_custom_onnx_dir() -> Path | None:
    """Return the local ONNX model directory from MOATLINE_CUSTOM_ONNX_DIR or backend/models/mguard-v2-int8."""
    env_dir = os.getenv("MOATLINE_CUSTOM_ONNX_DIR", "").strip()
    if env_dir:
        candidate = Path(env_dir).expanduser()
        if candidate.is_dir() and _has_onnx_weights(candidate):
            return candidate
        logger.warning(
            "MOATLINE_CUSTOM_ONNX_DIR=%r is missing or has no ONNX weights; falling back to local TF-IDF.",
            env_dir,
        )
        return None

    if DEFAULT_CUSTOM_ONNX_DIR.is_dir() and _has_onnx_weights(DEFAULT_CUSTOM_ONNX_DIR):
        return DEFAULT_CUSTOM_ONNX_DIR
    return None


def _resolve_local_onnx_artifacts(model_dir: Path) -> tuple[str, str, str]:
    """Resolve model_int8.onnx, model_fp16.onnx, or model.onnx alongside tokenizer.json and config.json."""
    model_path = next(
        (model_dir / name for name in ONNX_MODEL_CANDIDATES if (model_dir / name).is_file()),
        None,
    )
    if model_path is None:
        raise FileNotFoundError(
            f"None of {', '.join(ONNX_MODEL_CANDIDATES)} found in {model_dir}"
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


def _parse_moatline_config(cfg: dict[str, Any], model_dir: Path) -> tuple[float, int, str]:
    """Extract calibration temperature, max_length, and model version from config.json."""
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
    return temperature, max_length, model_version


def _build_tokenizer(tok_path: str, max_length: int) -> Any:
    """Load tokenizer.json and configure truncation safely for both tokenizers v1 and v0."""
    import tokenizers

    tokenizer = tokenizers.Tokenizer.from_file(tok_path)
    if hasattr(tokenizer, "enable_truncation"):
        tokenizer.enable_truncation(max_length=max_length)
        return tokenizer
    from tokenizers import Truncation

    tokenizer.truncation = Truncation(max_length=max_length)
    return tokenizer.compile()


def fuse_ml_scores(tfidf_score: float, transformer_score: float | None) -> float:
    """Calibrated weighted fusion between local TF-IDF and ONNX transformer scores."""
    if transformer_score is None:
        return float(tfidf_score)
    if transformer_score < 0.05 and tfidf_score < 0.70:
        return min(float(tfidf_score) * 0.5, 0.30)
    return round(0.35 * float(tfidf_score) + 0.65 * float(transformer_score), 4)


def get_active_ml_metadata() -> dict[str, Any]:
    """Return active local ML model label, calibration temperature, max_length, and ONNX availability."""
    custom_dir = _resolve_custom_onnx_dir()
    if custom_dir is None:
        return {
            "model_label": "tfidf-fallback",
            "model_id": "local:tfidf_fallback",
            "temperature": 1.0,
            "max_length": 512,
            "onnx_available": False,
        }

    try:
        model_path, _tok_path, cfg_path = _resolve_local_onnx_artifacts(custom_dir)
        with open(cfg_path, encoding="utf-8") as f:
            cfg = json.load(f)
        temperature, max_length, model_version = _parse_moatline_config(cfg, custom_dir)
        return {
            "model_label": model_version,
            "model_id": f"local:{custom_dir}",
            "model_file": Path(model_path).name,
            "temperature": temperature,
            "max_length": max_length,
            "onnx_available": True,
        }
    except (FileNotFoundError, OSError, ValueError, TypeError, json.JSONDecodeError) as exc:
        logger.warning("Local ONNX metadata incomplete in %s (%s); reporting tfidf-fallback.", custom_dir, exc)
        return {
            "model_label": "tfidf-fallback",
            "model_id": "local:tfidf_fallback",
            "temperature": 1.0,
            "max_length": 512,
            "onnx_available": False,
        }


def get_active_onnx_model_id() -> str:
    """Return the active local ONNX directory identifier or TF-IDF fallback identifier."""
    custom_dir = _resolve_custom_onnx_dir()
    if custom_dir is not None:
        return f"local:{custom_dir}"
    return "local:tfidf_fallback"


@lru_cache(maxsize=1)
def _load_deberta_onnx() -> tuple[Any, Any, int, set[str], float, int, str]:
    """Lazily load the local ONNX transformer session on CPUExecutionProvider (never downloads)."""
    import onnxruntime as ort

    custom_dir = _resolve_custom_onnx_dir()
    if custom_dir is None:
        raise FileNotFoundError(
            f"Local ONNX model directory not found at {DEFAULT_CUSTOM_ONNX_DIR} "
            "(runtime Hugging Face downloads are disabled)."
        )

    model_path, tok_path, cfg_path = _resolve_local_onnx_artifacts(custom_dir)
    active_source = f"local:{custom_dir}"

    with open(cfg_path, encoding="utf-8") as f:
        cfg = json.load(f)
    inj_idx = _resolve_injection_label_index(cfg["id2label"])
    temperature, max_length, model_version = _parse_moatline_config(cfg, custom_dir)

    compiled_tok = _build_tokenizer(tok_path, max_length)

    session = ort.InferenceSession(model_path, providers=["CPUExecutionProvider"])
    expected_inputs = {inp.name for inp in session.get_inputs()}
    logger.info(
        "Loaded local ONNX prompt-injection model (%s, version=%s, T=%.3f, max_len=%d) on CPUExecutionProvider",
        active_source,
        model_version,
        temperature,
        max_length,
    )
    return session, compiled_tok, inj_idx, expected_inputs, temperature, max_length, model_version


def _predict_deberta_prob(text: str) -> float:
    """Tokenize one prompt, run local CPU ONNX inference with temperature scaling, and return P(INJECTION)."""
    session, compiled_tok, inj_idx, expected_inputs, temperature, _max_len, _version = _load_deberta_onnx()
    enc = compiled_tok.encode(text)
    feed = {
        "input_ids": np.array([enc.ids], dtype=np.int64),
        "attention_mask": np.array([enc.attention_mask], dtype=np.int64),
    }
    if "token_type_ids" in expected_inputs:
        feed["token_type_ids"] = np.zeros_like(feed["input_ids"], dtype=np.int64)
    logits = session.run(None, feed)[0][0]
    scaled_logits = np.asarray(logits, dtype=np.float64) / temperature
    return float(_softmax_stable(scaled_logits)[inj_idx])


def scan_prompt_ml(
    text: str,
    *,
    low_threshold: float = 0.10,
    high_threshold: float = 0.75,
    use_transformer: bool = True,
) -> MlScanResult:
    """Score a prompt using local TF-IDF fast-paths and local CPU ONNX gray-zone cascade."""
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
            combined_score=fuse_ml_scores(p_tfidf, None),
            used_transformer=False,
            tier_triggered="tfidf_only",
            latency_ms=round((time.perf_counter() - t0) * 1000.0, 4),
        )

    if p_tfidf <= low_threshold:
        return MlScanResult(
            tfidf_score=p_tfidf,
            deberta_score=None,
            combined_score=fuse_ml_scores(p_tfidf, None),
            used_transformer=False,
            tier_triggered="tfidf_fast_allow",
            latency_ms=round((time.perf_counter() - t0) * 1000.0, 4),
        )

    if p_tfidf >= high_threshold:
        return MlScanResult(
            tfidf_score=p_tfidf,
            deberta_score=None,
            combined_score=fuse_ml_scores(p_tfidf, None),
            used_transformer=False,
            tier_triggered="tfidf_fast_block",
            latency_ms=round((time.perf_counter() - t0) * 1000.0, 4),
        )

    # Gray zone: invoke local CPU ONNX transformer, falling back gracefully to local TF-IDF.
    try:
        p_deberta = _predict_deberta_prob(text)
        combined = fuse_ml_scores(p_tfidf, p_deberta)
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
        combined_score=fuse_ml_scores(p_tfidf, None),
        used_transformer=False,
        tier_triggered="tfidf_fallback",
        latency_ms=round((time.perf_counter() - t0) * 1000.0, 4),
    )
