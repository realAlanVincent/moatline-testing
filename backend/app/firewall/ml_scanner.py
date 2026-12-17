"""Hybrid ML prompt-injection scanner using a two-tier TF-IDF + ONNX DeBERTa-v3 cascade."""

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
except ImportError:  # pragma: no cover - optional on lightweight serverless
    joblib = None  # type: ignore[assignment]

try:
    import numpy as np
except ImportError:  # pragma: no cover - optional on lightweight serverless
    np = None  # type: ignore[assignment]

logger = logging.getLogger(__name__)

MODEL_ID = "protectai/deberta-v3-base-prompt-injection-v2"
DEFAULT_CUSTOM_ONNX_DIR = (
    Path(__file__).resolve().parents[2] / "models" / "mguard-int8"
)
GROQ_PROMPT_GUARD_MODEL = "meta-llama/llama-prompt-guard-2-86m"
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
    """Score text with pure-Python fallback on Vercel or when joblib/sklearn are absent."""
    if os.getenv("VERCEL") or joblib is None:
        return _score_tfidf_pure_python(text)
    try:
        tfidf_model = _load_tfidf_model()
        return float(tfidf_model.predict_proba([text])[0][1])
    except Exception:
        return _score_tfidf_pure_python(text)


def _resolve_custom_onnx_dir() -> Path | None:
    """Return a local custom ONNX model directory if configured or present on disk."""
    env_dir = os.getenv("MOATLINE_CUSTOM_ONNX_DIR", "").strip()
    if env_dir:
        candidate = Path(env_dir).expanduser()
        if candidate.is_dir():
            return candidate
        logger.warning(
            "MOATLINE_CUSTOM_ONNX_DIR=%r does not exist; falling back to %s.",
            env_dir,
            MODEL_ID,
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
    """Return the active ONNX model identifier or local directory path."""
    custom_dir = _resolve_custom_onnx_dir()
    if custom_dir is not None:
        return f"local:{custom_dir}"
    return MODEL_ID


@lru_cache(maxsize=1)
def _load_deberta_onnx() -> tuple[Any, Any, int, set[str]]:
    """Lazily load the ONNX transformer session, compiled tokenizer, and injection label index."""
    if os.getenv("VERCEL"):
        raise RuntimeError("Local ONNX DeBERTa is disabled in Vercel serverless mode.")

    import onnxruntime as ort
    from tokenizers import Tokenizer, Truncation

    custom_dir = _resolve_custom_onnx_dir()
    if custom_dir is not None:
        model_path, tok_path, cfg_path = _resolve_local_onnx_artifacts(custom_dir)
        active_source = f"local:{custom_dir}"
    else:
        from huggingface_hub import hf_hub_download

        model_path = hf_hub_download(repo_id=MODEL_ID, filename="model.onnx", subfolder="onnx")
        tok_path = hf_hub_download(repo_id=MODEL_ID, filename="tokenizer.json", subfolder="onnx")
        cfg_path = hf_hub_download(repo_id=MODEL_ID, filename="config.json", subfolder="onnx")
        active_source = MODEL_ID

    with open(cfg_path, encoding="utf-8") as f:
        id2label = json.load(f)["id2label"]
    inj_idx = _resolve_injection_label_index(id2label)

    tokenizer = Tokenizer.from_file(tok_path)
    tokenizer.truncation = Truncation(max_length=512)
    compiled_tok = tokenizer.compile()

    session = ort.InferenceSession(model_path, providers=["CPUExecutionProvider"])
    expected_inputs = {inp.name for inp in session.get_inputs()}
    logger.info("Loaded ONNX prompt-injection model (%s) on CPUExecutionProvider", active_source)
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


def _parse_prompt_guard_score(raw: str) -> float:
    """Parse Groq Llama Prompt Guard 2 output into a probability in [0.0, 1.0]."""
    cleaned = raw.strip()
    try:
        return max(0.0, min(1.0, float(cleaned)))
    except ValueError:
        pass

    match = re.search(r"\b(1(?:\.0+)?|0(?:\.\d+)?)\b", cleaned)
    if match:
        return max(0.0, min(1.0, float(match.group(1))))

    upper = cleaned.upper()
    if any(tok in upper for tok in ("INJECTION", "JAILBREAK", "MALICIOUS")):
        return 0.95
    if any(tok in upper for tok in ("BENIGN", "SAFE")):
        return 0.05

    raise ValueError(f"Unparseable Prompt Guard response: {raw!r}")


def _resolve_groq_key(groq_api_key: str | None = None) -> str | None:
    """Resolve an active Groq API key from the policy override or environment."""
    key = (groq_api_key if groq_api_key is not None else os.getenv("GROQ_API_KEY", "")).strip()
    if not key or key == "demo-sandbox-no-llm-key":
        return None
    return key


def _predict_groq_prompt_guard_prob(text: str, groq_api_key: str | None = None) -> float:
    """Score a gray-zone prompt using Groq's hosted meta-llama/llama-prompt-guard-2-86m."""
    api_key = _resolve_groq_key(groq_api_key)
    if not api_key:
        raise RuntimeError("GROQ_API_KEY is not configured")

    from groq import Groq

    client = Groq(api_key=api_key, timeout=5.0)
    resp = client.chat.completions.create(
        model=GROQ_PROMPT_GUARD_MODEL,
        messages=[{"role": "user", "content": text}],
        max_tokens=16,
        temperature=0.0,
    )
    content = (resp.choices[0].message.content or "").strip() if resp.choices else ""
    if not content:
        raise ValueError("Groq Prompt Guard returned an empty response")
    return _parse_prompt_guard_score(content)


def scan_prompt_ml(
    text: str,
    *,
    low_threshold: float = 0.10,
    high_threshold: float = 0.75,
    use_transformer: bool = True,
    groq_api_key: str | None = None,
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

    # Gray zone: invoke local ONNX DeBERTa-v3 first (unless in Vercel serverless mode),
    # then optional Groq Prompt Guard 2 86M fallback, else TF-IDF fallback.
    if not os.getenv("VERCEL"):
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
            logger.warning("DeBERTa ONNX cascade unavailable, trying cloud/TF-IDF fallback: %s", exc)

    if _resolve_groq_key(groq_api_key):
        try:
            p_groq = (
                _predict_groq_prompt_guard_prob(text, groq_api_key=groq_api_key)
                if groq_api_key is not None
                else _predict_groq_prompt_guard_prob(text)
            )
            combined = 1.0 - (1.0 - p_tfidf) * (1.0 - p_groq)
            return MlScanResult(
                tfidf_score=p_tfidf,
                deberta_score=p_groq,
                combined_score=combined,
                used_transformer=True,
                tier_triggered="groq_prompt_guard",
                latency_ms=round((time.perf_counter() - t0) * 1000.0, 4),
            )
        except Exception as exc:
            logger.warning("Groq Prompt Guard fallback failed, using TF-IDF fallback: %s", exc)

    return MlScanResult(
        tfidf_score=p_tfidf,
        deberta_score=None,
        combined_score=p_tfidf,
        used_transformer=False,
        tier_triggered="tfidf_fallback",
        latency_ms=round((time.perf_counter() - t0) * 1000.0, 4),
    )
