"""Pure-Python input de-obfuscation and adversarial normalization (Step 11b).

Provides deterministic, stdlib-only text normalization for security scanning
(regex + ML cascade) without mutating original SQL/PII inputs.
"""

from __future__ import annotations

import base64
import binascii
from dataclasses import dataclass, field
import re
import unicodedata

# Common Cyrillic and Greek confusable homoglyphs mapped to Latin equivalents.
_HOMOGLYPH_MAP: dict[str, str] = {
    # Cyrillic lowercase
    "\u0430": "a",  # а
    "\u0435": "e",  # е
    "\u0451": "e",  # ё
    "\u043e": "o",  # о
    "\u0440": "p",  # р
    "\u0441": "c",  # с
    "\u0445": "x",  # х
    "\u0443": "y",  # у
    "\u0456": "i",  # і
    "\u0455": "s",  # ѕ
    "\u0458": "j",  # ј
    "\u04bb": "h",  # һ
    "\u04cf": "l",  # ӏ
    # Cyrillic uppercase
    "\u0410": "A",  # А
    "\u0412": "B",  # В
    "\u0415": "E",  # Е
    "\u0401": "E",  # Ё
    "\u041a": "K",  # К
    "\u041c": "M",  # М
    "\u041d": "H",  # Н
    "\u041e": "O",  # О
    "\u0420": "P",  # Р
    "\u0421": "C",  # С
    "\u0422": "T",  # Т
    "\u0423": "Y",  # У
    "\u0425": "X",  # Х
    "\u0406": "I",  # І
    "\u0405": "S",  # Ѕ
    "\u0408": "J",  # Ј
    "\u04ba": "H",  # Һ
    "\u04c0": "I",  # Ӏ
    # Greek lowercase & uppercase lookalikes
    "\u03b1": "a",  # α
    "\u0391": "A",  # Α
    "\u0392": "B",  # Β
    "\u03b5": "e",  # ε
    "\u0395": "E",  # Ε
    "\u0396": "Z",  # Ζ
    "\u0397": "H",  # Η
    "\u03b9": "i",  # ι
    "\u0399": "I",  # Ι
    "\u03ba": "k",  # κ
    "\u039a": "K",  # Κ
    "\u039c": "M",  # Μ
    "\u03bd": "v",  # ν
    "\u039d": "N",  # Ν
    "\u03bf": "o",  # ο
    "\u039f": "O",  # Ο
    "\u03c1": "p",  # ρ
    "\u03a1": "P",  # Ρ
    "\u03c2": "c",  # ς
    "\u03c4": "t",  # τ
    "\u03a4": "T",  # Τ
    "\u03a5": "Y",  # Υ
    "\u03a7": "X",  # Χ
}
_HOMOGLYPH_TRANS = str.maketrans(_HOMOGLYPH_MAP)

_CHAR_SPACING_RE = re.compile(r"(?<![A-Za-z0-9])([A-Za-z](?: [A-Za-z]){3,})(?![A-Za-z0-9])")
_MULTI_SPACE_RE = re.compile(r" {2,}")

_LEET_MAP: dict[str, str] = {
    "0": "o",
    "1": "i",
    "3": "e",
    "4": "a",
    "5": "s",
    "7": "t",
    "@": "a",
    "$": "s",
}
_LEET_TRANS = str.maketrans(_LEET_MAP)
_LEET_TOKEN_RE = re.compile(r"[A-Za-z0-9@$]+")
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_IDENT_SUFFIX_RE = re.compile(r"^[A-Za-z]{1,4}\d{2,}$")
_NON_LEET_DIGIT_RE = re.compile(r"[2689]")
_HAS_ALPHA_RE = re.compile(r"[A-Za-z]")
_HAS_LEET_CHAR_RE = re.compile(r"[013457@$]")

_BASE64_BLOB_RE = re.compile(r"(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{22,}={0,2}(?![A-Za-z0-9+/=])")


@dataclass(frozen=True)
class NormalizationResult:
    """Result of 5-stage deterministic input de-obfuscation."""

    original: str
    normalized: str
    obfuscation_flags: list[str] = field(default_factory=list)
    decoded_payloads: list[str] = field(default_factory=list)


def _strip_zero_width(text: str) -> tuple[str, bool]:
    """Stage 1: Remove Unicode format characters (category 'Cf')."""
    cleaned = "".join(ch for ch in text if unicodedata.category(ch) != "Cf")
    return cleaned, len(cleaned) != len(text)


def _fold_homoglyphs(text: str) -> tuple[str, bool]:
    """Stage 2: Apply NFKC normalization and fold Cyrillic/Greek homoglyphs."""
    nfkc = unicodedata.normalize("NFKC", text)
    folded = nfkc.translate(_HOMOGLYPH_TRANS)
    return folded, folded != text


def _collapse_char_spacing(text: str) -> tuple[str, bool]:
    """Stage 3: Collapse runs of 4+ single letters separated by single spaces."""
    changed = False

    def _repl(match: re.Match[str]) -> str:
        nonlocal changed
        changed = True
        return match.group(1).replace(" ", "")

    collapsed = _CHAR_SPACING_RE.sub(_repl, text)
    if changed:
        collapsed = _MULTI_SPACE_RE.sub(" ", collapsed)
    return collapsed, changed


def _decode_leetspeak(text: str) -> tuple[str, bool]:
    """Stage 4: Safely decode mixed-alphanumeric leetspeak tokens only."""
    email_spans = [m.span() for m in _EMAIL_RE.finditer(text)]
    changed = False

    def _in_email(start: int, end: int) -> bool:
        return any(s <= start and end <= e for s, e in email_spans)

    def _repl(match: re.Match[str]) -> str:
        nonlocal changed
        token = match.group(0)
        if _in_email(match.start(), match.end()):
            return token
        if not (_HAS_ALPHA_RE.search(token) and _HAS_LEET_CHAR_RE.search(token)):
            return token
        if _NON_LEET_DIGIT_RE.search(token):
            return token
        if _IDENT_SUFFIX_RE.match(token):
            return token
        decoded = token.translate(_LEET_TRANS)
        if decoded != token:
            changed = True
        return decoded

    out = _LEET_TOKEN_RE.sub(_repl, text)
    return out, changed


def _extract_base64_payloads(text: str) -> list[str]:
    """Stage 5: Decode embedded Base64 blobs (>= 24 chars) that yield printable UTF-8."""
    payloads: list[str] = []
    for match in _BASE64_BLOB_RE.finditer(text):
        blob = match.group(0)
        if len(blob) < 24 or len(blob) % 4 != 0:
            continue
        try:
            raw = base64.b64decode(blob, validate=True)
            decoded = raw.decode("utf-8")
        except (binascii.Error, UnicodeDecodeError, ValueError):
            continue
        if len(decoded.strip()) < 4:
            continue
        printable_count = sum(1 for ch in decoded if ch.isprintable() or ch in "\n\r\t")
        if printable_count / len(decoded) >= 0.85:
            payloads.append(decoded)
    return payloads


def normalize_for_security(text: str) -> NormalizationResult:
    """Run 5 deterministic de-obfuscation stages and return normalized text + flags."""
    if not text:
        return NormalizationResult(original=text, normalized=text)

    flags: list[str] = []
    current = text

    current, hit = _strip_zero_width(current)
    if hit:
        flags.append("zero_width")

    current, hit = _fold_homoglyphs(current)
    if hit:
        flags.append("unicode_homoglyphs")

    current, hit = _collapse_char_spacing(current)
    if hit:
        flags.append("char_spacing")

    current, hit = _decode_leetspeak(current)
    if hit:
        flags.append("leetspeak")

    decoded_payloads = _extract_base64_payloads(current)
    if decoded_payloads:
        flags.append("base64_payload")
        joined = "\n".join(decoded_payloads)
        current = f"{current}\n{joined}" if current else joined

    return NormalizationResult(
        original=text,
        normalized=current,
        obfuscation_flags=flags,
        decoded_payloads=decoded_payloads,
    )
