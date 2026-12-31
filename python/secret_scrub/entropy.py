"""Entropy-based secret detection (rule id: generic-entropy)."""

from __future__ import annotations

import math
import re
from typing import List, Tuple

DEFAULT_ENTROPY_THRESHOLD = 3.5
DEFAULT_CONTEXT_CHARS = 48
MAX_CANDIDATE_LENGTH = 512

CANDIDATE_RE = re.compile(r"[A-Za-z0-9_+/=-]{20,}")
CONTEXT_RE = re.compile(
    r"(?:secret|token|key|passw|auth|credential|bearer|sign(?:ature)?)", re.IGNORECASE
)
UUID_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)
HEX_RE = re.compile(r"^[0-9a-fA-F]+$")


def shannon_entropy(value: str) -> float:
    """Shannon entropy in bits per character."""
    if not value:
        return 0.0
    counts = {}
    for ch in value:
        counts[ch] = counts.get(ch, 0) + 1
    h = 0.0
    n = len(value)
    for count in counts.values():
        p = count / n
        h -= p * math.log2(p)
    return h


def _looks_random(value: str, threshold: float) -> bool:
    if len(value) < 20 or len(value) > MAX_CANDIDATE_LENGTH:
        return False
    if not re.search(r"[0-9]", value) or not re.search(r"[A-Za-z]", value):
        return False
    if UUID_RE.match(value):
        return False
    is_hex = bool(HEX_RE.match(value))
    has_upper = bool(re.search(r"[A-Z]", value))
    has_b64_symbol = bool(re.search(r"[+/=]", value))
    if not (has_upper or has_b64_symbol or (is_hex and len(value) >= 32)):
        return False
    return shannon_entropy(value) >= threshold


def scan_entropy(
    text: str,
    threshold: float = DEFAULT_ENTROPY_THRESHOLD,
    context_chars: int = DEFAULT_CONTEXT_CHARS,
) -> List[Tuple[int, int, str]]:
    """Find entropy-based candidates. Returns (start, end, value) tuples."""
    out: List[Tuple[int, int, str]] = []
    for match in CANDIDATE_RE.finditer(text):
        value = match.group(0)
        start = match.start()
        if not _looks_random(value, threshold):
            continue
        line_start = text.rfind("\n", 0, start) + 1
        ctx_from = max(line_start, start - context_chars)
        ctx = text[ctx_from:start]
        if not CONTEXT_RE.search(ctx):
            continue
        out.append((start, start + len(value), value))
    return out
