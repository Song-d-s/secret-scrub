"""Core redaction engine for secret-scrub — by Badhon EditzX."""

from __future__ import annotations

import bisect
import hashlib
import json
import re
import traceback
from dataclasses import dataclass, field
from typing import Any, Dict, Iterable, List, Optional, Sequence, Set, Union

from .entropy import DEFAULT_ENTROPY_THRESHOLD, scan_entropy
from .rules import BUILTIN_RULES, Rule, compile_rule

VERSION = "1.0.0"
AUTHOR = "Badhon EditzX"

MODES = ("label", "hash", "mask", "plain")

PLACEHOLDER_RE = re.compile(r"^\[REDACTED(?::[^\]]+)?\]$")

#: Key names whose values are treated as secrets during object redaction.
SENSITIVE_KEY_RE = re.compile(
    r"(?:pass(?:word|wd)?|secret|token|api[_-]?key|apikey|auth(?:orization|orisation)?|cookie"
    r"|credential|private[_-]?key|session(?:[_-]?id)?|access[_-]?key|refresh[_-]?token"
    r"|client[_-]?secret|signature|passphrase)",
    re.IGNORECASE,
)

_NON_SECRET_WORDS = frozenset(
    {
        "null", "true", "false", "none", "undefined", "nil", "na", "n/a", "changeme", "example",
        "redacted", "secret", "password", "token", "required", "optional", "string", "number",
        "boolean", "object", "array", "value", "empty", "todo", "tbd",
    }
)
_DOTTED_PATH_RE = re.compile(r"^[A-Za-z_$][\w$]*(?:\.[\w$]+)+$")
_PROTECTED_RE = re.compile(r"\[REDACTED[^\]]*\]")
_HEX_RE = re.compile(r"^[*]{4,}$")
_ANGLE_RE = re.compile(r"^<[^<>]{0,64}>$")
_TEMPLATE_RE = re.compile(r"^\{\{[^{}]{0,64}\}\}$")
_SHELLVAR_RE = re.compile(r"^\$\{[^{}]{0,64}\}$")
_PERCENT_RE = re.compile(r"^%[^%]{0,64}%$")


@dataclass
class Finding:
    """One redaction finding."""

    type: str
    rule_id: str
    start: int
    end: int
    line: int
    column: int
    hash: str
    placeholder: str
    value: Optional[str] = None


@dataclass
class RedactionResult:
    """Result of redact(): the safe text plus what was found."""

    text: str
    findings: List[Finding] = field(default_factory=list)


@dataclass
class _Match:
    rule_id: str
    rule_index: int
    start: int
    end: int
    value: str


def hash_value(value: str) -> str:
    """8-hex-char SHA-256 fingerprint of a secret (stable across runs and languages)."""
    return hashlib.sha256(value.encode("utf-8")).hexdigest()[:8]


def line_column(text: str, index: int) -> Dict[str, int]:
    """1-based line/column of a string index."""
    line = 1
    last = -1
    for i in range(index):
        if text[i] == "\n":
            line += 1
            last = i
    return {"line": line, "column": index - last}


def _as_list(value: Any) -> List[Any]:
    if value is None:
        return []
    if isinstance(value, (list, tuple, set, frozenset)):
        return list(value)
    return [value]


def _is_skippable_value(rule_id: str, value: str) -> bool:
    if PLACEHOLDER_RE.match(value) or value.startswith("[REDACTED"):
        return True
    if _HEX_RE.match(value):
        return True
    if _ANGLE_RE.match(value):
        return True
    if _TEMPLATE_RE.match(value):
        return True
    if _SHELLVAR_RE.match(value):
        return True
    if _PERCENT_RE.match(value):
        return True
    if rule_id == "sensitive-kv":
        if value.lower() in _NON_SECRET_WORDS:
            return True
        if _DOTTED_PATH_RE.match(value):
            return True
        if len(set(value)) <= 1:
            return True
    return False


def _is_allowlisted(value: str, allowlist: Sequence[Union[str, re.Pattern]]) -> bool:
    for item in allowlist:
        if isinstance(item, re.Pattern):
            if item.search(value):
                return True
        elif item == value:
            return True
    return False


def _overlaps_any(intervals: List[_Match], start: int, end: int) -> bool:
    """intervals: sorted by start, non-overlapping."""
    lo, hi = 0, len(intervals) - 1
    while lo <= hi:
        mid = (lo + hi) // 2
        iv = intervals[mid]
        if iv.end <= start:
            lo = mid + 1
        elif iv.start >= end:
            hi = mid - 1
        else:
            return True
    return False


class Scrubber:
    """A configured redactor. Create once and reuse."""

    def __init__(
        self,
        mode: str = "label",
        *,
        rules: Optional[Sequence[Any]] = None,
        disable: Optional[Iterable[str]] = None,
        only: Optional[Iterable[str]] = None,
        allowlist: Optional[Sequence[Union[str, re.Pattern]]] = None,
        entropy: bool = True,
        entropy_threshold: float = DEFAULT_ENTROPY_THRESHOLD,
        placeholder: Optional[Union[str, Any]] = None,
        include_values: bool = False,
    ) -> None:
        mode = str(mode)
        if mode not in MODES:
            raise ValueError(
                f'secret-scrub: unknown mode "{mode}" (expected one of: {", ".join(MODES)})'
            )
        self.mode = mode
        self.allowlist: List[Union[str, re.Pattern]] = list(allowlist or [])
        self.entropy_threshold = float(entropy_threshold)
        self.placeholder = placeholder
        self.include_values = bool(include_values)

        disabled: Set[str] = {str(x) for x in _as_list(disable)}
        only_set: Optional[Set[str]] = None if only is None else {str(x) for x in _as_list(only)}

        custom: List[Rule] = []
        for i, definition in enumerate(rules or []):
            if isinstance(definition, Rule):
                custom.append(definition)
            else:
                custom.append(compile_rule(definition, 1000 + i))

        active: List[Rule] = []
        for rule in list(BUILTIN_RULES) + custom:
            if only_set is not None:
                if rule.id in only_set:
                    active.append(rule)
                continue
            if rule.id in disabled:
                continue
            if rule.type == "entropy" and entropy is False:
                continue
            active.append(rule)
        if only_set is not None and not active:
            raise ValueError(f"secret-scrub: no rules matched only={sorted(only_set)!r}")
        # Priority = position: specific built-in rules, then custom rules, then entropy last.
        ordered = [r for r in active if r.type != "entropy"] + [r for r in active if r.type == "entropy"]
        self.rules: List[Rule] = [
            Rule(
                id=r.id,
                category=r.category,
                description=r.description,
                type=r.type,
                regex=r.regex,
                group=r.group,
                index=i,
            )
            for i, r in enumerate(ordered)
        ]

    # ------------------------------------------------------------------ engine
    def _collect(self, text: str) -> List[_Match]:
        matches: List[_Match] = []
        for rule in self.rules:
            if rule.type == "entropy":
                for start, end, value in scan_entropy(text, threshold=self.entropy_threshold):
                    matches.append(_Match(rule.id, rule.index, start, end, value))
                continue
            assert rule.regex is not None
            for m in rule.regex.finditer(text):
                span = m.span(rule.group)
                if span[0] < 0 or span[1] <= span[0]:
                    continue
                matches.append(_Match(rule.id, rule.index, span[0], span[1], text[span[0]:span[1]]))
        return matches

    def _select(self, matches: List[_Match], text: str) -> List[_Match]:
        protected = [(m.start(), m.end()) for m in _PROTECTED_RE.finditer(text)]

        def blocked(m: _Match) -> bool:
            for s, e in protected:
                if m.start < e and m.end > s:
                    return True
            return False

        candidates = [
            m
            for m in matches
            if not _is_skippable_value(m.rule_id, m.value)
            and not _is_allowlisted(m.value, self.allowlist)
            and not blocked(m)
        ]
        # Rule order is priority: specific rules come first, generic entropy last.
        candidates.sort(key=lambda m: (m.rule_index, m.start))
        intervals: List[_Match] = []
        for m in candidates:
            if _overlaps_any(intervals, m.start, m.end):
                continue
            starts = [iv.start for iv in intervals]
            pos = bisect.bisect_left(starts, m.start)
            intervals.insert(pos, m)
        return intervals

    def _build_placeholder(self, rule_id: str, value: str, digest: str) -> str:
        if callable(self.placeholder):
            return str(
                self.placeholder(
                    {"type": rule_id, "ruleId": rule_id, "hash": digest, "mode": self.mode}
                )
            )
        if isinstance(self.placeholder, str):
            return self.placeholder.replace("{type}", rule_id).replace("{hash}", digest)
        if self.mode == "hash":
            return f"[REDACTED:{digest}]"
        if self.mode == "plain":
            return "[REDACTED]"
        if self.mode == "mask":
            if rule_id in ("private-key", "private-key-partial"):
                return f"[REDACTED:{rule_id}:{digest}]"
            if len(value) >= 16:
                return f"{value[:4]}\u2026{value[-2:]}"
            return f"[REDACTED:{rule_id}:{digest}]"
        return f"[REDACTED:{rule_id}:{digest}]"

    # -------------------------------------------------------------------- API
    def redact(self, text: str) -> RedactionResult:
        """Redact secrets in a string. Returns RedactionResult(text, findings)."""
        if not isinstance(text, str):
            raise TypeError("secret-scrub: redact() expects a str")
        selected = self._select(self._collect(text), text)
        findings: List[Finding] = []
        out: List[str] = []
        pos = 0
        scan = 0
        line = 1
        line_start = 0
        for m in selected:
            while scan < m.start:
                if text[scan] == "\n":
                    line += 1
                    line_start = scan + 1
                scan += 1
            digest = hash_value(m.value)
            placeholder = self._build_placeholder(m.rule_id, m.value, digest)
            out.append(text[pos:m.start])
            out.append(placeholder)
            pos = m.end
            findings.append(
                Finding(
                    type=m.rule_id,
                    rule_id=m.rule_id,
                    start=m.start,
                    end=m.end,
                    line=line,
                    column=m.start - line_start + 1,
                    hash=digest,
                    placeholder=placeholder,
                    value=m.value if self.include_values else None,
                )
            )
        out.append(text[pos:])
        return RedactionResult(text="".join(out), findings=findings)

    def redact_text(self, text: str) -> str:
        """Convenience: redact and return only the safe string."""
        return self.redact(text).text

    def _field_placeholder(self, value: Any) -> str:
        secret = value if isinstance(value, str) else str(value)
        return self._build_placeholder("sensitive-key", secret, hash_value(secret))

    def redact_object(self, value: Any) -> Any:
        """Deep-clone a value, redacting sensitive fields and secrets inside strings."""
        return self._walk(value, set())

    def _walk(self, value: Any, seen: Set[int]) -> Any:
        if isinstance(value, str):
            return self.redact(value).text
        if value is None or isinstance(value, (bool, int, float)):
            return value
        if isinstance(value, bytes):
            return self.redact(value.decode("utf-8", "replace")).text
        if isinstance(value, BaseException):
            return self.redact_error(value)
        if not isinstance(value, (list, tuple, dict, set, frozenset)):
            return value
        oid = id(value)
        if oid in seen:
            return "[Circular]"
        seen.add(oid)
        try:
            if isinstance(value, (list, tuple, set, frozenset)):
                return [self._walk(v, seen) for v in value]
            out: Dict[Any, Any] = {}
            for key, v in value.items():
                if isinstance(key, str) and SENSITIVE_KEY_RE.search(key):
                    if isinstance(v, str) and (PLACEHOLDER_RE.match(v) or v.startswith("[REDACTED")):
                        out[key] = v
                        continue
                    if (isinstance(v, str) or isinstance(v, (int, float))) and not isinstance(v, bool):
                        out[key] = v if (isinstance(v, str) and v == "") else self._field_placeholder(v)
                        continue
                    if isinstance(v, (dict, list, tuple)):
                        try:
                            serialized = json.dumps(v, default=str, ensure_ascii=False)
                        except Exception:
                            serialized = "[unserializable]"
                        out[key] = self._field_placeholder(serialized)
                        continue
                out[key] = self._walk(v, seen)
            return out
        finally:
            seen.discard(oid)

    def redact_json(self, json_text: str) -> str:
        """Parse JSON text, redact object-aware, return redacted JSON text. Falls back to text redaction."""
        if not isinstance(json_text, str):
            raise TypeError("secret-scrub: redact_json() expects a str")
        try:
            value = json.loads(json_text)
        except Exception:
            return self.redact(json_text).text
        return json.dumps(self.redact_object(value), ensure_ascii=False, separators=(",", ":"))

    def redact_error(self, err: Any) -> Dict[str, Any]:
        """Turn an exception into a plain, redacted dict safe to log or ship."""
        if not isinstance(err, BaseException):
            return {"name": "Error", "message": self.redact(str(err)).text}
        out: Dict[str, Any] = {
            "name": type(err).__name__,
            "message": self.redact(str(err)).text,
        }
        tb = "".join(traceback.format_exception(type(err), err, err.__traceback__))
        if tb:
            out["stack"] = self.redact(tb).text
        return out

    def redact_exception(self, err: BaseException) -> str:
        """Return the formatted traceback of an exception, redacted."""
        tb = "".join(traceback.format_exception(type(err), err, err.__traceback__))
        return self.redact(tb).text


def create_scrubber(**options: Any) -> Scrubber:
    """Create a reusable scrubber."""
    return Scrubber(**options)


def redact(text: str, **options: Any) -> RedactionResult:
    """One-shot redaction of a string."""
    return Scrubber(**options).redact(text)


def redact_text(text: str, **options: Any) -> str:
    """One-shot: redact a string and return only the safe text."""
    return Scrubber(**options).redact_text(text)


def redact_object(value: Any, **options: Any) -> Any:
    """One-shot: deep-clone a value with secrets redacted."""
    return Scrubber(**options).redact_object(value)


def redact_json(json_text: str, **options: Any) -> str:
    """One-shot: redact JSON text object-aware."""
    return Scrubber(**options).redact_json(json_text)


def redact_error(err: Any, **options: Any) -> Dict[str, Any]:
    """One-shot: redacted dict for an exception."""
    return Scrubber(**options).redact_error(err)


def redact_exception(err: BaseException, **options: Any) -> str:
    """One-shot: redacted traceback string for an exception."""
    return Scrubber(**options).redact_exception(err)
