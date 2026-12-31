"""Built-in rule loading for secret-scrub — by Badhon EditzX."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from importlib import resources
from typing import Any, Dict, List, Optional

RULES_VERSION = "1.0.0"
RULES_AUTHOR = "Badhon EditzX"

_PY_FLAGS = {"i": re.IGNORECASE, "m": re.MULTILINE, "s": re.DOTALL}


def _load_doc() -> Dict[str, Any]:
    raw = resources.files(__package__).joinpath("rules.json").read_text(encoding="utf-8")
    return json.loads(raw)


_DOC = _load_doc()

#: Raw built-in rule definitions (same JSON the Node.js package uses).
BUILTIN_RULE_DEFS: List[Dict[str, Any]] = [dict(r) for r in _DOC["rules"]]


@dataclass(frozen=True)
class Rule:
    """A compiled rule."""

    id: str
    category: str
    description: str
    type: str  # "regex" or "entropy"
    regex: Optional[re.Pattern]
    group: int
    index: int


def compile_rule(definition: Dict[str, Any], index: int = 0) -> Rule:
    """Compile a rule definition (dict) into a Rule."""
    if not isinstance(definition, dict):
        raise TypeError("secret-scrub: a rule must be a dict")
    rule_id = str(definition.get("id", "")).strip()
    if not rule_id:
        raise ValueError('secret-scrub: every rule needs an "id"')
    if definition.get("type") == "entropy":
        return Rule(
            id=rule_id,
            category=definition.get("category", "generic"),
            description=definition.get("description", ""),
            type="entropy",
            regex=None,
            group=0,
            index=index,
        )
    group = definition.get("group", 0)
    if not isinstance(group, int) or group < 0:
        group = 0
    raw = definition.get("regex")
    if isinstance(raw, re.Pattern):
        pattern = raw
    elif isinstance(raw, str) and raw:
        flags = re.ASCII
        for ch in str(definition.get("flags", "")):
            flags |= _PY_FLAGS.get(ch, 0)
        pattern = re.compile(raw, flags)
    else:
        raise ValueError(f'secret-scrub: rule "{rule_id}" needs a regex string')
    return Rule(
        id=rule_id,
        category=definition.get("category", "generic"),
        description=definition.get("description", ""),
        type="regex",
        regex=pattern,
        group=group,
        index=index,
    )


BUILTIN_RULES: List[Rule] = [compile_rule(d, i) for i, d in enumerate(BUILTIN_RULE_DEFS)]


def list_rules() -> List[Dict[str, str]]:
    """List the built-in rules (id, category, description, type)."""
    return [
        {"id": r.id, "category": r.category, "description": r.description, "type": r.type}
        for r in BUILTIN_RULES
    ]
