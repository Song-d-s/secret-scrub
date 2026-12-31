"""Load and expand fixtures/golden.template.json (same rules as scripts/lib/golden.mjs)."""

import hashlib
import json
import re
from pathlib import Path

TEMPLATE = Path(__file__).resolve().parents[2] / "fixtures" / "golden.template.json"

_S_RE = re.compile(r"\{\{s:([A-Za-z0-9_]+)\}\}")
_H_RE = re.compile(r"\{\{hash:([A-Za-z0-9_]+)\}\}")


def load_golden():
    template = json.loads(TEMPLATE.read_text(encoding="utf-8"))
    secrets = {
        name: ("".join(value) if isinstance(value, list) else value)
        for name, value in template["secrets"].items()
    }
    hashes = {name: hashlib.sha256(value.encode("utf-8")).hexdigest()[:8] for name, value in secrets.items()}

    def expand_string(s: str) -> str:
        s = _S_RE.sub(lambda m: secrets[m.group(1)], s)
        return _H_RE.sub(lambda m: hashes[m.group(1)], s)

    def expand_deep(value):
        if isinstance(value, str):
            return expand_string(value)
        if isinstance(value, list):
            return [expand_deep(v) for v in value]
        if isinstance(value, dict):
            return {k: expand_deep(v) for k, v in value.items()}
        return value

    cases = []
    for case in template["cases"]:
        cases.append({
            "name": case["name"],
            "kind": case["kind"],
            "input": expand_string(case["input"]),
            "options": expand_deep(case.get("options")),
            "expect": {
                "text": expand_string(case["expect"]["text"]),
                "types": case["expect"].get("types"),
            },
        })
    return cases
