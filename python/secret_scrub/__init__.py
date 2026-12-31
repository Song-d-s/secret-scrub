"""secret-scrub — zero-dependency secret redaction for logs, errors and telemetry.

Built by Badhon EditzX (https://github.com/nemesiseditzx).
"""

from .entropy import DEFAULT_ENTROPY_THRESHOLD, scan_entropy, shannon_entropy
from .rules import (
    BUILTIN_RULE_DEFS,
    BUILTIN_RULES,
    RULES_AUTHOR,
    RULES_VERSION,
    Rule,
    compile_rule,
    list_rules,
)
from .scrubber import (
    AUTHOR,
    MODES,
    PLACEHOLDER_RE,
    SENSITIVE_KEY_RE,
    VERSION,
    Finding,
    RedactionResult,
    Scrubber,
    create_scrubber,
    hash_value,
    line_column,
    redact,
    redact_error,
    redact_exception,
    redact_json,
    redact_object,
    redact_text,
)
from .stream import StreamScrubber, create_stream_scrubber

__version__ = VERSION
__author__ = AUTHOR

__all__ = [
    "AUTHOR",
    "BUILTIN_RULES",
    "BUILTIN_RULE_DEFS",
    "DEFAULT_ENTROPY_THRESHOLD",
    "Finding",
    "MODES",
    "PLACEHOLDER_RE",
    "RULES_AUTHOR",
    "RULES_VERSION",
    "RedactionResult",
    "Rule",
    "SENSITIVE_KEY_RE",
    "Scrubber",
    "StreamScrubber",
    "VERSION",
    "compile_rule",
    "create_scrubber",
    "create_stream_scrubber",
    "hash_value",
    "line_column",
    "list_rules",
    "redact",
    "redact_error",
    "redact_exception",
    "redact_json",
    "redact_object",
    "redact_text",
    "scan_entropy",
    "shannon_entropy",
    "__version__",
    "__author__",
]
