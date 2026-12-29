"""Formatting for identifiers from requests and downstream services."""

import re


def log_id(value: object) -> str:
    """Preserve ordinary IDs, keeping control characters out of log records."""
    if not isinstance(value, (str, int)):
        return "unknown"
    return re.sub(r"[^A-Za-z0-9._:-]", "_", str(value)[:128])
