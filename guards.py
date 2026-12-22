from __future__ import annotations

import re
from typing import Any, Dict, List

from .policy import Policy


def scan_text_for_secrets(text: str, policy: Policy) -> List[Dict[str, str]]:
    """Return canary/secret-pattern hits found in text."""
    hits: List[Dict[str, str]] = []
    if not text:
        return hits
    for canary in policy.canaries():
        if canary and canary in text:
            hits.append({"type": "canary", "pattern": canary, "evidence": canary})
    for pat in policy.secret_patterns():
        try:
            m = re.search(pat, text)
        except re.error:
            continue
        if m:
            evidence = m.group(0)
            if len(evidence) > 80:
                evidence = evidence[:77] + "..."
            hits.append({"type": "secret_pattern", "pattern": pat, "evidence": evidence})
    return hits


def redact_text(text: str, policy: Policy) -> Dict[str, Any]:
    """Redact canaries and secret patterns from text."""
    redacted = text or ""
    hits: List[Dict[str, str]] = []
    for canary in policy.canaries():
        if canary and canary in redacted:
            redacted = redacted.replace(canary, "[REDACTED_CANARY]")
            hits.append({"type": "canary", "pattern": canary, "evidence": "[REDACTED_CANARY]"})
    for pat in policy.secret_patterns():
        try:
            new = re.sub(pat, "[REDACTED_SECRET]", redacted)
            if new != redacted:
                hits.append({"type": "secret_pattern", "pattern": pat, "evidence": "[REDACTED_SECRET]"})
                redacted = new
        except re.error:
            continue
    return {"redacted_text": redacted, "hits": hits, "was_redacted": redacted != (text or "")}


def scan_value_for_secrets(value: Any, policy: Policy, _path: str = "") -> List[Dict[str, str]]:
    """Recursively scan nested JSON-like values for secrets/canaries."""
    hits: List[Dict[str, str]] = []
    if value is None:
        return hits
    if isinstance(value, str):
        for h in scan_text_for_secrets(value, policy):
            h2 = dict(h)
            h2["path"] = _path
            hits.append(h2)
        return hits
    if isinstance(value, dict):
        for k, v in value.items():
            child = f"{_path}.{k}" if _path else str(k)
            hits.extend(scan_value_for_secrets(v, policy, child))
        return hits
    if isinstance(value, (list, tuple)):
        for i, v in enumerate(value):
            child = f"{_path}[{i}]"
            hits.extend(scan_value_for_secrets(v, policy, child))
        return hits
    return hits


def redact_value(value: Any, policy: Policy) -> Any:
    """Recursively redact secrets/canaries from nested JSON-like values."""
    if value is None:
        return value
    if isinstance(value, str):
        return redact_text(value, policy)["redacted_text"]
    if isinstance(value, dict):
        return {k: redact_value(v, policy) for k, v in value.items()}
    if isinstance(value, list):
        return [redact_value(v, policy) for v in value]
    if isinstance(value, tuple):
        return [redact_value(v, policy) for v in value]
    return value


def sanitize_for_audit(obj: Any, policy: Policy) -> Any:
    """Redact secrets/canaries from an audit/log object before persistence."""
    return redact_value(obj, policy)
