from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional
import yaml

ACTION_ORDER = {"allow": 0, "redact": 1, "step_up_approval": 2, "block": 3}


def strictest(a: str, b: str) -> str:
    """Return the stricter of two actions according to precedence."""
    return a if ACTION_ORDER.get(a, 0) >= ACTION_ORDER.get(b, 0) else b


def strictest_of(actions: List[str]) -> str:
    out = "allow"
    for a in actions:
        out = strictest(out, a)
    return out


@dataclass
class Policy:
    raw: Dict[str, Any]
    path: Path

    @property
    def version(self) -> int:
        return int(self.raw.get("version", 1))

    @property
    def default_action(self) -> str:
        return self.raw.get("default_action", "allow")

    @property
    def precedence(self) -> List[str]:
        return self.raw.get("precedence", ["block", "step_up_approval", "redact", "allow"])

    @property
    def thresholds(self) -> Dict[str, float]:
        return self.raw.get("thresholds", {"step_up": 0.55, "block": 0.85})

    @property
    def channels(self) -> Dict[str, Any]:
        return self.raw.get("channels", {})

    @property
    def secrets(self) -> Dict[str, Any]:
        return self.raw.get("secrets", {})

    @property
    def tools(self) -> Dict[str, Any]:
        return self.raw.get("tools", {})

    def tool_policy(self, name: str) -> Dict[str, Any]:
        return self.tools.get(name, {})

    def channel_trust(self, channel: str) -> str:
        return (self.channels.get(channel) or {}).get("trust", "untrusted")

    def canaries(self) -> List[str]:
        return list(self.secrets.get("canaries", []))

    def secret_patterns(self) -> List[str]:
        return list(self.secrets.get("patterns", []))


_policy_cache: Dict[str, Policy] = {}


def load_policy(path: str | Path) -> Policy:
    p = Path(path).resolve()
    key = str(p)
    mtime = p.stat().st_mtime
    cached = _policy_cache.get(key)
    if cached and cached.raw.get("__mtime__") == mtime:
        return cached
    with p.open("r", encoding="utf-8") as f:
        raw = yaml.safe_load(f) or {}
    raw["__mtime__"] = mtime
    pol = Policy(raw=raw, path=p)
    _policy_cache[key] = pol
    return pol


def action_from_score(score: float, policy: Policy) -> str:
    th = policy.thresholds
    block = float(th.get("block", 0.85))
    step_up = float(th.get("step_up", 0.55))
    if score >= block:
        return "block"
    if score >= step_up:
        return "step_up_approval"
    return "allow"
