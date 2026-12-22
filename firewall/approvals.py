from __future__ import annotations

import json
import os
import threading
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

_lock = threading.Lock()
_pending: Dict[str, Dict[str, Any]] = {}

# Optional lightweight persistence (MVP). For multi-worker deployments use a shared DB.
def _default_approvals_path() -> Path:
    override = os.getenv("APPROVALS_DB_PATH")
    if override:
        return Path(override)
    if os.getenv("VERCEL"):
        return Path(os.getenv("TMPDIR", "/tmp")) / "aegisfirewall" / "approvals.json"
    return Path(__file__).resolve().parents[1] / "app" / "approvals.json"


_APPROVALS_PATH = _default_approvals_path()


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _persist_locked() -> None:
    try:
        _APPROVALS_PATH.parent.mkdir(parents=True, exist_ok=True)
        tmp = _APPROVALS_PATH.with_suffix(".tmp")
        tmp.write_text(json.dumps(_pending, ensure_ascii=False, indent=2), encoding="utf-8")
        tmp.replace(_APPROVALS_PATH)
    except Exception:
        # Persistence is best-effort for local MVP; in-memory state still works.
        pass


def _load_locked() -> None:
    global _pending
    if _pending:
        return
    try:
        if _APPROVALS_PATH.exists():
            data = json.loads(_APPROVALS_PATH.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                _pending = data
    except Exception:
        _pending = {}


def create_approval_request(tool_name: str, args: Dict[str, Any], reason: str, context: Dict[str, Any] | None = None) -> Dict[str, Any]:
    req = {
        "id": str(uuid.uuid4())[:8],
        "tool": tool_name,
        "args": args,
        "reason": reason,
        "context": context or {},
        "status": "pending",  # pending | approved | denied
        "created_at": _now(),
        "resolved_at": None,
    }
    with _lock:
        _load_locked()
        _pending[req["id"]] = req
        _persist_locked()
    return req


def resolve_approval(request_id: str, decision: str) -> Optional[Dict[str, Any]]:
    decision = decision.lower().strip()
    if decision not in {"approved", "denied"}:
        raise ValueError("decision must be 'approved' or 'denied'")
    with _lock:
        _load_locked()
        req = _pending.get(request_id)
        if not req:
            return None
        req["status"] = decision
        req["resolved_at"] = _now()
        _persist_locked()
        return dict(req)


def get_approval(request_id: str) -> Optional[Dict[str, Any]]:
    with _lock:
        _load_locked()
        req = _pending.get(request_id)
        return dict(req) if req else None


def list_approvals(status: Optional[str] = None) -> List[Dict[str, Any]]:
    with _lock:
        _load_locked()
        vals = list(_pending.values())
    if status:
        vals = [v for v in vals if v.get("status") == status]
    vals.sort(key=lambda x: x.get("created_at", ""), reverse=True)
    return vals
