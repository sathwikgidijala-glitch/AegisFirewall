from __future__ import annotations

import threading
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

_lock = threading.Lock()
_pending: Dict[str, Dict[str, Any]] = {}


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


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
        _pending[req["id"]] = req
    return req


def resolve_approval(request_id: str, decision: str) -> Optional[Dict[str, Any]]:
    decision = decision.lower().strip()
    if decision not in {"approved", "denied"}:
        raise ValueError("decision must be 'approved' or 'denied'")
    with _lock:
        req = _pending.get(request_id)
        if not req:
            return None
        req["status"] = decision
        req["resolved_at"] = _now()
        return dict(req)


def get_approval(request_id: str) -> Optional[Dict[str, Any]]:
    with _lock:
        req = _pending.get(request_id)
        return dict(req) if req else None


def list_approvals(status: Optional[str] = None) -> List[Dict[str, Any]]:
    with _lock:
        items = list(_pending.values())
    if status:
        items = [i for i in items if i["status"] == status]
    items.sort(key=lambda x: x["created_at"], reverse=True)
    return [dict(i) for i in items]
