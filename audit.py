from __future__ import annotations

import json
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List

_lock = threading.Lock()


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def append_audit(entry: Dict[str, Any], path: str | Path) -> Dict[str, Any]:
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    record = {"ts": _now(), **entry}
    line = json.dumps(record, ensure_ascii=False)
    with _lock:
        with p.open("a", encoding="utf-8") as f:
            f.write(line + "\n")
    return record


def read_audit(path: str | Path, limit: int = 200) -> List[Dict[str, Any]]:
    p = Path(path)
    if not p.exists():
        return []
    lines = p.read_text(encoding="utf-8").splitlines()
    out: List[Dict[str, Any]] = []
    for line in lines[-limit:]:
        line = line.strip()
        if not line:
            continue
        try:
            out.append(json.loads(line))
        except json.JSONDecodeError:
            continue
    return out
