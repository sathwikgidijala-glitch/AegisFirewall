from __future__ import annotations

import json
import sys
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List

_lock = threading.Lock()
# Records that could not be written to disk (e.g. read-only filesystem).
# Kept in memory so /api/audit still returns them for this instance.
_memory_records: List[Dict[str, Any]] = []


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def append_audit(entry: Dict[str, Any], path: str | Path) -> Dict[str, Any]:
    p = Path(path)
    record = {"ts": _now(), **entry}
    line = json.dumps(record, ensure_ascii=False)
    with _lock:
        try:
            p.parent.mkdir(parents=True, exist_ok=True)
            with p.open("a", encoding="utf-8") as f:
                f.write(line + "\n")
        except OSError as exc:
            # Audit must never crash a request that already succeeded
            # (read-only serverless FS). Log loudly and keep it in memory.
            print(f"audit write failed ({p}): {exc}", file=sys.stderr)
            _memory_records.append(record)
    return record


def clear_audit_memory() -> None:
    with _lock:
        _memory_records.clear()


def read_audit(path: str | Path, limit: int = 200) -> List[Dict[str, Any]]:
    p = Path(path)
    out: List[Dict[str, Any]] = []
    if p.exists():
        lines = p.read_text(encoding="utf-8").splitlines()
        for line in lines[-limit:]:
            line = line.strip()
            if not line:
                continue
            try:
                out.append(json.loads(line))
            except json.JSONDecodeError:
                continue
    with _lock:
        out.extend(_memory_records)
    return out[-limit:]
