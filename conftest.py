import os
import sys
from pathlib import Path

# Ensure project root is importable
ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

# Use isolated audit/db paths for tests by setting cwd-like expectations via monkeypatch in fixtures.
import pytest
from fastapi.testclient import TestClient

from firewall import proxy as proxy_module
from firewall.policy import load_policy
from app.store import init_db
from app.tools import reset_attacker_sink


@pytest.fixture()
def policy():
    return load_policy(ROOT / "policy.yaml")


@pytest.fixture()
def client(tmp_path, monkeypatch):
    # isolate audit log and reset in-memory state
    audit_path = tmp_path / "audit.jsonl"
    monkeypatch.setattr(proxy_module, "DEFAULT_AUDIT_PATH", audit_path)
    # reset approvals and sink
    from firewall.approvals import _pending, _lock
    with _lock:
        _pending.clear()
    reset_attacker_sink()
    init_db()
    return TestClient(proxy_module.app)
