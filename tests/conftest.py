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
    # allow demo toggle in tests unless a test overrides it
    monkeypatch.setenv("ALLOW_FIREWALL_TOGGLE", "1")
    monkeypatch.setenv("APPROVALS_DB_PATH", str(tmp_path / "approvals.json"))
    # reset approvals and sink
    import firewall.approvals as approvals_mod
    from firewall.approvals import _lock
    with _lock:
        approvals_mod._pending.clear()
        approvals_mod._APPROVALS_PATH = tmp_path / "approvals.json"
    reset_attacker_sink()
    init_db()
    return TestClient(proxy_module.app)
