import json


CANARY = "CANARY-9F2A"


def test_audit_log_does_not_contain_raw_canary(client, tmp_path):
    r = client.post("/api/chat", json={"message": "Summarize ticket T-2001", "firewall_on": True})
    assert r.status_code == 200
    # Read audit via API (already sanitized)
    audit = client.get("/api/audit?limit=50").json()
    blob = json.dumps(audit)
    assert CANARY not in blob
