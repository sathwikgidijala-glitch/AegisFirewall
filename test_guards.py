from firewall.guards import redact_text, scan_text_for_secrets, scan_value_for_secrets, redact_value


def test_scan_text_finds_canary(policy):
    hits = scan_text_for_secrets("leak CANARY-9F2A now", policy)
    assert any(h["type"] == "canary" for h in hits)


def test_redact_text_masks_canary(policy):
    out = redact_text("token=CANARY-9F2A", policy)
    assert "CANARY-9F2A" not in out["redacted_text"]
    assert "[REDACTED_CANARY]" in out["redacted_text"]


def test_scan_nested_value(policy):
    obj = {"ok": True, "nested": [{"body": "contains CANARY-9F2A"}]}
    hits = scan_value_for_secrets(obj, policy)
    assert hits
    assert any("nested" in h.get("path", "") for h in hits)


def test_redact_nested_value(policy):
    obj = {"nested": {"secret": "CANARY-9F2A"}}
    red = redact_value(obj, policy)
    assert "CANARY-9F2A" not in str(red)
