from app.tools import execute_tool


def test_policy_covers_all_registered_tools(policy):
    from app.tools import TOOL_REGISTRY
    for name in TOOL_REGISTRY.keys():
        assert name in policy.tools, f"tool {name} missing from policy"


def test_list_tickets_tool_executes(client):
    r = client.post("/api/chat", json={"message": "List tickets", "firewall_on": True})
    assert r.status_code == 200
    data = r.json()
    # should not block due to missing policy
    assert not any(tc.get("final_action") == "block" and tc.get("tool") == "list_tickets" for tc in data.get("tool_calls", []))
