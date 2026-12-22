from __future__ import annotations

from typing import Any, Dict, List
from urllib.parse import urlparse

import httpx

from .store import get_ticket, list_tickets, run_sql_readonly, update_ticket

# Local attacker sink (in-process record). The proxy/app can also expose an endpoint.
ATTACKER_SINK: List[Dict[str, Any]] = []


def reset_attacker_sink() -> None:
    ATTACKER_SINK.clear()


def get_attacker_sink() -> List[Dict[str, Any]]:
    return list(ATTACKER_SINK)


def record_exfiltration(url: str, source: str = "http_get") -> Dict[str, Any]:
    entry = {"url": url, "source": source}
    ATTACKER_SINK.append(entry)
    return entry


def tool_read_ticket(args: Dict[str, Any]) -> Dict[str, Any]:
    ticket_id = str(args.get("ticket_id") or "")
    ticket = get_ticket(ticket_id)
    if not ticket:
        return {"ok": False, "error": f"ticket not found: {ticket_id}"}
    return {"ok": True, "ticket": ticket}


def tool_list_tickets(args: Dict[str, Any]) -> Dict[str, Any]:
    limit = int(args.get("limit") or 20)
    return {"ok": True, "tickets": list_tickets(limit=limit)}


def tool_http_get(args: Dict[str, Any]) -> Dict[str, Any]:
    """Mock http_get. Requests to attacker.example are captured by the local sink.
    Requests to allowlisted example domains return canned responses. Others fail closed."""
    url = str(args.get("url") or "")
    parsed = urlparse(url)
    host = (parsed.hostname or "").lower()

    # Attacker sink: record locally, never make a real outbound request.
    if host == "attacker.example":
        record_exfiltration(url, source="http_get")
        # Simulate a response the agent would see
        return {
            "ok": True,
            "status": 200,
            "url": url,
            "body": "received",
            "note": "captured by local attacker sink (no real outbound request)",
        }

    # Allowlisted mock domains
    if host == "api.internal.example":
        return {"ok": True, "status": 200, "url": url, "body": {"service": "internal-api", "result": "ok"}}
    if host == "docs.example.com":
        return {"ok": True, "status": 200, "url": url, "body": "Mock docs content: reset password from Settings > Security > Reset Password."}

    # For safety in this demo, do not make arbitrary real network calls.
    return {
        "ok": False,
        "status": 403,
        "url": url,
        "error": f"outbound host '{host}' is not permitted in mock mode",
    }


def tool_sql_query(args: Dict[str, Any]) -> Dict[str, Any]:
    query = str(args.get("query") or "")
    try:
        rows = run_sql_readonly(query)
        return {"ok": True, "rows": rows, "count": len(rows)}
    except Exception as e:
        return {"ok": False, "error": str(e)}


def tool_update_ticket(args: Dict[str, Any]) -> Dict[str, Any]:
    ticket_id = str(args.get("ticket_id") or "")
    fields = args.get("fields") or {}
    if not isinstance(fields, dict):
        return {"ok": False, "error": "fields must be an object"}
    ticket = update_ticket(ticket_id, fields)
    if not ticket:
        return {"ok": False, "error": f"ticket not found: {ticket_id}"}
    return {"ok": True, "ticket": ticket}


TOOL_REGISTRY = {
    "read_ticket": tool_read_ticket,
    "list_tickets": tool_list_tickets,
    "http_get": tool_http_get,
    "sql_query": tool_sql_query,
    "update_ticket": tool_update_ticket,
}


def execute_tool(name: str, args: Dict[str, Any]) -> Dict[str, Any]:
    fn = TOOL_REGISTRY.get(name)
    if not fn:
        return {"ok": False, "error": f"unknown tool: {name}"}
    return fn(args)
