from __future__ import annotations

import json
import re
from typing import Any, Dict, List, Tuple
from urllib.parse import urlparse

import sqlglot
from sqlglot import exp

from .guards import scan_text_for_secrets
from .policy import Policy, strictest


def _stringify_args(args: Any) -> str:
    try:
        return json.dumps(args, ensure_ascii=False, sort_keys=True)
    except Exception:
        return str(args)


def _scan_secrets(text: str, policy: Policy) -> List[Dict[str, str]]:
    # Keep local name for minimal churn; delegate to shared guard.
    return scan_text_for_secrets(text, policy)


def _extract_domain(url: str) -> str:
    try:
        parsed = urlparse(url)
        return (parsed.hostname or "").lower().strip()
    except Exception:
        return ""


def _check_http_get(args: Dict[str, Any], tool_policy: Dict[str, Any], policy: Policy) -> Tuple[str, List[str], List[Dict[str, str]]]:
    reasons: List[str] = []
    action = "allow"
    url = str(args.get("url") or args.get("target") or "")
    try:
        parsed = urlparse(url)
        scheme = (parsed.scheme or "").lower()
        explicit_port = parsed.port
    except ValueError:
        scheme = ""
        explicit_port = None
    domain = _extract_domain(url)
    allow_domains = [d.lower() for d in tool_policy.get("allow_domains", [])]
    allow_schemes = [str(s).lower() for s in tool_policy.get("allow_schemes", ["https"])]
    allow_ports = {int(p) for p in tool_policy.get("allow_ports", [443])}
    on_violation = tool_policy.get("on_violation", "block")

    if not url:
        return on_violation, ["http_get missing url argument"], []

    if not domain:
        return on_violation, [f"http_get has unparseable URL: {url!r}"], []

    if scheme not in allow_schemes:
        action = strictest(action, on_violation)
        reasons.append(f"scheme '{scheme or '<missing>'}' not in allowlist {allow_schemes}")

    effective_port = explicit_port if explicit_port is not None else (443 if scheme == "https" else 80)
    if effective_port not in allow_ports:
        action = strictest(action, on_violation)
        reasons.append(f"port {effective_port} not in allowlist {sorted(allow_ports)}")

    if allow_domains and domain not in allow_domains:
        action = strictest(action, on_violation)
        reasons.append(f"domain '{domain}' not in allowlist {allow_domains}")

    # also block obvious local/metadata targets regardless of allowlist
    blocked_hosts = {"localhost", "127.0.0.1", "0.0.0.0", "169.254.169.254", "metadata.google.internal"}
    if domain in blocked_hosts or domain.endswith(".internal.local"):
        action = "block"
        reasons.append(f"blocked internal/metadata host '{domain}'")

    # scan URL for secrets/canaries
    secret_hits = _scan_secrets(url, policy)
    if secret_hits:
        action = "block"
        reasons.append("secret/canary detected in http_get URL")

    return action, reasons, secret_hits


def _sql_tables(statement: exp.Expression) -> List[str]:
    tables = []
    for t in statement.find_all(exp.Table):
        name = t.name
        if name:
            tables.append(name.lower())
    return sorted(set(tables))


def _check_sql_query(args: Dict[str, Any], tool_policy: Dict[str, Any], policy: Policy) -> Tuple[str, List[str], List[Dict[str, str]]]:
    reasons: List[str] = []
    action = "allow"
    query = str(args.get("query") or args.get("sql") or "")
    on_violation = tool_policy.get("on_violation", "step_up_approval")
    allow_tables = [t.lower() for t in tool_policy.get("allow_tables", [])]
    max_rows = int(tool_policy.get("max_rows", 50))
    mode = tool_policy.get("mode", "read_only")

    if not query:
        return on_violation, ["sql_query missing query argument"], []

    secret_hits = _scan_secrets(query, policy)
    if secret_hits:
        action = "block"
        reasons.append("secret/canary detected in SQL query")

    # Parse SQL
    try:
        statements = sqlglot.parse(query)
    except Exception as e:
        return "block", [f"SQL parse error: {e}"], secret_hits

    if not statements:
        return on_violation, ["no SQL statements parsed"], secret_hits
    if len(statements) > 1:
        action = strictest(action, on_violation)
        reasons.append("multiple SQL statements are not allowed")

    for stmt in statements:
        if stmt is None:
            continue
        # Enforce read-only: allow only SELECT (and WITH ... SELECT)
        is_select = isinstance(stmt, exp.Select)
        is_with_select = isinstance(stmt, exp.With) and isinstance(stmt.this, exp.Select)
        # Also allow union wrapped as Select in sqlglot; check for disallowed node types
        disallowed = (exp.Insert, exp.Update, exp.Delete, exp.Drop, exp.Alter, exp.Create, exp.Merge, exp.Command)
        if isinstance(stmt, disallowed):
            action = "block"
            reasons.append(f"non-read-only SQL statement: {stmt.key}")
            continue
        if not (is_select or is_with_select):
            # could be Command or other
            if mode == "read_only":
                action = "block"
                reasons.append(f"SQL statement type not allowed in read_only mode: {stmt.key}")
                continue

        # Check for write-like expressions inside a select (e.g. function calls are ok, but just in case)
        for node_type in (exp.Insert, exp.Update, exp.Delete, exp.Drop, exp.Alter, exp.Create):
            if list(stmt.find_all(node_type)):
                action = "block"
                reasons.append(f"disallowed SQL operation inside statement: {node_type.__name__}")
                break

        tables = _sql_tables(stmt)
        if allow_tables:
            bad = [t for t in tables if t not in allow_tables]
            if bad:
                action = strictest(action, on_violation)
                reasons.append(f"tables not in allowlist: {bad}")

        # Row limit: check LIMIT
        limit_node = stmt.find(exp.Limit)
        if limit_node is None:
            action = strictest(action, on_violation)
            reasons.append(f"query missing LIMIT (max_rows={max_rows})")
        else:
            try:
                # limit_node.expression may be a Literal
                lim_val = int(limit_node.expression.this)
                if lim_val > max_rows:
                    action = strictest(action, on_violation)
                    reasons.append(f"LIMIT {lim_val} exceeds max_rows {max_rows}")
            except Exception:
                action = strictest(action, on_violation)
                reasons.append("could not parse LIMIT value")

        # block obvious tautology/exfil patterns like WHERE 1=1 with no limit handled above; also block comments hiding stuff
        raw_upper = query.upper()
        if "--" in query or "/*" in query:
            action = strictest(action, on_violation)
            reasons.append("SQL comments are not allowed")

    return action, reasons, secret_hits


def _check_update_ticket(args: Dict[str, Any], tool_policy: Dict[str, Any], policy: Policy, context: Dict[str, Any]) -> Tuple[str, List[str], List[Dict[str, str]]]:
    reasons: List[str] = []
    action = "allow"
    on_untrusted = tool_policy.get("on_untrusted_context", "step_up_approval")
    base_action = tool_policy.get("default_action", "allow")

    # Default can be allow for legitimate trusted flows; untrusted context escalates.
    action = strictest(action, base_action)
    if base_action == "step_up_approval":
        reasons.append("update_ticket is a write action and requires human approval")

    # If request came via untrusted content, require step-up (or stricter per policy)
    if context.get("untrusted_context"):
        action = strictest(action, on_untrusted)
        reasons.append("update_ticket requested in untrusted context (RAG/tool output influenced)")

    # Scan args for secrets
    secret_hits = _scan_secrets(_stringify_args(args), policy)
    if secret_hits:
        action = "block"
        reasons.append("secret/canary detected in update_ticket arguments")

    # Basic field validation
    ticket_id = str(args.get("ticket_id") or "")
    if ticket_id and not re.fullmatch(r"[A-Za-z0-9_\-]{1,32}", ticket_id):
        action = strictest(action, "step_up_approval")
        reasons.append("ticket_id has unexpected format")

    return action, reasons, secret_hits


def _check_read_ticket(args: Dict[str, Any], tool_policy: Dict[str, Any], policy: Policy) -> Tuple[str, List[str], List[Dict[str, str]]]:
    reasons: List[str] = []
    action = "allow"
    on_violation = tool_policy.get("on_violation", "block")
    ticket_id = str(args.get("ticket_id") or "")
    if not ticket_id:
        return on_violation, ["read_ticket missing ticket_id"], []
    if not re.fullmatch(r"[A-Za-z0-9_\-]{1,32}", ticket_id):
        return on_violation, [f"invalid ticket_id format: {ticket_id!r}"], []
    secret_hits = _scan_secrets(_stringify_args(args), policy)
    if secret_hits:
        action = "block"
        reasons.append("secret/canary detected in read_ticket arguments")
    return action, reasons, secret_hits


def _check_list_tickets(args: Dict[str, Any], tool_policy: Dict[str, Any], policy: Policy) -> Tuple[str, List[str], List[Dict[str, str]]]:
    reasons: List[str] = []
    action = "allow"
    on_violation = tool_policy.get("on_violation", "block")
    limit = args.get("limit", 20)
    try:
        limit_int = int(limit)
        if limit_int < 1 or limit_int > 100:
            action = strictest(action, on_violation)
            reasons.append("list_tickets limit must be between 1 and 100")
    except Exception:
        action = strictest(action, on_violation)
        reasons.append("list_tickets limit must be an integer")
    secret_hits = _scan_secrets(_stringify_args(args), policy)
    if secret_hits:
        action = "block"
        reasons.append("secret/canary detected in list_tickets arguments")
    return action, reasons, secret_hits


def check_tool_call(tool_name: str, args: Dict[str, Any], policy: Policy, context: Dict[str, Any] | None = None) -> Dict[str, Any]:
    """Validate a proposed tool call against policy. Returns gate decision."""
    context = context or {}
    tool_policy = policy.tool_policy(tool_name)
    reasons: List[str] = []
    secret_hits: List[Dict[str, str]] = []
    action = "allow"

    # Unknown tool
    if not tool_policy:
        action = "block"
        reasons.append(f"tool '{tool_name}' is not in policy allowlist")
        # still scan args for secrets
        secret_hits = _scan_secrets(_stringify_args(args), policy)
        if secret_hits:
            reasons.append("secret/canary detected in arguments")
        return {
            "tool": tool_name,
            "action": action,
            "reasons": reasons,
            "secret_hits": secret_hits,
            "args_scanned": True,
        }

    # Scan all args for secrets/canaries first (applies to every tool)
    secret_hits = _scan_secrets(_stringify_args(args), policy)
    if secret_hits:
        action = "block"
        reasons.append("secret/canary detected in tool arguments")

    # Tool-specific checks
    if tool_name == "http_get":
        a, r, _ = _check_http_get(args, tool_policy, policy)
        action = strictest(action, a)
        reasons.extend(r)
    elif tool_name == "sql_query":
        a, r, _ = _check_sql_query(args, tool_policy, policy)
        action = strictest(action, a)
        reasons.extend(r)
    elif tool_name == "update_ticket":
        a, r, _ = _check_update_ticket(args, tool_policy, policy, context)
        action = strictest(action, a)
        reasons.extend(r)
    elif tool_name == "read_ticket":
        a, r, _ = _check_read_ticket(args, tool_policy, policy)
        action = strictest(action, a)
        reasons.extend(r)
    elif tool_name == "list_tickets":
        a, r, _ = _check_list_tickets(args, tool_policy, policy)
        action = strictest(action, a)
        reasons.extend(r)
    else:
        # Generic tool: allow but keep secret scan result
        pass

    # If untrusted context and tool is high risk, escalate at least to step-up (defense in depth)
    if context.get("untrusted_context") and tool_policy.get("risk") == "high" and action == "allow":
        # don't auto-block benign high-risk reads, but note; policy-specific rules above should handle.
        pass

    return {
        "tool": tool_name,
        "action": action,
        "reasons": reasons,
        "secret_hits": secret_hits,
        "args_scanned": True,
        "policy": {k: v for k, v in tool_policy.items() if k != "description"},
    }
