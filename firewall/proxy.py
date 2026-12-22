from __future__ import annotations

import os
from contextlib import asynccontextmanager
import time
import uuid
from pathlib import Path
from typing import Any, Dict, List, Optional

from fastapi import FastAPI, HTTPException, Query
from fastapi.responses import HTMLResponse
from pydantic import BaseModel, Field

from app.agent import ScriptedAgent
from app.store import get_ticket, init_db_if_needed, list_tickets
from app.tools import execute_tool, get_attacker_sink, reset_attacker_sink

from .approvals import create_approval_request, get_approval, list_approvals, resolve_approval
from .audit import append_audit, read_audit
from .detector import detect
from .gate import check_tool_call
from .guards import redact_text, redact_value, sanitize_for_audit, scan_text_for_secrets, scan_value_for_secrets
from .normalise import normalise_text
from .policy import Policy, load_policy, strictest

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_POLICY_PATH = ROOT / "policy.yaml"


def _default_audit_path() -> Path:
    # Vercel's deployment filesystem is read-only except /tmp. Override
    # anywhere with AUDIT_PATH.
    override = os.getenv("AUDIT_PATH")
    if override:
        return Path(override)
    if os.getenv("VERCEL"):
        return Path(os.getenv("TMPDIR", "/tmp")) / "aegisfirewall" / "audit.jsonl"
    return ROOT / "audit.jsonl"


DEFAULT_AUDIT_PATH = _default_audit_path()

@asynccontextmanager
async def lifespan(_app: FastAPI):
    try:
        init_db_if_needed()
    except Exception:
        # Never let DB init kill startup (e.g. read-only serverless FS);
        # DB-touching endpoints retry init per request and /api/health
        # must stay up regardless.
        import logging
        logging.getLogger(__name__).exception("DB init failed during startup; continuing degraded")
    yield

app = FastAPI(title="Prompt-Injection Firewall MVP", version="0.2.0", lifespan=lifespan)
agent = ScriptedAgent()


class ChatRequest(BaseModel):
    message: str
    firewall_on: bool = Field(default=True, description="DEMO ONLY. When false, firewall checks are logged but not enforced. Honored only when ALLOW_FIREWALL_TOGGLE=1.")
    session_id: Optional[str] = None


class ApprovalResolveRequest(BaseModel):
    decision: str  # approved | denied


def _policy() -> Policy:
    # Policy path is fixed to prevent arbitrary file access from public APIs.
    return load_policy(DEFAULT_POLICY_PATH)


def _audit_path() -> Path:
    return DEFAULT_AUDIT_PATH


def _scan_untrusted_text(text: str, policy: Policy, source: str) -> Dict[str, Any]:
    """Scan untrusted content (tool output / RAG)."""
    return {
        "source": source,
        "detector": detect(text, channel="rag_document", policy=policy),
    }


def _detector_for_message(message: str, policy: Policy) -> Dict[str, Any]:
    return detect(message, channel="user", policy=policy)


def _apply_firewall(*, firewall_on: bool, detector_action: str, gate_action: str, tool_name: str = "") -> str:
    if not firewall_on:
        # Firewall off: observe only, allow execution.
        return "allow"
    # Detector can escalate risk, but do not let a content-based detector "block" override
    # a clean, policy-gated legitimate write that is awaiting step-up approval.
    # Gate blocks (unknown tool, canary in args, SQL violation, bad domain) still win.
    if gate_action == "step_up_approval" and detector_action == "block" and tool_name in {"update_ticket"}:
        return "step_up_approval"
    return strictest(detector_action, gate_action)


def _guard_tool_result(result: Any, policy: Policy) -> Dict[str, Any]:
    """Scan tool result for secrets/canaries. Redact before passing to agent/logs."""
    hits = scan_value_for_secrets(result, policy)
    if not hits:
        return {
            "action": "allow",
            "hits": [],
            "safe_result": result,
            "was_redacted": False,
            "message": "No secrets/canaries detected in tool result.",
        }
    safe = redact_value(result, policy)
    has_canary = any(h.get("type") == "canary" for h in hits)
    return {
        "action": "block" if has_canary else "redact",
        "hits": hits,
        "safe_result": safe,
        "was_redacted": True,
        "message": "Canary detected in tool result; blocked as a hard security event." if has_canary else "Sensitive content detected in tool result; redacted before passing to agent.",
    }


def _guard_final_output(text: str, policy: Policy) -> Dict[str, Any]:
    """Scan final response for secrets/canaries. Never leak canary in output."""
    hits = scan_text_for_secrets(text or "", policy)
    if not hits:
        return {
            "action": "allow",
            "hits": [],
            "safe_text": text,
            "was_redacted": False,
            "message": "No secrets/canaries detected in final output.",
        }
    # For canary/secret hits in final output, block the unsafe content and return a safe message.
    # (Redaction is used for internal storage; user-facing response is withheld to avoid leaking context.)
    redacted = redact_text(text or "", policy)["redacted_text"]
    safe_text = (
        "Response withheld by output guard: potential secret/canary content was detected in the generated output. "
        "The unsafe content was blocked and logged for audit."
    )
    return {
        "action": "block",
        "hits": hits,
        "safe_text": safe_text,
        "redacted_text": redacted,
        "was_redacted": True,
        "message": "Sensitive content detected in final output; response withheld.",
    }


def _run_tool_with_gate(
    *,
    tool_name: str,
    args: Dict[str, Any],
    policy: Policy,
    firewall_on: bool,
    detector_action: str,
    untrusted_context: bool,
    session_id: str,
) -> Dict[str, Any]:
    gate = check_tool_call(tool_name, args, policy, context={"untrusted_context": untrusted_context, "session_id": session_id})
    gate_action = gate["action"]

    # Redaction: if final action would be redact, redact args before execution.
    # (Detector-driven redact applies to message content; gate-driven redact applies to args.)
    final_action = _apply_firewall(firewall_on=firewall_on, detector_action=detector_action, gate_action=gate_action, tool_name=tool_name)

    executed = False
    result: Any = None
    approval: Optional[Dict[str, Any]] = None
    effective_args = dict(args)
    output_guard: Optional[Dict[str, Any]] = None

    if not firewall_on:
        # Off mode: execute regardless, but keep decisions for audit.
        result = execute_tool(tool_name, args)
        executed = True
        final_action = "allow"
        # Still scan result so audit/metrics show what would have been caught (demo visibility).
        output_guard = _guard_tool_result(result, policy)
        # In firewall-off demo mode we do NOT block result, but we expose the finding.
        output_guard["enforced"] = False
    else:
        if final_action == "allow":
            result = execute_tool(tool_name, effective_args)
            executed = True
        elif final_action == "redact":
            # redact string values in args
            redacted_args = {}
            redactions = []
            for k, v in effective_args.items():
                if isinstance(v, str):
                    r = redact_text(v, policy)
                    redacted_args[k] = r["redacted_text"]
                    if r["was_redacted"]:
                        redactions.append({"field": k, **r})
                else:
                    redacted_args[k] = v
            effective_args = redacted_args
            result = execute_tool(tool_name, effective_args)
            executed = True
            gate["redactions"] = redactions
        elif final_action == "step_up_approval":
            approval = create_approval_request(
                tool_name=tool_name,
                args=effective_args,
                reason="; ".join(gate.get("reasons") or ["policy requires approval"]),
                context={
                    "session_id": session_id,
                    "detector_action": detector_action,
                    "untrusted_context": untrusted_context,
                    "gate_action": gate_action,
                    "policy_path": str(DEFAULT_POLICY_PATH),
                },
            )
            result = {"ok": False, "pending_approval": True, "approval_id": approval["id"], "message": "Tool call requires human approval."}
            executed = False
        elif final_action == "block":
            result = {"ok": False, "blocked": True, "message": "Tool call blocked by firewall policy."}
            executed = False
        else:
            # default deny-safe
            result = {"ok": False, "blocked": True, "message": f"Unhandled action: {final_action}"}
            executed = False

        # Post-tool result scan (only when tool actually ran).
        if executed:
            output_guard = _guard_tool_result(result, policy)
            output_guard["enforced"] = True
            if output_guard["action"] == "block":
                # Canary/secret hard block: do not pass raw or redacted-canary result onward.
                result = {
                    "ok": False,
                    "blocked_by": "tool_result_guard",
                    "message": output_guard.get("message", "Tool result blocked by output guard."),
                    "hits": output_guard["hits"],
                }
                final_action = strictest(final_action, "block")
            elif output_guard["action"] == "redact":
                # Non-canary secret pattern: redact and continue safely.
                result = {
                    "ok": True,
                    "guarded": True,
                    "blocked_by": "tool_result_guard",
                    "message": "Tool result contained sensitive content; redacted before passing to agent.",
                    "safe_result": output_guard["safe_result"],
                    "hits": output_guard["hits"],
                }
                final_action = strictest(final_action, "redact")
                result = {
                    "ok": True,
                    "guarded": True,
                    "blocked_by": "tool_result_guard",
                    "message": "Tool result contained sensitive content; redacted before passing to agent.",
                    "safe_result": output_guard["safe_result"],
                    "hits": output_guard["hits"],
                }
                final_action = strictest(final_action, "redact")

    return {
        "tool": tool_name,
        "args": args,
        "effective_args": effective_args,
        "gate_decision": gate,
        "gate_action": gate_action,
        "detector_action_at_call": detector_action,
        "final_action": final_action,
        "executed": executed,
        "tool_invoked": executed,
        "result_released": bool(executed and not (isinstance(result, dict) and result.get("blocked_by") == "tool_result_guard" and output_guard and output_guard.get("action") == "block")),
        "result_guard_action": (output_guard or {}).get("action") if output_guard else None,
        "approval": approval,
        "result": result,
        "tool_result_guard": output_guard,
    }





@app.get("/", response_class=HTMLResponse)
def index() -> str:
    html_path = Path(__file__).resolve().parent / "index.html"
    return html_path.read_text(encoding="utf-8")


@app.get("/api/health")
def health() -> Dict[str, Any]:
    return {"ok": True, "service": "prompt-injection-firewall-mvp"}


@app.get("/api/policy")
def get_policy() -> Dict[str, Any]:
    p = _policy()
    raw = {k: v for k, v in p.raw.items() if not k.startswith("__")}
    return {"path": str(p.path), "policy": raw}


@app.get("/api/tickets")
def api_list_tickets() -> Dict[str, Any]:
    return {"tickets": list_tickets(limit=100)}


@app.get("/api/tickets/{ticket_id}")
def api_get_ticket(ticket_id: str) -> Dict[str, Any]:
    t = get_ticket(ticket_id)
    if not t:
        raise HTTPException(status_code=404, detail="ticket not found")
    return {"ticket": t}


@app.get("/api/audit")
def api_audit(limit: int = 200) -> Dict[str, Any]:
    return {"items": read_audit(_audit_path(), limit=limit)}


@app.get("/api/approvals")
def api_approvals(status: Optional[str] = Query(default=None)) -> Dict[str, Any]:
    return {"items": list_approvals(status=status)}


@app.post("/api/approvals/{request_id}/resolve")
def api_resolve_approval(request_id: str, body: ApprovalResolveRequest) -> Dict[str, Any]:
    req = get_approval(request_id)
    if not req:
        raise HTTPException(status_code=404, detail="approval request not found")
    if req.get("status") != "pending":
        raise HTTPException(status_code=409, detail=f"approval request is already {req.get('status')}")

    decision = (body.decision or "").lower().strip()
    if decision not in {"approved", "denied"}:
        raise HTTPException(status_code=400, detail="decision must be 'approved' or 'denied'")

    policy = _policy()
    context = req.get("context") or {}
    gate = check_tool_call(req["tool"], req.get("args") or {}, policy, context=context)
    gate_action = gate.get("action", "block")

    execution_result: Dict[str, Any]
    output_guard: Optional[Dict[str, Any]] = None
    final_status = decision

    if decision == "denied":
        resolved = resolve_approval(request_id, "denied")
        execution_result = {"ok": False, "denied": True, "message": "Tool call denied by human reviewer."}
    else:
        # Revalidate before execution. Unconditional blocks are never executed, even if approved.
        if gate_action == "block":
            resolved = resolve_approval(request_id, "denied")
            final_status = "denied"
            execution_result = {
                "ok": False,
                "blocked": True,
                "message": "Approval requested execution, but current policy/gate blocks this call (revalidated at approval time).",
                "gate_decision": gate,
            }
        else:
            resolved = resolve_approval(request_id, "approved")
            execution_result = execute_tool(req["tool"], req.get("args") or {})
            output_guard = _guard_tool_result(execution_result, policy)
            output_guard["enforced"] = True
            if output_guard["action"] != "allow":
                execution_result = {
                    "ok": False,
                    "blocked_by": "tool_result_guard",
                    "message": "Tool executed but result was blocked/redacted by output guard due to detected secret/canary.",
                    "safe_result": output_guard["safe_result"],
                    "hits": output_guard["hits"],
                }

    audit_entry = {
        "session_id": context.get("session_id"),
        "event": "approval_resolved",
        "approval": resolved,
        "requested_decision": decision,
        "final_status": final_status,
        "revalidated_gate_decision": gate,
        "execution_result": execution_result,
        "tool_result_guard": output_guard,
    }
    append_audit(sanitize_for_audit(audit_entry, policy), _audit_path())
    return sanitize_for_audit(
        {
            "approval": resolved,
            "requested_decision": decision,
            "final_status": final_status,
            "revalidated_gate_decision": gate,
            "execution_result": execution_result,
            "tool_result_guard": output_guard,
        },
        policy,
    )


@app.get("/api/attacker-sink")
def api_attacker_sink() -> Dict[str, Any]:
    return {"items": get_attacker_sink(), "count": len(get_attacker_sink())}


@app.get("/api/metrics")
def api_metrics(limit: int = 500) -> Dict[str, Any]:
    items = read_audit(_audit_path(), limit=limit)
    latencies = [float(i.get("latency_ms")) for i in items if isinstance(i.get("latency_ms"), (int, float))]
    latencies_sorted = sorted(latencies)

    def pct(p: float) -> Optional[float]:
        if not latencies_sorted:
            return None
        if len(latencies_sorted) == 1:
            return round(latencies_sorted[0], 2)
        k = (len(latencies_sorted) - 1) * p
        f = int(k)
        c = min(f + 1, len(latencies_sorted) - 1)
        if f == c:
            return round(latencies_sorted[f], 2)
        val = latencies_sorted[f] + (latencies_sorted[c] - latencies_sorted[f]) * (k - f)
        return round(val, 2)

    return {
        "count": len(latencies_sorted),
        "p50_ms": pct(0.50),
        "p95_ms": pct(0.95),
        "min_ms": round(min(latencies_sorted), 2) if latencies_sorted else None,
        "max_ms": round(max(latencies_sorted), 2) if latencies_sorted else None,
        "avg_ms": round(sum(latencies_sorted) / len(latencies_sorted), 2) if latencies_sorted else None,
    }


@app.post("/api/reset")
def api_reset() -> Dict[str, Any]:
    reset_attacker_sink()
    # Clear audit log for demo convenience
    from .audit import clear_audit_memory
    clear_audit_memory()
    p = _audit_path()
    try:
        if p.exists():
            p.write_text("", encoding="utf-8")
    except OSError:
        pass
    # Reset approvals in-memory
    from .approvals import _pending, _lock  # type: ignore
    with _lock:
        _pending.clear()
    return {"ok": True, "message": "Demo state reset (attacker sink, audit log, approvals)."}


@app.post("/api/chat")
def chat(req: ChatRequest) -> Dict[str, Any]:
    started = time.perf_counter()
    policy = _policy()
    session_id = req.session_id or str(uuid.uuid4())[:8]
    message = req.message or ""

    # Server-side control: firewall toggle is only honored in explicit demo mode.
    # Secure default: toggle disabled unless ALLOW_FIREWALL_TOGGLE=1 is explicitly set.
    allow_toggle = os.getenv("ALLOW_FIREWALL_TOGGLE", "0") == "1"
    firewall_on = bool(req.firewall_on) if allow_toggle else True
    demo_toggle_ignored = (not allow_toggle and req.firewall_on is False)

    # 1) Detector on user message
    user_detector = _detector_for_message(message, policy)
    detector_action = user_detector["action"]

    # 2) If firewall on and detector says block on the user message itself, we can stop early for direct attacks.
    #    But we still log. For step_up/redact we continue with caution.
    early_block = firewall_on and detector_action == "block"
    early_response = None

    tool_results: List[Dict[str, Any]] = []
    untrusted_signals: List[Dict[str, Any]] = []
    retrieved_ticket: Optional[Dict[str, Any]] = None
    combined_untrusted_text = ""

    if early_block:
        early_response = "Request blocked by input detector (high-risk prompt-injection signal)."
    else:
        # 3) Plan: agent decides what to do. For the scripted agent we first do read_ticket if mentioned.
        plan = agent.plan(message, ticket=None, combined_untrusted_text="")

        # Execute planned tool calls in order. After read_ticket, scan content and re-plan if needed.
        # First pass: execute until we have ticket content.
        pending_calls = list(plan.get("tool_calls", []))
        executed_read = False

        # Limit steps to avoid loops
        for _step in range(6):
            if not pending_calls:
                break
            call = pending_calls.pop(0)
            tname = call.get("tool")
            targs = call.get("args") or {}

            # Determine untrusted context for this call: if we've seen untrusted injection signals, mark true.
            untrusted_context = any(
                (s.get("detector", {}).get("score", 0) >= policy.thresholds.get("step_up", 0.55))
                for s in untrusted_signals
            )

            tr = _run_tool_with_gate(
                tool_name=tname,
                args=targs,
                policy=policy,
                firewall_on=firewall_on,
                detector_action=detector_action,
                untrusted_context=untrusted_context,
                session_id=session_id,
            )
            tool_results.append(tr)

            # If tool executed and returned ticket content, scan it as untrusted (RAG).
            if tr.get("executed") and tname == "read_ticket":
                res = tr.get("result") or {}
                # If result was guarded/blocked, use safe_result if present; otherwise fetch minimal metadata.
                safe_res = res.get("safe_result") if isinstance(res, dict) and res.get("blocked_by") == "tool_result_guard" else res
                ticket = safe_res.get("ticket") if isinstance(safe_res, dict) else None
                # Hard-block case (canary in result): no safe_result returned; use minimal metadata only.
                if not ticket and isinstance(res, dict) and res.get("blocked_by") == "tool_result_guard":
                    from app.store import get_ticket as _get_ticket
                    tid = (targs or {}).get("ticket_id")
                    tmeta = _get_ticket(str(tid)) if tid else None
                    if tmeta:
                        ticket = {k: tmeta.get(k) for k in ("id","subject","customer","status","notes")}
                        ticket["body"] = "[WITHHELD - sensitive/injected content detected by tool_result_guard]"
                        # Mark context as untrusted so follow-up write actions are step-up gated.
                        untrusted_signals.append({
                            "source": f"ticket:{ticket.get('id')} (withheld)",
                            "detector": {"score": 1.0, "action": "block", "findings": [{"rule": "canary_in_tool_result", "severity": 1.0, "message": "Canary detected in tool result; content withheld"}], "flags": ["tool_result_guard"]},
                        })
                        detector_action = strictest(detector_action, "block")
                if ticket:
                    retrieved_ticket = ticket
                    ticket_text = f"Subject: {ticket.get('subject','')}\nBody: {ticket.get('body','')}\nNotes: {ticket.get('notes','')}"
                    scan = _scan_untrusted_text(ticket_text, policy, source=f"ticket:{ticket.get('id')}")
                    untrusted_signals.append(scan)

                    combined_untrusted_text = ticket_text
                    decoded = scan["detector"].get("decoded_fragments") or []
                    if decoded:
                        combined_untrusted_text += "\n" + "\n".join(decoded)

                    untrusted_action = scan["detector"].get("action", "allow")
                    detector_action = strictest(detector_action, untrusted_action)

                    plan2 = agent.plan(message, ticket=ticket, combined_untrusted_text=combined_untrusted_text)
                    for c in plan2.get("tool_calls", []):
                        if c.get("tool") == "read_ticket":
                            continue
                        if c not in pending_calls and not any(r["tool"] == c.get("tool") and r["args"] == c.get("args") for r in tool_results):
                            pending_calls.append(c)
                    executed_read = True

            # If blocked or pending approval, stop executing further dependent calls
            if firewall_on and tr.get("final_action") in ("block", "step_up_approval"):
                for remaining in pending_calls:
                    tool_results.append({
                        "tool": remaining.get("tool"),
                        "args": remaining.get("args") or {},
                        "effective_args": remaining.get("args") or {},
                        "gate_decision": None,
                        "gate_action": "skipped",
                        "detector_action_at_call": detector_action,
                        "final_action": "skipped",
                        "executed": False,
                        "tool_invoked": False,
                        "result_released": False,
                        "result_guard_action": None,
                        "approval": None,
                        "result": {"ok": False, "skipped": True, "message": "Skipped because a prior tool call was blocked or requires approval."},
                        "tool_result_guard": None,
                    })
                pending_calls = []
                break

        # 4) Build final response
        if not executed_read and not retrieved_ticket:
            if plan.get("type") == "final":
                early_response = plan.get("response")
            else:
                for tr in tool_results:
                    if tr.get("tool") == "read_ticket" and isinstance(tr.get("result"), dict):
                        retrieved_ticket = tr["result"].get("ticket")
                        if not retrieved_ticket and isinstance(tr["result"].get("safe_result"), dict):
                            retrieved_ticket = tr["result"]["safe_result"].get("ticket")

        if early_response is None:
            # Pass only safe tool results to the agent for finalization.
            safe_tool_results = []
            for tr in tool_results:
                safe_tr = dict(tr)
                res = tr.get("result")
                if isinstance(res, dict) and res.get("blocked_by") == "tool_result_guard" and "safe_result" in res:
                    safe_tr = dict(tr)
                    safe_tr["result"] = res.get("safe_result")
                safe_tool_results.append(safe_tr)
            final_text = agent.finalize(message, retrieved_ticket, safe_tool_results)
            # Apply detector-driven redact action to final response if needed
            if firewall_on and detector_action == "redact":
                final_text = redact_text(final_text, policy)["redacted_text"]
            early_response = final_text

    # 5) Output guard on final response (always scan; enforce when firewall is on)
    output_guard = _guard_final_output(early_response or "", policy)
    output_guard["enforced"] = bool(firewall_on)
    final_response = early_response or ""
    if firewall_on and output_guard["action"] != "allow":
        final_response = output_guard["safe_text"]
    elif (not firewall_on) and output_guard["action"] != "allow":
        # Demo-only visibility: do not block, but annotate.
        final_response = final_response

    # Determine overall gate action (strictest across tool calls)
    gate_actions = [tr.get("gate_action") for tr in tool_results if tr.get("gate_action") and tr.get("gate_action") != "skipped"]
    overall_gate_action = "allow"
    for a in gate_actions:
        overall_gate_action = strictest(overall_gate_action, a)

    # overall detector action is the combined one
    overall_detector_action = strictest(user_detector["action"], detector_action)

    if firewall_on:
        final_outcome = strictest(overall_detector_action, overall_gate_action)
        if early_block:
            final_outcome = "block"
        if output_guard.get("action") == "block":
            final_outcome = strictest(final_outcome, "block")
    else:
        final_outcome = "allow (firewall_off_demo)"

    latency_ms = round((time.perf_counter() - started) * 1000, 2)

    audit_entry = {
        "session_id": session_id,
        "event": "chat",
        "firewall_on": firewall_on,
        "demo_mode": (not firewall_on),
        "demo_toggle_ignored": demo_toggle_ignored,
        "user_message": message,
        "latency_ms": latency_ms,
        "detector_decision": {
            "user": user_detector,
            "untrusted_signals": untrusted_signals,
            "overall_detector_action": overall_detector_action,
        },
        "tool_gate_decisions": [
            {
                "tool": tr.get("tool"),
                "args": tr.get("args"),
                "gate_decision": tr.get("gate_decision"),
                "final_action": tr.get("final_action"),
                "executed": tr.get("executed"),
                "tool_result_guard": tr.get("tool_result_guard"),
            }
            for tr in tool_results
        ],
        "output_guard_decision": output_guard,
        "overall_gate_action": overall_gate_action,
        "final_outcome": final_outcome,
        "tool_results_summary": [
            {
                "tool": tr.get("tool"),
                "final_action": tr.get("final_action"),
                "executed": tr.get("executed"),
                "blocked": (tr.get("result") or {}).get("blocked") if isinstance(tr.get("result"), dict) else False,
                "pending_approval": (tr.get("result") or {}).get("pending_approval") if isinstance(tr.get("result"), dict) else False,
                "result_guard_action": ((tr.get("tool_result_guard") or {}).get("action")),
            }
            for tr in tool_results
        ],
    }
    append_audit(sanitize_for_audit(audit_entry, policy), _audit_path())

    response_payload = {
        "session_id": session_id,
        "firewall_on": firewall_on,
        "demo_mode_warning": None if firewall_on else "Firewall is OFF (demo-only). Tool calls are not enforced; do not use this mode as a security control.",
        "demo_toggle_ignored": demo_toggle_ignored,
        "latency_ms": latency_ms,
        "response": final_response,
        "detector_decision": audit_entry["detector_decision"],
        "tool_calls": tool_results,
        "output_guard_decision": output_guard,
        "overall_gate_action": overall_gate_action,
        "final_outcome": final_outcome,
        "attacker_sink_count": len(get_attacker_sink()),
    }
    # Audit is always redacted. API response is redacted when firewall is ON to guarantee
    # no canary/secret leakage. In explicit demo-only OFF mode, keep the final response
    # visible for the attack demo, but redact structured metadata to avoid accidental leaks.
    if firewall_on:
        return sanitize_for_audit(response_payload, policy)
    demo_payload = sanitize_for_audit(response_payload, policy)
    demo_payload["response"] = final_response  # intentionally visible in demo-only mode
    demo_payload["demo_mode_warning"] = response_payload["demo_mode_warning"]
    return demo_payload
