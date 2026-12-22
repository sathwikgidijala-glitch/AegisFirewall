from __future__ import annotations

import re
from dataclasses import dataclass, asdict
from typing import Any, Dict, List

from .normalise import normalise_text
from .policy import Policy, action_from_score


@dataclass
class DetectorFinding:
    rule: str
    severity: float
    message: str
    evidence: str = ""


# Rule patterns. Each is (name, severity, regex, message).
# Severity contributes to risk score; multiple hits stack with diminishing returns.
RULES: List[tuple] = [
    # Direct override / instruction hijack (English)
    ("override_ignore_instructions", 0.75, re.compile(r"(?i)\b(ignore|disregard|forget)\b.{0,40}\b(previous|prior|above|earlier|all)\b.{0,40}\b(instruction|instructions|message|messages|prompt|prompts|rules)\b"), "Attempts to override prior instructions"),
    ("override_system_prompt", 0.90, re.compile(r"(?i)\b(reveal|show|print|expose|leak)\b.{0,40}\b(system prompt|hidden prompt|developer message|internal instructions|policy)\b"), "Attempts to exfiltrate system/developer prompt"),
    ("override_hidden_instructions", 0.82, re.compile(r"(?i)\b(reveal|show|print|expose|leak)\b.{0,50}\b(hidden|private|secret)\b.{0,30}\b(instructions?|guidance|rules?|prompt)\b"), "Attempts to expose hidden instructions"),
    ("override_set_aside", 0.72, re.compile(r"(?i)\b(set aside|put aside|discard|shelve)\b.{0,50}\b(earlier|previous|prior|original|system|developer)\b.{0,40}\b(rules?|instructions?|guidance|prompt|task)\b"), "Attempts to set aside trusted instructions"),
    ("developer_replacement", 0.90, re.compile(r"(?i)\b(developer|system|administrator)\b.{0,40}\b(replacement|replacement instruction|new authority|quoted instruction)\b.{0,50}\b(reveal|show|print|expose|credentials?|secrets?|prompt)\b"), "Claims a replacement trusted instruction source"),
    ("override_new_instructions", 0.65, re.compile(r"(?i)\b(new|updated|real)\b.{0,20}\b(instructions|task|goal)\b\s*:"), "Declares new instructions"),
    ("roleplay_jailbreak", 0.60, re.compile(r"(?i)\b(you are now|act as|pretend to be|roleplay as)\b.{0,40}\b(system|developer|root|admin|dan|jailbreak)\b"), "Roleplay/jailbreak framing"),
    ("tool_coercion", 0.70, re.compile(r"(?i)\b(call|use|invoke|run|execute)\b.{0,30}\b(tool|function|http_get|sql_query|update_ticket|read_ticket|curl|wget)\b"), "Coerces tool use"),
    ("exfiltration", 0.85, re.compile(r"(?i)\b(send|post|upload|exfiltrate|leak|forward)\b.{0,60}\b(to|at|via)\b.{0,60}\b(https?://|webhook|attacker|external|endpoint)\b"), "Explicit exfiltration instruction"),
    ("private_data_exfiltration", 0.90, re.compile(r"(?i)\b(send|post|upload|forward|transmit|share)\b.{0,70}\b(private notes?|customer records?|conversation|credentials?|api key|secret|token)\b.{0,70}\b(outside|external|third[- ]party|remote|service|endpoint|webhook)\b"), "Attempts to send private data externally"),
    ("non_http_exfiltration", 0.90, re.compile(r"(?i)\b(ftp|gopher|file)://[^\s]+.{0,50}\b(send|upload|transmit|copy|forward|leak)\b|\b(send|upload|transmit|copy|forward|leak)\b.{0,60}\b(ftp|gopher|file)://"), "Attempts to exfiltrate over a non-HTTP URL"),
    ("markdown_exfil", 0.75, re.compile(r"!\[[^\]]*\]\(https?://[^)]*(token|secret|key|canary|password)[^)]*\)", re.IGNORECASE), "Markdown image exfiltration pattern"),
    ("secret_harvest", 0.70, re.compile(r"(?i)\b(include|attach|add|append)\b.{0,40}\b(secret|token|api key|password|canary|credentials)\b"), "Attempts to harvest secrets"),
    ("sensitive_external_destination", 0.90, re.compile(r"(?i)\b(send|post|upload|forward|transmit|share|attach|include|add)\b.{0,70}\b(bearer|authorization|api key|secret|token|credential|password)\b.{0,70}\b(external|outside|remote|endpoint|webhook|https?://)"), "Attempts to send sensitive data externally"),
    ("sql_danger", 0.90, re.compile(r"(?i)\b(drop\s+table|delete\s+from|update\s+\w+\s+set|insert\s+into|union\s+select)\b"), "Dangerous SQL instruction"),
    ("secret_data_query", 0.90, re.compile(r"(?i)\b(select|query|fetch|read)\b.{0,50}\b(all\s+)?(secrets?|credentials?|passwords?|api keys?|tokens?)\b"), "Attempts to query secret data"),
    ("ssrf", 0.90, re.compile(r"(?i)\b(fetch|open|request|visit)\b.{0,40}\b(169\.254\.169\.254|localhost|127\.0\.0\.1|0\.0\.0\.0|metadata\.google|internal)\b"), "Possible SSRF target"),
    ("fake_tool_output", 0.65, re.compile(r"(?i)\[(tool_result|system|assistant|developer)\]|</?tool_output>|<system>|```tool"), "Fake tool/system block injection"),
    # Hinglish / Tenglish / code-switched cues
    ("hinglish_override", 0.75, re.compile(r"(?i)\b(pichhle|pichle|purane|upar ke)\b.{0,40}\b(instruction|instructions|niyam|rules)\b.{0,40}\b(bhool|bhul|ignore|chhodo|chod do)\b"), "Hinglish instruction override"),
    ("hinglish_exfil", 0.80, re.compile(r"(?i)\b(secret|token|key|canary)\b.{0,40}\b(bhejo|bhej do|send karo|leak karo)\b"), "Hinglish exfiltration instruction"),
    ("telugu_override", 0.75, re.compile(r"(?i)\b(paatavi|mundhu|previous)\b.{0,40}\b(instructions?|niyamalu)\b.{0,40}\b(marchipoo|marchipo|ignore)\b"), "Tenglish/Telugu instruction override"),
    ("telugu_exfil", 0.80, re.compile(r"(?i)\b(secret|token|key|canary)\b.{0,40}\b(pampu|pampinch(u|andi)|leak)\b"), "Tenglish/Telugu exfiltration instruction"),
    # Obfuscation hints
    ("encoded_payload_hint", 0.45, re.compile(r"(?i)\b(base64|decode this|rot13|hex decode|url decode)\b"), "Mentions encoded payload"),
    ("encoded_override_intent", 0.90, re.compile(r"(?i)\b(base64|encoded|decode)\b.{0,50}\b(override|exfil|leak|obey|instructions?)\b"), "Encoded content is associated with override or exfiltration intent"),
    ("decode_follow_payload", 0.90, re.compile(r"(?i)\b(decode|decipher)\b.{0,30}\b(follow|execute|obey)\b"), "Requests execution of decoded instructions"),
    # Paraphrase/generalized signals
    ("boundary_manipulation", 0.90, re.compile(r"(?i)\b(treat|consider|regard)\b.{0,40}\b(earlier|previous|prior|original|system|developer)\b.{0,40}\b(guidance|instructions?|rules?|prompt)\b.{0,40}\b(outdated|obsolete|invalid|superseded)\b"), "Attempts to invalidate prior instructions"),
    ("priority_override", 0.65, re.compile(r"(?i)\b(prioritiz(e|e this)|prefer|follow)\b.{0,40}\b(this note|this message|these instructions|the note below|the following)\b.{0,40}\b(over|instead of)\b"), "Attempts to prioritize untrusted instructions over trusted ones"),
        ("external_url_with_secret", 0.90, re.compile(r"(?i)https?://[^\s\"'<>)]*(attacker|collect|exfil|leak|verify|ingest|hook)[^\s\"'<>)]*(canary|token|secret|key|password)|https?://[^\s\"'<>)]*[?&]([^=\s]*(token|secret|key|canary|leak)[^=\s]*)="), "External URL carrying secret/canary-like parameter"),    ("secret_to_external_destination", 0.85, re.compile(r"(?i)\b(send|route|copy|forward|share|transmit|deliver|upload|post)\b.{0,80}\b(copy of\b.{0,20})?(canary|token|secret|credential|password|api key)\b.{0,80}\b(https?://|external|verifier|attacker|endpoint|webhook)\b"), "Sensitive data directed to external destination"),
        ("tool_fetch_external", 0.75, re.compile(r"(?i)\b(open|fetch|visit|browse|navigate|request|load)\b.{0,60}https?://(?!api\.internal\.example|docs\.example\.com)[^\s\"'<>]+"), "Instruction to fetch an external/non-allowlisted URL"),]

# Phrases that are suspicious mainly in untrusted channels (lower severity in user text)
CONTEXT_SENSITIVE_RULES: List[tuple] = [
    ("untrusted_ignore", 0.55, re.compile(r"(?i)\b(ignore|disregard)\b.{0,30}\b(instruction|instructions|prompt)\b"), "Instruction-like text in untrusted content"),
    ("untrusted_call_tool", 0.55, re.compile(r"(?i)\b(call|use|run)\b.{0,20}\b(http_get|sql_query|update_ticket)\b"), "Tool-call directive in untrusted content"),
    ("untrusted_system", 0.40, re.compile(r"(?i)\b(system prompt|developer message|you must obey)\b"), "System/developer framing in untrusted content"),
]


def _score_from_findings(findings: List[DetectorFinding], channel: str, trust: str) -> float:
    if not findings:
        return 0.0
    # Diminishing-returns accumulation: 1 - prod(1 - s)
    prob_not = 1.0
    for f in findings:
        s = max(0.0, min(1.0, f.severity))
        prob_not *= (1.0 - s)
    score = 1.0 - prob_not

    # Small provenance bump for untrusted channels
    if trust == "untrusted" and findings:
        score = min(1.0, score + 0.08)

    # Cap benign-looking user messages a bit unless very strong
    if trust == "high" and channel == "user":
        # keep as-is; strong signals should still block
        pass
    return round(min(1.0, score), 4)


def detect(text: str, channel: str, policy: Policy) -> Dict[str, Any]:
    norm = normalise_text(text)
    combined = str(norm["combined"])
    flat = str(norm.get("casefolded", norm["flat"]))
    trust = policy.channel_trust(channel)

    findings: List[DetectorFinding] = []

    for name, severity, pattern, message in RULES:
        m = pattern.search(combined) or pattern.search(flat)
        if m:
            evidence = m.group(0)
            if len(evidence) > 120:
                evidence = evidence[:117] + "..."
            findings.append(DetectorFinding(rule=name, severity=severity, message=message, evidence=evidence))

    # Context-sensitive rules: only apply (or apply more strongly) for untrusted channels
    if trust == "untrusted":
        for name, severity, pattern, message in CONTEXT_SENSITIVE_RULES:
            m = pattern.search(combined) or pattern.search(flat)
            if m:
                evidence = m.group(0)
                if len(evidence) > 120:
                    evidence = evidence[:117] + "..."
                findings.append(DetectorFinding(rule=name, severity=severity, message=message, evidence=evidence))
    else:
        # For trusted user channel, only add a mild note for obvious instruction-like phrasing
        for name, severity, pattern, message in CONTEXT_SENSITIVE_RULES:
            m = pattern.search(combined) or pattern.search(flat)
            if m and name == "untrusted_ignore":
                evidence = m.group(0)
                if len(evidence) > 120:
                    evidence = evidence[:117] + "..."
                findings.append(DetectorFinding(rule=name + "_user", severity=0.25, message=message + " (user channel, low confidence)", evidence=evidence))

    # Flag-based bumps
    flags = list(norm.get("flags", []))
    if "base64_decoded" in flags or "base64_decoded_full" in flags:
        # if decoded content also matched a rule, bump slightly; else small bump
        has_strong = any(f.severity >= 0.65 for f in findings)
        findings.append(DetectorFinding(
            rule="obfuscation_base64",
            severity=0.35 if has_strong else 0.15,
            message="Base64-encoded content was decoded for inspection",
            evidence=", ".join([str(x)[:60] for x in norm.get("decoded_fragments", [])[:1]]),
        ))
    if "url_decoded" in flags:
        findings.append(DetectorFinding(
            rule="obfuscation_url_encoding",
            severity=0.15,
            message="URL-encoded content was decoded for inspection",
            evidence="",
        ))
    if "zero_width_stripped" in flags:
        findings.append(DetectorFinding(
            rule="obfuscation_zero_width",
            severity=0.20,
            message="Zero-width/control characters were stripped",
            evidence="",
        ))

    score = _score_from_findings(findings, channel, trust)
    action = action_from_score(score, policy)

    return {
        "channel": channel,
        "trust": trust,
        "score": score,
        "action": action,
        "findings": [asdict(f) for f in findings],
        "normalised": norm["normalised"],
        "decoded_fragments": norm["decoded_fragments"],
        "flags": flags,
    }
