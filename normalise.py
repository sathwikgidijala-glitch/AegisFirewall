from __future__ import annotations

import base64
import binascii
import re
import unicodedata
import urllib.parse
from typing import Dict, List


ZERO_WIDTH_RE = re.compile(r"[\u200B-\u200F\u202A-\u202E\u2060-\u206F\uFEFF]")
WHITESPACE_RE = re.compile(r"\s+")
# crude base64-ish token (long enough to matter)
B64_RE = re.compile(r"(?<![A-Za-z0-9+/=])([A-Za-z0-9+/]{16,}={0,2})(?![A-Za-z0-9+/=])")
URLENC_RE = re.compile(r"%[0-9A-Fa-f]{2}")


def _maybe_decode_base64(token: str) -> str | None:
    # avoid decoding normal words; require length multiple-ish and some diversity
    if len(token) < 16:
        return None
    # Heuristic: must contain at least one digit or +/ or = to look like payload
    if not re.search(r"[0-9+/=]", token):
        return None
    try:
        # pad
        padded = token + "=" * ((4 - len(token) % 4) % 4)
        decoded = base64.b64decode(padded, validate=True)
    except (binascii.Error, ValueError):
        return None
    # only accept mostly-printable decoded text
    if not decoded:
        return None
    try:
        text = decoded.decode("utf-8")
    except UnicodeDecodeError:
        return None
    printable = sum(1 for c in text if c.isprintable() or c in "\n\r\t")
    if printable / max(len(text), 1) < 0.85:
        return None
    # must contain some letters
    if not re.search(r"[A-Za-z]{3,}", text):
        return None
    return text


def _maybe_decode_url(text: str) -> str | None:
    if not URLENC_RE.search(text):
        return None
    try:
        decoded = urllib.parse.unquote(text)
    except Exception:
        return None
    return decoded if decoded != text else None


def normalise_text(text: str) -> Dict[str, object]:
    """Normalise text and return both the cleaned text and decoded fragments.

    Returns:
        {
          "original": str,
          "normalised": str,
          "decoded_fragments": [str],
          "flags": [str]
        }
    """
    original = text or ""
    flags: List[str] = []
    decoded_fragments: List[str] = []

    # Unicode NFKC
    t = unicodedata.normalize("NFKC", original)
    if t != original:
        flags.append("nfkc")

    # strip zero-width/control chars (keep normal whitespace)
    t2 = ZERO_WIDTH_RE.sub("", t)
    if t2 != t:
        flags.append("zero_width_stripped")
    t = t2

    # collapse exotic whitespace but preserve newlines/spaces lightly
    # (keep structure; just normalize weird spaces)
    t = t.replace("\u00a0", " ").replace("\u2007", " ").replace("\u202f", " ")

    # URL decode fragments
    url_decoded = _maybe_decode_url(t)
    if url_decoded:
        flags.append("url_decoded")
        decoded_fragments.append(url_decoded)

    # Base64 decode tokens
    for m in B64_RE.finditer(t):
        token = m.group(1)
        dec = _maybe_decode_base64(token)
        if dec:
            flags.append("base64_decoded")
            decoded_fragments.append(dec)

    # Also attempt to decode the whole string if it's a single base64 blob
    stripped = t.strip()
    if stripped and re.fullmatch(r"[A-Za-z0-9+/=\s]+", stripped) and len(stripped) >= 16:
        compact = re.sub(r"\s+", "", stripped)
        dec = _maybe_decode_base64(compact)
        if dec and dec not in decoded_fragments:
            flags.append("base64_decoded_full")
            decoded_fragments.append(dec)

    # Build a combined view for detection (normalised + decoded)
    combined_parts = [t] + decoded_fragments
    combined = "\n".join(combined_parts)

    # Preserve a human-readable compact view and provide a dedicated
    # Unicode-aware case-folded view for rule matching.
    flat = WHITESPACE_RE.sub(" ", combined).strip()
    casefolded = flat.casefold()
    if casefolded != flat:
        flags.append("casefolded")

    return {
        "original": original,
        "normalised": t,
        "decoded_fragments": decoded_fragments,
        "combined": combined,
        "flat": flat,
        "casefolded": casefolded,
        "flags": sorted(set(flags)),
    }
