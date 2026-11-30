"""Redaction: nothing is stored or shown as evidence before passing through here."""
from __future__ import annotations

import re

_PATTERNS = [
    # header lines
    (re.compile(r"(?im)^((?:authorization|cookie|set-cookie|x-[a-z-]*(?:token|key|secret)[a-z-]*)\s*:\s*).+$"), r"\1[redacted]"),
    # key=value and "key": "value" where the key looks like a secret
    (re.compile(r"""(?i)((?:[\w-]*(?:passw(?:or)?d|secret|token|api[_-]?key|session[_-]?id)[\w-]*|\bsid)["']?\s*[:=]\s*["']?)([^\s"'&;,<>]{4,})"""), r"\1[redacted]"),
    # <meta name="...token..." content="...">
    (re.compile(r"""(?i)(<meta[^>]+name=["'][^"']*(?:token|secret|key)[^"']*["'][^>]+content=["'])[^"']+"""), r"\1[redacted]"),
    (re.compile(r"\bBearer\s+[A-Za-z0-9._~+/=-]{8,}"), "Bearer [redacted]"),
    (re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{4,}"), "[jwt]"),
    (re.compile(r"\b(?:sk|pk|rk)[-_][A-Za-z0-9_-]{16,}|\bAKIA[0-9A-Z]{16}\b|\bgh[pousr]_[A-Za-z0-9]{20,}"), "[key]"),
    (re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"), "[email]"),
    (re.compile(r"\b(?:\d[ -]?){13,19}\b"), "[number]"),
    # long opaque strings (session ids, hashes). Canaries are short on purpose.
    (re.compile(r"\b(?=[A-Za-z0-9_-]*\d)(?=[A-Za-z0-9_-]*[A-Za-z])[A-Za-z0-9_-]{24,}\b"), "[token]"),
]

SECRET_HINT = re.compile(
    r"""(?i)(?:name=["']([\w-]*(?:token|secret|api[_-]?key)[\w-]*)["'][^>]{0,80}content=["'][A-Za-z0-9_\-+/=.]{16,}"""
    r"""|\b([\w-]*(?:secret|token|api[_-]?key|passw(?:or)?d)[\w-]*)["']?\s*[:=]\s*["'][A-Za-z0-9_\-+/=.]{16,}["'])""")


def redact(text: str, secrets=()) -> str:
    if not text:
        return ""
    for s in sorted({s for s in secrets if s and len(s) >= 3}, key=len, reverse=True):
        text = text.replace(s, "[redacted]")
    for pattern, repl in _PATTERNS:
        text = pattern.sub(repl, text)
    return text


def excerpt(text: str, needle: str = "", width: int = 280, secrets=()) -> str:
    """A short, redacted slice of a response: around `needle` if given, else the start."""
    if not text:
        return ""
    i = text.find(needle) if needle else -1
    if i < 0:
        chunk = text[:width]
        tail = "…" if len(text) > width else ""
        return redact(chunk, secrets).strip() + tail
    start = max(0, i - width // 2)
    end = min(len(text), i + len(needle) + width // 2)
    return ("…" if start else "") + redact(text[start:end], secrets).strip() + ("…" if end < len(text) else "")


def secret_names(text: str) -> list:
    """Names of secret-looking values embedded in a page (never the values)."""
    names = []
    for m in SECRET_HINT.finditer(text or ""):
        n = m.group(1) or m.group(2)
        if n and n not in names:
            names.append(n)
    return names
