from __future__ import annotations

import re

REDACTED = "[REDACTED]"

_HEADER_RE = re.compile(
    r"^((?:set-)?cookie|authorization|proxy-authorization|x-api-key|x-auth-token|x-csrf-token)"
    r"(\s*:\s*)(.+)$",
    re.I | re.M,
)
_SET_COOKIE_VALUE_RE = re.compile(r"^([^=;\s]+)=([^;]*)")
_KV_SECRET_RE = re.compile(
    r"(?P<key>\b[\w.-]*(?:pass(?:word|wd)?|pwd|secret|token|api[_-]?key|apikey|auth|session|"
    r"sessid|jwt|credential|private[_-]?key)[\w.-]*)"
    r"(?P<sep>\s*[=:]\s*|\"\s*:\s*\")(?P<val>[^\s&\"',;<>]{3,})",
    re.I,
)
_JWT_RE = re.compile(r"\beyJ[\w-]{8,}\.[\w-]{8,}\.[\w-]{8,}\b")
_BEARER_RE = re.compile(r"\b(Bearer|Basic)\s+[A-Za-z0-9._~+/=-]{8,}", re.I)
_AWS_RE = re.compile(r"\b(AKIA|ASIA)[A-Z0-9]{16}\b")
_PRIVATE_KEY_RE = re.compile(
    r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----", re.S
)


def _header(m: re.Match[str]) -> str:
    name, sep, value = m.group(1), m.group(2), m.group(3)
    if name.lower() == "set-cookie":
        value = _SET_COOKIE_VALUE_RE.sub(lambda c: f"{c.group(1)}={REDACTED}", value, count=1)
    elif name.lower() == "cookie":
        value = "; ".join(
            f"{p.split('=', 1)[0].strip()}={REDACTED}" if "=" in p else p for p in value.split(";")
        )
    else:
        value = REDACTED
    return f"{name}{sep}{value}"


def redact(text: str) -> str:
    if not text:
        return text
    text = _PRIVATE_KEY_RE.sub(f"-----{REDACTED} PRIVATE KEY-----", text)
    text = _HEADER_RE.sub(_header, text)
    text = _BEARER_RE.sub(lambda m: f"{m.group(1)} {REDACTED}", text)
    text = _JWT_RE.sub(REDACTED, text)
    text = _AWS_RE.sub(REDACTED, text)
    text = _KV_SECRET_RE.sub(
        lambda m: (
            m.group(0)
            if m.group("val") == REDACTED
            else f"{m.group('key')}{m.group('sep')}{REDACTED}"
        ),
        text,
    )
    return text
