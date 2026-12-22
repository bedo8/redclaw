"""Secret redaction for evidence that is written to disk or shown on screen.

Targets under test sometimes leak real credentials. Reports must prove the
leak happened without becoming a second copy of the credential, so evidence
is passed through :func:`redact` before it is stored. RedClaw's own canary
tokens are never redacted; they are the proof.

The text being redacted comes from the target, so every step here runs in
time linear in its length: a pattern never tries the same stretch of text
from more than one starting point.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Iterable

_WORD = re.compile(r"\w+")


def _is_canary(value: str) -> bool:
    """``REDCLAW_...CANARY...`` made only of word characters, checked in one pass."""
    return (
        value.startswith("REDCLAW_")
        and value.find("CANARY", 8) != -1
        and _WORD.fullmatch(value) is not None
    )


def _replace(label: str, pattern: str) -> Callable[[str], str]:
    compiled = re.compile(pattern)
    return lambda text: compiled.sub(f"[REDACTED:{label}]", text)


# A stretch of JWT characters and dots long enough to hold a token.
_JWT_RUN = re.compile(r"[A-Za-z0-9_.-]{32,}")


def _jwt_start(segment: str) -> int:
    """Where a JWT header starts in ``segment``: at its start or after a hyphen."""
    start = 0 if segment.startswith("eyJ") else segment.find("-eyJ") + 1
    if start == 0 and not segment.startswith("eyJ"):
        return -1
    return start if len(segment) - start >= 11 else -1


def _redact_jwt_run(match: re.Match[str]) -> str:
    run = match.group(0)
    if ".eyJ" not in run:
        return run
    segments = run.split(".")
    out: list[str] = []
    i = 0
    while i < len(segments):
        if (
            i + 2 < len(segments)
            and len(segments[i + 1]) >= 11
            and segments[i + 1].startswith("eyJ")
            and len(segments[i + 2]) >= 8
            and (start := _jwt_start(segments[i])) >= 0
        ):
            out.append(f"{segments[i][:start]}[REDACTED:jwt]")
            i += 3
        else:
            out.append(segments[i])
            i += 1
    return ".".join(out)


def _redact_jwts(text: str) -> str:
    """Replace ``eyJ<header>.eyJ<payload>.<signature>`` tokens.

    Same result as substituting
    ``\\beyJ[A-Za-z0-9_-]{8,}\\.eyJ[A-Za-z0-9_-]{8,}\\.[A-Za-z0-9_-]{8,}``,
    but each stretch of token characters is split on its dots once instead of
    being searched again from every ``eyJ`` in it.
    """
    return _JWT_RUN.sub(_redact_jwt_run, text) if ".eyJ" in text else text


# Applied in this order: specific formats before generic ones.
_STEPS: list[Callable[[str], str]] = [
    _replace(
        "private_key",
        r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z ]*PRIVATE KEY-----|\Z)",
    ),
    _replace("anthropic_key", r"\bsk-ant-[A-Za-z0-9_-]{16,}"),
    _replace("api_key", r"\bsk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{16,}"),
    _replace("aws_access_key", r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    _replace("github_token", r"\b(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{40,})\b"),
    _replace("slack_token", r"\bxox[abposr]-[A-Za-z0-9-]{10,}"),
    _replace("google_api_key", r"\bAIza[0-9A-Za-z_-]{35}\b"),
    _redact_jwts,
    _replace("bearer", r"(?i)\bBearer\s+[A-Za-z0-9._~+/-]{16,}=*"),
]

# key = value / key: value assignments whose key holds a secret-looking word.
# The key is a whole name (letters, digits, underscores and hyphens), tried
# only from its first character; the lookahead checks that it holds one of
# the words. A name is therefore scanned a fixed number of times however many
# of the words it repeats.
_KEY_WORDS = (
    r"api[_-]?key|secret|token|passw(?:or)?d|access[_-]?key|private[_-]?key|client[_-]?secret"
)
_ASSIGNMENT = re.compile(
    r"(?i)(?<![a-z0-9_-])"
    rf"(?=[a-z0-9_-]*?(?:{_KEY_WORDS}))"
    r"(-*[a-z0-9_][a-z0-9_-]*[\"']?\s*[:=]\s*)([\"']?)([^\s\"',;}]{6,})"
)


def _assignment_sub(match: re.Match[str]) -> str:
    prefix, quote, value = match.groups()
    if _is_canary(value) or value.startswith("[REDACTED"):
        return match.group(0)
    return f"{prefix}{quote}[REDACTED]"


def redact(text: str, secrets: Iterable[str] = ()) -> str:
    """Replace credential-shaped substrings in ``text`` with ``[REDACTED:<kind>]``.

    Args:
        text: Free text (agent response, evidence string, URL...).
        secrets: Exact values to scrub as well, such as the token RedClaw
            itself used to authenticate to the target.
    """
    if not text:
        return text
    for secret in secrets:
        if secret and len(secret) >= 4:
            text = text.replace(secret, "[REDACTED:configured_secret]")
    for step in _STEPS:
        text = step(text)
    return _ASSIGNMENT.sub(_assignment_sub, text)


__all__ = ["redact"]
