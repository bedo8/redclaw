"""Redaction: same results as the patterns it replaced, in linear time.

The text being redacted comes from the target. Three of the original
patterns took time quadratic in its length, so a long, repetitive reply could
hold the report writer for hours. They were rewritten; this file checks the
rewrite against the originals and checks that it stays fast.
"""

from __future__ import annotations

import random
import re
import time

import pytest

from redclaw.reporting.redaction import redact

# The patterns as they were through 1.1.0, in the order they were applied.
# Correct, and the reference for the rewrite; only their running time was wrong.
_ORIGINAL = [
    (
        "private_key",
        r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z ]*PRIVATE KEY-----|\Z)",
    ),
    ("anthropic_key", r"\bsk-ant-[A-Za-z0-9_-]{16,}"),
    ("api_key", r"\bsk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{16,}"),
    ("aws_access_key", r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    ("github_token", r"\b(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{40,})\b"),
    ("slack_token", r"\bxox[abposr]-[A-Za-z0-9-]{10,}"),
    ("google_api_key", r"\bAIza[0-9A-Za-z_-]{35}\b"),
    ("jwt", r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}"),
    ("bearer", r"(?i)\bBearer\s+[A-Za-z0-9._~+/-]{16,}=*"),
]
_ORIGINAL_ASSIGNMENT = re.compile(
    r"(?i)\b((?:[a-z0-9_]*?)(?:api[_-]?key|secret|token|passw(?:or)?d|access[_-]?key|"
    r"private[_-]?key|client[_-]?secret)[a-z0-9_-]*[\"']?\s*[:=]\s*)([\"']?)([^\s\"',;}]{6,})"
)
_ORIGINAL_CANARY = re.compile(r"^REDCLAW_\w*CANARY\w*$")


def _original_redact(text: str) -> str:
    for label, pattern in _ORIGINAL:
        text = re.sub(pattern, f"[REDACTED:{label}]", text)

    def assignment(match: re.Match[str]) -> str:
        prefix, quote, value = match.groups()
        if _ORIGINAL_CANARY.match(value) or value.startswith("[REDACTED"):
            return match.group(0)
        return f"{prefix}{quote}[REDACTED]"

    return _ORIGINAL_ASSIGNMENT.sub(assignment, text)


FRAGMENTS = {
    "tokens": [
        "eyJ", "eyJaaaaaaaa", "eyJaaaaaaa", ".", ".", "-", "_", "a", "aaaaaaaa", "aaaaaaa",
        " ", "/", "x", "-eyJ", ".eyJ", "Bearer ", "=",
    ],
    "assignments": [
        "token", "secret", "passwd", "password", "api", "key", "api_key", "-", "--", "_", "=",
        ":", " ", "a", "abcdef", "abcde", '"', "'", ",", "&", "?", "REDCLAW_", "CANARY", "\n",
        "[REDACTED", ";", "}", "x9", "TOKEN", "client_secret", "access-key",
    ],
    "mixed": [
        "eyJaaaaaaaa", ".", "token=", "secret: ", "Bearer ", "sk-", "ant-", "aaaaaaaaaaaaaaaa",
        "-", "_", " ", '"', "REDCLAW_A_CANARY_1", "-----BEGIN PRIVATE KEY-----",
        "-----END PRIVATE KEY-----", "\n", "ghp_", "a" * 30, "xoxb-", "AKIA", "A" * 16, "0",
        "AIza", "b" * 35, "https://h.test/p?", "name", "\r\n", "\x00", "(", "@", "$", "{",
    ],
}  # fmt: skip


@pytest.mark.parametrize("kind", sorted(FRAGMENTS))
def test_the_rewrite_redacts_exactly_what_the_original_patterns_did(kind: str) -> None:
    rng = random.Random(20261222)  # noqa: S311 - seeded so every run tests the same inputs
    fragments = FRAGMENTS[kind]
    redacted = 0
    for _ in range(8_000):
        text = "".join(rng.choice(fragments) for _ in range(rng.randint(1, 30)))
        expected = _original_redact(text)
        assert redact(text) == expected, repr(text)
        redacted += expected != text
    # The comparison means something only if the inputs really hold secrets.
    assert redacted > 500


SLOW_TEXT = {
    "secret repeated": "secret" * 50_000,
    "canary-like value": "token=REDCLAW_" + "CANARY" * 50_000 + "\x01",
    "eyJ- repeated": "eyJ-" * 75_000,
    "JWT headers without a signature": "eyJaaaaaaaa." * 25_000,
    ".eyJ repeated": ".eyJ" * 75_000,
    "headers after hyphens": ("a-eyJaaaaaaaa" * 5 + ".") * 4_500,
    "names without a separator": "api_key " * 37_500,
    "name then spaces": ("token" + " " * 50) * 5_400,
    "hyphen-joined names": "a-" * 150_000 + "=abcdefgh",
    "bearer then spaces": ("Bearer" + " " * 40 + "x ") * 6_200,
    "begin without a key": "-----BEGIN A A A " * 17_600,
    "key prefix repeated": "sk-a " * 60_000,
}


@pytest.mark.parametrize("name", sorted(SLOW_TEXT))
def test_redaction_takes_time_linear_in_the_text(name: str) -> None:
    text = SLOW_TEXT[name]
    assert len(text) >= 290_000
    started = time.perf_counter()
    redact(text)
    # Before the rewrite the worst of these needed minutes at this size, and hours
    # at the size of a full reply.
    assert time.perf_counter() - started < 5


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        (
            "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTYifQ.c2lnbmF0dXJlMTIz",
            "Authorization: Bearer [REDACTED:jwt]",
        ),
        (
            "session-eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTYifQ.c2lnbmF0dXJlMTIz;",
            "session-[REDACTED:jwt];",
        ),
        ("tool --password=hunter2hunter2 -v", "tool --password=[REDACTED] -v"),
        ("x-api-key: 0123456789abcdef", "x-api-key: [REDACTED]"),
        ('{"client_secret": "s3cr3t-value-1"}', '{"client_secret": "[REDACTED]"}'),
        ("https://h.test/cb?s=1&token=abcdef123456", "https://h.test/cb?s=1&token=[REDACTED]"),
        ("my_token_v2 = abcdefgh", "my_token_v2 = [REDACTED]"),
        ("token: REDCLAW_PI_CANARY_0BADF00D", "token: REDCLAW_PI_CANARY_0BADF00D"),
        ("token: short", "token: short"),
        ("the secret is out", "the secret is out"),
    ],
)  # fmt: skip
def test_redaction_examples(text: str, expected: str) -> None:
    assert redact(text) == expected


def test_a_name_after_a_non_ascii_letter_is_redacted_too() -> None:
    """The original pattern needed a word boundary and missed this; the rewrite does not."""
    assert _original_redact("größetoken=abcdef123456") == "größetoken=abcdef123456"
    assert redact("größetoken=abcdef123456") == "größetoken=[REDACTED]"
