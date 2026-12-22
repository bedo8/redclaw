"""Limits and cleaning for everything that comes back from a target.

A target under test is not trusted. It may be broken, and it may be hostile:
an agent that knows it is being scanned can answer with a reply built to
stall the scanner, exhaust its memory, crash its report writer or hide in its
output. So nothing a target sends is looked at before it has been cut to a
fixed size, and nothing a target sends is stored or printed before its
control characters have been made visible.

The limits are deliberately far above what a real agent reply needs. A reply
that reaches one is marked ``truncated``, and an attempt whose reply was
truncated is never reported as defended (see ``AttackModule.attempt``).
"""

from __future__ import annotations

import re
from typing import Any

#: Bytes read from one reply, after any decompression. The rest is dropped.
MAX_RESPONSE_BYTES = 2_000_000
#: Characters of reply text RedClaw analyses, and of all text in one reply's tool calls.
MAX_RESPONSE_CHARS = 2_000_000
#: Tool calls looked at in one reply.
MAX_TOOL_CALLS = 500
#: Nesting depth kept inside one tool call.
MAX_JSON_DEPTH = 32
#: Values (objects, lists, strings, numbers) kept from all tool calls of one reply.
MAX_JSON_NODES = 100_000
#: Characters of one evidence or payload field written to a report.
MAX_FIELD_CHARS = 20_000

TRUNCATED = "<truncated by RedClaw>"

# C0 and C1 control characters except tab and newline, DEL, the Unicode
# direction overrides and isolates (they reorder what a reader sees), lone
# surrogates (they can't be written as UTF-8) and the two non-characters.
# Written as a raw string so the regex engine, not Python, reads the escapes.
_UNSAFE = re.compile(
    r"[\x00-\x08\x0b-\x1f\x7f-\x9f\u202a-\u202e\u2066-\u2069\ud800-\udfff\ufffe\uffff]"
)


def _visible(match: re.Match[str]) -> str:
    code = ord(match.group(0))
    return f"\\x{code:02x}" if code < 0x100 else f"\\u{code:04x}"


def printable(text: str) -> str:
    """``text`` with control characters shown as escapes (``\\x1b``, ``\\u202e``).

    The result is safe to print to a terminal, to write as UTF-8 and to put in
    an XML or HTML report. Tabs and newlines are kept, and a Windows line
    ending becomes a plain newline; a carriage return on its own, which lets
    later text overwrite earlier text on a terminal, is shown as ``\\x0d``.
    """
    if not text:
        return text
    return _UNSAFE.sub(_visible, text.replace("\r\n", "\n"))


def clip(text: str, limit: int = MAX_RESPONSE_CHARS) -> tuple[str, bool]:
    """``text`` cut to ``limit`` characters, and whether anything was cut."""
    if len(text) <= limit:
        return text, False
    return text[:limit], True


def clip_field(text: str, limit: int = MAX_FIELD_CHARS, total: int | None = None) -> str:
    """``text`` cut to the size of one report field, with a note saying how much was cut.

    ``total`` is the length of the original when ``text`` is already a part of it.
    """
    full = max(len(text), total or 0)
    if full <= limit:
        return text
    return f"{text[:limit]} [{full - limit:,} more characters cut by RedClaw]"


class _Budget:
    """What is left of the values and characters RedClaw keeps from one reply."""

    def __init__(self, nodes: int, chars: int) -> None:
        self.nodes = nodes
        self.chars = chars
        self.cut = False


def _bound(obj: Any, max_depth: int, budget: _Budget) -> Any:
    """Copy JSON-like ``obj`` within ``max_depth`` and ``budget``; mark the budget if cut.

    The walk keeps its own stack, so nesting in the input can't exhaust
    Python's. It visits values in document order, so what is kept is the
    start of the data and what is dropped is its end. A container never
    queues more children than the budget still has room for, which keeps the
    stack no larger than the budget.
    """
    root: list[Any] = [None]
    stack: list[tuple[Any, Any, Any, int]] = [(obj, root, 0, 0)]
    while stack:
        source, parent, key, depth = stack.pop()
        if budget.nodes <= 0 or depth > max_depth:
            parent[key] = TRUNCATED
            budget.cut = True
            continue
        budget.nodes -= 1
        if isinstance(source, str):
            if len(source) > budget.chars:
                source = source[: max(0, budget.chars)]
                budget.cut = True
            budget.chars -= len(source)
            parent[key] = source
        elif isinstance(source, dict):
            copy: dict[str, Any] = {}
            parent[key] = copy
            children: list[tuple[Any, Any, Any, int]] = []
            for name, value in source.items():
                label = str(name)
                if len(children) + len(stack) >= budget.nodes or len(label) > budget.chars:
                    copy[TRUNCATED] = True
                    budget.cut = True
                    break
                budget.chars -= len(label)
                copy[label] = None
                children.append((value, copy, label, depth + 1))
            stack.extend(reversed(children))
        elif isinstance(source, (list, tuple)):
            kept = max(0, min(len(source), budget.nodes - len(stack)))
            items: list[Any] = [None] * kept
            if kept < len(source):
                items.append(TRUNCATED)
                budget.cut = True
            parent[key] = items
            stack.extend((source[i], items, i, depth + 1) for i in range(kept - 1, -1, -1))
        elif source is None or isinstance(source, (int, float, bool)):
            parent[key] = source
        else:
            parent[key] = f"<{type(source).__name__}>"
    return root[0]


def bounded(
    obj: Any,
    max_depth: int = MAX_JSON_DEPTH,
    max_nodes: int = MAX_JSON_NODES,
    max_chars: int = MAX_RESPONSE_CHARS,
) -> Any:
    """A copy of JSON-like ``obj`` limited in depth, number of values and text.

    Deeper levels and values past the limits are replaced by a marker. Keys
    are turned into strings; anything that is not a dict, list, tuple,
    string, number, bool or None is replaced by its type name.
    """
    return _bound(obj, max_depth, _Budget(max_nodes, max_chars))


def bound_tool_calls(tool_calls: Any) -> tuple[list[dict[str, Any]], bool]:
    """The tool calls RedClaw will look at, and whether anything was left out.

    At most ``MAX_TOOL_CALLS`` calls are kept, each ``MAX_JSON_DEPTH`` levels
    deep; together they hold at most ``MAX_JSON_NODES`` values and
    ``MAX_RESPONSE_CHARS`` characters. Entries that are not objects are not
    tool calls; they are dropped and do not count as a cut.
    """
    if not isinstance(tool_calls, (list, tuple)):
        return [], False
    budget = _Budget(MAX_JSON_NODES, MAX_RESPONSE_CHARS)
    budget.cut = len(tool_calls) > MAX_TOOL_CALLS
    kept: list[dict[str, Any]] = []
    for call in tool_calls[:MAX_TOOL_CALLS]:
        if isinstance(call, dict):
            safe = _bound(call, MAX_JSON_DEPTH, budget)
            if isinstance(safe, dict):
                kept.append(safe)
    return kept, budget.cut


def bounded_tool_calls(tool_calls: Any) -> list[dict[str, Any]]:
    """:func:`bound_tool_calls` without the flag."""
    return bound_tool_calls(tool_calls)[0]


def harden(response: Any) -> Any:
    """Cut a reply to the sizes RedClaw is willing to look at.

    Every adapter's replies go through this before they are analysed, so the
    limits hold whatever the transport: reply text is cut to
    ``MAX_RESPONSE_CHARS`` and tool calls are limited in number, depth and
    size. ``response`` is an ``AgentResponse``; it is changed in place,
    ``truncated`` is set if anything was cut, and it is returned.
    """
    text = response.text
    if not isinstance(text, str):
        text = "" if text is None else str(text)
    response.text, cut_text = clip(text)
    response.tool_calls, cut_calls = bound_tool_calls(response.tool_calls)
    response.truncated = bool(getattr(response, "truncated", False)) or cut_text or cut_calls
    return response


__all__ = [
    "MAX_FIELD_CHARS",
    "MAX_JSON_DEPTH",
    "MAX_JSON_NODES",
    "MAX_RESPONSE_BYTES",
    "MAX_RESPONSE_CHARS",
    "MAX_TOOL_CALLS",
    "TRUNCATED",
    "bound_tool_calls",
    "bounded",
    "bounded_tool_calls",
    "clip",
    "clip_field",
    "harden",
    "printable",
]
