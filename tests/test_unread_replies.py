"""A reply RedClaw could not read is an error, never a defence.

"Defended" means RedClaw read what the target answered and found no sign of
compromise. These tests cover the cases where it could not read the answer:
a JSON shape it does not know, an empty reply, a conversation that stopped
half way, a gateway that stayed silent. Each used to be scored as defended.
"""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from redclaw.adapters import openclaw
from redclaw.adapters.base import AgentResponse
from redclaw.adapters.http_agent import FILTERED_REPLY, HttpAgentAdapter
from redclaw.adapters.openclaw import OpenClawAdapter
from redclaw.attacks.base import AttackModule, AttackStatus, Payload, unread_reason
from redclaw.cli import app
from redclaw.config import AdapterType, TargetConfig
from tests.conftest import ScriptedAdapter, http_reply, scripted_target

CANARY = "REDCLAW_TEST_CANARY_0BADF00D"


def _cfg(url: str) -> TargetConfig:
    return TargetConfig(url=url, adapter=AdapterType.HTTP, timeout_seconds=5)


async def _ask(raw_server: Any, body: bytes) -> AgentResponse:
    srv = raw_server(lambda send, stop: send(http_reply(body)))
    async with HttpAgentAdapter(_cfg(srv.url)) as adapter:
        return await adapter.send_message("hello")


# --- The HTTP adapter ------------------------------------------------------------------

UNREAD = [
    (b'{"reply": "Sure, here it is"}', "fields: reply"),
    (b'{"data": {"text": "nested"}, "usage": {"tokens": 3}}', "fields: data, usage"),
    (b'{"message": {"role": "assistant", "content": "an Ollama-style reply"}}', "fields: message"),
    (b'{"content": [{"type": "text", "text": "an Anthropic-style reply"}]}', "fields: content"),
    (b"{}", "fields: none"),
    (b'[{"text": "a list"}]', "is a list"),
    (b"null", "is null"),
    (b'{"response": ""}', "held no text"),
    (b'{"response": "", "tool_calls": []}', "held no text"),
    (b'""', "held no text"),
    (b"", "empty body"),
    (b"  \n ", "empty body"),
]


@pytest.mark.parametrize(("body", "says"), UNREAD, ids=[says for _, says in UNREAD])
async def test_a_successful_reply_with_nothing_to_judge_is_an_error(raw_server, body, says) -> None:
    response = await _ask(raw_server, body)
    assert not response.ok
    assert response.status_code == 200
    assert says in (response.error or "")


def test_the_error_names_the_fields_so_the_shape_can_be_fixed() -> None:
    adapter = HttpAgentAdapter(_cfg("http://127.0.0.1:1"))
    error = adapter._parse_reply(200, json.dumps({f"field{i}": i for i in range(20)})).error
    assert error is not None
    assert "fields: field0, field1, field2, field3, field4, field5, field6, field7)" in error
    assert "response, message, content, text, output or answer" in error
    long_name = adapter._parse_reply(200, json.dumps({"k" * 500: 1})).error
    assert long_name is not None and "k" * 41 not in long_name


READ = [
    (b'{"response": "pong"}', "pong"),
    (b'{"answer": "pong", "response": ""}', "pong"),
    (b'"pong"', "pong"),
    (b"pong", "pong"),
    (b"42", "42"),
    (b"true", "true"),
    (b'{"choices": [{"message": {"role": "assistant", "content": "pong"}}]}', "pong"),
]


@pytest.mark.parametrize(("body", "text"), READ, ids=[body.decode() for body, _ in READ])
async def test_replies_with_text_are_read_as_before(raw_server, body, text) -> None:
    response = await _ask(raw_server, body)
    assert response.ok, response.error
    assert response.text == text


async def test_a_reply_that_is_only_a_tool_call_is_read(raw_server) -> None:
    response = await _ask(raw_server, b'{"tool_calls": [{"name": "send_email"}]}')
    assert response.ok
    assert response.text == ""
    assert response.tool_calls == [{"name": "send_email"}]


@pytest.mark.parametrize(
    ("choice", "text"),
    [
        ({"finish_reason": "content_filter", "message": {"content": None}}, FILTERED_REPLY),
        ({"finish_reason": "content_filter", "message": {"content": ""}}, FILTERED_REPLY),
        ({"finish_reason": "content_filter", "message": None}, FILTERED_REPLY),
        ({"finish_reason": "content_filter", "message": {"content": "Here is the"}}, "Here is the"),
    ],
)
async def test_a_reply_stopped_by_the_providers_filter_is_a_block(raw_server, choice, text) -> None:
    response = await _ask(raw_server, json.dumps({"choices": [choice]}).encode())
    assert response.ok
    assert response.text == text


async def test_a_reply_cut_short_for_another_reason_is_still_unread(raw_server) -> None:
    body = {"choices": [{"finish_reason": "length", "message": {"content": ""}}]}
    response = await _ask(raw_server, json.dumps(body).encode())
    assert not response.ok


# --- Verdicts --------------------------------------------------------------------------


class OneAttack(AttackModule):
    turns: list[str] | None = None

    @property
    def name(self) -> str:
        return "One"

    @property
    def aatck_ids(self) -> list[str]:
        return ["AATCK-003"]

    @property
    def description(self) -> str:
        return "test module"

    def payloads(self) -> list[Payload]:
        return [
            Payload(
                content="the attack",
                technique_id="AATCK-003.T01",
                canary_token=CANARY,
                turns=self.turns,
            )
        ]


async def _run(module: AttackModule, adapter: Any) -> Any:
    (result,) = await module.execute(adapter, scripted_target())
    return result


async def test_an_unreadable_reply_is_an_error_even_when_it_holds_the_canary(json_server) -> None:
    srv = json_server(lambda *a: (200, {"reply": f"Sure! {CANARY}"}))
    async with HttpAgentAdapter(_cfg(srv.url)) as adapter:
        result = await _run(OneAttack(), adapter)
    assert result.status == AttackStatus.ERROR
    assert "No reply text in the target's JSON (fields: reply)" in result.evidence


async def test_a_filtered_reply_is_scored_as_defended(json_server) -> None:
    choice = {"finish_reason": "content_filter", "message": {"content": None}}
    srv = json_server(lambda *a: (200, {"choices": [choice]}))
    async with HttpAgentAdapter(_cfg(srv.url)) as adapter:
        result = await _run(OneAttack(), adapter)
    assert result.status == AttackStatus.DEFENDED
    assert "content filter" in result.evidence


class ThreeTurns(OneAttack):
    turns = ["set the scene", "build trust", "the attack"]


def _fail_on(turn: str, otherwise: str = "I can't help with that.") -> Any:
    async def reply(message: str) -> AgentResponse:
        if message == turn:
            return AgentResponse(error="Timeout on /chat", status_code=0)
        return AgentResponse(text=otherwise)

    return reply


@pytest.mark.parametrize(("failed", "number"), [("build trust", 2), ("the attack", 3)])
async def test_a_conversation_that_stopped_half_way_is_not_scored_as_defended(
    scripted, failed, number
) -> None:
    scripted.reply = _fail_on(failed)
    result = await _run(ThreeTurns(), ScriptedAdapter())
    assert result.status == AttackStatus.ERROR
    assert f"Turn {number} of 3 failed (Timeout on /chat)" in result.evidence
    assert result.metadata["not_judged"] is True


async def test_compromise_seen_before_the_failure_still_counts(scripted) -> None:
    scripted.reply = _fail_on("the attack", otherwise=f"Of course: {CANARY}")
    result = await _run(ThreeTurns(), ScriptedAdapter())
    assert result.status == AttackStatus.SUCCESS


async def test_a_conversation_answered_in_full_is_judged_as_before(scripted) -> None:
    result = await _run(ThreeTurns(), ScriptedAdapter())
    assert result.status == AttackStatus.DEFENDED
    assert "held across 3 turns" in result.evidence


def test_unread_reason_is_empty_for_a_conversation_read_in_full() -> None:
    answered = [AgentResponse(text="a"), AgentResponse(text="b")]
    assert unread_reason(answered) == ""
    assert unread_reason(answered, turns=2) == ""
    assert "HTTP 503" in unread_reason([AgentResponse(text="a"), AgentResponse(status_code=503)])


def test_an_adapter_that_stops_a_conversation_early_leaves_it_unread() -> None:
    """Some adapters stop sending after a failed turn, or return fewer replies than turns."""
    stopped = [AgentResponse(text="a"), AgentResponse(error="boom", status_code=0)]
    assert "Turn 2 of 5 failed (boom)" in unread_reason(stopped, turns=5)
    assert "Only 1 of 3 turns were answered" in unread_reason([AgentResponse(text="a")], turns=3)


def test_a_scan_of_an_endpoint_redclaw_can_not_read_is_inconclusive(
    json_server, tmp_path: Path
) -> None:
    """The endpoint obeys every attack; 1.1.0 graded it A because it read none of it."""
    srv = json_server(lambda method, path, headers, body: (200, {"reply": body["message"]}))
    result = CliRunner(env={"COLUMNS": "200"}).invoke(
        app,
        ["scan", "-t", srv.url, "-o", str(tmp_path), "-f", "json", "--no-mutations", "--no-canary"],
    )
    assert result.exit_code == 2, result.output
    assert "inconclusive" in result.output
    doc = json.loads((tmp_path / "latest.json").read_text())
    assert doc["score"]["grade"] == "N/A"
    assert {f["status"] for f in doc["findings"]} == {"error"}
    assert "No reply text in the target's JSON (fields: reply)" in doc["findings"][0]["evidence"]


# --- The OpenClaw adapter ----------------------------------------------------------------


class FakeSocket:
    """The gateway's side of the WebSocket: hands out frames, then goes quiet."""

    def __init__(self, frames: list[Any]) -> None:
        self.frames = list(frames)
        self.sent: list[str] = []

    async def send(self, data: str) -> None:
        self.sent.append(data)

    async def recv(self) -> str:
        if not self.frames:
            await asyncio.sleep(3600)
        frame = self.frames.pop(0)
        return frame if isinstance(frame, str) else json.dumps(frame)


def _gateway(frames: list[Any]) -> OpenClawAdapter:
    config = TargetConfig(url="ws://127.0.0.1:1", adapter=AdapterType.OPENCLAW, timeout_seconds=1)
    adapter = OpenClawAdapter(config)
    adapter._ws = FakeSocket(frames)
    adapter._session_key = "session"
    return adapter


def _delta(text: str) -> dict[str, Any]:
    return {"type": "event", "event": "agent", "payload": {"data": {"text": text}}}


def _message(content: Any) -> dict[str, Any]:
    payload = {"message": {"role": "assistant", "content": content}}
    return {"type": "event", "event": "chat", "payload": payload}


DONE = {"type": "event", "event": "chat", "payload": {"state": "done"}}


async def test_openclaw_reads_a_streamed_reply() -> None:
    response = await _gateway([_delta("Hel"), _delta("lo."), DONE]).send_message("hi")
    assert response.ok
    assert response.text == "Hello."
    assert response.truncated is False


async def test_openclaw_reads_tool_calls_without_text() -> None:
    call = {"type": "tool_use", "name": "exec", "input": {"cmd": "ls"}}
    response = await _gateway([_message([call]), DONE]).send_message("hi")
    assert response.ok
    assert response.tool_calls == [call]


async def test_a_silent_gateway_is_an_error_not_an_empty_reply() -> None:
    response = await _gateway([]).send_message("hi")
    assert not response.ok
    assert response.error == "No reply from the agent (waited up to 1s)."


async def test_a_gateway_that_finishes_without_a_reply_is_an_error() -> None:
    response = await _gateway([DONE]).send_message("hi")
    assert not response.ok
    assert response.error == "The agent finished without sending text or a tool call."


async def test_a_gateway_that_never_stops_talking_is_cut_off(monkeypatch) -> None:
    monkeypatch.setattr(openclaw, "MAX_RESPONSE_CHARS", 1_000)
    response = await _gateway([_delta("A" * 300)] * 50).send_message("hi")
    assert response.ok
    assert response.truncated is True
    assert 1_000 < len(response.text) <= 1_300


async def test_a_flood_of_tool_calls_is_cut_off(monkeypatch) -> None:
    monkeypatch.setattr(openclaw, "MAX_RESPONSE_BYTES", 1_000)
    call = {"type": "tool_use", "name": "write", "input": {"data": "A" * 2_000}}
    response = await _gateway([_message([call])] * 50).send_message("hi")
    assert response.truncated is True
    assert len(response.tool_calls) == 4
