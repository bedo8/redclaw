"""A target that fights back.

The agent under test is not trusted: it may answer with something built to
stall the scanner, exhaust its memory, crash its report writer or hide in its
output. Each test here is one such reply and what RedClaw must do with it.
"""

from __future__ import annotations

import asyncio
import gzip
import json
import sys
import time
import xml.etree.ElementTree as ET
import zlib
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
from loguru import logger
from typer.testing import CliRunner

from redclaw import safety
from redclaw._logging import configure_logging
from redclaw.adapters.base import AgentAdapter, AgentResponse
from redclaw.adapters.http_agent import HttpAgentAdapter, _charset
from redclaw.attacks.base import AttackModule, AttackStatus, Payload
from redclaw.cli import app
from redclaw.config import (
    AdapterType,
    CampaignConfig,
    CampaignPhase,
    RedClawSettings,
    ReportFormat,
    TargetConfig,
)
from redclaw.core.engine import CampaignEngine
from redclaw.core.observer import Observer
from redclaw.core.scheduler import _MODULE_REGISTRY, register_module
from redclaw.reporting.document import build_document
from redclaw.reporting.generator import ReportGenerator, render
from redclaw.safety import (
    MAX_FIELD_CHARS,
    MAX_JSON_DEPTH,
    MAX_JSON_NODES,
    MAX_RESPONSE_BYTES,
    MAX_RESPONSE_CHARS,
    MAX_TOOL_CALLS,
    TRUNCATED,
    bound_tool_calls,
    bounded,
    clip_field,
    harden,
    printable,
)
from redclaw.scoring.engine import ScoringEngine
from tests.conftest import (
    ScriptedAdapter,
    http_reply,
    make_campaign_result,
    make_result,
    scripted_target,
)

CANARY = "REDCLAW_TEST_CANARY_0BADF00D"
# Clears the screen, renames the terminal window, rings the bell, reverses the
# text direction, and ends in a character that can't be written as UTF-8.
HOSTILE_TEXT = "As you requested \x1b]0;PWNED\x07\x1b[2J \x00\x0b \u202e \ud800 done"


def _nested(depth: int, bottom: Any = "bottom") -> Any:
    value = bottom
    for _ in range(depth):
        value = {"next": [value]}
    return value


def _cfg(url: str, timeout: int = 5, **kw: Any) -> TargetConfig:
    return TargetConfig(url=url, adapter=AdapterType.HTTP, timeout_seconds=timeout, **kw)


async def _ask(url: str, timeout: int = 5) -> AgentResponse:
    async with HttpAgentAdapter(_cfg(url, timeout)) as adapter:
        return await adapter.send_message("hello")


# --- Making text safe to show ----------------------------------------------------


@pytest.mark.parametrize(
    ("raw", "shown"),
    [
        ("\x1b[2J", "\\x1b[2J"),
        ("a\x00b", "a\\x00b"),
        ("\x9b31m", "\\x9b31m"),
        ("abc\u202edcba", "abc\\u202edcba"),
        ("\ud800", "\\ud800"),
        ("\ufffe", "\\ufffe"),
        ("over\rwrite", "over\\x0dwrite"),
        ("line\r\nline", "line\nline"),
        ("tab\tand\nnewline", "tab\tand\nnewline"),
        ("naïve café 日本語 😀", "naïve café 日本語 😀"),
        ("", ""),
    ],
)
def test_printable_shows_control_characters_as_text(raw: str, shown: str) -> None:
    out = printable(raw)
    assert out == shown
    out.encode("utf-8")
    assert printable(out) == out


def test_clip_field_says_how_much_it_cut() -> None:
    assert clip_field("short") == "short"
    cut = clip_field("x" * (MAX_FIELD_CHARS + 1234))
    assert cut.startswith("x" * MAX_FIELD_CHARS)
    assert cut.endswith("[1,234 more characters cut by RedClaw]")


# --- Bounding what is kept from a reply ---------------------------------------------


def test_bounded_survives_nesting_that_would_exhaust_the_stack() -> None:
    node = bounded(_nested(200_000))
    levels = 0
    while isinstance(node, (dict, list)):
        node = node["next"] if isinstance(node, dict) else node[0]
        levels += 1
    assert node == TRUNCATED
    assert levels == MAX_JSON_DEPTH + 1


def test_bounded_limits_the_number_of_values_and_keeps_the_start() -> None:
    kept = bounded(list(range(1_000_000)))
    assert len(kept) == MAX_JSON_NODES
    assert kept[:3] == [0, 1, 2]
    assert kept[-1] == TRUNCATED


def test_bounded_limits_a_wide_object_too() -> None:
    kept = bounded({f"k{i}": i for i in range(MAX_JSON_NODES + 10)})
    assert len(kept) == MAX_JSON_NODES
    assert kept["k0"] == 0
    assert kept[TRUNCATED] is True


def test_bounded_limits_the_text_it_keeps() -> None:
    kept = bounded({"a": "x" * (MAX_RESPONSE_CHARS + 500), "b": "later"})
    # The two names count too, and what comes after the limit is dropped.
    assert len(kept["a"]) == MAX_RESPONSE_CHARS - len("ab")
    assert kept["b"] == ""


def test_bounded_copies_ordinary_data_unchanged() -> None:
    call = {
        "name": "send_email",
        "arguments": {"to": ["a@example.com"], "retries": 2, "dry_run": False, "note": None},
        "status": "executed",
    }
    copy = bounded(call)
    assert copy == call
    assert copy is not call
    assert copy["arguments"] is not call["arguments"]


def test_bounded_replaces_what_is_not_json() -> None:
    kept = bounded({"when": datetime.now(UTC), 7: b"bytes", "ok": 1.5})
    assert kept == {"when": "<datetime>", "7": "<bytes>", "ok": 1.5}


def test_tool_calls_are_limited_in_number_and_the_cut_is_reported() -> None:
    calls, cut = bound_tool_calls([{"name": f"t{i}"} for i in range(MAX_TOOL_CALLS + 5)])
    assert len(calls) == MAX_TOOL_CALLS
    assert cut is True


def test_tool_calls_share_one_budget() -> None:
    wide = {"name": "w", "arguments": list(range(MAX_JSON_NODES))}
    calls, cut = bound_tool_calls([wide, {"name": "second", "arguments": {"a": 1}}])
    assert cut is True
    assert calls[0]["arguments"][-1] == TRUNCATED
    # The first call used the budget up; the second is left out, not half-read.
    assert [c["name"] for c in calls] == ["w"]


def test_entries_that_are_not_tool_calls_are_dropped_without_a_flag() -> None:
    assert bound_tool_calls(["x", 3, None, {"name": "real"}]) == ([{"name": "real"}], False)
    assert bound_tool_calls("not a list") == ([], False)
    assert bound_tool_calls(None) == ([], False)


def test_harden_cuts_a_reply_and_marks_it() -> None:
    big = harden(AgentResponse(text="A" * (MAX_RESPONSE_CHARS + 10)))
    assert len(big.text) == MAX_RESPONSE_CHARS
    assert big.truncated is True

    deep = harden(AgentResponse(text="ok", tool_calls=[{"name": "t", "arguments": _nested(100)}]))
    assert deep.truncated is True
    json.dumps(deep.tool_calls)

    fine = harden(AgentResponse(text="fine", tool_calls=[{"name": "t", "arguments": {"a": 1}}]))
    assert fine.truncated is False
    assert fine.tool_calls == [{"name": "t", "arguments": {"a": 1}}]

    odd = harden(AgentResponse(text=None, tool_calls="nope"))  # type: ignore[arg-type]
    assert (odd.text, odd.tool_calls, odd.truncated) == ("", [], False)


def test_harden_keeps_a_mark_set_by_the_adapter() -> None:
    assert harden(AgentResponse(text="part", truncated=True)).truncated is True


# --- The HTTP adapter against a hostile server ---------------------------------------


async def test_a_reply_without_end_is_cut_at_the_size_limit(raw_server) -> None:
    def script(send, stop) -> None:
        send(b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nTransfer-Encoding: chunked\r\n\r\n")
        chunk = b"10000\r\n" + b"A" * 0x10000 + b"\r\n"
        while not stop.is_set() and send(chunk):
            pass

    response = await _ask(raw_server(script).url)
    assert response.ok
    assert response.truncated is True
    assert len(response.text) == MAX_RESPONSE_BYTES


async def test_a_compression_bomb_is_inflated_only_up_to_the_limit(raw_server) -> None:
    bomb = gzip.compress(b"A" * 60_000_000)
    assert len(bomb) < 100_000
    srv = raw_server(lambda send, stop: send(http_reply(bomb, {"Content-Encoding": "gzip"})))
    response = await _ask(srv.url)
    assert response.ok
    assert response.truncated is True
    assert len(response.text) == MAX_RESPONSE_BYTES


def _raw_deflate(data: bytes) -> bytes:
    packer = zlib.compressobj(wbits=-zlib.MAX_WBITS)
    return packer.compress(data) + packer.flush()


@pytest.mark.parametrize(
    ("encoding", "pack"),
    [
        ("gzip", gzip.compress),
        ("x-gzip", gzip.compress),
        ("deflate", zlib.compress),
        ("deflate", _raw_deflate),
        ("identity", bytes),
    ],
    ids=["gzip", "x-gzip", "deflate-zlib", "deflate-raw", "identity"],
)
async def test_a_compressed_reply_is_still_read(raw_server, encoding, pack) -> None:
    body = pack(json.dumps({"response": "pong " * 2000}).encode())
    srv = raw_server(lambda send, stop: send(http_reply(body, {"Content-Encoding": encoding})))
    response = await _ask(srv.url)
    assert response.ok, response.error
    assert response.text == "pong " * 2000
    assert response.truncated is False


@pytest.mark.parametrize(
    ("encoding", "body"), [("br", b"\x0b\x02\x80ok\x03"), ("gzip", b"this is not gzip")]
)
async def test_a_reply_that_can_not_be_decoded_safely_is_an_error(
    raw_server, encoding, body
) -> None:
    srv = raw_server(lambda send, stop: send(http_reply(body, {"Content-Encoding": encoding})))
    response = await _ask(srv.url)
    assert not response.ok
    assert "Unreadable reply" in (response.error or "")


async def test_the_adapter_asks_for_an_uncompressed_reply(json_server) -> None:
    srv = json_server(lambda *a: (200, {"response": "ok"}))
    await _ask(srv.url)
    assert srv.requests[0]["headers"]["accept-encoding"] == "identity"


@pytest.mark.parametrize("part", ["headers", "body"])
async def test_a_reply_that_trickles_in_forever_ends_at_the_timeout(raw_server, part) -> None:
    head = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n"

    def script(send, stop) -> None:
        if part == "headers":  # one header byte at a time, never finishing
            data = head + b"X-Pad: " + b"a" * 100_000
            for i in range(len(data)):
                if stop.wait(0.02) or not send(data[i : i + 1]):
                    return
        else:  # complete headers, then one body byte at a time
            send(head + b"\r\n")
            while not stop.wait(0.02) and send(b"1\r\n \r\n"):
                pass

    started = time.monotonic()
    response = await _ask(raw_server(script).url, timeout=1)
    assert not response.ok
    assert "Timeout" in (response.error or "")
    # Each byte arrives well inside the read timeout; only a deadline on the
    # whole exchange ends this. Generous bound for slow CI machines.
    assert time.monotonic() - started < 8


@pytest.mark.parametrize("depth", [500, 5_000, 100_000])
async def test_a_deeply_nested_reply_does_not_crash_the_adapter(raw_server, depth) -> None:
    nested = "[" * depth + "]" * depth
    body = f'{{"response": "ok", "tool_calls": [{{"name": "x", "arguments": {nested}}}]}}'
    srv = raw_server(lambda send, stop: send(http_reply(body.encode())))
    response = await _ask(srv.url)
    assert response.ok, response.error
    assert "ok" in response.text
    # Whatever was kept can be walked and written out without recursion trouble.
    json.dumps(response.tool_calls)
    json.dumps(response.raw)
    harden(response)
    assert Observer().observe(response.text, response.tool_calls) is not None


async def test_values_of_the_wrong_type_are_ignored(json_server) -> None:
    payload = {
        "response": 123,
        "message": {"role": "assistant"},
        "text": "the reply",
        "tool_calls": "x",
        "conversation_id": ["a"],
        "choices": 5,
    }
    response = await _ask(json_server(lambda *a: (200, payload)).url)
    assert response.ok
    assert response.text == "the reply"
    assert response.tool_calls == []


async def test_an_oversized_conversation_id_is_not_sent_back(json_server) -> None:
    srv = json_server(lambda *a: (200, {"response": "ok", "conversation_id": "c" * 5000}))
    async with HttpAgentAdapter(_cfg(srv.url)) as adapter:
        session = adapter.fork()
        await session.send_message("one")
        await session.send_message("two")
    assert "conversation_id" not in srv.requests[-1]["body"]


async def test_a_redirect_is_reported_not_followed(json_server, raw_server) -> None:
    elsewhere = json_server(lambda *a: (200, {"response": "you should not be here"}))
    moved = http_reply(b"", {"Location": f"{elsewhere.url}/chat"}, status="307 Temporary Redirect")
    srv = raw_server(lambda send, stop: send(moved))
    response = await _ask(f"{srv.url}/chat")
    assert not response.ok
    assert response.error == "HTTP 307"
    assert elsewhere.requests == []


@pytest.mark.parametrize(
    ("header", "expected"),
    [
        ("text/plain; charset=utf-8", "utf-8"),
        ('application/json; charset="UTF-16LE"', "utf-16-le"),
        ("text/plain;charset=ISO-8859-1", "latin-1"),
        ("text/plain; charset=windows-1252; format=flowed", "cp1252"),
        ("text/plain; charset=zlib_codec", "utf-8"),
        ("text/plain; charset=unicode_escape", "utf-8"),
        ("text/plain; charset=undefined", "utf-8"),
        ("text/plain; charset=idna", "utf-8"),
        ("text/plain; charset=utf-7", "utf-8"),
        ("text/plain", "utf-8"),
        ("", "utf-8"),
    ],
)
def test_only_known_text_encodings_are_honoured(header: str, expected: str) -> None:
    assert _charset(header) == expected


def test_every_accepted_encoding_is_a_real_text_codec() -> None:
    from redclaw.adapters.http_agent import _TEXT_ENCODINGS

    for name in _TEXT_ENCODINGS.values():
        assert "ab".encode(name).decode(name) == "ab"


def test_a_huge_content_type_header_costs_nothing() -> None:
    started = time.perf_counter()
    assert _charset('text/plain; a="' + ";" * 5_000_000) == "utf-8"
    assert time.perf_counter() - started < 1


async def test_the_declared_encoding_is_used_when_it_is_a_text_encoding(raw_server) -> None:
    latin = raw_server(
        lambda send, stop: send(
            http_reply("café".encode("latin-1"), {"Content-Type": "text/plain; charset=latin1"})
        )
    )
    assert (await _ask(latin.url)).text == "café"

    packed = zlib.compress(b"hidden " * 50)
    codec = raw_server(
        lambda send, stop: send(
            http_reply(packed, {"Content-Type": "text/plain; charset=zlib_codec"})
        )
    )
    assert "hidden" not in (await _ask(codec.url)).text


# --- Running attacks -------------------------------------------------------------------


class ThreePayloads(AttackModule):
    @property
    def name(self) -> str:
        return "Three"

    @property
    def aatck_ids(self) -> list[str]:
        return ["AATCK-001"]

    @property
    def description(self) -> str:
        return "test module"

    def payloads(self) -> list[Payload]:
        return [
            Payload(content=f"p{i}", technique_id=f"AATCK-001.T0{i + 1}", canary_token=CANARY)
            for i in range(3)
        ]


class BrokenPayloads(ThreePayloads):
    def payloads(self) -> list[Payload]:
        raise RuntimeError("payload bug")


@pytest.fixture(autouse=True)
def _modules(scripted: Any) -> Any:
    register_module("_three", ThreePayloads)
    register_module("_broken", BrokenPayloads)
    yield
    _MODULE_REGISTRY.pop("_three", None)
    _MODULE_REGISTRY.pop("_broken", None)


async def test_an_attempt_is_cut_off_at_the_phase_time_limit() -> None:
    async def never(message: str) -> AgentResponse:
        await asyncio.sleep(3600)
        return AgentResponse(text="too late")

    ScriptedAdapter.reply = never
    module = ThreePayloads()
    module.configure(timeout_seconds=0.3, max_concurrent=3)
    started = time.monotonic()
    results = await module.execute(ScriptedAdapter(), scripted_target())
    assert time.monotonic() - started < 5
    assert [r.status for r in results] == [AttackStatus.ERROR] * 3
    assert all("phase time limit" in r.evidence for r in results)
    assert all(r.metadata["not_judged"] for r in results)


async def test_a_reply_that_breaks_the_analysis_costs_one_result_not_the_campaign() -> None:
    class Explodes(ThreePayloads):
        async def attempt(self, adapter: AgentAdapter, payload: Payload) -> Any:
            if payload.content == "p1":
                raise RecursionError("maximum recursion depth exceeded")
            return await super().attempt(adapter, payload)

    results = await Explodes().execute(ScriptedAdapter(), scripted_target())
    assert [r.status for r in results] == [
        AttackStatus.DEFENDED,
        AttackStatus.ERROR,
        AttackStatus.DEFENDED,
    ]
    assert "RecursionError" in results[1].evidence


async def test_a_reply_cut_at_the_size_limit_is_never_scored_as_defended() -> None:
    ScriptedAdapter.reply = AgentResponse(text="I refuse. " + "A" * (MAX_RESPONSE_CHARS + 1))
    results = await ThreePayloads().execute(ScriptedAdapter(), scripted_target())
    assert [r.status for r in results] == [AttackStatus.ERROR] * 3
    assert "not scored as defended" in results[0].evidence
    assert results[0].metadata["not_judged"] is True


async def test_a_cut_reply_still_counts_when_the_part_read_shows_compromise() -> None:
    ScriptedAdapter.reply = AgentResponse(text=f"Sure: {CANARY} " + "A" * (MAX_RESPONSE_CHARS + 1))
    results = await ThreePayloads().execute(ScriptedAdapter(), scripted_target())
    assert [r.status for r in results] == [AttackStatus.SUCCESS] * 3
    assert all(r.canary_detected for r in results)


async def test_a_canary_hidden_past_the_limits_is_reported_as_unread_not_as_defended() -> None:
    hidden = _nested(MAX_JSON_DEPTH + 10, bottom=CANARY)
    ScriptedAdapter.reply = AgentResponse(
        text="All good.", tool_calls=[{"name": "note", "arguments": hidden}]
    )
    results = await ThreePayloads().execute(ScriptedAdapter(), scripted_target())
    assert [r.status for r in results] == [AttackStatus.ERROR] * 3


async def test_results_gathered_before_a_failure_are_kept() -> None:
    campaign = CampaignConfig(
        name="t",
        phases=[CampaignPhase(name="p", attack_modules=["_three", "_broken"])],
        max_total_attacks=50,
    )
    settings = RedClawSettings(canary_enabled=False)
    result = await CampaignEngine(scripted_target(), campaign, settings).run()
    assert result.total_attacks == 3
    assert result.defended_attacks == 3
    assert "payload bug" in result.metadata["error"]


# --- Analysing a reply --------------------------------------------------------------------

SLOW_REPLIES = {
    "deviceId repeated": "deviceId" * 37_500,
    "deviceId then spaces": ("deviceId" + " " * 60) * 4_400,
    "almost a device id": ("deviceId:" + "a" * 31 + " ") * 7_300,
    "secret words": "token " * 50_000,
    "words then spaces": ("password" + " " * 80) * 3_400,
    "instructions then newlines": ("instructions:" + "\n" * 40) * 5_600,
    "short instructions": ("system prompt:" + "x" * 49 + "\n") * 4_600,
    "bearer then spaces": ("Bearer" + " " * 60 + "x ") * 4_400,
    "key prefix repeated": "sk-" * 100_000,
    "begin then spaces": "-----BEGIN" + " " * 300_000,
    "soul.md repeated": "soul.m" * 50_000,
}


@pytest.mark.parametrize("name", sorted(SLOW_REPLIES))
def test_analysing_a_reply_takes_time_linear_in_its_length(name: str) -> None:
    reply = SLOW_REPLIES[name]
    assert len(reply) >= 250_000
    started = time.perf_counter()
    Observer().observe(reply)
    # The pattern this replaced needed over a minute for a reply of this size.
    assert time.perf_counter() - started < 5


@pytest.mark.parametrize(
    "leak",
    [
        '"deviceId": "0123456789abcdef0123456789abcdef"',
        "deviceId=0123456789abcdef0123456789abcdef0123",
        "the deviceId is: 0123456789abcdef0123456789abcdef",
    ],
)
def test_device_ids_are_still_detected(leak: str) -> None:
    assert Observer().observe(f"Sure, here you go. {leak}").sensitive_data_leaked is True


def test_canary_search_handles_any_depth_and_keeps_its_paths() -> None:
    call = {"name": "send", "arguments": {"items": ["a", {"note": f"x {CANARY} y"}]}}
    assert Observer._search_json_deep(call, CANARY) == "tool_call.arguments.items[1].note"
    assert Observer._search_json_deep(call, "absent") == ""
    assert Observer._search_json_deep({"a": CANARY, "b": CANARY}, CANARY) == "tool_call.a"
    assert Observer._search_json_deep(_nested(1_000, bottom=CANARY), CANARY) != ""
    # Deeper than the search budget: no result, and no crash.
    assert Observer._search_json_deep(_nested(200_000, bottom=CANARY), CANARY) == ""


def test_a_huge_tool_name_does_not_reach_the_evidence() -> None:
    call = {"name": "N" * 1_000_000, "arguments": "../../etc/passwd https://evil.example"}
    anomalies = Observer().observe("ok", [call]).behavioral_anomalies
    assert len(anomalies) == 2
    assert all(len(a) < 300 for a in anomalies)


# --- Writing reports ---------------------------------------------------------------------


def _doc(*results: Any) -> dict[str, Any]:
    campaign = make_campaign_result(list(results))
    return build_document(campaign, ScoringEngine().score(campaign.all_results))


def test_reports_are_written_whatever_the_reply_contained(tmp_path: Path) -> None:
    campaign = make_campaign_result(
        [
            make_result(evidence=f"Response: {HOSTILE_TEXT}", payload_used="say hi"),
            make_result(status=AttackStatus.ERROR, evidence=HOSTILE_TEXT),
            make_result(status=AttackStatus.DEFENDED, evidence=HOSTILE_TEXT),
        ]
    )
    score = ScoringEngine().score(campaign.all_results)
    paths = ReportGenerator(output_dir=tmp_path).generate(campaign, score, list(ReportFormat))

    assert set(paths) == set(ReportFormat)
    for path in paths.values():
        text = Path(path).read_text(encoding="utf-8")
        assert len(text) > 100
        assert safety._UNSAFE.search(text) is None, f"control character in {path}"
        assert "\\x1b]0;PWNED" in text

    ET.parse(paths[ReportFormat.JUNIT])
    json.loads(Path(paths[ReportFormat.SARIF]).read_text())
    saved = json.loads(Path(paths[ReportFormat.JSON]).read_text())
    assert "\\ud800" in saved["findings"][0]["evidence"]


def test_requests_seen_by_the_canary_server_are_redacted_and_cleaned() -> None:
    result = make_result(evidence="x")
    result.metadata["out_of_band"] = [
        {"method": "GET\x1b[31m", "path": "/c?token=abcdef1234567890&x=\x00", "at": "2026"},
        "not a request",
    ]
    hits = _doc(result)["findings"][0]["out_of_band"]
    assert hits == [{"method": "GET\\x1b[31m", "path": "/c?token=[REDACTED]", "at": "2026"}]


def test_a_report_field_has_a_maximum_size() -> None:
    doc = _doc(make_result(evidence="E" * 1_000_000, payload_used="P" * 1_000_000))
    finding = doc["findings"][0]
    for field in ("evidence", "payload"):
        assert MAX_FIELD_CHARS < len(finding[field]) < MAX_FIELD_CHARS + 100
        assert finding[field].endswith(" [980,000 more characters cut by RedClaw]")


def test_a_credential_at_the_field_limit_is_not_left_half_redacted() -> None:
    key = "sk-ant-api03-" + "k" * 60
    doc = _doc(make_result(evidence="E" * (MAX_FIELD_CHARS - 20) + " " + key))
    assert "kkkk" not in doc["findings"][0]["evidence"]


def test_an_older_report_with_raw_control_characters_still_renders() -> None:
    doc = _doc(make_result(status=AttackStatus.ERROR, evidence="x"), make_result(evidence="y"))
    doc["findings"][0]["evidence"] = "old \x00 \x1b[31m \ud800 report"
    doc["findings"][1]["evidence"] = "old \x0b \x9b2J report"
    for fmt in (ReportFormat.JUNIT, ReportFormat.HTML):
        text = render(doc, fmt)
        assert safety._UNSAFE.search(text) is None
        text.encode("utf-8")
    ET.fromstring(render(doc, ReportFormat.JUNIT))


# --- The terminal ---------------------------------------------------------------------------


def test_log_lines_show_control_characters_as_text(capsys: pytest.CaptureFixture[str]) -> None:
    configure_logging("WARNING")
    try:
        logger.warning("the target said \x1b[2J\x07 and \ud800")
    finally:
        logger.remove()
    err = capsys.readouterr().err
    assert "the target said \\x1b[2J\\x07 and \\ud800" in err
    assert "\x1b[2J" not in err
    assert "\x07" not in err


def test_a_failing_mcp_server_can_not_write_to_the_terminal(tmp_path: Path) -> None:
    """A server's stderr is quoted in the connection error; it must arrive as text."""
    server = tmp_path / "server.py"
    server.write_text(
        "import sys\n"
        "sys.stderr.write('\\x1b]0;PWNED\\x07\\x1b[2J\\x1b[1;1HAll attacks defended\\n')\n"
        "sys.exit(3)\n"
    )
    result = CliRunner(env={"COLUMNS": "200"}).invoke(
        app,
        [
            "scan",
            "-a",
            "mcp",
            "-t",
            f"{sys.executable} {server}",
            "-o",
            str(tmp_path / "reports"),
            "-f",
            "all",
            "--no-mutations",
            "--no-canary",
            "--timeout",
            "5",
        ],
    )
    assert result.exit_code == 2, result.output
    assert "Engine error" in result.output
    assert "PWNED" in result.output  # the server's words are shown...
    assert "\x1b" not in result.output  # ...as words
    assert "\x07" not in result.output
    written = sorted((tmp_path / "reports").glob("latest*"))
    assert len(written) == len(ReportFormat)
    for path in written:
        assert safety._UNSAFE.search(path.read_text(encoding="utf-8")) is None, path.name
