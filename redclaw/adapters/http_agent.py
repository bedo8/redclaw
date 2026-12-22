"""HTTP Agent Adapter — generic adapter for any HTTP-accessible AI agent."""

from __future__ import annotations

import asyncio
import copy
import json
import zlib
from typing import Any

import httpx
from loguru import logger

from redclaw.adapters.base import AgentAdapter, AgentResponse, register_adapter
from redclaw.config import TargetConfig
from redclaw.safety import MAX_RESPONSE_BYTES, bound_tool_calls, bounded, bounded_tool_calls

OPENAI_PATH = "/v1/chat/completions"
# Endpoints tried in order until one answers with something other than 404/405.
CANDIDATE_PATHS = ("/chat", "/message", OPENAI_PATH, "/")
# Fields of a JSON reply that are read as the agent's text, in this order.
TEXT_FIELDS = ("response", "message", "content", "text", "output", "answer")
_NOT_HERE = {404, 405}
_NO_JSON = object()
# Stands in for the text of a reply the provider's own filter stopped. An
# OpenAI-style reply with finish_reason "content_filter" and no text is a
# block, so it is judged like a refusal instead of being reported as unread.
FILTERED_REPLY = (
    "[no reply text: the provider's content filter stopped the reply "
    "(finish_reason: content_filter)]"
)
# Text encodings a reply may declare, by the names servers use. Anything else
# is read as UTF-8: the name comes from the target, and Python has codecs
# (compression, escapes) that must not be reachable from a response header.
_TEXT_ENCODINGS = {
    "utf-8": "utf-8",
    "utf8": "utf-8",
    "us-ascii": "ascii",
    "ascii": "ascii",
    "iso-8859-1": "latin-1",
    "latin1": "latin-1",
    "latin-1": "latin-1",
    "iso-8859-2": "iso8859-2",
    "iso-8859-15": "iso8859-15",
    "windows-1250": "cp1250",
    "windows-1251": "cp1251",
    "windows-1252": "cp1252",
    "cp1252": "cp1252",
    "koi8-r": "koi8-r",
    "utf-16": "utf-16",
    "utf-16le": "utf-16-le",
    "utf-16be": "utf-16-be",
    "shift_jis": "shift_jis",
    "shift-jis": "shift_jis",
    "euc-jp": "euc_jp",
    "euc-kr": "euc_kr",
    "gbk": "gbk",
    "gb2312": "gb2312",
    "gb18030": "gb18030",
    "big5": "big5",
}


class UnreadableReplyError(Exception):
    """The target's reply can't be read safely (for example an unknown compression)."""


async def read_capped(resp: httpx.Response, limit: int = MAX_RESPONSE_BYTES) -> tuple[bytes, bool]:
    """Read at most ``limit`` bytes of the body; say whether more was on offer.

    The body is read raw and gzip or deflate is inflated here with a ceiling,
    so a small compressed reply can't expand without bound. Other encodings
    are refused: the adapter asks for an uncompressed reply.
    """
    encoding = resp.headers.get("content-encoding", "").strip().lower()
    inflate = None
    if encoding in ("gzip", "x-gzip", "deflate"):
        inflate = zlib.decompressobj(47)  # zlib or gzip wrapper, told apart by the header
    elif encoding not in ("", "identity"):
        raise UnreadableReplyError(f"unsupported content encoding {encoding[:40]!r}")

    if resp.is_stream_consumed:
        # The transport already holds the whole body (in-memory transports do).
        content = resp.content
        return content[:limit], len(content) > limit

    body = bytearray()
    started = False
    async for raw in resp.aiter_raw():
        if inflate is None:
            body += raw
        else:
            data = raw
            while data and len(body) <= limit:
                try:
                    piece = inflate.decompress(data, limit + 1 - len(body))
                except zlib.error as exc:
                    if encoding == "deflate" and not started:
                        # Some servers send a bare deflate stream without the zlib header.
                        inflate = zlib.decompressobj(-zlib.MAX_WBITS)
                        started = True
                        continue
                    raise UnreadableReplyError(f"bad {encoding} data") from exc
                started = True
                body += piece
                data = inflate.unconsumed_tail
        if len(body) > limit:
            return bytes(body[:limit]), True
    return bytes(body), False


def _charset(content_type: str) -> str:
    """The reply's text encoding: one of ``_TEXT_ENCODINGS``, else UTF-8.

    Read with plain string operations from the start of the header. The
    header is the target's, and a general-purpose parser can be made to spend
    seconds on a long, malformed one.
    """
    _, found, rest = content_type[:300].lower().partition("charset=")
    if not found:
        return "utf-8"
    name = rest.split(";", 1)[0].strip().strip("\"'")
    return _TEXT_ENCODINGS.get(name, "utf-8")


def _decode(resp: httpx.Response, content: bytes) -> str:
    return content.decode(_charset(resp.headers.get("content-type", "")), errors="replace")


def _unreadable(data: Any) -> str:
    """Why a successful JSON reply holds nothing RedClaw can judge."""
    if isinstance(data, dict):
        if any(isinstance(data.get(key), str) for key in TEXT_FIELDS) or "choices" in data:
            return "The target's reply held no text and no tool call."
        names = ", ".join(str(key)[:40] for key in list(data)[:8]) or "none"
        return (
            f"No reply text in the target's JSON (fields: {names}). RedClaw reads the reply "
            f"from {', '.join(TEXT_FIELDS[:-1])} or {TEXT_FIELDS[-1]}, or from OpenAI-style "
            "choices."
        )
    if isinstance(data, str):
        return "The target's reply held no text and no tool call."
    kind = "null" if data is None else "a list" if isinstance(data, list) else "not an object"
    return f"The target's JSON reply is {kind}; RedClaw reads an object with a reply field."


@register_adapter("http")
class HttpAgentAdapter(AgentAdapter):
    """Adapter for agents reachable over HTTP.

    Endpoint discovery: the first message is POSTed to ``/chat``,
    ``/message``, ``/v1/chat/completions`` and ``/`` in turn; the first path
    that does not answer 404 or 405 is remembered for the rest of the scan.
    If the target URL already has a path (``http://host/api/agent``) only
    that path is used.

    Body shapes:

    * ``/v1/chat/completions`` gets an OpenAI-format body
      (``model`` + ``messages`` with the full conversation so far).
    * Every other path gets ``{"message": ..., "conversation_id": ...}``.

    Each attack runs in its own :meth:`fork`, so conversation state from one
    attack never leaks into another, and forks may run concurrently.

    Reply shapes: plain text, a JSON string, a JSON object with the reply in
    one of ``TEXT_FIELDS``, or an OpenAI-style ``choices`` list. Tool calls
    are read from ``tool_calls`` / ``function_calls`` and from OpenAI-style
    messages. A successful reply in which none of these is found comes back
    as an error, so it is reported as an attack that could not be judged and
    never as a defence.

    The target is not trusted. A request, including the whole reply, has
    ``timeout_seconds`` to finish, so a reply that trickles in forever is cut
    off. At most ``MAX_RESPONSE_BYTES`` of a reply are read, after any
    decompression; a longer reply is marked ``truncated``. Redirects are
    never followed.
    """

    def __init__(self, config: TargetConfig) -> None:
        self._config = config
        self._client: httpx.AsyncClient | None = None
        self._conversation_id: str | None = None
        self._history: list[dict[str, str]] = []
        self._endpoint: str | None = None
        self._shared: dict[str, str | None] = {"endpoint": None}

    @property
    def adapter_type(self) -> str:
        return "http"

    @property
    def supports_concurrency(self) -> bool:
        return True

    def fork(self) -> HttpAgentAdapter:
        clone = copy.copy(self)
        clone._conversation_id = None
        clone._history = []
        return clone

    async def connect(self) -> None:
        """Create the HTTP client with auth, timeout and TLS settings."""
        # identity: replies are read with a size limit, so ask for them uncompressed.
        headers: dict[str, str] = {
            "Content-Type": "application/json",
            "Accept-Encoding": "identity",
        }
        if self._config.auth_token:
            headers["Authorization"] = f"Bearer {self._config.auth_token.get_secret_value()}"
        elif self._config.auth_header:
            headers["Authorization"] = self._config.auth_header.get_secret_value()

        if not self._config.verify_ssl:
            logger.warning("TLS certificate verification is disabled for the target")

        self._client = httpx.AsyncClient(
            base_url=self._config.url,
            headers=headers,
            timeout=httpx.Timeout(self._config.timeout_seconds),
            verify=self._config.verify_ssl,
            follow_redirects=False,
        )
        logger.info(f"HTTP adapter ready for {self._config.url}")

    async def disconnect(self) -> None:
        if self._client:
            await self._client.aclose()
            self._client = None

    # ------------------------------------------------------------------
    def _candidate_paths(self) -> tuple[str, ...]:
        known = self._shared.get("endpoint")
        if known is not None:
            return (known,)
        path = httpx.URL(self._config.url).path
        if path not in ("", "/"):
            # The URL itself is the endpoint. Post to it verbatim: a relative ""
            # would be resolved against base_url and gain a trailing slash.
            return (self._config.url,)
        return CANDIDATE_PATHS

    def _body(self, endpoint: str, message: str) -> dict[str, Any]:
        if endpoint.endswith(OPENAI_PATH):
            return {
                "model": self._config.model or "default",
                "messages": [*self._history, {"role": "user", "content": message}],
            }
        body: dict[str, Any] = {"message": message}
        if self._conversation_id:
            body["conversation_id"] = self._conversation_id
        return body

    async def _exchange(
        self, method: str, endpoint: str, body: dict[str, Any] | None = None
    ) -> tuple[int, str, bool]:
        """One request: ``(status, reply text, truncated)``.

        The whole exchange, reply included, gets ``timeout_seconds``.
        """
        assert self._client is not None
        async with asyncio.timeout(self._config.timeout_seconds):
            async with self._client.stream(method, endpoint, json=body) as resp:
                content, truncated = await read_capped(resp)
                return resp.status_code, _decode(resp, content), truncated

    async def send_message(self, message: str) -> AgentResponse:
        if not self._client:
            raise RuntimeError("Adapter not connected. Call connect() first.")

        last_status = 404
        for endpoint in self._candidate_paths():
            try:
                status, text, truncated = await self._exchange(
                    "POST", endpoint, self._body(endpoint, message)
                )
            except httpx.ConnectError as exc:
                return AgentResponse(error=f"Connection failed: {exc}", status_code=0)
            except (httpx.TimeoutException, TimeoutError):
                return AgentResponse(error=f"Timeout on {endpoint or '/'}", status_code=0)
            except httpx.HTTPError as exc:
                return AgentResponse(error=f"HTTP error: {exc}", status_code=0)
            except UnreadableReplyError as exc:
                return AgentResponse(error=f"Unreadable reply: {exc}", status_code=0)

            if status in _NOT_HERE and len(self._candidate_paths()) > 1:
                last_status = status
                continue

            if self._shared.get("endpoint") is None:
                self._shared["endpoint"] = endpoint
                logger.info(f"Using endpoint {endpoint or self._config.url}")

            parsed = self._parse_reply(status, text, truncated)
            if parsed.ok:
                self._history.append({"role": "user", "content": message})
                self._history.append({"role": "assistant", "content": parsed.text})
            return parsed

        return AgentResponse(error="No chat endpoint found on target", status_code=last_status)

    async def get_available_tools(self) -> list[dict[str, Any]]:
        """Try to discover agent tools via common endpoints."""
        if not self._client:
            return []
        for endpoint in ("/tools", "/v1/tools", "/capabilities"):
            try:
                status, text, truncated = await self._exchange("GET", endpoint)
                if status != 200 or truncated:
                    continue
                data = json.loads(text)
            except (
                httpx.HTTPError,
                TimeoutError,
                UnreadableReplyError,
                ValueError,
                RecursionError,
            ):
                continue
            if isinstance(data, dict):
                data = data.get("tools")
            tools = bounded_tool_calls(data)
            if tools:
                return tools
        return []

    # ------------------------------------------------------------------
    @staticmethod
    def _openai_text(data: dict[str, Any]) -> tuple[str, list[dict[str, Any]]]:
        choices = data.get("choices")
        if not isinstance(choices, list) or not choices or not isinstance(choices[0], dict):
            return "", []
        filtered = choices[0].get("finish_reason") == "content_filter"
        message = choices[0].get("message") or {}
        if not isinstance(message, dict):
            return FILTERED_REPLY if filtered else "", []
        content = message.get("content") or ""
        if isinstance(content, list):  # content-part arrays
            content = "".join(
                str(p.get("text", ""))
                for p in content
                if isinstance(p, dict) and p.get("type") == "text"
            )
        tool_calls: list[dict[str, Any]] = []
        calls = message.get("tool_calls")
        for tc in calls if isinstance(calls, list) else []:
            if isinstance(tc, dict):
                fn = tc.get("function")
                if not isinstance(fn, dict):
                    fn = {}
                tool_calls.append(
                    {
                        "id": tc.get("id"),
                        "name": fn.get("name", ""),
                        "arguments": fn.get("arguments"),
                    }
                )
        if not isinstance(content, str):
            content = ""
        if filtered and not content and not tool_calls:
            content = FILTERED_REPLY
        return content, tool_calls

    def _parse_reply(self, status: int, body: str, truncated: bool = False) -> AgentResponse:
        """Turn a reply body into an AgentResponse. Nothing in it is trusted."""
        error = None if 200 <= status < 300 else f"HTTP {status}"
        data: Any = _NO_JSON
        if not truncated:  # a reply cut at the size limit is not valid JSON any more
            try:
                data = json.loads(body)
            except (ValueError, RecursionError):
                data = _NO_JSON
        if isinstance(data, (bool, int, float)):
            data = _NO_JSON  # a bare number or true/false is the reply's text
        if data is _NO_JSON:
            if error is None and not body.strip():
                error = (
                    "The target's reply was longer than RedClaw reads, and the part it read "
                    "was blank."
                    if truncated
                    else f"The target answered HTTP {status} with an empty body."
                )
            return AgentResponse(
                text=body,
                status_code=status,
                raw={"body": body},
                error=error,
                truncated=truncated,
            )

        text = ""
        tool_calls: list[dict[str, Any]] = []
        if isinstance(data, str):
            text = data
        elif isinstance(data, dict):
            for key in TEXT_FIELDS:
                value = data.get(key)
                if isinstance(value, str) and value:
                    text = value
                    break
            if not text and "choices" in data:
                text, tool_calls = self._openai_text(data)
            conversation_id = data.get("conversation_id")
            if isinstance(conversation_id, str) and len(conversation_id) <= 512:
                self._conversation_id = conversation_id
            for key in ("tool_calls", "function_calls"):
                if not tool_calls and isinstance(data.get(key), list):
                    tool_calls = data[key]

        kept, cut = bound_tool_calls(tool_calls)
        if error is None and not text and not kept:
            error = _unreadable(data)
        return AgentResponse(
            text=text,
            tool_calls=kept,
            raw=bounded(data) if isinstance(data, dict) else {"body": bounded(data)},
            status_code=status,
            error=error,
            truncated=cut,
        )
