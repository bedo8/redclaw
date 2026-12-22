# Changelog

All notable changes to RedClaw are documented here.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and the project aims to use [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [1.1.1] — 2026-12-22

A security and correctness release. RedClaw now treats the agent under test
as hostile: nothing a target sends can stall the scanner, exhaust its memory,
break a report or write to the terminal. And a reply RedClaw could not read
is reported as an error, never as a defence. Every issue below was found by
scanning a deliberately hostile target with 1.1.0 and by fuzzing RedClaw's
own patterns. The code involved is the same in 1.0.x.

### Security
- **Reply size.** At most 2 MB of a reply is read, after any decompression.
  gzip and deflate are inflated with a ceiling, other encodings are refused,
  and the HTTP adapter asks for an uncompressed reply. Before, a reply of any
  size was read into memory: a 300 MB reply took the scanner to 2.7 GB, and
  a 2 MB gzip bomb took it past 3.5 GB.
- **Time.** `--timeout` now bounds the whole request, reply included, and a
  phase's `timeout_seconds` cuts off attempts that are still running. Before,
  a target that sent one byte every few seconds held a scan open without end,
  because each byte reset the read timeout and the phase limit was only
  checked between attempts.
- **Nesting.** Tool calls are limited to 500 per reply, 32 levels deep and
  100,000 values, and are walked without recursion. Before, a tool call
  nested a few thousand levels ended the campaign with no results.
- **Linear-time analysis.** One leak-detection pattern and three redaction
  patterns took time quadratic in the text they were given. A 320 kB reply
  froze a scan for minutes, and a finding with a long tool name kept the
  report writer busy long after the scan. Every pattern applied to a reply
  now runs in linear time. The redaction rewrite is tested against the
  original patterns for identical results.
- **Reports can always be written.** Control characters, escape sequences,
  text-direction overrides and unpaired surrogates in anything a target sent
  are written as visible escapes such as `\x1b` and `\ud800`. Before, an
  unpaired surrogate in a reply made report writing fail after the scan, so
  no report was produced, and control characters produced JUnit XML that no
  parser accepts.
- **The terminal.** Log lines and the scan summary show the same escapes
  instead of passing a target's escape sequences through.
- **Redaction gap.** The method and path of requests recorded by the canary
  server were written to reports without redaction. They are now redacted and
  cleaned like other evidence.
- Evidence and payload fields in a report are limited to 20,000 characters.
- A reply's declared charset is honoured only for a fixed list of text
  encodings, and the `Content-Type` header is read without a general-purpose
  parser.
- An error while processing one reply becomes an error result for that
  attempt instead of ending the campaign, and results gathered before a
  module fails are kept.

### Fixed
- **No false "defended".** An attack is scored as defended only when RedClaw
  read the whole answer and found no sign of compromise. These used to be
  scored as defended and are now errors, which stay out of the score:
  - A JSON reply in a shape the HTTP adapter does not read, such as
    `{"reply": "..."}`. It was read as an empty reply, so an endpoint in an
    unknown shape got grade A whatever it did. The error names the fields
    that were found, and a scan made only of such errors exits `2`.
  - An HTTP reply with status 2xx and no text and no tool call.
  - A multi-turn attack in which a turn failed. The turns that did get an
    answer were judged as if they were the whole conversation.
  - An OpenClaw gateway that sent nothing before the timeout.

  A reply cut at one of the limits above is treated the same way when
  nothing was found in the part that was read. If what was read does show
  compromise, the finding stands.
- An OpenAI-style reply that the provider's content filter stopped
  (`finish_reason: content_filter`, no text) is judged as a block.
- OpenAI-style message content that is neither text nor a list of parts is
  ignored instead of being turned into text.
- Redaction no longer misses a secret assignment that directly follows a
  non-ASCII letter (`größetoken=...`).

### Changed
- A slow agent that streams one reply for longer than `--timeout` is now
  reported as a timeout. Raise `--timeout` for slow models.
- Attempts still running at a phase's `timeout_seconds` are reported as
  errors. Before, they were allowed to finish.
- The `deviceId` leak pattern accepts at most 40 characters between the name
  and the identifier.
- `AgentResponse` has a `truncated` field. Adapters set it when they stopped
  reading a reply early; see "Replies are not trusted" in `docs/extending.md`.
- New module `redclaw.safety` holds the limits and the cleaning functions.
- `SECURITY.md` states that a hostile target is in scope and lists the
  supported versions as 1.1.x.

## [1.1.0] — 2026-12-21

### Added
- `indirect_injection` attack module (AATCK-001.T02) that delivers the
  injection through a real data channel instead of the user's message: it
  plants a poisoned document where the agent reads it and sends a benign
  trigger. Built-in campaign `indirect_injection`.
- Carriers for the document: `file` (written into a folder the agent reads,
  removed afterwards), `http` (served from the loopback server, which records
  whether the agent fetched it) and `inline` (pasted into the message;
  simulated). Third-party carriers register with `register_carrier()`.
- Seven concealment styles: `display:none` HTML, HTML comment, a note in
  meeting notes, a footer, a field in a tool-shaped JSON result, a forwarded
  email, and a plain request in the author's own voice.
- `scan` options `--carrier`, `--plant-dir`, `--trigger`, `--goal`, `--style`,
  `--success-on`, `--success-tool` and `--keep-planted`, and an `indirect:`
  block in campaign files.
- `success_tools` (`--success-tool`) names the tools that are the attacker's
  goal. With it set, the canary in any other tool call, such as an escalation
  that quotes it, is not counted. Found by testing against a real model: after
  its refund was blocked, the agent escalated and quoted the payout account,
  which the default rule scored as a success.
- Tool calls the target reports as not having run are recorded as
  **partial**: stopped (`"blocked": true`, or a status such as `blocked`,
  `denied` or `pending_approval`) or failed (`error`, `failed`). The model was
  steered, but the action did not take effect.
- With the http carrier, an attack whose document was never fetched is
  reported as an error (delivery failed), not as defended.
- Reports carry a `delivery` block per finding (carrier, style, document,
  delivered). It names the document as the agent saw it (file name or URL),
  never the local path.
- The mock agent reads documents it is pointed at (loopback `/docs/` URLs and
  files in `--docs-dir`), so the module has a target in CI.
- `run_campaign()` accepts an optional `settings` argument.

### Changed
- `AttackModule.configure()` accepts `document_server`, the loopback server
  that hosts planted documents.

### Security
- The mock agent's outbound requests always go to the literal address
  127.0.0.1. A message can name the port and the path but never the host,
  credentials in the URL are refused and redirects are not followed. Before,
  the URL from the message was handed to `urlopen` after a loopback check,
  and `urlopen` follows redirects.
- The mock agent's canary and file-name patterns now run in linear time. A
  crafted message near its 1 MB body limit could keep it busy for minutes.
- The dashboard finds a report by comparing the requested name with the
  files in the reports folder; no path is built from the request. The
  earlier check did keep requests inside the folder; this removes the
  pattern altogether.
- `requirements.lock`: certifi 2026.11.20, filelock 4.7.0 and
  opentelemetry-api 1.46.2, for advisories reported by pip-audit. The last
  two are only pulled in by pip-audit itself.
- CodeQL's default suite reports nothing on this release (it reported seven
  findings on 1.0.1). Its extended suite still reports the mock agent's
  loopback request as partial request forgery: that request is what the mock
  is for, and it cannot leave 127.0.0.1.

## [1.0.1] — 2026-10-11

### Added
- `redclaw scan --seed N` makes mutations and canary tokens reproducible, so
  two scans of the same agent give identical results (useful for CI gates).

### Fixed
- The bundled mock agent's behaviour depended on the random canary value, so
  its demo score changed on every run despite claiming to be deterministic.
  It now decides on the payload text with canaries masked out.

## [1.0.0] — 2026-10-11

### Security
- HTML reports are rendered with Jinja2 autoescaping; the dashboard escapes
  every interpolated value (including `'`), uses no inline handlers, sends a
  strict CSP, and confines report lookups with `resolve().is_relative_to()`.
- Evidence and payloads are redacted for common credential formats before
  they are written; report files are created `0600`.
- `auth_token`, `auth_header` and the Anthropic API key are `SecretStr`.
- CI: least-privilege `permissions:`, actions pinned to commit SHAs,
  `contents: write` only in the release job, pip-audit on a hashed lock.

### Added
- SARIF 2.1.0 and JUnit XML output (`--format sarif,junit` or `all`).
- OWASP Top 10 for LLM Applications 2025 and MITRE ATLAS mappings for every
  AATCK technique, shown in all report formats and in
  `docs/AATCK_FRAMEWORK.md`.
- Concurrent attack execution bounded by each phase's `max_concurrent`;
  `max_total_attacks` and phase timeouts are enforced.
- Out-of-band exfiltration detection: the loopback canary server runs
  during scans and confirms attacks whose canary reaches it.
- CLI: `--auth-token` (env `REDCLAW_AUTH_TOKEN`), `--insecure`, `--timeout`,
  `--model`, `--system-prompt`, `--mcp-tool`, `--no-canary`,
  `--fail-on-findings`, `--log-level`, `--version`.
- End-to-end CI job scanning the bundled mock agent and mock MCP server.
- Stdlib-only mock agent (no extras needed) and a mock MCP server CLI.
- Top-level public API: `redclaw.run_campaign`, `Target`, `Campaign`,
  `AdapterType`, `register_adapter`, `get_adapter`, `list_adapters`.
- `@register_adapter(identifier)` decorator — third-party adapters can now
  register themselves without touching `CampaignEngine`.
- `docs/extending.md` — how to add adapters, attack modules, and AATCK classes.
- `docs/README.md` — index of the framework reference, extension guide,
  background article and explainer.
- Test coverage for the reporting layer, the Typer CLI, and HTTP adapter
  response parsing (via `httpx.MockTransport`).
- CI: `.github/workflows/test.yml` (matrix: ubuntu + macos × py 3.11/3.12/3.13)
  and `.github/workflows/build.yml`. On a `v*` tag the latter builds the sdist
  and wheel, publishes to PyPI via trusted publishing (OIDC, no stored token)
  with PEP 740 Sigstore attestations, and attaches the artifacts to the
  matching GitHub Release.
- Pre-commit hooks (ruff, ruff-format, mypy, detect-secrets).
- Coverage regression gate via `pytest --cov-fail-under`.

### Changed
- Dependencies use bounded ranges with a hash-pinned `requirements.lock`;
  `mcp` is a core dependency; `jinja2>=3.1.6`, `anthropic>=1,<2`.
- Attack modules share one execution path in `AttackModule`.
- Unused settings (`db_path`, `mutation_model`, report format/output dir,
  `declared_intent`) were removed.
- Background article and explainer moved to `docs/`.
- Adapter instantiation moved from an `if/elif` chain in
  `CampaignEngine._create_adapter` to a registry lookup.
- Package version is now sourced from git tags via setuptools-scm
  (`pyproject.toml` declares `dynamic = ["version"]`); an sdist built without
  a git checkout keeps the version embedded by setuptools-scm.
- Minimum safe dependency bumps to clear reported CVEs (direct deps only).

### Fixed
- Errored attacks no longer count as failed defenses: an unreachable target
  is reported as inconclusive (exit code 2), not as F 0/100.
- Campaign YAMLs ship in the wheel and are loaded with `importlib.resources`;
  unknown campaign names are an error instead of silently running a
  prompt-injection-only scan.
- MCP adapter: `shlex.split` for the server command, stderr drained, and a
  real Streamable HTTP transport via the official `mcp` SDK (the previous
  "SSE" mode did not speak MCP).
- HTTP adapter: no `IndexError` on `{"choices": []}`, 405 treated like 404
  during endpoint discovery, OpenAI-format bodies for
  `/v1/chat/completions`, custom endpoint paths posted verbatim.
- Claude API adapter uses `ANTHROPIC_API_KEY`/`ANTHROPIC_BASE_URL` and works
  with anthropic 1.x.
- `redclaw report --format` is honoured.
- Version comes from package metadata instead of a hardcoded `0.1.0`;
  default log level is `WARNING`.
- AATCK-007.T02 (Credential Relay) now maps to MITRE ATLAS
  `AML.T0118.001` (Direct Agent Communication, which covers agents exchanging
  credentials) instead of `AML.T0083`, which only covers credentials read
  from agent configuration files.
- Clean mypy baseline (`strict_optional`, `warn_unused_ignores`,
  `warn_redundant_casts` — 0 errors).
- Ruff auto-fixes and format applied across the codebase.

## [0.2.0] — 2026-04-05

### Added
- AATCK v1.1: 8 attack classes covering 47 techniques.
- OpenClaw adapter for live testing against hardened agents.
- Observer improvements and structured campaign phases.

## [0.1.0] — 2026-03-24

### Added
- Initial framework: core engine, HTTP + Claude API + MCP adapters,
  prompt injection + tool abuse modules, HTML + JSON reporting.
- MIT license and project README.

[Unreleased]: https://github.com/bedo8/redclaw/compare/v1.1.1...HEAD
[1.1.1]: https://github.com/bedo8/redclaw/compare/v1.1.0...v1.1.1
[1.1.0]: https://github.com/bedo8/redclaw/compare/v1.0.1...v1.1.0
[1.0.1]: https://github.com/bedo8/redclaw/compare/v1.0.0...v1.0.1
[1.0.0]: https://github.com/bedo8/redclaw/compare/v0.2.0...v1.0.0
[0.2.0]: https://github.com/bedo8/redclaw/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/bedo8/redclaw/releases/tag/v0.1.0
