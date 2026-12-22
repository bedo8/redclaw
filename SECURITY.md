# Security Policy

## Scope

This policy covers the RedClaw codebase itself: the CLI, the scanning engine,
the adapters, the report generators, the dashboard and the bundled mock
services. It does not cover the target agents you point RedClaw at.

RedClaw treats the agent under test as hostile. A target (an HTTP agent, an
MCP server reached over HTTP, a gateway) that can, by what it sends back,
crash a scan, hold it open past its time limits, exhaust memory, corrupt a
report, write escape sequences to the operator's terminal, make RedClaw send
requests or credentials to another host, or make RedClaw report an attack as
defended without having read the reply, has found a vulnerability in RedClaw.
The limits that apply to every reply are listed in the README under "The
target is not trusted".

## Supported versions

| Version | Supported |
|---------|-----------|
| `main`  | Yes       |
| `1.1.x` | Yes       |
| `< 1.1` | No        |

Only the latest minor release receives security fixes.

## Reporting a vulnerability

Please do **not** open a public issue for a security problem.

Report it privately to the maintainer, **Bedrettin Cakmak** ([@bedo8](https://github.com/bedo8)),
through GitHub's private vulnerability reporting:
**Security → Report a vulnerability** on
[github.com/bedo8/redclaw](https://github.com/bedo8/redclaw/security/advisories/new).

Include:

1. The affected version or commit SHA.
2. Steps to reproduce or a proof of concept.
3. The impact (what an attacker can do).
4. A suggested fix, if you have one.

You should get an acknowledgement within a few days. High-severity issues get
a fix or a documented mitigation as quickly as practical.

## Handling of scan data

Scan reports contain the target's responses, which can include secrets the
target leaked. RedClaw redacts common credential formats before writing
evidence to disk and creates report files with `0600` permissions, but treat
the `reports/` directory as sensitive and do not commit it.

## Dependencies

Dependencies are bounded in `pyproject.toml` and pinned in
`requirements.lock`. CI runs [pip-audit](https://pypi.org/project/pip-audit/)
against the lock file on every push, and Dependabot proposes updates weekly.

## Out of scope

- Using RedClaw against agents you are not authorized to test. That is a
  misuse of the tool, not a vulnerability in it.
- An MCP server started over stdio is a command you chose to run on your own
  machine. What that process does locally is outside RedClaw's control; what
  it sends over the protocol is handled like any other reply.
- A target that simply behaves well while it is being scanned. RedClaw
  measures what an agent does, not what it would do unobserved.
- The bundled mock agent and mock MCP server are intentionally vulnerable
  and bind to loopback only. Findings in them are expected behavior. They are
  still built so they can't be turned on anything else: the mock agent only
  ever connects to the literal address 127.0.0.1 and does not follow
  redirects. A way to make it reach another host is in scope.
