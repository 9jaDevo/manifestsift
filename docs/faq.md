# FAQ

**Does ManifestSift execute the MCP servers or skills it scans?**
No. It is static analysis over config and markdown text. Nothing is run,
installed, or fetched; there are no network calls and no telemetry.

**Why is there no `npx manifestsift` yet?**
The npm package is not published yet. Today: use the GitHub Action, the
pre-commit hook, or run the CLI from a clone with Node ≥ 22
(`node --experimental-strip-types src/cli.ts scan .`). The README will
switch to `npx` only after the package is verifiably on npm.

**A finding is a false positive. What do I do?**
In order of preference: (1) fix the config if the safer form is easy;
(2) add an inline ignore with a reason —
`<!-- manifestsift-ignore MS007 -- pinned by platform image -->`;
(3) baseline it (`manifestsift baseline .`) so CI fails only on new
findings; (4) disable or re-severity the rule in `manifestsift.json`;
(5) open an issue with a minimal fixture — false-positive reports with a
repro are the most valuable contribution.

**Why does `${GITHUB_TOKEN}` still flag MS008?**
MS008 is about *forwarding* a powerful credential to a third-party
server, even by reference. Pass a scoped, revocable token created for
that server instead of your personal/cloud keys. If the server genuinely
needs it, baseline or inline-ignore with the reason recorded.

**Is localhost HTTP flagged (MS012)?**
No — `http://localhost`, `127.0.0.1`, and `[::1]` endpoints are allowed.
Remote plaintext endpoints are flagged because tokens and tool calls
cross the network unencrypted.

**How is this different from a generic secret scanner?**
Secret scanners find credentials. ManifestSift also checks the
agent-specific surface: shell pipes in server commands, unpinned
package/git launches, broad filesystem roots, exfiltration endpoints,
TLS verification being switched off, and prompt-injection instructions
inside `SKILL.md` files.

**Can it guarantee a server is safe?**
No. Static analysis is a floor, not a guarantee: it cannot see what a
binary does at runtime. Pin versions, grant least access, and review
third-party servers and skills manually.

**Which files are scanned?**
MCP configs (`mcp.json`, `.mcp.json`, `claude_desktop_config.json`,
`.cursor/mcp.json`, `.vscode/mcp.json`, `.windsurf/mcp.json`, …) and
Agent Skills (`SKILL.md`, `skills/*/*.md`). `node_modules`, `.git`,
`dist`, `coverage` are skipped; `--exclude` skips more.

**What do the exit codes mean?**
`0` clean or below `--fail-on` (default `high`) · `1` findings at/above
the threshold (or stale/expired baseline under `--strict-baseline`) ·
`2` usage/IO error, including an invalid config file.
