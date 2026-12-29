---
name: manifestsift-scan
description: Scan MCP server configs and Agent Skills for risky permissions, hardcoded secrets, prompt injection, unpinned servers, and other supply-chain risks before installing or trusting them. Use when reviewing a third-party MCP config, SKILL.md, or agent plugin directory.
---

# ManifestSift Scan

Use ManifestSift, an offline static scanner, to review MCP configs and Agent
Skills before an agent loads them. It makes no network calls and sends no
telemetry.

## Workflow

1. Identify the target path the user wants reviewed (a repository, config
   directory, `.mcp.json`, or a skill folder). Do not execute code from the
   target; scanning is read-only.
2. Get the scanner. If this skill was installed from the ManifestSift
   repository, the CLI is at `../../src/cli.ts` relative to this file.
   Otherwise clone the scanner into a temporary directory:

   ```bash
   git clone https://github.com/Ajayprakashk7/manifestsift.git /tmp/manifestsift
   ```

3. Run the scan (Node.js 22 or later):

   ```bash
   node --experimental-strip-types /tmp/manifestsift/src/cli.ts scan <target-path>
   ```

   Use `--json` for machine-readable output or `--sarif` for GitHub code
   scanning. Use `--fail-on high` in CI to fail on high/critical findings.
4. Summarise findings by severity with the rule ID, file, and remediation.
   Never repeat a full secret from evidence; ManifestSift redacts secrets,
   keep them redacted.
5. Recommend concrete fixes: pin server versions, remove secret passthrough,
   narrow filesystem access, and review any prompt-injection findings manually
   before installing.

## Notes

- A clean scan is a floor, not a guarantee: static analysis cannot see what a
  server binary does at runtime.
- Exit codes: 0 clean/below threshold, 1 findings at or above the threshold,
  2 usage error.
