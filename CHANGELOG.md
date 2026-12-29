# Changelog

## Unreleased
- MS014 (medium, by @roneemedhi): detect MCP servers launched from
  unpinned `git+https` URLs; MS007 no longer double-flags git specs.
- MS015 (high): detect disabled TLS certificate verification
  (`NODE_TLS_REJECT_UNAUTHORIZED=0`, `curl -k`/`--insecure`,
  `wget --no-check-certificate`, `rejectUnauthorized: false`,
  `InsecureSkipVerify: true`, `verify=False`, …).
- README: honest install instructions — the npm package is not published
  yet, so the CLI runs from a clone (Node ≥ 22); GitHub Action unchanged.

## 0.1.0 — 2026-12-26
- First release: offline scanner for MCP configs and Agent Skills,
  13 rules (MS001–MS013), JSON + SARIF output, GitHub Action, MIT.
