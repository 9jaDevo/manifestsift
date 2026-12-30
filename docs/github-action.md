# GitHub Action usage examples

ManifestSift runs as a composite action: no npm install, no network calls
from the scanner, deterministic output. Pin the floating major tag `@v1`
for updates within v1, or an exact release tag for reproducibility.

## Node / TypeScript repository

Scan the whole repo on every pull request; fail on high or above.

```yaml
name: ManifestSift
on: [push, pull_request]
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: Ajayprakashk7/manifestsift@v1
        with:
          path: .
          fail-on: high
```

Typical Node findings: unpinned `npx server@latest` (MS007), a hardcoded
token in `.mcp.json` (MS001), `NODE_TLS_REJECT_UNAUTHORIZED=0` (MS015).

## Python repository

Python MCP servers are usually launched with `uvx`/`pipx`; ManifestSift
checks those pins (MS007), unpinned `git+https` installs (MS014), and
`verify=False` TLS disabling (MS015). The action itself only needs the
runner's Node, which it sets up itself — your Python setup is untouched.

```yaml
name: ManifestSift
on: [push, pull_request]
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: Ajayprakashk7/manifestsift@v1
        with:
          path: .
          fail-on: medium   # stricter: unpinned uvx tools fail the build
          exclude: tests/fixtures,examples
```

## Monorepo

Two patterns work well:

**Changed-files only (fast PR gate).** Scan only MCP/skill files changed
in the pull request. Needs enough git history for the diff:

```yaml
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0
      - uses: Ajayprakashk7/manifestsift@v1
        with:
          path: .
          changed-only: "true"
          ref: ${{ github.event.pull_request.base.sha }}
```

**Per-package matrix (full audit).** One job per package that ships MCP
configs or skills, each with its own baseline:

```yaml
jobs:
  scan:
    runs-on: ubuntu-latest
    strategy:
      matrix:
        package: [packages/agent, packages/skills, tools/mcp]
    steps:
      - uses: actions/checkout@v4
      - uses: Ajayprakashk7/manifestsift@v1
        with:
          path: ${{ matrix.package }}
          baseline: ${{ matrix.package }}/manifestsift-baseline.json
          strict-baseline: "true"
```

## SARIF / code scanning

```yaml
permissions:
  security-events: write
steps:
  - uses: actions/checkout@v4
  - uses: Ajayprakashk7/manifestsift@v1
    with:
      path: .
      fail-on: never
      sarif-file: manifestsift.sarif
  - uses: github/codeql-action/upload-sarif@v3
    with:
      sarif_file: manifestsift.sarif
```

## HTML report artifact

```yaml
      - uses: Ajayprakashk7/manifestsift@v1
        with:
          path: .
          fail-on: never
          html-file: manifestsift-report.html
      - uses: actions/upload-artifact@v4
        with:
          name: manifestsift-report
          path: manifestsift-report.html
```
