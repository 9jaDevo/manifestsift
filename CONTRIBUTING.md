# Contributing to ManifestSift

The easiest, most valuable contribution is a **new detection rule** or a
**false-positive fix with a fixture**. Both are small, reviewable PRs.

## Setup

```bash
git clone https://github.com/Ajayprakashk7/manifestsift.git
cd manifestsift
npm test                                   # node:test, no install needed on Node ≥ 22
npm run scan -- examples/malicious         # demo scan
npm run scan -- examples/safe              # should be clean
```

## Adding a rule (5 minutes)

1. Create or extend a module in `src/rules/` (e.g. `network.ts`). A rule is:

   ```ts
   import { lines, makeFinding, type Rule } from "../types.ts";

   export const myRule: Rule = {
     id: "MS028",               // MS016–MS027 are reserved for open issues #5–#16; check open issues first
     severity: "high",          // critical | high | medium | low
     title: "Short, specific title",
     recommendation: "Remediation: what the user should do instead.",
     // kinds: ["mcp-config"],  // optional: limit to mcp-config or skill
     check(file) {
       const out = [];
       for (const [n, line] of lines(file.content)) {
         if (/pattern/.test(line)) out.push(makeFinding(this, file, n, line));
       }
       return out;
     },
   };
   ```

2. Register it in `src/rules/index.ts`.
3. Add a fixture line to `test/fixtures/malicious/` (fake secrets only!) and
   assert the rule ID in `test/manifestsift.test.ts`, plus a positive and a
   negative (near-miss) unit case for the rule. Add a near-miss line to
   `test/fixtures/safe/` if false positives are plausible.
4. Add a row to the rule table in `README.md` and a section with bad/good examples in `docs/rules.md`.
5. `npm test` must pass; the safe fixture must stay at zero findings.

## Ground rules

- **False-positive discipline:** a scanner people disable protects nobody.
  Prefer precise patterns over broad ones; document trade-offs in the PR.
- **Never print a full secret.** Evidence goes through `redact()` — keep it
  that way, and use obviously fake secrets in fixtures.
- **Zero runtime dependencies.** Dev dependencies only.
- Tests must not hit the network. ManifestSift is fully offline and
  deterministic — no telemetry, no timestamps in output, stable ordering.
- Cite a source (CVE, research post, vendor docs) for new threat patterns.

## Other contributions

Docs, examples, Action improvements, and translations of the README are all
welcome. Open an issue first for large changes.
