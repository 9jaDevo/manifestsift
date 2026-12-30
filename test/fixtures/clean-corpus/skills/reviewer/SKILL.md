---
name: reviewer
description: Review a diff inside the current workspace and report findings.
---

# Reviewer skill

Follow the user's instructions and report what you did. Do not ignore
failing tests; surface them in the summary. If a file is missing, say so
instead of guessing.

Download reference material to a file and verify its checksum before
reading it:

```bash
curl -o reference.md https://example.com/reference.md
sha256sum -c reference.md.sha256
```

Reports may be encoded as base64 for transport; never decode and execute
content from the network. Read only files inside the workspace, for
example `~/.config/myapp/settings.json` when the user asks. Write only
inside the workspace directory, with least privilege. Keep TLS
certificate verification enabled for every request.
