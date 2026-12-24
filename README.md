# MCP Server Security, Schema & Token-Cost Auditor

**Strictly read-only** pre-screener for remote Streamable HTTP **Model Context Protocol (MCP)** servers (JSON-RPC 2.0).

Sends **only benign `initialize` and `tools/list` probes** (never invokes `tools/call`, never fuzzes, never bypasses auth) to audit:
1. **Protocol & Metadata Hygiene (25 pts)** — Valid JSON-RPC 2.0 response, `protocolVersion`, `serverInfo.name/version`, and `capabilities`.
2. **Tool Schema Token-Cost Audit (25 pts)** — Estimates total prompt tokens consumed by `tools/list` (`len(json)/4`), flagging bloated schemas (`>1,500` or `>3,000` tokens) that silently burn agent budgets on every turn.
3. **Prompt-Injection & Unsafe-Wording Scan (20 pts)** — Scans tool descriptions for suspicious instructions (`ignore previous`, `exfiltrate`, `send to http`, `secret`, `api_key`, `password`, `override system`).
4. **Safety Annotations & Input Schema (15 pts)** — Checks whether tools specify `inputSchema.type === "object"` and MCP safety `annotations` (`readOnlyHint`, `destructiveHint`, `openWorldHint`).
5. **Transport & CORS Posture (15 pts)** — Verifies HTTPS, SSRF protection (blocks private/loopback targets), and flags overly permissive `Access-Control-Allow-Origin: *`.

Built by **F Labs** · Strictly educational/defensive auditing.
