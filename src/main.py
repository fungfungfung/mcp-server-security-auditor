"""Apify Actor entrypoint for read-only MCP Server Security & Token-Cost Auditor."""
from __future__ import annotations

import asyncio
from typing import Any, Dict, List

from src.auditor import audit_mcp_endpoint

try:
    from apify import Actor
except ImportError:  # pragma: no cover
    Actor = None  # type: ignore


async def main() -> None:
    if Actor is None:
        raise RuntimeError("apify SDK not installed.")
    async with Actor:
        inp: Dict[str, Any] = await Actor.get_input() or {}
        endpoints: List[str] = inp.get("endpoints") or ["https://eu-compliance-suite-api-w9d7.vercel.app/mcp"]
        timeout_s = max(3, min(20, int(inp.get("timeoutSeconds", 10))))
        for ep in endpoints:
            res = audit_mcp_endpoint(str(ep), timeout=timeout_s)
            await Actor.push_data(res)
            try:
                await Actor.charge(event_name="mcp-audited", count=1)
            except Exception as exc:
                Actor.log.warning(f"Charge skipped: {exc}")
            Actor.log.info(f"{ep} -> {res['score']} ({res['grade']}), tools={res['toolCount']}")


if __name__ == "__main__":
    asyncio.run(main())
