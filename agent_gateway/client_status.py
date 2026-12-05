from __future__ import annotations

import json
import logging
import re
from pathlib import Path
from urllib.parse import urlsplit

import anyio
import httpx2
import mcp_types as types
from mcp import Client
from mcp.client.streamable_http import streamable_http_client

from .approval_dispatch import ACTIVE, KEY_PROPERTY

TERMINAL = {"succeeded", "partial", "denied", "failed", "expired", "cancelled", "execution_unknown"}


async def status(url: str, token_file: str, key: str, wait: bool) -> types.CallToolResult:
    endpoint = urlsplit(url)
    if (not endpoint.hostname or endpoint.username is not None or endpoint.password is not None
            or endpoint.query or endpoint.fragment
            or (endpoint.scheme != "https" and not (
                endpoint.scheme == "http" and endpoint.hostname in {"localhost", "127.0.0.1", "::1"}))
            or re.fullmatch(KEY_PROPERTY["pattern"], key) is None):
        raise ValueError("invalid gateway URL or operation key")
    token = Path(token_file).read_text(encoding="utf-8").strip()
    if not token or len(token) > 512 or any(char.isspace() for char in token):
        raise ValueError("invalid token file")

    async def reject_redirect(response: httpx2.Response) -> None:
        # The SDK follows some same-origin redirects independently of httpx.
        if response.is_redirect:
            raise ValueError("gateway redirects are not accepted")

    async with httpx2.AsyncClient(
        headers={"Authorization": "Bearer " + token}, timeout=30,
        follow_redirects=False, trust_env=False, event_hooks={"response": [reject_redirect]},
    ) as http:
        async with Client(streamable_http_client(url, http_client=http), cache=None,
                          read_timeout_seconds=30) as client:
            while True:
                with anyio.fail_after(30):
                    result = await client.call_tool("gateway_call_tool", {
                        "idempotency_key": key, "wait_seconds": 20 if wait else 0,
                    })
                data = result.structured_content
                if (not data or data.get("idempotency_key") != key
                        or data.get("status") not in ACTIVE | TERMINAL):
                    raise ValueError("invalid operation status response")
                if not wait or data["status"] in TERMINAL:
                    return result


def cmd_status(args) -> int:
    logger = logging.getLogger("mcp")
    handler = logging.NullHandler()
    propagate = logger.propagate
    logger.addHandler(handler)
    logger.propagate = False
    try:
        result = anyio.run(status, args.url, args.token_file, args.key, args.wait)
    except Exception:
        print(json.dumps({
            "status": "query_error",
            "message": "Cannot query this operation. Check the gateway URL, original token file and key. "
                       "The operation may still be running; do not resubmit it.",
        }))
        return 2
    finally:
        logger.removeHandler(handler)
        logger.propagate = propagate
    print(result.model_dump_json(by_alias=True, exclude_none=True))
    return 0 if result.structured_content["status"] in ACTIVE | {"succeeded"} else 1
