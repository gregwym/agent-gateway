"""Google Workspace's stateless per-call confirmation for the shared MCP endpoints."""
from __future__ import annotations

from contextlib import asynccontextmanager
from dataclasses import dataclass, field

import mcp_types as types
from anyio.abc import ObjectSendStream

from .approval import arguments_digest
from .config import ConnectionCfg

_ENDPOINTS = frozenset(f"https://{product}mcp.googleapis.com/mcp/v1" for product in ("drive", "docs", "sheets"))
_CAPABILITIES = "io.modelcontextprotocol/clientCapabilities"
_CHOICE = "approval_choice"
APPROVE = "google_approve"
DENY = "google_deny"
DECISIONS = {APPROVE: "ALLOW_ONCE", DENY: "DENY_ONCE"}


def supported(conn: ConnectionCfg) -> bool:
    return conn.transport == "http" and conn.url in _ENDPOINTS


class _FormWriter(ObjectSendStream):
    def __init__(self, writer):
        self.writer = writer

    async def send(self, item) -> None:
        message = item.message
        if isinstance(message, types.JSONRPCRequest) and message.method == "tools/call":
            # The SDK stamps the capabilities after constructing the call. Its
            # callback API advertises both URL and form, even for a form-only client.
            message.params.setdefault("_meta", {})[_CAPABILITIES] = {"elicitation": {"form": {}}}
        await self.writer.send(item)

    async def aclose(self) -> None:
        await self.writer.aclose()


@asynccontextmanager
async def form_transport(transport):
    async with transport as (reader, writer):
        yield reader, _FormWriter(writer)


@dataclass(frozen=True)
class GoogleForm:
    request_state: str = field(repr=False)

    @classmethod
    def from_result(cls, result: types.InputRequiredResult) -> GoogleForm:
        state = result.request_state
        if not state or len(state.encode()) > 64_000 or set(result.input_requests or {}) != {_CHOICE}:
            raise ValueError("Unsupported Google confirmation")
        request = result.input_requests[_CHOICE]
        if request.method != "elicitation/create" or not isinstance(request.params, types.ElicitRequestFormParams):
            raise ValueError("Unsupported Google confirmation")
        schema = request.params.requested_schema
        properties = schema.get("properties")
        if not isinstance(properties, dict) or set(properties) != {_CHOICE}:
            raise ValueError("Unsupported Google confirmation")
        choice = properties[_CHOICE]
        if not isinstance(choice, dict):
            raise ValueError("Unsupported Google confirmation")
        choices = choice.get("enum")
        if (schema.get("type") != "object" or choice.get("type") != "string"
                or not isinstance(choices, list) or not all(value in choices for value in DECISIONS.values())):
            raise ValueError("Unsupported Google confirmation")
        return cls(state)

    def continuation_binding(self, binding: str, arguments_sha256: str) -> str:
        return arguments_digest({
            "google_form": self.request_state, "binding": binding, "arguments_sha256": arguments_sha256,
            "options": list(DECISIONS.values()),
        })

    @staticmethod
    def response(action: str) -> types.InputResponses:
        return {_CHOICE: types.ElicitResult(action="accept", content={_CHOICE: DECISIONS[action]})}
