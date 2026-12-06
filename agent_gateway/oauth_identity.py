"""Opt-in identity evidence for the three explicitly approved Google grants."""
import hashlib
import json
import time

import anyio
import httpx2
from mcp.client.auth.utils import issuers_match

from .oauth import GOOGLE_ISSUER


# This diagnostic's approval covers these existing bindings, not arbitrary grants.
_TARGETS = {f"kurisu-{product}": f"https://{product}mcp.googleapis.com/mcp/v1"
            for product in ("docs", "sheets", "drive")}
_ABOUT = "https://www.googleapis.com/drive/v3/about?fields=user(permissionId)"
_MAX_BODY = 64 * 1024


def fingerprint(value):
    return hashlib.sha256(value.encode("utf-8")).hexdigest() if isinstance(value, str) and value else "unknown"


async def probe(vault, conn):
    if (conn.id not in _TARGETS or conn.transport != "http" or conn.url != _TARGETS[conn.id]):
        raise ValueError
    record = vault.records.get(conn.oauth_ref) if vault and conn.oauth_ref else None
    if record and (record.get("url") != conn.url or record.get("issuer") != GOOGLE_ISSUER):
        raise ValueError
    value = {"connection": conn.id, "issuer": "unknown", "requested_scope": "unknown",
             "granted_scope": "unknown", "system_client": "unknown", "client_id_sha256": "unknown",
             "user_permission_id_sha256": "unknown", "status": "oauth_unavailable"}
    if not record:
        return value
    tokens = record.get("tokens", {})
    value.update(issuer=GOOGLE_ISSUER, requested_scope=record.get("requested_scope") or "unknown",
                 granted_scope=tokens.get("scope") or "unknown", system_client=record.get("system_client") or "unknown")
    alias = record.get("system_client")
    client = vault.clients().get(alias) if alias else record.get("client")
    if alias and (not client or not issuers_match(client.get("issuer", ""), record["issuer"])):
        value["status"] = "client_unavailable"
        return value
    value["client_id_sha256"] = fingerprint((client or {}).get("client_id"))
    if record.get("error"):
        value["status"] = "oauth_error"
        return value
    token = tokens.get("access_token")
    if not token or str(tokens.get("token_type", "")).lower() != "bearer":
        value["status"] = "token_unavailable"
        return value
    expires = record.get("expires")
    if expires is None:
        value["status"] = "token_expiry_unknown"
        return value
    if expires <= time.time():
        value["status"] = "token_expired"
        return value
    try:
        with anyio.fail_after(10):
            async with httpx2.AsyncClient(trust_env=False, follow_redirects=False, timeout=10) as http:
                async with http.stream("GET", _ABOUT, headers={"Authorization": "Bearer " + token,
                                       "Accept-Encoding": "identity"}) as response:
                    if response.status_code != 200:
                        value["status"] = ("rejected" if response.status_code in (401, 403) else
                                           "redirect" if 300 <= response.status_code < 400 else "http_error")
                        return value
                    if response.headers.get("content-encoding", "identity").lower() != "identity":
                        value["status"] = "invalid_response"
                        return value
                    body = bytearray()
                    async for chunk in response.aiter_raw():
                        if len(body) + len(chunk) > _MAX_BODY:
                            value["status"] = "response_too_large"
                            return value
                        body.extend(chunk)
                    data = json.loads(body)
                    user = data.get("user") if isinstance(data, dict) else None
                    value["user_permission_id_sha256"] = fingerprint(user.get("permissionId") if isinstance(user, dict) else None)
                    value["status"] = "ok" if value["user_permission_id_sha256"] != "unknown" else "invalid_response"
    except (TimeoutError, httpx2.TimeoutException):
        value["status"] = "timeout"
    except (ValueError, UnicodeError):
        value["status"] = "invalid_response"
    except Exception:
        # Provider bodies and exception text may contain credentials or identity.
        value["status"] = "network_error"
    return value
