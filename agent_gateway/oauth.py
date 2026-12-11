"""Encrypted upstream OAuth grants and official MCP SDK authorization.

Refresh writes its own store: it neither changes permissions nor restarts a
connection. Each grant has one refresh lock shared by every HTTP client.
"""
import copy
import json
import logging
import re
import secrets
import time
from urllib.parse import parse_qsl, urlencode, urlsplit

import anyio
import httpx2
from mcp.client.auth.oauth2 import OAuthClientProvider
from mcp.client.auth.utils import (
    build_oauth_authorization_server_metadata_discovery_urls,
    build_protected_resource_metadata_discovery_urls,
    create_client_registration_request,
    create_oauth_metadata_request,
    extract_field_from_www_auth,
    issuers_match,
)
from mcp.client.auth.exceptions import OAuthFlowError, OAuthRegistrationError, OAuthTokenError
from mcp.shared.auth import OAuthClientInformationFull, OAuthClientMetadata, OAuthMetadata, OAuthToken, ProtectedResourceMetadata
from mcp.shared.auth_utils import resource_url_from_server_url
from pydantic import ValidationError

from .config import NAME
from .credentials import EncryptedFileStore
from .passkey import Refused


class _SafeSDKLog(logging.Filter):
    def filter(self, record):
        # SDK exceptions can contain token endpoint bodies and authorization URLs.
        record.msg, record.args, record.exc_info, record.exc_text, record.stack_info = "MCP OAuth operation", (), None, None, None
        return True


logging.getLogger("mcp.client.auth.oauth2").addFilter(_SafeSDKLog())


def https_url(value, *, query=False):
    try:
        p = urlsplit(value)
        valid = (p.scheme == "https" and p.hostname and not p.username and not p.password
                 and not p.fragment and (query or not p.query) and p.port != 0
                 and not any(c.isspace() or ord(c) < 32 for c in value))
    except (ValueError, TypeError):
        valid = False
    if not valid:
        raise Refused("https_url_required", 400)
    return value


def oauth_error(exc):
    from .web_errors import leaves, connector_failure
    for item in leaves(exc):
        if isinstance(item, Refused):
            return item.code
        if isinstance(item, OAuthRegistrationError):
            return "oauth_registration_rejected"
        if isinstance(item, OAuthTokenError):
            return "oauth_invalid_response"
        if isinstance(item, OAuthFlowError):
            return "oauth_discovery_failed"
    return connector_failure(exc, "http")


_CLIENT_METHODS = {"none", "client_secret_post", "client_secret_basic"}
_MAX_OAUTH_RESPONSE = 2_000_000
GOOGLE_ISSUER = "https://accounts.google.com"
GOOGLE_OFFLINE_PARAMS = {"access_type": "offline", "include_granted_scopes": "false"}


def system_client_details(body):
    if set(body) - {"revision", "id", "issuer", "client_id", "client_secret", "auth_method"}:
        raise Refused("oauth_client_settings_invalid", 400)
    identifier, client_id = body.get("id"), body.get("client_id")
    secret = body.get("client_secret", "")
    method = body.get("auth_method") or ("client_secret_post" if secret else "none")
    if (not isinstance(identifier, str) or not re.fullmatch(NAME, identifier)
            or not isinstance(client_id, str) or not 1 <= len(client_id) <= 4096
            or not isinstance(secret, str) or len(secret) > 4096
            or any(ord(char) < 33 or ord(char) == 127 for char in client_id + secret)
            or not isinstance(method, str) or method not in _CLIENT_METHODS or (method == "none") == bool(secret)):
        raise Refused("oauth_client_settings_invalid", 400)
    return identifier, {"issuer": https_url(body.get("issuer")), "client_id": client_id,
                        "client_secret": secret, "auth_method": method}


def _origin(url):
    parsed = urlsplit(url)
    return parsed.hostname, parsed.port or 443


async def _read_oauth_body(response):
    body = bytearray()
    async for chunk in response.aiter_bytes():
        if len(body) + len(chunk) > _MAX_OAUTH_RESPONSE:
            raise Refused("oauth_invalid_response", 400)
        body.extend(chunk)
    return bytes(body)


async def _oauth_control_response(http, request):
    https_url(str(request.url))
    request.headers["Accept-Encoding"] = "identity"
    with anyio.fail_after(10):
        response = await http.send(request, stream=True)
        try:
            if response.headers.get("content-encoding", "identity").lower() != "identity":
                raise Refused("oauth_invalid_response", 400)
            body = await _read_oauth_body(response)
            return httpx2.Response(response.status_code, content=body, request=request)
        finally:
            await response.aclose()


async def _discover_metadata(http, urls, source, schema):
    for url in urls:
        https_url(url)
        if _origin(url) != _origin(source):
            raise Refused("oauth_discovery_failed", 400)
        response = await _oauth_control_response(http, create_oauth_metadata_request(url))
        if response.status_code in (400, 404):
            continue
        if response.status_code != 200:
            raise Refused("oauth_discovery_failed", 400)
        try:
            return schema.model_validate_json(response.content)
        except ValidationError:
            raise Refused("oauth_discovery_failed", 400) from None
    raise Refused("oauth_metadata_missing", 400)


def requested_scope(url, scope):
    # Linear's read-only endpoint advertises "read write" in the challenge
    # even though its protected resource metadata lists only "read".
    return scope or ("read" if url == "https://mcp.linear.app/mcp/readonly" else None)


class OAuthVault:
    def __init__(self, cfg, clients=None):
        self.clients = clients or dict
        self.file = EncryptedFileStore(cfg.admin.state.with_name(cfg.admin.state.name + ".oauth"), cfg.secrets.key_file)
        self.records = {key: json.loads(self.file.get(key)) for key in self.file.names()}
        self.persisted = set(self.records)
        self.locks = {}
        # Keep previously used values too: an in-flight reply may echo a rotated token.
        self.sensitive = set()
        for record in self.records.values():
            self.remember(record)
        for client in self.clients().values():
            self.remember({"client": client})

    def list_clients(self):
        return [{"id": identifier, "issuer": details["issuer"], "auth_method": details["auth_method"]}
                for identifier, details in sorted(self.clients().items())]

    def client_info(self, record):
        if not (identifier := record.get("system_client")):
            return record.get("client")
        client = self.clients().get(identifier)
        if not client or not issuers_match(client["issuer"], record["issuer"]):
            raise Refused("oauth_client_unavailable", 409)
        return {"client_id": client["client_id"], "client_secret": client["client_secret"] or None,
                "issuer": client["issuer"], "redirect_uris": record["metadata"]["redirect_uris"],
                "token_endpoint_auth_method": client["auth_method"]}

    def remember(self, record):
        self.sensitive.update(v for k, v in record.get("tokens", {}).items() if k in ("access_token", "refresh_token") and v)
        secret = (record.get("client") or {}).get("client_secret")
        if secret:
            self.sensitive.add(secret)

    def create(self, url, redirect, settings, client_secret=""):
        identifier = settings.get("oauth_client")
        if identifier and (client_secret or settings.get("issuer") or settings.get("client_id")
                           or settings.get("client_metadata_url") or settings.get("auth_method") not in (None, "", "none")):
            raise Refused("oauth_client_settings_invalid", 400)
        named_client = self.clients().get(identifier) if identifier else None
        if identifier and not named_client:
            raise Refused("oauth_client_unavailable", 409)
        scope = requested_scope(url, settings.get("scope"))
        ref = secrets.token_hex(32)
        metadata = OAuthClientMetadata(redirect_uris=[redirect], client_name="Agent Gateway", application_type="web",
                                      token_endpoint_auth_method=settings.get("auth_method") or "none",
                                      scope=scope)
        record = {"url": url, "metadata": metadata.model_dump(mode="json"), "tokens": {}, "expires": None,
                  "created": time.time(), "issuer": settings.get("issuer") or None,
                  "requested_scope": scope,
                  "client_metadata_url": settings.get("client_metadata_url") or None}
        if named_client:
            record.update(system_client=identifier, issuer=named_client["issuer"])
            record["metadata"]["token_endpoint_auth_method"] = named_client["auth_method"]
        if settings.get("client_id"):
            if not record["issuer"]:
                raise Refused("oauth_issuer_required", 400)
            https_url(record["issuer"])
            method = settings.get("auth_method") or ("client_secret_post" if client_secret else "none")
            if method not in _CLIENT_METHODS or (method != "none" and not client_secret) or (method == "none" and client_secret):
                raise Refused("oauth_client_settings_invalid", 400)
            record["metadata"]["token_endpoint_auth_method"] = method
            record["client"] = OAuthClientInformationFull(client_id=settings["client_id"], client_secret=client_secret or None,
                issuer=record["issuer"], redirect_uris=[redirect], token_endpoint_auth_method=method).model_dump(mode="json")
        elif client_secret:
            raise Refused("oauth_client_settings_invalid", 400)
        if record["client_metadata_url"]:
            https_url(record["client_metadata_url"])
            if settings.get("client_id") or not urlsplit(record["client_metadata_url"]).path.strip("/"):
                raise Refused("oauth_client_settings_invalid", 400)
        self.records[ref] = record
        self.remember(record)
        return ref

    def get(self, ref, url=None):
        record = self.records.get(ref)
        if record is None or (url is not None and record["url"] != url):
            raise Refused("oauth_reauthorization_required", 401)
        return record

    def save(self, ref):
        record = self.get(ref)
        self.remember(record)
        if ref in self.persisted:
            record.pop("storage_pending", None)
            try:
                self.file.set(ref, json.dumps(record))
            except Exception:
                record["storage_pending"] = True
                raise

    def activate(self, refs):
        for ref in refs:
            record = self.get(ref)
            if ref not in self.persisted:
                self.file.set(ref, json.dumps(record))
                self.persisted.add(ref)

    def discard(self, ref):
        if ref in self.persisted:
            self.file.delete(ref)
            self.persisted.remove(ref)
        self.records.pop(ref, None)
        # A coroutine may hold the old lock; never resurrect a deleted reference.

    def prune(self, refs):
        for ref in list(self.persisted - refs):
            self.discard(ref)

    def auth(self, conn, **kwargs):
        self.get(conn.oauth_ref, conn.url)
        return ManagedOAuth(self, conn.oauth_ref, **kwargs)

    def _http(self):
        return httpx2.AsyncClient(trust_env=False, follow_redirects=False, timeout=10)

    async def revoke(self, ref):
        # Mark locally before the network request, so new calls stop immediately.
        async with self.locks.setdefault(ref, anyio.Lock()):
            record = self.get(ref)
            tokens = copy.deepcopy(record.get("tokens", {}))
            record.update(tokens={}, expires=None, error="oauth_reauthorization_required")
            self.save(ref)
            endpoint = (record.get("authorization_metadata") or {}).get("revocation_endpoint")
            if not endpoint:
                return "unsupported"
            provider = ManagedOAuth(self, ref)
            await provider._initialize()
            status = "revoked"
            try:
                https_url(endpoint)
                async with self._http() as http:
                    for kind in ("refresh_token", "access_token"):
                        if not tokens.get(kind):
                            continue
                        data, headers = provider.context.prepare_token_auth({"token": tokens[kind], "token_type_hint": kind,
                            "client_id": provider.context.client_info.client_id})
                        response = await http.post(endpoint, data=data, headers=headers)
                        if response.status_code != 200:
                            status = "failed"
            except Exception:
                status = "failed"
            return status

    def status(self, ref):
        record = self.records.get(ref)
        if not record:
            return {"error": "oauth_reauthorization_required"}
        return {"error": record.get("error"), "issuer": record.get("issuer"),
                "scope": record.get("tokens", {}).get("scope"), "expires": record.get("expires"),
                "refreshable": bool(record.get("tokens", {}).get("refresh_token"))}


class GrantStorage:
    def __init__(self, vault, ref):
        self.vault, self.ref = vault, ref

    async def get_tokens(self):
        data = self.vault.get(self.ref).get("tokens")
        return OAuthToken.model_validate(data) if data else None

    async def set_tokens(self, tokens):
        record = self.vault.get(self.ref)
        if record.get("system_client") and record.get("requested_scope") and tokens.scope is not None:
            if set(tokens.scope.split()) - set(record["requested_scope"].split()):
                raise Refused("oauth_scope_rejected", 400)
        record["tokens"] = tokens.model_dump(mode="json")
        record["expires"] = time.time() + tokens.expires_in if tokens.expires_in is not None else None
        record.pop("error", None)
        self.vault.save(self.ref)

    async def get_client_info(self):
        data = self.vault.client_info(self.vault.get(self.ref))
        return OAuthClientInformationFull.model_validate(data) if data else None

    async def set_client_info(self, info):
        record = self.vault.get(self.ref)
        if record.get("system_client"):
            raise Refused("oauth_issuer_changed", 400)
        record["client"] = info.model_dump(mode="json")
        self.vault.save(self.ref)


class ManagedOAuth(OAuthClientProvider):
    def __init__(self, vault, ref, *, redirect_handler=None, callback_handler=None):
        self.vault, self.ref = vault, ref
        record = vault.get(ref)
        self.interactive = redirect_handler is not None
        super().__init__(record["url"], OAuthClientMetadata.model_validate(record["metadata"]), GrantStorage(vault, ref),
                         redirect_handler, callback_handler, client_metadata_url=record.get("client_metadata_url"))
        self.context.lock = vault.locks.setdefault(ref, anyio.Lock())

    async def authorize_from_metadata(self, configured_scope: str | None):
        record = self.vault.get(self.ref)
        if not self.interactive or not record.get("system_client"):
            raise Refused("oauth_not_required", 400)
        if not configured_scope or not configured_scope.strip():
            raise Refused("oauth_scope_required", 400)

        resource = record["url"]
        async with self.context.lock, self.vault._http() as http:
            await self._initialize()
            prm = await _discover_metadata(http, build_protected_resource_metadata_discovery_urls(None, resource),
                                           resource, ProtectedResourceMetadata)
            if str(prm.resource) != resource_url_from_server_url(resource):
                raise Refused("oauth_discovery_failed", 400)
            issuer = self._select_authorization_server([str(url) for url in prm.authorization_servers])
            meta = await _discover_metadata(http, build_oauth_authorization_server_metadata_discovery_urls(issuer, resource),
                                            issuer, OAuthMetadata)
            if not issuers_match(issuer, str(meta.issuer)):
                raise Refused("oauth_issuer_changed", 400)
            self.context.protected_resource_metadata = prm
            self.context.oauth_metadata = meta
            self.context.auth_server_url = record["issuer"] = str(meta.issuer)

            if issuers_match(str(meta.issuer), GOOGLE_ISSUER):
                redirect = self.context.redirect_handler

                async def google_redirect(url):
                    target = urlsplit(url)
                    params = dict(parse_qsl(target.query, keep_blank_values=True))
                    params.update(GOOGLE_OFFLINE_PARAMS, prompt="consent")
                    await redirect(target._replace(query=urlencode(params)).geturl())

                self.context.redirect_handler = google_redirect

            request = await self._perform_authorization()
            await self._handle_token_response(await _oauth_control_response(http, request))

    def _select_authorization_server(self, advertised):
        record = self.vault.get(self.ref)
        expected = record.get("issuer")
        if record.get("system_client"):
            if not any(issuers_match(expected, issuer) for issuer in advertised):
                raise Refused("oauth_issuer_changed", 400)
            return expected
        if expected and expected not in advertised:
            raise Refused("oauth_issuer_changed", 400)
        return expected or advertised[0]

    async def _perform_authorization(self):
        record = self.vault.get(self.ref)
        meta = self.context.oauth_metadata
        if not meta:
            raise Refused("oauth_metadata_missing", 400)
        if record.get("system_client") and (not self.context.protected_resource_metadata or not self.context.client_info):
            raise Refused("oauth_issuer_changed", 400)
        if "S256" not in (meta.code_challenge_methods_supported or []):
            raise Refused("oauth_pkce_required", 400)
        https_url(str(meta.authorization_endpoint))
        https_url(str(meta.token_endpoint))
        if record.get("issuer") and record["issuer"] != str(meta.issuer):
            raise Refused("oauth_issuer_changed", 400)
        if record.get("requested_scope"):
            self.context.client_metadata.scope = record["requested_scope"]
        record.update(issuer=str(meta.issuer), authorization_metadata=meta.model_dump(mode="json"),
                      resource_metadata=self.context.protected_resource_metadata.model_dump(mode="json") if self.context.protected_resource_metadata else None)
        self.vault.save(self.ref)
        return await super()._perform_authorization()

    async def _perform_authorization_code_grant(self):
        try:
            return await super()._perform_authorization_code_grant()
        except OAuthFlowError:
            raise Refused("oauth_callback_invalid", 400) from None

    async def _handle_token_response(self, response):
        if response.status_code not in (200, 201):
            raise Refused(self._token_failure(response.content), 400)
        try:
            await super()._handle_token_response(response)
        except Refused:
            raise
        except Exception:
            raise Refused("oauth_invalid_response", 400) from None

    @staticmethod
    def _token_failure(body):
        try:
            code = json.loads(body).get("error")
        except (ValueError, AttributeError):
            code = None
        return {"invalid_client": "oauth_client_rejected", "unauthorized_client": "oauth_client_rejected",
                "invalid_grant": "oauth_code_rejected", "invalid_scope": "oauth_scope_rejected"}.get(code, "oauth_token_rejected")

    async def _auth_flow(self, request):
        https_url(str(request.url), query=True)
        if self.interactive:
            flow = super()._auth_flow(request)
            try:
                outbound = await anext(flow)
                while True:
                    https_url(str(outbound.url), query=True)
                    # No credentialed fallback to a different issuer when discovery fails.
                    record = self.vault.get(self.ref)
                    if record.get("system_client") and outbound is not request and outbound.method == "GET":
                        allowed = record["issuer"] if self.context.protected_resource_metadata else record["url"]
                        if _origin(str(outbound.url)) != _origin(allowed):
                            raise Refused("oauth_issuer_changed", 400)
                    if outbound is not request and outbound.method == "POST":
                        meta = self.context.oauth_metadata
                        if not meta:
                            raise Refused("oauth_metadata_missing", 400)
                        expected = record.get("issuer")
                        if expected and expected != str(meta.issuer):
                            raise Refused("oauth_issuer_changed", 400)
                        if record.get("system_client") and not self.context.client_info:
                            raise Refused("oauth_issuer_changed", 400)
                        if not self.context.client_info:
                            if not meta.registration_endpoint:
                                raise Refused("oauth_client_registration_required", 400)
                            if record["requested_scope"]:
                                self.context.client_metadata.scope = record["requested_scope"]
                                outbound = create_client_registration_request(
                                    meta, self.context.client_metadata, self.context.get_authorization_base_url(record["url"])
                                )
                    response = yield outbound
                    # The MCP transport owns the resource response, which can be
                    # a live event stream. Only buffer OAuth control responses.
                    if outbound is not request:
                        size = response.headers.get("content-length", "")
                        if size.isascii() and size.isdecimal() and (len(size) > 20 or int(size) > _MAX_OAUTH_RESPONSE):
                            raise Refused("oauth_invalid_response", 400)
                        if len(await response.aread()) > _MAX_OAUTH_RESPONSE:
                            raise Refused("oauth_invalid_response", 400)
                    try:
                        outbound = await flow.asend(response)
                    except StopAsyncIteration:
                        break
            finally:
                await flow.aclose()
            if request.method == "POST":
                response.raise_for_status()
            return
        # No browser redirects, new registrations or scope escalation during calls.
        async with self.context.lock:
            record = self.vault.get(self.ref)
            if record.get("storage_pending"):
                self.vault.save(self.ref)
            if record.get("error"):
                raise Refused(record["error"], 401)
            await self._initialize()
            meta = record.get("authorization_metadata")
            self.context.oauth_metadata = OAuthMetadata.model_validate(meta) if meta else None
            prm = record.get("resource_metadata")
            self.context.protected_resource_metadata = ProtectedResourceMetadata.model_validate(prm) if prm else None
            self.context.auth_server_url = record.get("issuer")
            self.context.token_expiry_time = record.get("expires")
            self.context.protocol_version = request.headers.get("MCP-Protocol-Version")
            if not self.context.current_tokens:
                raise Refused("oauth_reauthorization_required", 401)
            if record.get("expires") is not None and record["expires"] <= time.time() + 30:
                if not self.context.can_refresh_token():
                    record["error"] = "oauth_reauthorization_required"
                    self.vault.save(self.ref)
                    raise Refused(record["error"], 401)
                refresh = await self._refresh_token()
                https_url(str(refresh.url))
                response = yield refresh
                if response.status_code != 200:
                    # Network/provider outages remain retryable, invalid grants do not.
                    if response.status_code in (400, 401, 403):
                        reason = self._token_failure(await _read_oauth_body(response))
                        record["error"] = "oauth_reauthorization_required" if reason == "oauth_code_rejected" else reason
                        self.vault.save(self.ref)
                    raise Refused(record.get("error") or "oauth_refresh_failed", 401)
                if not await self._handle_refresh_response(response):
                    raise Refused("oauth_invalid_response", 400)
            self.vault.get(self.ref)  # deletion during a refresh cannot revive the grant
            self._add_auth_header(request)
            response = yield request
            if response.status_code == 401 or (response.status_code == 403 and
                    extract_field_from_www_auth(response, "error") == "insufficient_scope"):
                record["error"] = "oauth_reauthorization_required" if response.status_code == 401 else "oauth_scope_rejected"
                self.vault.save(self.ref)
                raise Refused(record["error"], 401)
            if response.status_code == 403:
                raise Refused("connector_access_denied", 403)
            if request.method == "POST":
                response.raise_for_status()
