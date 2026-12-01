"""Google web consent with actual state/PKCE/session handling and a fake provider."""
import json
from urllib.parse import parse_qs, urlsplit

import httpx2
import pytest

from agent_gateway.admin_oauth import AUTHORIZE, PROFILE, SCOPE, TOKEN
from agent_gateway.gmail_scopes import MODIFY_SCOPE, ORGANIZE_TOOLS, SCOPES, SEND_SCOPE
from helpers import prepare
from passkey_helpers import approval_config
from service_helpers import free_port
from test_admin import change, login, setup, state, web_gateway

pytestmark = pytest.mark.anyio


@pytest.mark.parametrize('failure,expected', [
    ('invalid_client', 'oauth_client_rejected'), ('invalid_grant', 'oauth_code_rejected'),
    ('network', 'oauth_network_failed'), ('timeout', 'oauth_timeout'), ('profile', 'oauth_profile_forbidden'),
])
async def test_google_failures_report_the_specific_step_without_provider_text(tmp_path, failure, expected):
    async with web_gateway(tmp_path) as (gw, http, origin, path):
        await setup(http, origin, path)
        query = await start(http)
        def handle(request):
            if failure == 'network':
                raise httpx2.ConnectError('private-provider-detail')
            if failure == 'timeout':
                raise httpx2.ReadTimeout('private-provider-detail')
            if failure == 'profile' and str(request.url) == TOKEN:
                return httpx2.Response(200, json={'access_token': 'private-access-token', 'scope': SCOPE, 'refresh_token': 'private-refresh'})
            return httpx2.Response(403 if failure == 'profile' else 400,
                                   json={'error': failure, 'error_description': 'private-provider-detail'})
        gw.app.state.admin.google._http = lambda: httpx2.AsyncClient(transport=httpx2.MockTransport(handle), trust_env=False)
        flow = query['state'][0]
        assert (await http.get('/admin/oauth/google/callback', params={'state': flow, 'code': 'fake-code'})).status_code == 303
        response = await http.post('/admin/api/oauth/complete', json={'id': flow})
        assert response.status_code == 400 and response.json()['error'] == expected
        assert 'private-' not in response.text + gw.audit_text()


@pytest.mark.parametrize('status,field,reason,expected', [
    (403, 'details', 'SERVICE_DISABLED', 'oauth_profile_api_disabled'),
    (403, 'errors', 'accessNotConfigured', 'oauth_profile_api_disabled'),
    (403, 'errors', 'domainPolicy', 'oauth_profile_domain_policy'),
    (403, 'details', 'ACCESS_TOKEN_SCOPE_INSUFFICIENT', 'oauth_profile_scope_rejected'),
    (403, 'errors', 'dailyLimitExceeded', 'oauth_profile_project_quota'),
    (403, 'errors', 'userRateLimitExceeded', 'oauth_profile_rate_limit'),
    (400, 'errors', 'failedPrecondition', 'oauth_profile_mailbox_unavailable'),
    (401, None, None, 'oauth_profile_token_rejected'),
    (403, 'details', 'private-new-reason', 'oauth_profile_forbidden'),
    (429, None, None, 'oauth_profile_rate_limit'),
    (503, None, None, 'oauth_profile_unavailable'),
])
async def test_google_profile_reports_the_provider_reason_in_organize_mode(tmp_path, status, field, reason, expected):
    async with web_gateway(tmp_path) as (gw, http, origin, path):
        await setup(http, origin, path)
        query = await start(http, 'read_organize')

        def handle(request):
            if str(request.url) == TOKEN:
                return httpx2.Response(200, json={'access_token': 'private-access-token',
                                                   'scope': MODIFY_SCOPE, 'refresh_token': 'private-refresh'})
            assert str(request.url) == PROFILE
            if not field:
                return httpx2.Response(status, text='private-non-json-error')
            error = {'message': 'private-raw-message', field: [
                {'reason': reason, 'metadata': {'consumer': 'private-project'}}]}
            return httpx2.Response(status, json={'error': error})

        gw.app.state.admin.google._http = lambda: httpx2.AsyncClient(transport=httpx2.MockTransport(handle))
        flow = query['state'][0]
        callback = await http.get('/admin/oauth/google/callback', params={'state': flow, 'code': 'fake-code'})
        assert callback.status_code == 303
        response = await http.post('/admin/api/oauth/complete', json={'id': flow})
        assert response.status_code == 400 and response.json() == {'error': expected}
        assert 'private-' not in response.text + gw.audit_text()
        assert not any(c['id'] == 'google-mail' for c in (await state(http))['connections'])


async def start(http, access='read'):
    reply = await change(http, 'oauth/start', kind='gmail', id='google-mail', owner='person_a',
                         settings={'client_id':'test-web-client', 'gmail_access': access}, credentials={'client_secret':'very-secret-client'})
    assert reply.status_code == 200, reply.text
    url = reply.json()['url']
    assert url.startswith(AUTHORIZE)
    assert 'very-secret-client' not in url
    query = parse_qs(urlsplit(url).query)
    assert set(query['scope'][0].split()) == set(SCOPES[access])
    assert query['access_type'] == ['offline']
    assert query['code_challenge_method'] == ['S256']
    return query


def provider(google, query, *, scope=SCOPE, refresh='google-private-refresh'):
    calls = []
    def handle(request):
        calls.append(request)
        if str(request.url) == TOKEN:
            form = parse_qs(request.content.decode())
            assert form['client_id'] == ['test-web-client']
            assert form['client_secret'] == ['very-secret-client']
            assert form['code'] == ['fake-code']
            assert form['redirect_uri'] == query['redirect_uri']
            import hashlib
            from fido2.utils import websafe_encode
            assert websafe_encode(hashlib.sha256(form['code_verifier'][0].encode()).digest()) == query['code_challenge'][0]
            return httpx2.Response(200, json={'access_token':'fake-access', 'scope':scope, 'refresh_token':refresh})
        assert str(request.url) == PROFILE
        assert request.headers['Authorization'] == 'Bearer fake-access'
        return httpx2.Response(200, json={'emailAddress':'owner@example.test'})
    google._http = lambda: httpx2.AsyncClient(transport=httpx2.MockTransport(handle))
    return calls


async def test_google_consent_is_session_bound_reviewed_and_never_echoes_credentials(tmp_path):
    async with web_gateway(tmp_path) as (gw, http, origin, path):
        key, _ = await setup(http, origin, path)
        query = await start(http)
        flow = query['state'][0]
        calls = provider(gw.app.state.admin.google, query)
        # Google redirects cross-site, without the Strict administrator cookie.
        async with httpx2.AsyncClient(base_url=origin) as outsider:
            bad = await outsider.get('/admin/oauth/google/callback', params={'state':'guess','code':'fake-code'})
            assert bad.status_code == 409 and not calls
            returned = await outsider.get('/admin/oauth/google/callback', params={'state':flow,'code':'fake-code'})
            assert returned.status_code == 303 and len(calls) == 2
            assert 'google-private-refresh' not in returned.text + str(returned.headers)
            assert (await outsider.get('/admin/oauth/google/callback', params={'state':flow,'code':'fake-code'})).status_code == 409
        # A second, valid login is still not the session that started this flow.
        async with httpx2.AsyncClient(base_url=origin, headers={'Origin':origin}) as second:
            await login(second, key, origin)
            assert (await second.post('/admin/api/oauth/complete', json={'id':flow})).status_code == 403
        saved = await http.post('/admin/api/oauth/complete', json={'id':flow})
        assert saved.status_code == 200, saved.text
        assert saved.json()['saved'] and saved.json()['google_account'] == 'owner@example.test'
        assert 'google-private-refresh' not in saved.text
        conn = next(c for c in (await state(http))['connections'] if c['id'] == 'google-mail')
        assert conn['mailbox'] == {'email':'owner@example.test'}
        assert 'google-private-refresh' not in json.dumps(await state(http)) + gw.audit_text()
        assert b'google-private-refresh' not in (tmp_path / 'admin.enc').read_bytes()


@pytest.mark.parametrize('scope,refresh,error', [
    (SCOPE + ' https://mail.google.com/', 'refresh', 'gmail_readonly_required'),
    (SCOPE, '', 'oauth_refresh_token_missing'),
])
async def test_google_rejects_extra_permissions_and_missing_refresh(tmp_path, scope, refresh, error):
    async with web_gateway(tmp_path) as (gw, http, origin, path):
        await setup(http, origin, path)
        query = await start(http)
        provider(gw.app.state.admin.google, query, scope=scope, refresh=refresh)
        flow = query['state'][0]
        assert (await http.get('/admin/oauth/google/callback', params={'state':flow,'code':'fake-code'})).status_code == 303
        result = await http.post('/admin/api/oauth/complete', json={'id':flow})
        assert result.status_code == 400 and result.json()['error'] == error
        assert (await state(http))['revision'] == 0


async def test_google_flow_expires_on_logout_or_config_change(tmp_path):
    async with web_gateway(tmp_path) as (gw, http, origin, path):
        key, _ = await setup(http, origin, path)
        query = await start(http)
        calls = provider(gw.app.state.admin.google, query)
        await http.post('/admin/api/auth/logout', json={})
        assert (await http.get('/admin/oauth/google/callback', params={'state':query['state'][0],'code':'fake-code'})).status_code == 401
        assert not calls
        await login(http, key, origin)
        query = await start(http)
        provider(gw.app.state.admin.google, query)
        await change(http, 'members/add', id='new-member')
        await http.get('/admin/oauth/google/callback', params={'state':query['state'][0],'code':'fake-code'})
        assert (await http.post('/admin/api/oauth/complete', json={'id':query['state'][0]})).status_code == 409


async def test_gmail_scope_changes_drop_send_grants_until_explicitly_restored(tmp_path):
    async with web_gateway(tmp_path) as (gw, http, origin, path):
        await setup(http, origin, path)

        async def authorize(access, returned_scope):
            query = await start(http, access)
            provider(gw.app.state.admin.google, query, scope=returned_scope, refresh=f'private-refresh-{access}')
            flow = query['state'][0]
            assert (await http.get('/admin/oauth/google/callback', params={'state': flow, 'code': 'fake-code'})).status_code == 303
            return await http.post('/admin/api/oauth/complete', json={'id': flow})

        async def connection():
            return next(c for c in (await state(http))['connections'] if c['id'] == 'google-mail')

        rejected = await authorize('read_send', SCOPE)
        assert rejected.status_code == 400 and rejected.json()['error'] == 'gmail_scope_mismatch'
        assert (await state(http))['revision'] == 0
        assert (await authorize('read_send', f'{SCOPE} {SEND_SCOPE}')).status_code == 200
        conn = await connection()
        assert conn['settings']['gmail_access'] == 'read_send'
        send = next(t for t in conn['tools'] if t['upstream'] == 'send_message')
        assert send['access'] == 'write' and send['permissions']['agent-a'] == 'deny'

        allowed = await change(http, 'permissions/connection', client='agent-a', connection='google-mail', access='read_write')
        assert allowed.status_code == 200, allowed.text
        conn = await connection()
        assert next(t for t in conn['tools'] if t['upstream'] == 'send_message')['permissions']['agent-a'] == 'approval_required'

        assert (await authorize('read', SCOPE)).status_code == 200
        conn = await connection()
        assert conn['settings']['gmail_access'] == 'read'
        assert all(t['upstream'] != 'send_message' for t in conn['tools'] + conn['available_tools'])
        assert conn['access']['agent-a'] == 'read'

        assert (await authorize('read_send', f'{SEND_SCOPE} {SCOPE}')).status_code == 200
        send = next(t for t in (await connection())['tools'] if t['upstream'] == 'send_message')
        assert send['permissions']['agent-a'] == 'deny'


async def test_gmail_organize_scope_does_not_auto_grant_tools_or_expose_send(tmp_path):
    async with web_gateway(tmp_path) as (gw, http, origin, path):
        await setup(http, origin, path)
        organize = {name for name, _ in ORGANIZE_TOOLS}

        async def authorize(access):
            query = await start(http, access)
            provider(gw.app.state.admin.google, query, scope=" ".join(SCOPES[access]), refresh=f"fake-refresh-{access}")
            flow = query['state'][0]
            assert (await http.get('/admin/oauth/google/callback', params={'state': flow, 'code': 'fake-code'})).status_code == 303
            saved = await http.post('/admin/api/oauth/complete', json={'id': flow})
            assert saved.status_code == 200, saved.text
            return {t['upstream']: t for t in next(c for c in (await state(http))['connections'] if c['id'] == 'google-mail')['tools']}

        tools = await authorize('read_organize')
        assert SCOPES['read_organize'] == (MODIFY_SCOPE,)
        assert organize <= tools.keys() and 'send_message' not in tools
        assert all(tools[name]['access'] == 'write' and tools[name]['permissions']['agent-a'] == 'deny' for name in organize)
        assert (await change(http, 'permissions/connection', client='agent-a', connection='google-mail', access='read_write')).status_code == 200
        tools = await authorize('read_organize_send')
        assert tools['send_message']['permissions']['agent-a'] == 'deny'
        assert all(tools[name]['permissions']['agent-a'] == 'approval_required' for name in organize)
        tools = await authorize('read_send')
        assert not (organize & tools.keys())
        assert tools['send_message']['permissions']['agent-a'] == 'deny'
        tools = await authorize('read_organize')
        assert 'send_message' not in tools and all(tools[name]['permissions']['agent-a'] == 'deny' for name in organize)


@pytest.mark.parametrize("already_pooled", [True, False])
async def test_gmail_default_keeps_system_client_and_retires_duplicate_at_startup(tmp_path, already_pooled):
    port = free_port()
    raw = approval_config(origin=f"http://localhost:{port}")
    raw["admin"] = {"owner": "person_a", "state": "admin.enc"}
    path = await prepare(tmp_path, raw)
    async with web_gateway(tmp_path, path=path, port=port) as (gw, http, origin, _):
        key, _ = await setup(http, origin, path)
        store = gw.app.state.admin.store
        previous = store.candidate()
        previous["gmail_client"] = {"client_id": "test-web-client", "client_secret": "very-secret-client"}
        if already_pooled:
            previous["oauth_clients"] = {"gmail": {**previous["gmail_client"], "issuer": "https://accounts.google.com", "auth_method": "client_secret_post"}}
            previous["gmail_oauth_client"] = "gmail"
        store.save(previous)

    async with web_gateway(tmp_path, path=path, port=port) as (gw, http, origin, _):
        await login(http, key, origin)
        current = await state(http)
        assert current["oauth_clients"] == [{"id": "gmail", "issuer": "https://accounts.google.com",
                                             "auth_method": "client_secret_post"}]
        assert current["gmail_oauth"]["default"] == "gmail"
        assert "very-secret-client" not in json.dumps(current)
        args = {"kind": "gmail", "id": "google-mail", "owner": "person_a"}
        for settings in ({"oauth_client": "gmail"}, {}):
            reply = await change(http, "oauth/start", **args, settings=settings)
            assert reply.status_code == 200, reply.text
            query = parse_qs(urlsplit(reply.json()["url"]).query)
            assert query["client_id"] == ["test-web-client"]
            assert query["redirect_uri"] == [origin + "/admin/oauth/google/callback"]
        response = await change(http, "oauth-clients/save", id="unrelated", issuer="https://example.test",
                                client_id="other-client", client_secret="other-secret")
        assert response.status_code == 200, response.text
        denied = await change(http, "oauth/start", **args, settings={"oauth_client": "unrelated"})
        assert denied.status_code == 409
        persisted = json.loads(gw.app.state.admin.store.file.get("state"))
        assert "gmail_client" not in persisted
        assert b"very-secret-client" not in (tmp_path / "admin.enc").read_bytes()
        duplicate = await change(http, "oauth-clients/save", id="gmail-copy", issuer="https://accounts.google.com",
                                 **previous["gmail_client"])
        assert duplicate.status_code == 200
        renamed = await change(http, "oauth-clients/rename", id="gmail", name="renamed-gmail")
        assert renamed.status_code == 200

    async with web_gateway(tmp_path, path=path, port=port) as (_, http, origin, _):
        await login(http, key, origin)
        view = await state(http)
        assert view["gmail_oauth"]["default"] == "renamed-gmail"
        assert {row["id"] for row in view["oauth_clients"]} == {"renamed-gmail", "gmail-copy", "unrelated"}
        reply = await change(http, "oauth/start", **args, settings={})
        assert reply.status_code == 200, reply.text
        assert parse_qs(urlsplit(reply.json()["url"]).query)["client_id"] == ["test-web-client"]


async def test_delete_default_client_requires_passkey_and_keeps_gmail_connection_credentials(tmp_path):
    async with web_gateway(tmp_path) as (gw, http, origin, path):
        key, _ = await setup(http, origin, path)
        assert (await change(http, 'settings/gmail-oauth', client_id='test-web-client', client_secret='very-secret-client')).status_code == 200
        query = await start(http)
        flow = query['state'][0]
        provider(gw.app.state.admin.google, query)
        assert (await http.get('/admin/oauth/google/callback', params={'state': flow, 'code': 'fake-code'})).status_code == 303
        assert (await http.post('/admin/api/oauth/complete', json={'id': flow})).status_code == 200
        controller = gw.app.state.admin
        identifier = controller.store.state['gmail_oauth_client']
        conn = controller.runtime.gateway.cfg.connection('google-mail')
        from agent_gateway.admin_oauth import saved_gmail_client
        before = saved_gmail_client(conn, controller.runtime.gateway.secrets)
        assert before['client_secret'] == 'very-secret-client'
        denied = await http.post('/admin/api/oauth-clients/remove', json={'revision': controller.store.state['revision'], 'id': identifier})
        assert denied.status_code == 403 and denied.json()['error'] == 'admin_confirmation_required'
        assert identifier in controller.store.state['oauth_clients']
        response = await change(http, 'oauth-clients/remove', id=identifier)
        assert response.status_code == 200, response.text
        assert not controller.store.state.get('gmail_oauth_client')
        assert not controller.store.state['oauth_clients']
        assert 'gmail_client' not in controller.store.state
        conn = controller.runtime.gateway.cfg.connection('google-mail')
        assert saved_gmail_client(conn, controller.runtime.gateway.secrets) == before
        assert not list(tmp_path.glob('admin.enc.*'))
    async with web_gateway(tmp_path, path=path, port=int(urlsplit(origin).port)) as (gw, http, origin, _):
        await login(http, key, origin)
        assert (await state(http))['oauth_clients'] == []
        assert (await state(http))['gmail_oauth']['default'] is None
        controller = gw.app.state.admin
        conn = controller.runtime.gateway.cfg.connection('google-mail')
        assert saved_gmail_client(conn, controller.runtime.gateway.secrets) == before
