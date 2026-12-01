"""Long administrator sessions and the passkey gate, through the HTTP API."""
import sqlite3
import time
from types import SimpleNamespace

import httpx2
import pytest
from pydantic import ValidationError

from agent_gateway import admin_auth
from agent_gateway.config import AdminCfg
from passkey_helpers import Authenticator
from test_admin import admin_post, change, login, setup, state, web_gateway

pytestmark = pytest.mark.anyio
DURATION = 34560000


def test_session_default_and_limit():
    assert AdminCfg(state='admin.enc').session_seconds == DURATION
    assert AdminCfg(state='admin.enc', session_seconds=1800).session_seconds == 1800
    with pytest.raises(ValidationError):
        AdminCfg(state='admin.enc', session_seconds=DURATION + 1)


async def test_long_session_is_fixed_and_logout_all_revokes_every_device(tmp_path, monkeypatch):
    async with web_gateway(tmp_path) as (gw, http, origin, path):
        key, _ = await setup(http, origin, path)
        reply = await login(http, key, origin)
        assert 'Max-Age=34560000' in reply.headers['set-cookie']
        token = http.cookies.get('agw_admin')
        with sqlite3.connect(path.parent / 'approvals.sqlite') as db:
            expiry = db.execute('SELECT expires FROM admin_sessions WHERE id=?', (admin_auth.digest(token),)).fetchone()[0]
        now = int(time.time())
        assert abs(expiry - now - DURATION) < 5
        async with httpx2.AsyncClient(base_url=origin, headers={'Origin': origin}) as other:
            await login(other, key, origin)
            assert (await other.get('/admin/api/state')).status_code == 200
            # A session still works after 399 days; reading does not extend its expiry.
            monkeypatch.setattr(admin_auth, 'time', SimpleNamespace(time=lambda: now + 399 * 86400))
            assert (await http.get('/admin/api/state')).status_code == 200
            with sqlite3.connect(path.parent / 'approvals.sqlite') as db:
                assert db.execute('SELECT expires FROM admin_sessions WHERE id=?', (admin_auth.digest(token),)).fetchone()[0] == expiry
            pending = await http.post('/admin/api/members/add', json={'revision': (await state(http))['revision'], 'id': 'waiting'})
            assert pending.status_code == 403 and pending.json()['error'] == 'admin_confirmation_required'
            with sqlite3.connect(path.parent / 'approvals.sqlite') as db:
                assert db.execute('SELECT count(*) FROM admin_confirmations').fetchone()[0] == 1
            response = await http.post('/admin/api/auth/logout-all', json={})
            assert response.status_code == 200 and 'Max-Age=0' in response.headers['set-cookie']
            assert (await http.get('/admin/api/state')).status_code == 401
            assert (await other.get('/admin/api/state')).status_code == 401
            with sqlite3.connect(path.parent / 'approvals.sqlite') as db:
                assert db.execute('SELECT count(*) FROM admin_sessions').fetchone()[0] == 0
                assert db.execute('SELECT count(*) FROM admin_confirmations').fetchone()[0] == 0


async def test_nine_previously_unguarded_writes_require_fresh_passkey(tmp_path):
    requests = [
        ('members/add', {'id': 'alice'}), ('members/remove', {'id': 'person_b'}),
        ('clients/rename', {'id': 'agent-a', 'name': 'renamed'}), ('clients/revoke', {'id': 'agent-a'}),
        ('connections/rename', {'id': 'notes-a', 'name': 'renamed'}), ('connections/remove', {'id': 'notes-a'}),
        ('oauth/revoke', {'id': 'notes-a'}), ('permissions/save', {'client': 'agent-a', 'connection': 'notes-a', 'tool': 'a_list_notes', 'effect': 'deny'}),
        ('permissions/connection', {'client': 'agent-a', 'connection': 'notes-a', 'access': 'none'}),
        ('web-operation-rules/decide', {'id': 'pending', 'decision': 'reject'}),
    ]
    async with web_gateway(tmp_path) as (_, http, origin, path):
        await setup(http, origin, path)
        revision = (await state(http))['revision']
        for operation, body in requests:
            response = await http.post('/admin/api/' + operation, json={'revision': revision, **body})
            assert response.status_code == 403, (operation, response.text)
            assert response.json()['error'] == 'admin_confirmation_required'
        assert (await state(http))['revision'] == revision
        assert (await change(http, 'members/add', id='alice')).status_code == 200
        assert (await change(http, 'members/remove', id='alice')).status_code == 200
        assert (await change(http, 'permissions/save', client='agent-a', connection='notes-a', tool='a_list_notes', effect='deny')).status_code == 200
        assert (await change(http, 'permissions/connection', client='agent-a', connection='notes-a', access='none')).status_code == 200
        assert (await change(http, 'settings/language', language='zh-CN')).status_code == 200


async def test_removing_a_passkey_ends_the_sessions_it_signed_in(tmp_path):
    async with web_gateway(tmp_path) as (_, http, origin, path):
        await setup(http, origin, path)
        link = (await admin_post(http, 'members/enroll', json={'id': 'person_a'})).json()['url']
        second = Authenticator()
        start = (await http.post('/approvals/api/begin', json={'action': 'enroll', 'target': link.split('#')[1]})).json()
        assert (await http.post('/approvals/api/finish', json={'ceremony_id': start['ceremony_id'],
                                                               'response': second.response(start, origin=origin)})).status_code == 200
        async with httpx2.AsyncClient(base_url=origin, headers={'Origin': origin}) as other:
            await login(other, second, origin)
            assert (await other.get('/admin/api/state')).status_code == 200
            assert (await admin_post(http, 'passkeys/remove', json={'id': second.id.hex()})).status_code == 200
            assert (await other.get('/admin/api/state')).status_code == 401
            assert (await http.get('/admin/api/state')).status_code == 200


@pytest.mark.browser
async def test_browser_session_survives_reopening_and_signs_out_all_devices(tmp_path):
    driver_module = pytest.importorskip("playwright.async_api")
    async with web_gateway(tmp_path) as (_, http, origin, path):
        async with driver_module.async_playwright() as driver:
            browser = await driver.chromium.launch()
            try:
                context = await browser.new_context(locale="en-US")
                page = await context.new_page()
                cdp = await context.new_cdp_session(page)
                await cdp.send("WebAuthn.enable")
                await cdp.send("WebAuthn.addVirtualAuthenticator", {"options": {
                    "protocol": "ctap2", "transport": "internal", "hasResidentKey": True,
                    "hasUserVerification": True, "isUserVerified": True, "automaticPresenceSimulation": True}})
                await page.goto((path.parent / "admin-setup-link").read_text().strip())
                await page.get_by_role("button", name="Create administrator passkey", exact=True).click()
                await page.get_by_role("link", name="Settings", exact=True).click()
                stored = await context.storage_state()
                cookie = next(item for item in stored["cookies"] if item["name"] == "agw_admin")
                assert cookie["expires"] > time.time() + 399 * 86400
                await context.close()
                context = await browser.new_context(locale="en-US", storage_state=stored)
                page = await context.new_page()
                await page.goto(origin + "/admin/settings")
                await driver_module.expect(page.get_by_role("heading", name="Settings", exact=True)).to_be_visible()
                # This device and a copied old cookie must both lose access.
                assert (await http.get('/admin/api/state', headers={'Cookie': 'agw_admin=' + cookie['value']})).status_code == 200
                await page.get_by_role("button", name="Sign out all devices", exact=True).click()
                await page.get_by_role("dialog", name="Sign out all devices?").get_by_role("button", name="Confirm", exact=True).click()
                await driver_module.expect(page.get_by_role("button", name="Sign in with passkey", exact=True)).to_be_visible()
                assert (await http.get('/admin/api/state', headers={'Cookie': 'agw_admin=' + cookie['value']})).status_code == 401
            finally:
                await browser.close()
