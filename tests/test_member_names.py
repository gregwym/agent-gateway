import json
import sys

import anyio
import pytest
import yaml

from helpers import TOKEN_A, TOKEN_HOUSE, agent, prepare
from passkey_helpers import Authenticator, Page, approval_config, request_id_in, wait_for_approval
from service_helpers import free_port
from test_admin import change, login, rpc, setup, state, web_gateway

pytestmark = pytest.mark.anyio


async def prepare_named_members(directory, port):
    raw = approval_config(origin=f'http://localhost:{port}')
    raw['admin'] = {'owner': 'person_a', 'state': 'admin.enc'}
    raw['server']['tool_discovery'] = 'search'
    raw['households'] = [{'id': 'household', 'name': 'Legacy group'},
                         {'id': 'other-household', 'name': 'Other group'}]
    raw['shared'].append('other-household')
    raw['principals'].append('other-household')
    raw['members'] = [{'id': 'person_a', 'name': 'visible-owner', 'household': 'household'},
                      {'id': 'person_b', 'name': 'Other member', 'household': 'other-household'}]
    for client in raw['clients']:
        client['household'] = 'other-household' if client['principal'] == 'person_b' else 'household'
    raw['policy'] = [
        {'clients': ['agent-a'], 'connection': 'notes-a', 'tools': ['a_list_notes'], 'effect': 'allow'},
        {'clients': ['agent-a'], 'connection': 'notes-a', 'tools': ['a_add_note'], 'effect': 'approval_required'},
    ]
    return await prepare(directory, raw)


async def test_admin_id_and_discovered_owner_can_be_used_to_provision_oauth_mcp(tmp_path):
    port = free_port()
    path = await prepare_named_members(tmp_path, port)
    async with web_gateway(tmp_path, path=path, port=port) as (_, http, origin, path):
        key, _ = await setup(http, origin, path)
        view = await state(http)
        member = next(item for item in view['members'] if item['id'] == view['owner'])
        assert 'name' not in member
        assert all('name' not in group for group in view['households'])
        assert key.user_handle == b'person_a'

        async def call(name, arguments):
            result = await rpc(origin, TOKEN_A, 'tools/call', {'name': name, 'arguments': arguments})
            return result.json()['result']

        found = await call('gateway_search_connections', {'query': 'notes-a'})
        connection, = json.loads(found['content'][0]['text'])['connections']
        owner = connection['owner']
        assert owner == member['id'] == 'person_a'
        old = await call('gateway_search_connections', {'query': 'visible-owner'})
        assert not json.loads(old['content'][0]['text'])['connections']

        saved = await change(http, 'permissions/connection', client='agent-a', connection='gateway_config',
                             access='read_write_approval', approver='person_a')
        assert saved.status_code == 200, saved.text

        async def submit(owner):
            return await call('gateway_call_tool', {
                'connection': 'gateway_config', 'tool': 'gateway_config_provision',
                'background': True, 'idempotency_key': f'provision-{owner}', 'arguments': {
                    'kind': 'http_mcp', 'id': 'drive-example', 'url': 'https://drive.example.test/mcp',
                    'auth': 'oauth', 'prepared': True, 'owner': owner,
                },
            })

        for value, error in [('visible-owner', 'unknown_member'), ('person_b', 'outside_household')]:
            rejected = await submit(value)
            assert rejected['isError'] and error in rejected['content'][0]['text']

        long_owner = 'member-' + 'a' * 41
        added = await change(http, 'members/add', id=long_owner)
        assert added.status_code == 200, added.text
        page = Page(origin, origin)
        for identity in (owner, added.json()['id']):
            request = await submit(identity)
            request_id = request_id_in(request['content'][0]['text'])
            status, approval = await page.view(request_id)
            assert status == 200 and approval['status'] == 'pending'
            assert approval['arguments']['owner'] == identity


async def test_member_creation_uses_the_entered_id(tmp_path):
    async with web_gateway(tmp_path) as (gw, http, origin, path):
        await setup(http, origin, path)
        invalid = await change(http, 'members/add', id='Invalid ID')
        assert invalid.status_code == 400 and invalid.json()['error'] == 'invalid_member_name'
        added = await change(http, 'members/add', id='alex', name='Ignored alias')
        assert added.status_code == 200 and added.json()['id'] == 'alex'
        member = next(m for m in (await state(http))['members'] if m['id'] == 'alex')
        assert 'name' not in member
        stored = json.loads(gw.app.state.admin.store.file.get('state'))
        assert next(m for m in stored['config']['members'] if m['id'] == 'alex') == {
            'id': 'alex', 'household': 'household',
        }
        duplicate = await change(http, 'members/add', id='alex')
        assert duplicate.status_code == 400 and duplicate.json()['error'] == 'duplicate_member'


async def test_member_and_group_rename_keep_references_and_original_passkey(tmp_path, monkeypatch):
    async with web_gateway(tmp_path) as (gw, http, origin, path):
        await setup(http, origin, path)
        page = Page(origin, origin)
        key = Authenticator()
        code = gw.gateway.approver.new_enrollment('person_b').split('#', 1)[1]
        assert (await page.decide('enroll', code, key, origin=origin))[0] == 200
        assert key.user_handle == b'person_b'
        revision = (await state(http))['revision']
        refused = await http.post('/admin/api/members/rename', json={
            'revision': revision, 'id': 'person_b', 'name': 'renamed-member',
        })
        assert refused.status_code == 403 and refused.json()['error'] == 'admin_confirmation_required'
        conflict = await change(http, 'members/rename', id='person_b', name='household')
        assert conflict.status_code == 409 and conflict.json()['error'] == 'duplicate_identity'
        assert (await state(http))['revision'] == revision

        store = gw.app.state.admin.store
        save = store.save
        with monkeypatch.context() as patch:
            def refuse_publish(candidate):
                if candidate['revision'] != revision:
                    raise OSError('test publication failure')
                save(candidate)
            patch.setattr(store, 'save', refuse_publish)
            failed = await change(http, 'members/rename', id='person_b', name='renamed-member')
        assert failed.status_code == 500
        assert (await state(http))['revision'] == revision
        assert gw.gateway.approver.passkeys()[-1]['principal'] == 'person_b'
        assert 'pending_passkey_rename' not in store.state

        assert (await change(http, 'members/rename', id='person_b', name='renamed-member')).json()['id'] == 'renamed-member'
        assert (await change(http, 'households/rename', id='household', name='family')).json()['id'] == 'family'
        effective = gw.app.state.runtime.gateway.cfg
        assert 'person_b' not in effective.principals and 'household' not in effective.principals
        assert next(m for m in effective.members if m.id == 'renamed-member').household == 'family'
        assert next(c for c in effective.clients if c.id == 'agent-b').principal == 'renamed-member'
        assert effective.connection('notes-b').owner == 'renamed-member'
        assert effective.connection('notes-house').owner == 'family'
        assert next(k for k in gw.gateway.approver.passkeys() if k['id'] == key.id.hex())['principal'] == 'renamed-member'

        async with agent(origin + '/mcp', TOKEN_HOUSE) as shared:
            request = await shared.call_tool('house_add_note', {'folder': 'family', 'text': 'renamed approver'})
            request_id = request_id_in(request.content[0].text)
            assert (await page.decide('approve', request_id, key, origin=origin))[0] == 200
            assert (await wait_for_approval(shared, request_id)).content[1].text == 'added'


async def test_restart_recovers_interrupted_member_rename(tmp_path):
    port = free_port()
    async with web_gateway(tmp_path, port=port) as (gw, http, origin, path):
        await setup(http, origin, path)
        page = Page(origin, origin)
        key = Authenticator()
        code = gw.gateway.approver.new_enrollment('person_b').split('#', 1)[1]
        assert (await page.decide('enroll', code, key, origin=origin))[0] == 200
        store = gw.app.state.admin.store
        interrupted = store.candidate()
        interrupted['pending_passkey_rename'] = {'old': 'person_b', 'new': 'renamed', 'keys': [key.id.hex()]}
        store.save(interrupted)
        with gw.gateway.approver._db() as db:
            db.execute('UPDATE credentials SET principal=? WHERE id=?', ('renamed', key.id))

    async with web_gateway(tmp_path, path=path, port=port) as (gw, _, origin, _):
        assert 'pending_passkey_rename' not in gw.app.state.admin.store.state
        assert next(item for item in gw.gateway.approver.passkeys() if item['id'] == key.id.hex())['principal'] == 'person_b'
        async with agent(origin + '/mcp', TOKEN_HOUSE) as shared:
            request = await shared.call_tool('house_add_note', {'folder': 'family', 'text': 'recovered approver'})
            request_id = request_id_in(request.content[0].text)
            assert (await page.decide('approve', request_id, key, origin=origin))[0] == 200


async def test_live_administrator_rename_keeps_passkey_and_retires_old_sessions(tmp_path):
    port = free_port()
    async with web_gateway(tmp_path, port=port) as (gw, http, origin, path):
        key, _ = await setup(http, origin, path)
        host_yaml = path.read_bytes()
        view = await state(http)
        change_name = {'id': 'person_a', 'name': 'new-admin', 'revision': view['revision']}
        original_cookie = http.cookies.get('agw_admin')
        assert (await http.post('/admin/api/members/rename', json=change_name)).json()['error'] == 'admin_confirmation_required'
        renamed = await change(http, 'members/rename', id='person_a', name='new-admin')
        assert renamed.status_code == 200 and renamed.json()['sign_in_required'], renamed.text
        assert (await http.get('/admin/api/state', headers={'Cookie': f'agw_admin={original_cookie}'})).status_code == 401
        await login(http, key, origin)
        view = await state(http)
        assert view['owner'] == 'new-admin'
        assert next(c for c in view['connections'] if c['id'] == 'gateway_config')['owner'] == 'new-admin'
        assert next(c for c in view['connections'] if c['id'] == 'notes-a')['owner'] == 'new-admin'
        assert key.user_handle == b'person_a'
        assert path.read_bytes() == host_yaml

    async with web_gateway(tmp_path, path=path, port=port) as (gw, http, origin, _):
        await login(http, key, origin)
        assert (await state(http))['owner'] == 'new-admin'
        command = [sys.executable, '-m', 'agent_gateway.cli', 'admin', '-c', str(path), 'setup', '--rotate']
        setup_again = await anyio.run_process(command, check=False)
        assert setup_again.returncode == 2 and b'already_initialized' in setup_again.stderr
        assert not (tmp_path / 'admin-setup-link').exists()
        recovered_key = Authenticator()
        enroll = await anyio.run_process([
            sys.executable, '-m', 'agent_gateway.cli', 'approval', '-c', str(path), 'enroll', 'new-admin',
        ])
        link = next(line.strip() for line in enroll.stdout.decode().splitlines() if '/approvals/' in line)
        code = link.split('#', 1)[1]
        assert (await Page(origin, origin).decide('enroll', code, recovered_key, origin=origin))[0] == 200
        await login(http, recovered_key, origin)
        added = await change(http, 'members/add', id='person_a')
        assert added.status_code == 200, added.text
        normal_key = Authenticator()
        code = gw.gateway.approver.new_enrollment('person_a').split('#', 1)[1]
        assert (await Page(origin, origin).decide('enroll', code, normal_key, origin=origin))[0] == 200
        begin = (await http.post('/admin/api/auth/begin', json={'action': 'login'})).json()
        denied = await http.post('/admin/api/auth/finish', json={
            'ceremony_id': begin['ceremony_id'], 'response': normal_key.response(begin, origin=origin),
        })
        assert denied.json()['error'] == 'verification_failed'


async def test_administrator_rename_requires_maintenance_for_socket_connections(tmp_path):
    port = free_port()
    raw = approval_config(origin=f'http://localhost:{port}')
    raw['admin'] = {'owner': 'person_a', 'state': 'admin.enc'}
    path = await prepare(tmp_path, raw)
    next(c for c in raw['connections'] if c['id'] == 'notes-a')['socket'] = str(tmp_path / 'connector.sock')
    path.write_text(yaml.safe_dump(raw))
    async with web_gateway(tmp_path, path=path, port=port) as (_, http, origin, _):
        await setup(http, origin, path)
        denied = await change(http, 'members/rename', id='person_a', name='new-admin')
        assert denied.status_code == 409 and denied.json()['error'] == 'rename_requires_host'
        assert (await state(http))['owner'] == 'person_a'


async def test_stopped_administrator_rename_keeps_original_passkey(tmp_path):
    port = free_port()
    async with web_gateway(tmp_path, port=port) as (gw, http, origin, path):
        key, _ = await setup(http, origin, path)
        assert (await change(http, 'settings/language', language='zh-CN')).status_code == 200
        with gw.gateway.approver._db(write=False) as db:
            ddl = [row['sql'] for row in db.execute("SELECT sql FROM sqlite_master WHERE type='table' ORDER BY name")]
    original = path.read_text()
    raw = yaml.safe_load(original)
    raw['admin']['owner'] = 'new-admin'
    raw['principals'] = ['new-admin' if name == 'person_a' else name for name in raw['principals']]
    for entry in raw['clients']:
        if entry.get('principal') == 'person_a':
            entry['principal'] = 'new-admin'
    for entry in raw['connections']:
        if entry['owner'] == 'person_a':
            entry['owner'] = 'new-admin'
        if entry.get('env', {}).get('DEMO_ACCOUNT') == 'person_a':
            entry['env']['DEMO_ACCOUNT'] = 'new-admin'
    for entry in raw['policy']:
        entry['principals'] = ['new-admin' if name == 'person_a' else name for name in entry['principals']]
    updated = path.with_name('updated.yaml')
    updated.write_text(yaml.safe_dump(raw))
    command = [sys.executable, '-m', 'agent_gateway.cli', 'admin', '-c', str(path), 'rename',
               'member', 'person_a', 'new-admin', '--updated-config', str(updated)]
    report = json.loads((await anyio.run_process(command)).stdout)
    assert 'admin' in report['host_fields'] and path.read_text() == original
    await anyio.run_process([*command, '--write'])
    assert yaml.safe_load(path.read_text())['admin']['owner'] == 'new-admin'
    async with web_gateway(tmp_path, path=path, port=port) as (gw, http, origin, path):
        await login(http, key, origin)
        view = await state(http)
        assert view['owner'] == 'new-admin' and view['language'] == 'zh-CN'
        assert key.user_handle == b'person_a'
        assert not any(member['id'] == 'person_a' for member in view['members'])
        assert next(k for k in view['passkeys'] if k['id'] == key.id.hex())['principal'] == 'new-admin'
        assert (await change(http, 'members/add', id='confirmed')).status_code == 200
        assert (await change(http, 'members/enroll', id='confirmed')).status_code == 200
        with gw.gateway.approver._db(write=False) as db:
            assert [row['sql'] for row in db.execute("SELECT sql FROM sqlite_master WHERE type='table' ORDER BY name")] == ddl
