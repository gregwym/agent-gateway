"""Household ownership is independent of per-Agent access and human approval."""
import copy
import json

import pytest
from pydantic import ValidationError

from agent_gateway.admin_config import ManagedStore
from agent_gateway.audit import Audit
from agent_gateway.cli import resolve_secrets
from agent_gateway.config import Config, load_config
from agent_gateway.credentials import EncryptedFileStore
from agent_gateway.lock import Lock
from agent_gateway.policy import Policy
from agent_gateway.server import Gateway
from helpers import TOKEN_A, TOKEN_HOUSE, base_config, prepare
from passkey_helpers import Page, approval_config, request_id_in
from test_admin import change, rpc, setup, state, web_gateway

pytestmark = pytest.mark.anyio


async def test_host_projection_preserves_every_effect_and_token(tmp_path):
    raw = approval_config()
    raw['admin'] = {'owner': 'person_a', 'state': 'admin.enc'}
    raw['policy'].append({'principals': ['person_a'], 'connection': 'notes-a',
                          'tools': ['a_get_note'], 'effect': 'deny'})
    raw['clients'].append({**raw['clients'][0], 'id': 'another-agent', 'token_sha256': '7' * 64})
    path = await prepare(tmp_path, raw)
    cfg = load_config(path)
    gateway = Gateway(cfg, Lock.load(cfg.lock_file), resolve_secrets(cfg), Audit(None))
    store = ManagedStore(gateway)
    migrated, _, _ = store.effective(store.state)
    assert store.state['revision'] == 0 and store.state['schema'] == 2
    assert 'display_names' not in store.state
    assert next(m for m in store.state['config']['members'] if m['id'] == 'person_a') == {
        'id': 'person_a', 'household': 'household',
    }
    assert {m.household for m in migrated.members} == {'household'}
    assert [(c.id, c.subject, c.token_sha256) for c in migrated.clients] == [(c.id, c.subject, c.token_sha256) for c in cfg.clients]
    old_policy, new_policy = Policy(cfg), Policy(migrated)
    for c in cfg.clients:
        for conn in cfg.connections:
            assert cfg.approvers_of(conn) == migrated.approvers_of(conn)
            for tool in conn.tools:
                assert old_policy.effect(c.subject, tool.name, c.id) == new_policy.effect(c.subject, tool.name, c.id)
    store.save(store.candidate())
    restarted = ManagedStore(gateway)
    assert restarted.state == store.state
    # A host file can also start directly in the household format, with no web overrides.
    modern_base = migrated.model_copy(update={'admin': migrated.admin.model_copy(update={'state': tmp_path / 'modern.enc'})})
    fresh = ManagedStore(Gateway(modern_base, Lock.load(cfg.lock_file), resolve_secrets(cfg), Audit(None)))
    assert fresh.effective(fresh.candidate())[0].principals == migrated.principals


async def test_agents_in_one_household_never_inherit_each_others_grants(tmp_path):
    async with web_gateway(tmp_path) as (gw, http, origin, path):
        key, _ = await setup(http, origin, path)
        tokens = {}
        for name in ('one', 'two'):
            response = await change(http, 'clients/create', id=name, household='household')
            assert response.status_code == 200, response.text
            tokens[name] = response.json()['token']
            assert {t['name'] for t in (await rpc(origin, tokens[name])).json()['result']['tools']} == {'gateway_call_tool'}
        grant = await change(http, 'permissions/save', client='one', connection='notes-a', tool='a_list_notes', effect='allow')
        assert grant.status_code == 200, grant.text
        assert {t['name'] for t in (await rpc(origin, tokens['one'])).json()['result']['tools']} == {'a_list_notes', 'gateway_call_tool'}
        assert {t['name'] for t in (await rpc(origin, tokens['two'])).json()['result']['tools']} == {'gateway_call_tool'}
        denied = (await rpc(origin, tokens['two'], 'tools/call', {'name': 'a_list_notes', 'arguments': {}})).json()
        assert denied['error']['code'] == -32602
        # A household Agent can request a personal tool, but only its owner approves.
        assert (await change(http, 'permissions/save', client='one', connection='notes-a', tool='a_add_note', effect='approval_required')).status_code == 200
        arguments = {'folder': 'inbox', 'text': 'owner approved for a household Agent'}
        pending = (await rpc(origin, tokens['one'], 'tools/call', {'name': 'a_add_note', 'arguments': arguments})).json()
        request_id = request_id_in(pending['result']['content'][0]['text'])
        page = Page(origin, origin)
        view = (await page.view(request_id))[1]
        assert view['client'] == 'one' and view['owner'] == 'person_a' and view['approvers'] == ['person_a']
        assert (await page.decide('approve', request_id, key, origin=origin))[0] == 200
        result = (await rpc(origin, tokens['one'], 'tools/call', {'name': 'gateway_call_tool',
                                                               'arguments': {'idempotency_key': request_id}})).json()
        assert result['result']['structuredContent']['status'] == 'succeeded'
        assert (await change(http, 'clients/revoke', id='one')).status_code == 200
        assert (await rpc(origin, tokens['one'])).status_code == 401
        recreated = await change(http, 'clients/create', id='one', household='household')
        assert {t['name'] for t in (await rpc(origin, recreated.json()['token'])).json()['result']['tools']} == {'gateway_call_tool'}
        response = await change(http, 'members/add', id='alex', household='household')
        assert response.status_code == 200
        member = next(m for m in (await state(http))['members'] if m['id'] == 'alex')
        assert member['household'] == 'household'
        assert (await change(http, 'members/add', name='Fake shared', shared=True)).json()['error'] == 'shared_identity_removed'


def test_household_relationships_bound_grants_and_shared_approvers():
    raw = base_config()
    raw.pop('principals'); raw.pop('shared')
    raw['households'] = [{'id': 'household'}, {'id': 'other'}]
    raw['members'] = [{'id': 'person_a', 'household': 'household'},
                      {'id': 'person_b', 'household': 'other'}]
    for client in raw['clients']:
        client['household'] = 'other' if client['principal'] == 'person_b' else 'household'
    raw['policy'] = [{'clients': ['agent-a'], 'connection': 'notes-a', 'tools': ['a_list_notes'], 'effect': 'allow'}]
    cfg = Config.model_validate(raw)
    assert cfg.approvers_of(cfg.connection('notes-house')) == ('person_a',)
    assert cfg.approvers_of(cfg.connection('notes-b')) == ('person_b',)
    for update in ({'principals': ['household'], 'clients': []}, {'clients': ['agent-b']}, {'clients': ['missing']}):
        invalid = copy.deepcopy(raw)
        invalid['policy'][0].update(update)
        with pytest.raises(ValidationError):
            Config.model_validate(invalid)
    invalid = copy.deepcopy(raw)
    invalid['clients'][0]['household'] = 'other'
    with pytest.raises(ValidationError):
        Config.model_validate(invalid)
    invalid = copy.deepcopy(raw)
    invalid['connections'][0]['approver'] = 'person_b'
    with pytest.raises(ValidationError):
        Config.model_validate(invalid)


async def test_retired_fields_are_persisted_only_at_service_start_and_deleted_clients_stay_deleted(tmp_path):
    from types import SimpleNamespace
    from agent_gateway import cli
    from service_helpers import free_port
    from test_admin import web_gateway

    port = free_port()
    raw = approval_config(origin=f"http://localhost:{port}")
    raw["admin"] = {"owner": "person_a", "state": "admin.enc"}
    path = await prepare(tmp_path, raw)
    cfg = load_config(path)
    gateway = Gateway(cfg, Lock.load(cfg.lock_file), resolve_secrets(cfg), Audit(None))
    store = ManagedStore(gateway)
    legacy = store.candidate()
    legacy["revision"] = 7
    legacy["display_names"] = {"person_a": "Retired alias"}
    legacy["gmail_client"] = {"client_id": "sole-client", "client_secret": "sole-secret"}
    legacy["web_mail_takeovers"] = ["mail"]
    for section in ("members", "households"):
        for row in legacy["config"][section]:
            row["name"] = "Retired name"
    store.save(legacy)
    before = cfg.admin.state.read_bytes()
    checked = ManagedStore(gateway)
    assert checked.state["gmail_oauth_client"] == "gmail"
    assert "gmail_client" not in checked.state
    assert cfg.admin.state.read_bytes() == before
    assert cli.cmd_check(SimpleNamespace(config=str(path))) == 0
    assert cfg.admin.state.read_bytes() == before
    async with web_gateway(tmp_path, path=path, port=port) as (running, _, _, _):
        restarted = running.app.state.admin.store
        persisted = json.loads(restarted.file.get("state"))
        assert cfg.admin.state.read_bytes() != before
        assert persisted == restarted.state and persisted["revision"] == 7
        assert not {"display_names", "gmail_client", "web_mail_takeovers"} & persisted.keys()
        assert persisted["oauth_clients"]["gmail"]["client_secret"] == "sole-secret"
        assert all("name" not in row for section in ("members", "households") for row in persisted["config"][section])
        assert persisted["config"]["policy"] == legacy["config"]["policy"]
        assert persisted["config"]["clients"] == legacy["config"]["clients"]
    rewritten = cfg.admin.state.read_bytes()
    async with web_gateway(tmp_path, path=path, port=port):
        assert cfg.admin.state.read_bytes() == rewritten
    # Once retired, removing the pool/default cannot resurrect the old duplicate.
    deleted = dict(persisted, oauth_clients={})
    deleted.pop("gmail_oauth_client")
    store.save(deleted)
    async with web_gateway(tmp_path, path=path, port=port) as (running, _, _, _):
        current = running.app.state.admin.store.state
        assert not current["oauth_clients"] and "gmail_oauth_client" not in current
        assert "gmail_client" not in current


async def test_retired_non_household_saved_state_is_rejected(tmp_path):
    raw = approval_config()
    raw["admin"] = {"owner": "person_a", "state": "admin.enc"}
    path = await prepare(tmp_path, raw)
    cfg = load_config(path)
    disk = EncryptedFileStore(cfg.admin.state, cfg.secrets.key_file)
    disk.set("state", json.dumps({"revision": 7, "config": {}, "secrets": {}, "locks": {}}))
    with pytest.raises(ValueError, match="current household format"):
        ManagedStore(Gateway(cfg, Lock.load(cfg.lock_file), resolve_secrets(cfg), Audit(None)))
