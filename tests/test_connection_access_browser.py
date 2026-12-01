"""The common permission flow uses a connector table and an access dialog."""
import os
from pathlib import Path

import pytest

from helpers import TOKEN_A, prepare
from passkey_helpers import request_id_in
from service_helpers import free_port
from test_admin import rpc
from test_admin_feedback_browser import admin_page, open_permission, playwright

pytestmark = [pytest.mark.anyio, pytest.mark.browser]


@pytest.mark.parametrize('locale', ['en-US', 'zh-CN'])
async def test_agent_rename_simple_permissions_and_household_approval(tmp_path, locale):
    def t(en, zh):
        return zh if locale == 'zh-CN' else en
    async with admin_page(tmp_path, locale) as (page, origin):
        before = (await rpc(origin, TOKEN_A)).json()['result']['tools']
        await page.get_by_role('link', name=t('Agents', 'Agent 接入'), exact=True).click()
        agent = page.get_by_role('row').filter(has=page.get_by_text('agent-a', exact=True))
        fingerprint = await agent.locator('.token-fingerprint').inner_text()
        await agent.get_by_role('button', name=t('Rename', '改名'), exact=True).click()
        await page.get_by_label(t('Agent name', 'Agent 名称'), exact=True).fill('agent-b')
        await page.get_by_role('button', name=t('Save name', '保存名称'), exact=True).click()
        await playwright.expect(page.get_by_role('dialog').get_by_role('alert')).to_contain_text(t('already exists', '已存在'))
        await page.get_by_label(t('Agent name', 'Agent 名称'), exact=True).fill('openclaw')
        await page.get_by_role('button', name=t('Save name', '保存名称'), exact=True).click()
        agent = page.get_by_role('row').filter(has=page.get_by_text('openclaw', exact=True))
        await playwright.expect(agent).to_be_visible()
        assert await agent.locator('.token-fingerprint').inner_text() == fingerprint
        assert (await rpc(origin, TOKEN_A)).json()['result']['tools'] == before
        await agent.get_by_role('button', name=t('Configure permissions', '配置权限'), exact=True).click()
        await playwright.expect(page.get_by_label('Agent', exact=True)).to_have_value('openclaw')
        row = page.locator('tr[data-connection=notes-a]')
        await playwright.expect(page.get_by_role('table')).to_be_visible()
        await playwright.expect(page.locator('main select[name=connection_access]')).to_have_count(0)
        card = await open_permission(page, 'notes-a', t)
        assert not await card.locator('details').evaluate('(node) => node.open')
        await card.get_by_label(t('Connection access', '连接权限'), exact=True).select_option('read')
        await card.get_by_role('button', name=t('Save connection access', '保存连接权限'), exact=True).click()
        await playwright.expect(card.get_by_role('button', name=t('Save connection access', '保存连接权限'), exact=True)).to_be_enabled()
        await playwright.expect(card.get_by_label(t('Connection access', '连接权限'), exact=True)).to_have_value('read')
        listed = {tool['name'] for tool in (await rpc(origin, TOKEN_A)).json()['result']['tools']}
        assert 'a_list_notes' in listed and 'a_add_note' not in listed
        await card.get_by_label(t('Connection access', '连接权限'), exact=True).select_option('read_write')
        await card.get_by_label(t('Write approval', '写入审批'), exact=True).select_option('allow')
        await playwright.expect(card.get_by_label(t('Who can approve?', '由谁审批？'), exact=True)).to_be_hidden()
        await card.get_by_role('button', name=t('Save connection access', '保存连接权限'), exact=True).click()
        await playwright.expect(card.get_by_role('button', name=t('Save connection access', '保存连接权限'), exact=True)).to_be_enabled()
        await playwright.expect(card.get_by_label(t('Write approval', '写入审批'), exact=True)).to_have_value('allow')
        direct = (await rpc(origin, TOKEN_A, 'tools/call', {'name': 'a_add_note', 'arguments': {'folder': 'inbox', 'text': 'direct write from browser preset'}})).json()
        assert not direct['result'].get('isError')
        await card.get_by_label(t('Read approval', '读取审批'), exact=True).select_option('approval_required')
        await card.get_by_role('button', name=t('Save connection access', '保存连接权限'), exact=True).click()
        await playwright.expect(card.get_by_role('button', name=t('Save connection access', '保存连接权限'), exact=True)).to_be_enabled()
        await playwright.expect(card.get_by_label(t('Read approval', '读取审批'), exact=True)).to_have_value('approval_required')
        assert await page.evaluate("state.connections.find(c => c.id === 'notes-a').access[subject]") == 'read_approval_write_direct'
        gated = (await rpc(origin, TOKEN_A, 'tools/call', {'name': 'a_list_notes', 'arguments': {'folder': 'inbox'}})).json()
        assert request_id_in(gated['result']['content'][0]['text'])
        await card.get_by_label(t('Write approval', '写入审批'), exact=True).select_option('approval_required')
        await card.get_by_role('button', name=t('Save connection access', '保存连接权限'), exact=True).click()
        await playwright.expect(card.get_by_role('button', name=t('Save connection access', '保存连接权限'), exact=True)).to_be_enabled()
        await playwright.expect(card.get_by_label(t('Write approval', '写入审批'), exact=True)).to_have_value('approval_required')
        assert await page.evaluate("state.connections.find(c => c.id === 'notes-a').access[subject]") == 'read_write_approval'
        await card.get_by_label(t('Read approval', '读取审批'), exact=True).select_option('allow')
        await card.get_by_label(t('Connection access', '连接权限'), exact=True).select_option('read_write')
        await card.get_by_label(t('Write approval', '写入审批'), exact=True).select_option('approval_required')
        await card.get_by_label(t('Who can approve?', '由谁审批？'), exact=True).select_option('person_b')
        await playwright.expect(card).to_contain_text(t('No selected approver has a passkey', '所选审批人尚未注册通行密钥'))
        await card.get_by_role('button', name=t('Save connection access', '保存连接权限'), exact=True).click()
        await playwright.expect(card.get_by_role('button', name=t('Save connection access', '保存连接权限'), exact=True)).to_be_enabled()
        await playwright.expect(card.get_by_label(t('Who can approve?', '由谁审批？'), exact=True)).to_have_value('person_b')
        await playwright.expect(card).to_contain_text(t('Account owner: person_a', '账号归属：person_a'))
        await card.get_by_label(t('Who can approve?', '由谁审批？'), exact=True).select_option('household')
        await card.get_by_role('button', name=t('Save connection access', '保存连接权限'), exact=True).click()
        await playwright.expect(card.get_by_role('button', name=t('Save connection access', '保存连接权限'), exact=True)).to_be_enabled()
        await playwright.expect(card.get_by_label(t('Who can approve?', '由谁审批？'), exact=True)).to_have_value('household')
        await card.get_by_role('button', name=t('Close', '关闭'), exact=True).click()
        await playwright.expect(row).to_contain_text(t('Any group member', '群组内任意成员'))
        assert await page.evaluate('document.documentElement.scrollWidth <= innerWidth')
        if directory := os.environ.get('AGW_TEST_ARTIFACTS'):
            Path(directory).mkdir(parents=True, exist_ok=True)
            await row.scroll_into_view_if_needed()
            await page.screenshot(path=str(Path(directory) / f'connection-access-{locale}.png'))
        args = {'folder': 'inbox', 'text': 'approved using the connection card'}
        pending = (await rpc(origin, TOKEN_A, 'tools/call', {'name': 'a_add_note', 'arguments': args})).json()
        request_id = request_id_in(pending['result']['content'][0]['text'])
        await page.goto(origin + '/approvals/r/' + request_id)
        await playwright.expect(page.locator('dl')).to_contain_text('openclaw')
        await page.get_by_role('button', name=t('Approve with passkey', '用通行密钥批准'), exact=True).click()
        waited = (await rpc(origin, TOKEN_A, 'tools/call', {'name': 'gateway_call_tool', 'arguments': {'idempotency_key': request_id}})).json()
        assert waited['result']['structuredContent']['status'] == 'succeeded'
        await playwright.expect(page.locator('h1')).to_have_text(t('Completed', '已完成'))
        # IMAP exposes real write tools, but read-only access still hides write approval.
        await page.goto(origin + '/admin/')
        await page.get_by_role('link', name=t('Permissions', '权限'), exact=True).click()
        await page.evaluate("""async () => {
          const preview = await api('connections/preview', {revision:state.revision, id:'mail', kind:'imap', owner:state.owner,
            settings:{username:'fake@example.test',host:'127.0.0.1',port:'1'},credentials:{password:'fake-browser-password'}});
          await mutate('connections/apply', {draft:preview.draft,reviewed:true});
        }""")
        mail = await open_permission(page, 'mail', t)
        assert await mail.locator('select[name=connection_access] option[value=read_write]').count() == 1
        assert await mail.locator('select[name=connection_access] option[value=read_write_direct]').count() == 0
        await mail.get_by_label(t('Connection access', '连接权限'), exact=True).select_option('read')
        await mail.get_by_role('button', name=t('Save connection access', '保存连接权限'), exact=True).click()
        await playwright.expect(mail.get_by_role('button', name=t('Save connection access', '保存连接权限'), exact=True)).to_be_enabled()
        await playwright.expect(mail.get_by_label(t('Connection access', '连接权限'), exact=True)).to_have_value('read')
        await mail.get_by_label(t('Read approval', '读取审批'), exact=True).select_option('approval_required')
        await mail.get_by_label(t('Who can approve?', '由谁审批？'), exact=True).select_option('household')
        await mail.get_by_role('button', name=t('Save connection access', '保存连接权限'), exact=True).click()
        await playwright.expect(mail.get_by_role('button', name=t('Save connection access', '保存连接权限'), exact=True)).to_be_enabled()
        await playwright.expect(mail.get_by_label(t('Read approval', '读取审批'), exact=True)).to_have_value('approval_required')
        await playwright.expect(mail.get_by_label(t('Write approval', '写入审批'), exact=True)).to_be_hidden()
        mailbox_read = (await rpc(origin, TOKEN_A, 'tools/call', {'name': 'mail_mailboxes', 'arguments': {}})).json()
        assert request_id_in(mailbox_read['result']['content'][0]['text'])
        await page.reload()
        await page.get_by_role('link', name=t('Permissions', '权限'), exact=True).click()
        mail = await open_permission(page, 'mail', t)
        await playwright.expect(mail.get_by_label(t('Connection access', '连接权限'), exact=True)).to_have_value('read')
        await playwright.expect(mail.get_by_label(t('Read approval', '读取审批'), exact=True)).to_have_value('approval_required')
        await playwright.expect(mail.get_by_label(t('Who can approve?', '由谁审批？'), exact=True)).to_have_value('household')


async def test_google_connection_shows_who_answers_its_confirmations(tmp_path, monkeypatch):
    # Google asks for per-call confirmation even when the Gateway itself needs no approval.
    from test_workspace_form import Drive, drive_config

    def t(en, zh):
        return zh
    Drive(monkeypatch)
    port = free_port()
    raw = drive_config(origin=f'http://localhost:{port}')
    raw['admin'] = {'owner': 'person_a', 'state': 'admin.enc'}
    async with admin_page(tmp_path, 'zh-CN', path=await prepare(tmp_path, raw), port=port) as (page, origin):
        await page.get_by_role('link', name='权限', exact=True).click()
        card = await open_permission(page, 'drive', t)
        approver = card.get_by_label('由谁审批？', exact=True)
        await playwright.expect(card.get_by_label('写入审批', exact=True)).to_have_value('allow')
        await playwright.expect(approver).to_be_visible()
        await playwright.expect(card).to_contain_text('Google 在某些修改前要求的确认也由此人处理')
        await playwright.expect(card).not_to_contain_text('所选审批人尚未注册通行密钥')
        await approver.select_option('person_b')
        await playwright.expect(card).to_contain_text('所选审批人尚未注册通行密钥')
        await card.get_by_role('button', name='保存连接权限', exact=True).click()
        await playwright.expect(card.get_by_role('button', name='保存连接权限', exact=True)).to_be_enabled()
        assert await page.evaluate("state.connections.find(c => c.id === 'drive').approvers") == ['person_b']
        await card.get_by_label('连接权限', exact=True).select_option('none')
        await playwright.expect(approver).to_be_hidden()
