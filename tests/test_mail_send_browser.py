"""The shared mail approval content, executed by the CI browser acceptance suite."""
import base64
import time

import pytest

from agent_gateway.approval_dispatch import ApprovalDispatcher
from agent_gateway.connectors._sent import DELAY, SentCopies
from agent_gateway.connectors.imap_mail import Mailbox
from passkey_helpers import request_id_in
from test_mail_send import local_mail
from test_sent_copies import copies_of

playwright = pytest.importorskip("playwright.async_api")
pytestmark = [pytest.mark.anyio, pytest.mark.browser]


@pytest.mark.parametrize("provider", ["smtp", "gmail"])
@pytest.mark.parametrize("locale", ["en-US", "zh-CN"])
async def test_shared_mail_page_readable_draft_and_honest_result(tmp_path, monkeypatch, provider, locale):
    async with local_mail(tmp_path, monkeypatch, provider=provider) as env:
        async with playwright.async_playwright() as driver:
            browser = await driver.chromium.launch()
            try:
                page = await browser.new_page(locale=locale, viewport={"width": 390, "height": 844})
                errors = []
                page.on("pageerror", lambda error: errors.append(str(error)))
                for mode in ("new", "reply"):
                    args = {"text": "第一行\n第二行", "bcc": ["blind@example.test"],
                            "html": '<img src=x onerror="alert(1)"><script>alert(1)</script>'}
                    filename = "附件" * 153 + '<img src=x onerror=alert(1)>.bin'
                    args["attachments"] = [{"filename": filename, "content_base64": base64.b64encode(b"hidden-file-bytes").decode(),
                                            "content_type": "message/rfc822; name=spoofed.eml"}]
                    args.update({"reply_source": env.source} if mode == "reply" else
                                {"to": ["ok@example.test", "bad@example.test"], "subject": "Readable subject"})
                    pending = await env.call(args)
                    request_id = request_id_in(pending["content"][0]["text"])
                    await page.goto(env.origin + "/approvals/r/" + request_id)
                    await playwright.expect(page.locator(".mail-body")).to_have_text(args["text"])
                    assert await page.locator(".mail img,.mail script").count() == 0
                    assert await page.locator(".mail details[open]").count() == 0
                    body = await page.locator("body").inner_text()
                    assert filename in body and "application/octet-stream" in body and "message/rfc822" in body
                    assert "content_base64" not in body and args["attachments"][0]["content_base64"] not in body
                    assert "blind@example.test" in body
                    if mode == "reply":
                        assert "relay-route@privaterelay.appleid.com" in await page.locator("body").inner_text()
                    assert await page.evaluate("document.documentElement.scrollWidth <= innerWidth")
                    if provider == "gmail" and mode == "reply":
                        env.google.send_status = 503
                    result, _ = await env.finish(pending)
                    await page.reload()
                    outcomes = {"ok": ["Accepted by the mail server.", "邮件服务器已受理"],
                                "mail_partial": ["Some recipients were refused.", "部分收件人被拒收"],
                                "execution_unknown": ["Outcome unknown.", "发信结果未知"]}
                    await playwright.expect(page.locator("h1")).to_contain_text(
                        outcomes[result["structuredContent"]["outcome"]][locale == "zh-CN"])
                    await playwright.expect(page.locator(".mail")).to_contain_text(
                        "发信时的回执" if locale == "zh-CN" else "Submission receipt")
                    await playwright.expect(page.locator(".mail")).to_contain_text(
                        "不会随后台核对结果更新" if locale == "zh-CN" else "not later mailbox checks")
                    await playwright.expect(page.locator(".mail")).to_contain_text(
                        "审批记录中的原始参数" if locale == "zh-CN" else "original approval arguments")
                    assert ("（已不再保存）" if locale == "zh-CN" else "(no longer stored)") not in await page.locator(".mail").inner_text()
                    assert "第二行" not in await page.locator("body").inner_text()
                    assert await page.evaluate("document.documentElement.scrollWidth <= innerWidth")
                assert not errors
            finally:
                await browser.close()


@pytest.mark.parametrize("locale", ["en-US", "zh-CN"])
async def test_sent_receipt_labels_the_snapshot_after_filing_and_expiry(tmp_path, monkeypatch, locale):
    dispatchers = {}
    remember = ApprovalDispatcher._remember

    def capture(self, request_id, result):
        dispatchers[request_id] = self
        return remember(self, request_id, result)

    monkeypatch.setattr(ApprovalDispatcher, "_remember", capture)
    async with local_mail(tmp_path, monkeypatch) as env:
        pending = await env.call({"to": ["ok@example.test"], "subject": "Snapshot", "text": "Private draft body"})
        request_id = request_id_in(pending["content"][0]["text"])
        _, view = await env.finish(pending)
        assert view["arguments"] is None and view["preview"] is None
        message_id = view["mail_receipt"]["message_id"]
        copies = SentCopies(env.gateway.upstreams["mail-a"].state_dir,
                            f"{env.imap.user}@localhost:{env.imap.front.port}",
                            Mailbox("localhost", env.imap.front.port, env.imap.user, env.imap.password)._connect,
                            clock=lambda: time.time() + DELAY)
        copies.run_once()
        assert len(copies_of(env.imap, message_id)["Sent"]) == 1 and not copies.pending()
        assert (await env.page.view(request_id))[1]["mail_receipt"]["sent_copy"]["status"] == "pending"

        async with playwright.async_playwright() as driver:
            browser = await driver.chromium.launch()
            try:
                page = await browser.new_page(locale=locale, viewport={"width": 390, "height": 844})
                await page.goto(env.origin + "/approvals/r/" + request_id)
                for _ in range(2):
                    await playwright.expect(page.locator(".mail dd").last).to_have_text(
                        "当时待确认" if locale == "zh-CN" else "Pending at submission")
                    await playwright.expect(page.locator(".mail")).to_contain_text(
                        "副本状态不代表邮件已送达" if locale == "zh-CN" else "does not confirm delivery")
                    await playwright.expect(page.locator(".mail")).to_contain_text(
                        "不表示“已发送”副本被删除" if locale == "zh-CN" else "does not mean the Sent copy was deleted")
                    assert "Private draft body" not in await page.locator("body").inner_text()
                    assert await page.evaluate("document.documentElement.scrollWidth <= innerWidth")
                    await page.reload()

                # These are display-only status examples, not additional provider results.
                async def example(route):
                    await route.fulfill(json=sample)

                await page.route("**/approvals/api/request/*", example)
                for status, en, zh in [("confirmed", "Confirmed at submission", "当时已确认"),
                                       ("skipped", "Not checked at submission", "当时未检查"),
                                       ("unconfirmed", "Unconfirmed at submission", "当时未核实")]:
                    sample = {**view, "mail_receipt": {**view["mail_receipt"], "sent_copy": {"status": status}}}
                    await page.reload()
                    await playwright.expect(page.locator(".mail dd").last).to_have_text(zh if locale == "zh-CN" else en)
                    assert await page.evaluate("document.documentElement.scrollWidth <= innerWidth")
                await page.unroute("**/approvals/api/request/*", example)

                # Expire a local receipt through the real cache trim path.
                dispatcher = dispatchers[request_id]
                for key, (_, size, result) in list(dispatcher.results.items()):
                    dispatcher.results[key] = (time.monotonic() - 1, size, result)
                expired_view = (await env.page.view(request_id))[1]
                assert expired_view["mail_receipt"] is None
                await page.reload()
                await playwright.expect(page.locator(".mail")).to_contain_text(
                    "无法从本页判断副本是否已存" if locale == "zh-CN" else "cannot tell whether a Sent copy was filed")
                assert await page.locator(".mail dd").count() == 0
                assert "Private draft body" not in await page.locator("body").inner_text()
                assert await page.evaluate("document.documentElement.scrollWidth <= innerWidth")
                assert len(env.messages) == 1 and len(copies_of(env.imap, message_id)["Sent"]) == 1
            finally:
                await browser.close()


@pytest.mark.parametrize("provider", ["smtp", "gmail"])
async def test_reply_all_and_quote_approval_page_matches_final_mime_on_desktop_and_mobile(tmp_path, monkeypatch, provider):
    import os
    from pathlib import Path
    from test_mail_reply_all_quote import make_original, parsed_wire, reply_mail

    def original(addr):
        return make_original(addr, to=f"Me <{addr}>, Bob <bob@example.test>, undisclosed-recipients:;")
    async with reply_mail(tmp_path, monkeypatch, provider, original_factory=original) as env:
        pending = await env.call({"reply_source": env.source, "text": "My reply\n第二行"})
        request_id = request_id_in(pending["content"][0]["text"])
        view = (await env.page.view(request_id))[1]
        draft = view["preview"]["mail_send"]
        async with playwright.async_playwright() as driver:
            browser = await driver.chromium.launch()
            try:
                for viewport_name, viewport in (("desktop", {"width": 1280, "height": 900}),
                                                ("mobile", {"width": 390, "height": 844})):
                    for locale in ("en-US", "zh-CN"):
                        page = await browser.new_page(locale=locale, viewport=viewport)
                        errors = []
                        page.on("pageerror", lambda error: errors.append(str(error)))
                        await page.goto(env.origin + "/approvals/r/" + request_id)
                        await playwright.expect(page.locator(".mail-body")).to_have_text("My reply\n第二行")
                        await playwright.expect(page.locator(".mail-quote")).to_contain_text("> Original line 1\n> Original line 2")
                        draft_card = page.locator("section.card.mail").nth(1)
                        text = await draft_card.inner_text()
                        for address in draft["to"] + draft["cc"]:
                            assert address in text
                        assert "bob@example.test" in text and "carol@example.test" in text and "dave@example.test" in text
                        assert "blind" not in text
                        if locale == "zh-CN":
                            assert "引用的原文" in text
                            assert "已跳过原信中 1 个无法解析为邮箱地址的项" in text
                        else:
                            assert "Quoted original" in text
                            assert "Skipped 1 original recipient item(s)" in text
                        assert await page.locator(".mail img,.mail script").count() == 0
                        assert await page.evaluate("document.documentElement.scrollWidth <= innerWidth")
                        if directory := os.environ.get("AGW_TEST_ARTIFACTS"):
                            output = Path(directory)
                            output.mkdir(parents=True, exist_ok=True)
                            await page.screenshot(path=str(output / f"reply-all-quote-{viewport_name}-{locale}.png"), full_page=True)
                        assert not errors
                        await page.close()
                result, _ = await env.finish(pending)
                assert result["structuredContent"]["status"] == "succeeded"
                _wire, parsed = parsed_wire(env)
                from email.utils import getaddresses
                from email.parser import BytesParser
                from email import policy
                assert [addr for _n, addr in getaddresses([parsed["To"]])] == draft["to"]
                assert [addr for _n, addr in getaddresses([parsed["Cc"]])] == draft["cc"]
                body = parsed.get_body(("plain",)).get_content().replace("\r\n", "\n").rstrip("\n")
                assert body == "My reply\n第二行\n\n" + draft["quote_text"]
            finally:
                await browser.close()
