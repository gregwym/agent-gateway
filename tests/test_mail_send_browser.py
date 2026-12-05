"""The shared mail approval content, executed by the CI browser acceptance suite."""
import pytest

from passkey_helpers import request_id_in
from test_mail_send import local_mail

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
                    args.update({"reply_source": env.source} if mode == "reply" else
                                {"to": ["ok@example.test", "bad@example.test"], "subject": "Readable subject"})
                    pending = await env.call(args)
                    request_id = request_id_in(pending["content"][0]["text"])
                    await page.goto(env.origin + "/approvals/r/" + request_id)
                    await playwright.expect(page.locator(".mail-body")).to_have_text(args["text"])
                    assert await page.locator(".mail img,.mail script").count() == 0
                    assert await page.locator(".mail details[open]").count() == 0
                    assert "blind@example.test" in await page.locator("body").inner_text()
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
                    assert "第二行" not in await page.locator("body").inner_text()
                    assert await page.evaluate("document.documentElement.scrollWidth <= innerWidth")
                assert not errors
            finally:
                await browser.close()
