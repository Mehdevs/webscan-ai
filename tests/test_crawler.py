from __future__ import annotations

import httpx

from webscan_ai.crawler import Crawler, normalize_url, parse_page, url_signature
from webscan_ai.http import HttpConfig, ScopedClient
from webscan_ai.scope import Scope


def test_parse_page_extracts_links_and_forms():
    html = """
    <base href="/app/">
    <a href="page?a=1#frag">x</a><iframe src="https://other.test/"></iframe>
    <form action="submit" method="post">
      <input name="user" value="bob"><input type="password" name="pw">
      <input type="submit" name="go"><input type="hidden" name="csrf" value="t">
      <textarea name="bio"></textarea>
      <select name="role"><option value="admin">A</option><option value="user">U</option></select>
    </form>
    <form><input name="q"></form>
    """
    links, forms = parse_page("https://app.test/index", html)
    assert "https://app.test/app/page?a=1#frag" in links
    assert "https://other.test/" in links
    post, get = forms
    assert post.method == "POST" and post.action == "https://app.test/app/submit"
    assert {f.name: f.value for f in post.fields} == {
        "user": "bob",
        "pw": "",
        "csrf": "t",
        "bio": "",
        "role": "admin",
    }
    assert get.method == "GET" and get.action == "https://app.test/app/"


def test_unclosed_form_and_garbage_do_not_crash():
    links, forms = parse_page("https://a.test/", "<form action=/x><input name=a><a href='/y'>")
    assert len(forms) == 1 and forms[0].fields[0].name == "a"
    assert "https://a.test/y" in links


def test_normalization_and_signature():
    assert normalize_url("HTTPS://A.test?b=2&a=1#x") == "https://a.test/?a=1&b=2"
    assert url_signature("https://a.test/i?id=1") == url_signature("https://a.test/i?id=99")
    assert url_signature("https://a.test/i?id=1") != url_signature("https://a.test/i?ref=1")


async def test_crawler_respects_page_budget_and_depth():
    def handler(request: httpx.Request) -> httpx.Response:
        n = int(request.url.path.strip("/") or 0)
        body = "".join(f'<a href="/{n * 10 + i}">l</a>' for i in range(1, 4))
        return httpx.Response(200, html=body)

    client = ScopedClient(
        Scope("https://a.test/"), HttpConfig(rate=0), transport=httpx.MockTransport(handler)
    )
    async with client:
        result = await Crawler(client, max_pages=5, max_depth=5).crawl("https://a.test/")
        assert len(result.pages) == 5
        shallow = await Crawler(client, max_pages=100, max_depth=1).crawl("https://a.test/")
        assert len(shallow.pages) == 4


async def test_crawler_does_not_follow_redirect_out_of_scope():
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.host != "a.test":
            raise AssertionError("left scope")
        if request.url.path == "/":
            return httpx.Response(200, html='<a href="/out">x</a>')
        return httpx.Response(302, headers={"location": "https://evil.test/"})

    client = ScopedClient(
        Scope("https://a.test/"), HttpConfig(rate=0), transport=httpx.MockTransport(handler)
    )
    async with client:
        result = await Crawler(client).crawl("https://a.test/")
    assert result.urls == ["https://a.test/", "https://a.test/out"]


async def test_crawler_records_transport_errors():
    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("boom", request=request)

    client = ScopedClient(
        Scope("https://a.test/"), HttpConfig(rate=0), transport=httpx.MockTransport(handler)
    )
    async with client:
        result = await Crawler(client).crawl("https://a.test/")
    assert result.pages == [] and "ConnectError" in result.errors[0]
