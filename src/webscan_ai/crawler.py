from __future__ import annotations

import asyncio
from dataclasses import dataclass, field
from html.parser import HTMLParser
from urllib.parse import parse_qsl, urldefrag, urlencode, urljoin, urlsplit, urlunsplit

import httpx

from .http import ScopedClient
from .models import Form, FormField

SKIP_EXTENSIONS = (
    ".png",
    ".jpg",
    ".jpeg",
    ".gif",
    ".svg",
    ".ico",
    ".webp",
    ".css",
    ".woff",
    ".woff2",
    ".ttf",
    ".eot",
    ".mp4",
    ".mp3",
    ".pdf",
    ".zip",
    ".gz",
    ".tar",
    ".exe",
    ".dmg",
)
LINK_ATTRS = {"a": "href", "area": "href", "iframe": "src", "frame": "src"}


class _PageParser(HTMLParser):
    def __init__(self, base: str) -> None:
        super().__init__(convert_charrefs=True)
        self.base = base
        self.links: list[str] = []
        self.forms: list[Form] = []
        self._form: Form | None = None
        self._select: str | None = None
        self._select_value: str | None = None

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        a = {k.lower(): (v or "") for k, v in attrs}
        if tag == "base" and a.get("href"):
            self.base = urljoin(self.base, a["href"])
        attr = LINK_ATTRS.get(tag)
        if attr and a.get(attr):
            self.links.append(urljoin(self.base, a[attr]))
        if tag == "form":
            action = urljoin(self.base, a.get("action") or self.base)
            method = (a.get("method") or "GET").upper()
            self._form = Form(action=urldefrag(action)[0], method=method, fields=[], page=self.base)
        elif self._form is not None and tag in ("input", "textarea", "button"):
            name = a.get("name")
            ftype = a.get("type", "text").lower() if tag == "input" else tag
            if name and ftype not in ("submit", "image", "reset", "file", "button"):
                self._form.fields.append(FormField(name=name, value=a.get("value", ""), type=ftype))
        elif self._form is not None and tag == "select":
            self._select = a.get("name")
            self._select_value = None
        elif (
            self._form is not None
            and tag == "option"
            and self._select
            and self._select_value is None
        ):
            self._select_value = a.get("value", "")

    def handle_endtag(self, tag: str) -> None:
        if tag == "select" and self._form is not None and self._select:
            self._form.fields.append(
                FormField(name=self._select, value=self._select_value or "", type="select")
            )
            self._select = None
        elif tag == "form" and self._form is not None:
            self.forms.append(self._form)
            self._form = None

    def close(self) -> None:
        super().close()
        if self._form is not None:
            self.forms.append(self._form)
            self._form = None


def parse_page(base: str, html: str) -> tuple[list[str], list[Form]]:
    parser = _PageParser(base)
    try:
        parser.feed(html)
        parser.close()
    except Exception:  # noqa: S110 - malformed markup must never abort a crawl
        pass
    return parser.links, parser.forms


def normalize_url(url: str) -> str:
    url, _ = urldefrag(url)
    parts = urlsplit(url)
    path = parts.path or "/"
    query = urlencode(sorted(parse_qsl(parts.query, keep_blank_values=True)))
    return urlunsplit((parts.scheme.lower(), parts.netloc.lower(), path, query, ""))


def url_signature(url: str) -> str:
    """Same path + same parameter names = same attack surface; avoids crawling id=1..10000."""
    parts = urlsplit(url)
    names = ",".join(sorted({k for k, _ in parse_qsl(parts.query, keep_blank_values=True)}))
    return f"{parts.netloc}{parts.path}?{names}"


@dataclass
class Page:
    url: str
    response: httpx.Response


@dataclass
class CrawlResult:
    pages: list[Page] = field(default_factory=list)
    forms: list[Form] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    redirects: list[str] = field(default_factory=list)

    @property
    def urls(self) -> list[str]:
        return [p.url for p in self.pages]

    def parameterized_urls(self) -> list[str]:
        candidates = self.urls + [u for u in self.redirects if u not in self.urls]
        return [u for u in candidates if urlsplit(u).query]


class Crawler:
    def __init__(self, client: ScopedClient, max_pages: int = 100, max_depth: int = 3) -> None:
        self.client = client
        self.max_pages = max_pages
        self.max_depth = max_depth

    def _wanted(self, url: str) -> bool:
        if not self.client.scope.allows(url):
            return False
        return not urlsplit(url).path.lower().endswith(SKIP_EXTENSIONS)

    async def crawl(self, start: str) -> CrawlResult:
        result = CrawlResult()
        seen_urls: set[str] = set()
        seen_sigs: set[str] = set()
        seen_forms: set[str] = set()
        frontier = [normalize_url(start)]
        depth = 0

        while frontier and depth <= self.max_depth and len(result.pages) < self.max_pages:
            batch: list[str] = []
            for url in frontier:
                sig = url_signature(url)
                if url in seen_urls or sig in seen_sigs or not self._wanted(url):
                    continue
                seen_urls.add(url)
                seen_sigs.add(sig)
                batch.append(url)
            batch = batch[: self.max_pages - len(result.pages)]
            fetched = await asyncio.gather(*(self._fetch(u, result) for u in batch))
            next_frontier: list[str] = []
            for page in fetched:
                if page is None:
                    continue
                result.pages.append(page)
                links, forms = self._extract(page)
                next_frontier.extend(links)
                for form in forms:
                    if form.key not in seen_forms and self.client.scope.allows(form.action):
                        seen_forms.add(form.key)
                        result.forms.append(form)
            frontier = [normalize_url(u) for u in next_frontier]
            depth += 1
        return result

    async def _fetch(self, url: str, result: CrawlResult, hops: int = 5) -> Page | None:
        current = url
        try:
            for _ in range(hops):
                response = await self.client.get(current)
                if response.is_redirect and "location" in response.headers:
                    result.redirects.append(current)
                    nxt = normalize_url(urljoin(current, response.headers["location"]))
                    if not self.client.scope.allows(nxt):
                        return Page(current, response)
                    current = nxt
                    continue
                return Page(current, response)
        except httpx.HTTPError as exc:
            result.errors.append(f"{url}: {exc.__class__.__name__}: {exc}")
        return None

    @staticmethod
    def _extract(page: Page) -> tuple[list[str], list[Form]]:
        ctype = page.response.headers.get("content-type", "")
        if "html" not in ctype.lower():
            return [], []
        return parse_page(page.url, page.response.text)
