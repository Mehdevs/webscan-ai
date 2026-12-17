"""Deliberately vulnerable app (and its fixed twin) used as an in-process scan target."""

from __future__ import annotations

import html
import json
import sqlite3

from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import (
    HTMLResponse,
    JSONResponse,
    PlainTextResponse,
    RedirectResponse,
    Response,
)
from starlette.routing import Route

BASE_URL = "https://vuln.test/"

ITEMS = {
    1: ("apple", "A crisp red apple harvested in Normandy. " * 8),
    2: ("banana", "A ripe yellow banana shipped from Guadeloupe. " * 8),
}

HOME = """<!DOCTYPE html><html><head><title>Shop</title></head><body>
<h1>Demo shop</h1>
<ul>
<li><a href="/search?q=hello">Search</a></li>
<li><a href="/profile?name=guest">Profile</a></li>
<li><a href="/widget?cb=init">Widget</a></li>
<li><a href="/item?id=1">Item 1</a></li>
<li><a href="/item?id=2">Item 2 (same signature, crawled once)</a></li>
<li><a href="/go?next=/">Home redirect</a></li>
<li><a href="/files/">Files</a></li>
<li><a href="/api/data">API</a></li>
<li><a href="https://external.example/">Partner (out of scope)</a></li>
<li><a href="http://evil.test/steal">Out of scope too</a></li>
<li><a href="/logo.png">logo</a></li>
</ul>
<form action="/comment" method="get"><textarea name="text"></textarea><input type="submit"></form>
<form action="/login" method="post">
<input name="username" value=""><input type="password" name="password"><input type="submit">
</form>
</body></html>"""


def page(body: str) -> str:
    return f"<!DOCTYPE html><html><head><title>Shop</title></head><body>{body}</body></html>"


def create_app(vulnerable: bool = True) -> Starlette:
    db = sqlite3.connect(":memory:", check_same_thread=False)
    db.execute("CREATE TABLE items (id INTEGER PRIMARY KEY, name TEXT, description TEXT)")
    db.executemany("INSERT INTO items VALUES (?, ?, ?)", [(k, *v) for k, v in ITEMS.items()])

    out = (lambda s: s) if vulnerable else (lambda s: html.escape(s, quote=True))

    async def home(request: Request) -> Response:
        resp = HTMLResponse(HOME)
        if vulnerable:
            resp.headers.append("set-cookie", "session=abc123secret; Path=/")
        else:
            resp.headers.append(
                "set-cookie", "session=abc123secret; Path=/; Secure; HttpOnly; SameSite=Lax"
            )
        return resp

    async def search(request: Request) -> Response:
        q = request.query_params.get("q", "")
        resp = HTMLResponse(page(f"<p>Results for {out(q)}</p>"))
        if vulnerable:
            resp.headers["content-security-policy"] = (
                "default-src *; script-src 'self' 'unsafe-inline' 'unsafe-eval'"
            )
        return resp

    async def profile(request: Request) -> Response:
        name = request.query_params.get("name", "")
        return HTMLResponse(page(f'<form><input name="display" value="{out(name)}"></form>'))

    async def widget(request: Request) -> Response:
        cb = request.query_params.get("cb", "")
        if vulnerable:
            js = f'"{cb}"'
        else:
            js = json.dumps(cb).replace("<", "\\u003c").replace(">", "\\u003e")
        return HTMLResponse(page(f"<script>var callback = {js};</script>"))

    async def comment(request: Request) -> Response:
        text = request.query_params.get("text", "")
        return HTMLResponse(page(f"<p>Preview:</p><textarea>{out(text)}</textarea>"))

    async def login(request: Request) -> Response:
        form = await request.form()
        user = str(form.get("username", ""))
        return HTMLResponse(page(f"<p>Invalid password for {out(user)}</p>"), status_code=200)

    async def item(request: Request) -> Response:
        raw = request.query_params.get("id", "")
        if vulnerable:
            try:
                row = db.execute(f"SELECT name, description FROM items WHERE id = {raw}").fetchone()
            except sqlite3.Error as exc:
                return HTMLResponse(
                    page(f"<pre>sqlite3.OperationalError: {html.escape(str(exc))}</pre>"),
                    status_code=500,
                )
        else:
            if not raw.isdigit():
                return HTMLResponse(page("<p>Invalid id</p>"), status_code=400)
            row = db.execute(
                "SELECT name, description FROM items WHERE id = ?", (int(raw),)
            ).fetchone()
        if not row:
            return HTMLResponse(page("<p>No such item</p>"), status_code=200)
        return HTMLResponse(page(f"<h2>{html.escape(row[0])}</h2><p>{html.escape(row[1])}</p>"))

    async def go(request: Request) -> Response:
        nxt = request.query_params.get("next", "/")
        if not vulnerable and (not nxt.startswith("/") or nxt.startswith(("//", "/\\"))):
            nxt = "/"
        return RedirectResponse(nxt, status_code=302)

    async def files(request: Request) -> Response:
        if not vulnerable:
            return PlainTextResponse("Forbidden", status_code=403)
        listing = (
            "<html><head><title>Index of /files/</title></head><body><h1>Index of /files/</h1>"
            '<a href="../">../</a><br><a href="backup.sql">backup.sql</a><br>'
            '<a href="report.pdf">report.pdf</a></body></html>'
        )
        return HTMLResponse(listing)

    async def api_data(request: Request) -> Response:
        origin = request.headers.get("origin")
        resp = JSONResponse({"user": "alice", "email": "alice@example.com"})
        if origin and (vulnerable or origin == BASE_URL.rstrip("/")):
            resp.headers["access-control-allow-origin"] = origin
            resp.headers["access-control-allow-credentials"] = "true"
        return resp

    async def dotfile(request: Request) -> Response:
        if not vulnerable:
            return PlainTextResponse("Not found", status_code=404)
        path = request.url.path
        if path == "/.git/HEAD":
            return PlainTextResponse("ref: refs/heads/main\n")
        if path == "/.env":
            return PlainTextResponse(
                "APP_ENV=production\nDB_HOST=db.internal\nDB_PASSWORD=hunter2-prod\n"
            )
        if path == "/backup.sql":
            return PlainTextResponse(
                "-- dump\nCREATE TABLE users (id int, email text, hash text);\n"
                "INSERT INTO users VALUES (1,'alice@example.com','$2y$10$abc');\n"
            )
        return PlainTextResponse("Not found", status_code=404)

    routes = [
        Route("/", home),
        Route("/search", search),
        Route("/profile", profile),
        Route("/widget", widget),
        Route("/comment", comment),
        Route("/login", login, methods=["POST"]),
        Route("/item", item),
        Route("/go", go),
        Route("/files/", files),
        Route("/api/data", api_data),
        Route("/.git/HEAD", dotfile),
        Route("/.env", dotfile),
        Route("/backup.sql", dotfile),
    ]
    app = Starlette(routes=routes)

    return app if vulnerable else SecureHeaders(app)


class SecureHeaders:
    HEADERS = (
        (b"strict-transport-security", b"max-age=31536000; includeSubDomains"),
        (
            b"content-security-policy",
            b"default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'self'",
        ),
        (b"x-content-type-options", b"nosniff"),
    )

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        async def wrapped(message):
            if message["type"] == "http.response.start":
                message["headers"] = [*message.get("headers", []), *self.HEADERS]
            await send(message)

        await self.app(scope, receive, wrapped)
