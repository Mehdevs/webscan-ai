from __future__ import annotations

import re
from difflib import SequenceMatcher

import httpx

from ..http import format_request, format_response
from ..models import Confidence, Evidence, Finding, Severity
from .base import Check, CheckContext, InjectionPoint, for_each_point

DB_ERRORS = [
    (r"You have an error in your SQL syntax", "MySQL"),
    (r"Warning:.{0,40}mysqli?_", "MySQL"),
    (r"MySqlException|com\.mysql\.jdbc", "MySQL"),
    (r"PostgreSQL.{0,40}ERROR|pg_query\(\)|PSQLException|unterminated quoted string", "PostgreSQL"),
    (r"ORA-\d{5}", "Oracle"),
    (r"Unclosed quotation mark after the character string|Microsoft OLE DB|SqlException", "MSSQL"),
    (r"sqlite3\.OperationalError|SQLite3::|SQLITE_ERROR|unrecognized token:", "SQLite"),
    (r"SQLSTATE\[\w+\]", "PDO"),
    (r"near \"[^\"]{0,40}\": syntax error", "SQLite"),
]
_DB_RE = [(re.compile(p, re.I), db) for p, db in DB_ERRORS]

BOOLEAN_PAIRS = [
    (" AND 1=1", " AND 1=2"),
    ("' AND '1'='1", "' AND '1'='2"),
    ('" AND "1"="1', '" AND "1"="2'),
]
SAME = 0.95
DIFFERENT = 0.85


def db_error(text: str) -> tuple[str, str] | None:
    for regex, db in _DB_RE:
        m = regex.search(text)
        if m:
            return db, m.group(0)
    return None


def similarity(a: httpx.Response, b: httpx.Response, strip: tuple[str, ...] = ()) -> float:
    if a.status_code != b.status_code:
        return 0.0
    ta, tb = a.text[:20000], b.text[:20000]
    for s in strip:
        if s:
            ta, tb = ta.replace(s, ""), tb.replace(s, "")
    return SequenceMatcher(None, ta, tb, autojunk=False).ratio()


async def _test_point(ctx: CheckContext, point: InjectionPoint) -> Finding | None:
    orig = point.original or "1"
    base1 = await ctx.send(point, orig)
    if db_error(base1.text):
        return None
    evidence: list[Evidence] = []
    error_db: str | None = None
    for suffix in ("'", '"'):
        resp = await ctx.send(point, orig + suffix)
        hit = db_error(resp.text)
        if hit:
            error_db = hit[0]
            evidence.append(
                Evidence(
                    format_request(resp.request),
                    format_response(resp, around=hit[1]),
                    f"{hit[0]} error triggered by appending `{suffix}`",
                )
            )
            break

    boolean = False
    base2 = await ctx.send(point, orig)
    if similarity(base1, base2) >= 0.98:
        for t_sfx, f_sfx in BOOLEAN_PAIRS:
            t_val, f_val = orig + t_sfx, orig + f_sfx
            t_resp = await ctx.send(point, t_val)
            f_resp = await ctx.send(point, f_val)
            strip = (t_val, f_val)
            if similarity(t_resp, base1, strip) < SAME:
                continue
            if similarity(f_resp, base1, strip) > DIFFERENT:
                continue
            t_again = await ctx.send(point, t_val)
            if similarity(t_again, t_resp, strip) < SAME:
                continue
            boolean = True
            evidence.append(
                Evidence(format_request(t_resp.request), format_response(t_resp), "TRUE condition")
            )
            evidence.append(
                Evidence(
                    format_request(f_resp.request),
                    format_response(f_resp),
                    "FALSE condition: response differs from baseline",
                )
            )
            break

    if not (error_db or boolean):
        return None
    if boolean:
        sev, conf = Severity.CRITICAL, Confidence.HIGH if error_db else Confidence.MEDIUM
        how = "boolean conditions change the response" + (
            f" and a {error_db} error leaks" if error_db else ""
        )
    else:
        sev, conf = Severity.HIGH, Confidence.MEDIUM
        how = f"a quote character triggers a {error_db} error"
    return Finding(
        rule="sqli",
        title=f"SQL injection in `{point.name}`",
        severity=sev,
        confidence=conf,
        url=point.url,
        parameter=point.name,
        description=(
            f"`{point.name}` is concatenated into a SQL query: {how}. Reached without "
            "authentication, this typically allows dumping the database (credentials, PII) "
            "with standard tooling."
        ),
        remediation="Use parameterized queries / prepared statements everywhere; never build "
        "SQL with string concatenation. Disable verbose DB errors in production.",
        evidence=evidence,
        cwe="CWE-89",
    )


async def run(ctx: CheckContext) -> list[Finding]:
    return await for_each_point(ctx, _test_point)


CHECK = Check("sqli", active=True, run=run, description="Error- and boolean-based SQLi heuristics")
