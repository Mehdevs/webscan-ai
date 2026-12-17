from __future__ import annotations

from html import escape
from typing import Any

CSS = """
:root{--bg:#0f1115;--panel:#171a21;--text:#e6e8ee;--muted:#9aa3b2;--line:#262b36;
--critical:#ff4d6d;--high:#ff8c42;--medium:#ffd166;--low:#4cc9f0;--info:#8d99ae}
*{box-sizing:border-box}body{margin:0;font:15px/1.55 system-ui,-apple-system,Segoe UI,sans-serif;
background:var(--bg);color:var(--text)}main{max-width:1000px;margin:0 auto;padding:32px 20px}
h1{font-size:24px;margin:0 0 4px}h2{margin-top:36px;border-bottom:1px solid var(--line);padding-bottom:6px}
.muted{color:var(--muted)}.meta{display:flex;flex-wrap:wrap;gap:8px 24px;margin:12px 0 20px}
.counts{display:flex;gap:10px;flex-wrap:wrap;margin:16px 0}
.count{background:var(--panel);border:1px solid var(--line);border-radius:8px;padding:8px 14px;min-width:90px}
.count b{display:block;font-size:22px}.card{background:var(--panel);border:1px solid var(--line);
border-radius:10px;padding:16px 18px;margin:14px 0}.card h3{margin:0 0 8px;font-size:17px}
.sev{display:inline-block;font-size:12px;font-weight:700;letter-spacing:.04em;padding:2px 8px;
border-radius:4px;color:#111;margin-right:8px;vertical-align:2px}
.critical{background:var(--critical)}.high{background:var(--high)}.medium{background:var(--medium)}
.low{background:var(--low)}.info{background:var(--info)}dl{display:grid;grid-template-columns:140px 1fr;
gap:4px 12px;margin:8px 0}dt{color:var(--muted)}dd{margin:0;word-break:break-word}
pre{background:#0b0d11;border:1px solid var(--line);border-radius:6px;padding:10px;overflow:auto;
font:12.5px/1.45 ui-monospace,Consolas,monospace;white-space:pre-wrap;word-break:break-all}
details summary{cursor:pointer;color:var(--muted);margin-top:8px}.summary{font-size:16px}
.notice{border-left:3px solid var(--medium);padding:8px 12px;background:var(--panel)}
footer{margin-top:40px;color:var(--muted);font-size:13px}code{font-family:ui-monospace,Consolas,monospace}
"""


def _sev(s: str) -> str:
    return f'<span class="sev {escape(s)}">{escape(s.upper())}</span>'


def _dl(rows: list[tuple[str, str]]) -> str:
    items = "".join(f"<dt>{escape(k)}</dt><dd>{v}</dd>" for k, v in rows if v)
    return f"<dl>{items}</dl>"


def render_html(report: dict[str, Any]) -> str:
    scan = report["scan"]
    e = escape
    parts = [
        '<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">',
        '<meta name="viewport" content="width=device-width,initial-scale=1">',
        f"<title>webscan-ai report - {e(scan['target'])}</title><style>{CSS}</style></head><body><main>",
        f'<h1>webscan-ai report</h1><div class="muted"><code>{e(scan["target"])}</code></div>',
        '<div class="meta muted">'
        f"<span>Mode: <b>{e(scan['mode'])}</b></span><span>Started: {e(scan['started_at'])}</span>"
        f"<span>Pages: {len(scan['urls'])}</span><span>Requests: {scan['requests_sent']}</span></div>",
        "<h2>Summary</h2>",
        f'<p class="summary">{e(report["summary"])}</p><div class="counts">',
    ]
    for sev, n in scan["counts"].items():
        parts.append(f'<div class="count">{_sev(sev)}<b>{n}</b></div>')
    parts.append("</div>")
    if report.get("ai_error"):
        parts.append(f'<p class="notice">AI triage unavailable: {e(report["ai_error"])}</p>')

    ai = report.get("ai")
    if ai:
        parts.append(f'<h2>AI triage <span class="muted">({e(ai["model"])})</span></h2>')
        for f in ai["findings"]:
            parts.append(
                f'<div class="card"><h3>{_sev(f["severity"])}{e(f["title"])}</h3>'
                + _dl(
                    [
                        ("Confidence", e(f["confidence"])),
                        ("Attacker gain", e(f["attacker_gain"])),
                        ("Exploitability", e(f["exploitability"])),
                        ("Fix", e(f["remediation"])),
                        ("Why this rating", e(f["rationale"])),
                        ("Scanner IDs", ", ".join(f"<code>{e(i)}</code>" for i in f["source_ids"])),
                    ]
                )
                + "</div>"
            )
        if ai["discarded"]:
            parts.append("<h3>Discarded</h3><ul>")
            parts += [
                f"<li><code>{e(d['id'])}</code>: {e(d['reason'])}</li>" for d in ai["discarded"]
            ]
            parts.append("</ul>")

    parts.append("<h2>Findings</h2>")
    if not scan["findings"]:
        parts.append('<p class="muted">No findings.</p>')
    for f in scan["findings"]:
        evidence = "".join(
            f"<details><summary>Evidence{(': ' + e(ev['note'])) if ev.get('note') else ''}</summary>"
            f"<pre>{e(ev['request'])}</pre><pre>{e(ev['response'])}</pre></details>"
            for ev in f["evidence"][:2]
        )
        parts.append(
            f'<div class="card" id="{e(f["id"])}"><h3>{_sev(f["severity"])}{e(f["title"])}</h3>'
            + _dl(
                [
                    ("ID", f"<code>{e(f['id'])}</code>"),
                    ("URL", f"<code>{e(f['url'])}</code>"),
                    (
                        "Parameter",
                        f"<code>{e(f['parameter'])}</code>" if f.get("parameter") else "",
                    ),
                    ("Confidence", e(f["confidence"])),
                    ("CWE", e(f.get("cwe") or "")),
                    (
                        "Also seen on",
                        f"{len(f['affected'])} other URL(s)" if f.get("affected") else "",
                    ),
                ]
            )
            + f"<p>{e(f['description'])}</p><p><b>Fix:</b> {e(f['remediation'])}</p>{evidence}</div>"
        )
    if scan.get("errors"):
        parts.append("<h2>Errors</h2><ul>")
        parts += [f"<li>{e(x)}</li>" for x in scan["errors"]]
        parts.append("</ul>")
    parts.append(
        f"<footer>Generated by webscan-ai {e(report['version'])}. "
        "For authorized security testing only.</footer></main></body></html>"
    )
    return "".join(parts)
