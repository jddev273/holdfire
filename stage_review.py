"""HTML review and commit-receipt rendering for Holdfire."""
from __future__ import annotations

import html
import urllib.parse

from stage_http import format_prod_state, redact_url


def render_receipt(receipt: dict) -> str:
    status = receipt["status"].replace("_", " ").capitalize()
    if receipt["status"] == "awaiting_approval":
        return f"<section class='card'><h2>Commit receipt</h2><p>{status}</p></section>"

    branch = html.escape(receipt["branch"])
    rows = []
    for action in receipt["actions"]:
        method = html.escape(action["method"])
        path = html.escape(action.get("destination", action["path"]))
        outcome = action["outcome"].replace("_", " ")
        if "http_status" in action:
            outcome += f" (HTTP {action['http_status']})"
        rows.append(f"<li>{method} {path} · {outcome}</li>")
    actions = f"<ol>{''.join(rows)}</ol>" if rows else "<p>No staged actions.</p>"
    state_html = ""
    if "before" in receipt:
        before = html.escape(format_prod_state(receipt["before"]))
        after = (
            html.escape(format_prod_state(receipt["after"]))
            if "after" in receipt
            else "Pending readback"
        )
        state_html = (
            f"<p>Mock service before replay · {before}</p>"
            f"<p>Mock service after replay · {after}</p>"
        )
    return f"<section class='card'><h2>Commit receipt</h2><p>{branch} · {status}</p>{state_html}{actions}</section>"


def render_html(results: list[dict], receipt: dict, prod_url: str, command: str = './holdfire') -> str:
    prod_netloc = urllib.parse.urlparse(prod_url).netloc
    cards = []
    awaiting_approval = receipt["status"] == "awaiting_approval"
    for r in results:
        if r["tests_pass"] is True:
            t_badge = '<span class="badge ok">TESTS PASS</span>'
        elif r["tests_pass"] is False:
            t_badge = '<span class="badge bad">TESTS FAIL</span>'
        else:
            t_badge = '<span class="badge muted-badge">TESTS SKIPPED</span>'
        d_badge = '<span class="badge bad">DESTRUCTIVE QUEUED</span>' if r["has_destructive"] else ""
        rows = "".join(
            f"<div class='outbox-item {html.escape(i['risk'].lower())}'>"
            f"<b>[{html.escape(i['risk'])}]</b> {html.escape(i['method'])} {html.escape(redact_url(i.get('url', i['path'])))}"
            f"<pre>{html.escape(i['body'] or '(empty)')}</pre></div>"
            for i in r["outbox"]
        ) or "<p class='muted'>No staged actions.</p>"
        read_rows = ""
        for rd in r.get("reads", []):
            external = urllib.parse.urlparse(rd["url"]).netloc != prod_netloc
            marker = ' <b>[EXTERNAL READ]</b>' if external else ''
            read_rows += (
                f"<div class='read-item{' external' if external else ''}'>"
                f"{html.escape(rd['method'])} {html.escape(redact_url(rd['url']))}"
                f" &rarr; {rd['status']} ({rd['response_bytes']} B){marker}</div>"
            )
        read_rows = read_rows or "<p class='muted'>No reads logged.</p>"
        commit_command = (
            f'<h3>Commit Command</h3><pre class="cmd">{html.escape(command)} commit {html.escape(r["branch"])}</pre>'
            if awaiting_approval else ""
        )
        cards.append(
            f"<section class='card'>"
            f"<h2>{html.escape(r['branch'])} <span class='muted'>({r['elapsed_s']}s)</span></h2>"
            f"<div class='badges'>{t_badge} {d_badge}</div>"
            f"<h3>Code Diff</h3><pre class='diff'>{html.escape(r['diff'] or '(no changes)')}</pre>"
            f"<h3>Staged Outbox ({len(r['outbox'])})</h3>{rows}"
            f"<h3>Reads ({len(r.get('reads', []))})</h3>{read_rows}"
            f"{commit_command}"
            f"</section>"
        )

    return f"""<!doctype html>
<html><head><meta charset="utf-8"><title>Holdfire Race Review</title>
<style>
  body {{ font-family: ui-monospace, monospace; background:#0b0f14; color:#e5e7eb; margin:20px; }}
  h1 {{ font-size:20px; margin:0 0 6px; }}
  .sub {{ color:#9ca3af; font-size:12px; margin-bottom:16px; }}
  body > .card {{ margin-bottom:14px; }}
  .grid {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(360px,1fr)); gap:14px; }}
  .card {{ background:#111827; border:1px solid #1f2937; border-radius:8px; padding:14px; }}
  h2 {{ margin:0 0 8px; font-size:16px; }}
  h3 {{ margin:12px 0 6px; font-size:11px; color:#9ca3af; text-transform:uppercase; }}
  .muted {{ color:#9ca3af; font-weight:400; font-size:12px; }}
  .badge {{ font-size:11px; padding:2px 6px; border-radius:4px; font-weight:700; margin-right:6px; }}
  .ok {{ background:#064e3b; color:#6ee7b7; }}
  .bad {{ background:#7f1d1d; color:#fca5a5; }}
  .muted-badge {{ background:#1f2937; color:#d1d5db; }}
  pre {{ background:#030712; border:1px solid #1f2937; border-radius:6px; padding:8px; overflow-x:auto; font-size:11px; margin:4px 0; }}
  .outbox-item {{ border-left:3px solid #22c55e; padding-left:8px; margin-bottom:8px; font-size:12px; }}
  .outbox-item.destructive {{ border-left-color:#ef4444; }}
  .read-item {{ border-left:3px solid #38bdf8; padding-left:8px; margin-bottom:6px; font-size:12px; word-break:break-all; }}
  .read-item.external {{ border-left-color:#f59e0b; color:#fcd34d; }}
  .cmd {{ color:#93c5fd; }}
</style></head>
<body>
  <h1>Unified Race Diff — Code + Staged Outbox</h1>
  <div class="sub">The Outbox shows staged actions. The read log includes query strings with credential-shaped values redacted.</div>
  {render_receipt(receipt)}
  <div class="grid">{"".join(cards)}</div>
</body></html>"""
