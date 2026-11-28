"""
N4 real-execution evidence: XSS side.

Constructing an HTML string that contains `<script>` does not prove the script
runs. This module renders the vuln and hardened HTML in a real headless browser
(Playwright / Chromium) and checks whether a harmless JavaScript canary actually
executed, by observing a side effect in the DOM.

Canary: the injected script sets `window.__xss_fired` and rewrites #sink's text.
No network, no cookie theft -- the lab canary only flips an in-page flag so the
test can distinguish "executed" from "rendered as inert text".

If Playwright or its Chromium build is unavailable, run_xss_evidence() returns
available=False and the finding reports the XSS impact as CONSTRUCTED-ONLY
(string built, browser execution not demonstrated in this environment) rather
than claiming execution it did not verify.
"""
from __future__ import annotations

import html
from dataclasses import dataclass

from . import mode

# Lab canary: flips an in-page flag and mutates the DOM. Harmless, observable.
XSS_PAYLOAD = "<script>window.__xss_fired=true;document.getElementById('sink').textContent='XSS-EXECUTED'</script>"

_PAGE = """<!doctype html><html><body>
<div id="sink">pending</div>
<div id="note">{note_html}</div>
</body></html>"""


@dataclass
class XssEvidence:
    available: bool = False
    reason: str = ""
    mode: str = ""
    html_built: str = ""
    script_executed: bool = False
    sink_text: str = ""


def _render_html(note: str) -> str:
    if mode.is_vuln():
        note_html = f"<div class='note'>{note}</div>"          # verbatim
    else:
        note_html = f"<div class='note'>{html.escape(note)}</div>"  # context-encoded
    return _PAGE.format(note_html=note_html)


def run_xss_evidence() -> XssEvidence:
    ev = XssEvidence(mode=mode.get_mode())
    ev.html_built = _render_html(XSS_PAYLOAD)
    try:
        from playwright.sync_api import sync_playwright
    except Exception as e:  # pragma: no cover
        ev.reason = f"playwright import failed: {type(e).__name__}"
        return ev
    try:
        with sync_playwright() as p:
            browser = p.chromium.launch()
            page = browser.new_page()
            page.set_content(ev.html_built)
            ev.available = True
            ev.script_executed = bool(page.evaluate("() => window.__xss_fired === true"))
            ev.sink_text = page.inner_text("#sink")
            browser.close()
    except Exception as e:  # pragma: no cover
        ev.reason = f"chromium launch/render failed: {type(e).__name__}: {str(e)[:120]}"
    return ev
