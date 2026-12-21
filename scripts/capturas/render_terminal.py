#!/usr/bin/env python3
"""Render the text sources (docs/memoria/capturas-src/H*.txt) to PNG: HTML template (monospace 15 px, white background, <=100
columns) screenshotted with the same Playwright. Run through scripts/capturas/pw.sh.  Output ratio 2.2-2.6 (canvas padded, content
never rescaled)."""
import html, importlib.util, sys
from pathlib import Path
from playwright.sync_api import sync_playwright

spec = importlib.util.spec_from_file_location("wc", "scripts/capturas/web_captures.py")
wc = importlib.util.module_from_spec(spec); spec.loader.exec_module(wc)

SRC = Path("docs/memoria/capturas-src"); OUT = Path("docs/memoria/latex/figuras/capturas")
TPL = """<html><body style="margin:0;background:#fff"><pre id="t" style="margin:0;padding:18px 22px;display:inline-block;
font:15px/1.45 'DejaVu Sans Mono','Liberation Mono',monospace;color:#1b1b1b;white-space:pre">{body}</pre></body></html>"""

with sync_playwright() as p:
    b = p.chromium.launch(); pg = b.new_context(viewport={"width": 1200, "height": 800}, device_scale_factor=2).new_page()
    only = sys.argv[1:] or None
    for txt in sorted(SRC.glob("H*.txt")):
        if only and not any(o in txt.name for o in only):
            continue
        lines = txt.read_text().rstrip("\n").split("\n")
        assert max(len(l) for l in lines) <= 100, f"{txt.name}: line over 100 columns"
        body = "\n".join(f'<b style="color:#0b3d91">{html.escape(l)}</b>' if l.startswith("lab$ ") else html.escape(l) for l in lines)
        pg.set_content(TPL.format(body=body))
        png = pg.locator("#t").screenshot()
        size = wc.fit_ratio(png, 2.2, 2.6, OUT / (txt.stem + ".png"))
        print(f"{txt.stem}.png: {size[0]}x{size[1]} (ratio {size[0] / size[1]:.2f})")
    b.close()
