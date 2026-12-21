#!/usr/bin/env python3
"""Web captures of the lab UIs (Wazuh dashboard, Shuffle) with headless Chromium. Run through scripts/capturas/pw.sh.

  scripts/capturas/pw.sh scripts/capturas/web_captures.py --session-id <id> --exec-id <shuffle execution id> [--out DIR]

Rules (see docs/memoria/capturas.md): window 1200x800, deviceScaleFactor 2, each shot cropped to the panel of interest;
login is done through the UI's own API (no login screen is ever rendered or captured); credentials come from the
environment (read from .env by pw.sh at run time), are never printed or stored; no trace/video/HAR is enabled; before
saving, the visible text of every page is checked for the API keys/tokens and the shot is aborted if one appears.
"""
from __future__ import annotations

import argparse
import io
import json
import os
import sys
from pathlib import Path

from PIL import Image
from playwright.sync_api import sync_playwright

DASH = "https://127.0.0.1:5601"
SHUF = "http://127.0.0.1:3001"
WORKFLOW = "e3d6efd3-676a-40c7-8ed0-a43da101ccf8"
VIEW = {"width": 1200, "height": 800}
LEAK = [t for t in os.environ.get("CAP_LEAK_TOKENS", "").split("|") if t]


def assert_no_leak(page, what: str) -> None:
    text = page.inner_text("body")
    if any(t in text for t in LEAK) or "Bearer" in text:
        sys.exit(f"ABORT {what}: a secret-looking value is visible on the page; nothing saved")


def fit_ratio(png: bytes, lo: float, hi: float, out: Path) -> tuple[int, int]:
    """Make width/height fall in [lo, hi]: extend the canvas with the image's own edge colour (never rescale content)."""
    im = Image.open(io.BytesIO(png)).convert("RGB")
    w, h = im.size
    r = w / h
    target = (lo + hi) / 2
    if r < lo:      # too tall -> widen (pad on the right)
        nw, nh = round(h * target), h
    elif r > hi:    # too wide -> heighten (pad at the bottom)
        nw, nh = w, round(w / target)
    else:
        nw, nh = w, h
    if (nw, nh) != (w, h):
        bg = im.getpixel((w - 1, h - 1))
        canvas = Image.new("RGB", (nw, nh), bg)
        canvas.paste(im, (0, 0))
        im = canvas
    im.save(out, optimize=True)
    return im.size


def wazuh_ctx(p):
    b = p.chromium.launch()
    ctx = b.new_context(viewport=VIEW, device_scale_factor=2, ignore_https_errors=True)
    r = ctx.request.post(f"{DASH}/auth/login",
                         data=json.dumps({"username": os.environ["CAP_DASH_USER"], "password": os.environ["CAP_DASH_PASS"]}),
                         headers={"osd-xsrf": "true", "content-type": "application/json"})
    assert r.status == 200, "dashboard login failed"
    return b, ctx


def discover_url(query: str, columns: str) -> str:
    q = query.replace("'", "\\'")
    return (f"{DASH}/app/data-explorer/discover#?_a=(discover:(columns:!({columns}),isDirty:!f,sort:!()),"
            "metadata:(indexPattern:'wazuh-alerts-star',view:discover))"
            "&_g=(filters:!(),refreshInterval:(pause:!t,value:0),time:(from:now-6h,to:now))"
            f"&_q=(filters:!(),query:(language:kuery,query:'{q}'))")


def panel_clip(page, y_from: float, x0: float, width: float, ratio: float) -> dict:
    return {"x": x0, "y": y_from, "width": width, "height": width / ratio}


def shot_wazuh_alerts(p, sid: str, out: Path, zoom: float) -> tuple[int, int]:
    """Window 1200x800 and DSF 2 as specified. The figure is printed at 8 cm wide, so the page is zoomed with html{zoom} (this one
    does reflow the layout) to enlarge the text, the time histogram is hidden (irrelevant here) and the crop runs from the query
    bar to the last table row, so that it is one contiguous, legible block."""
    b, ctx = wazuh_ctx(p)
    pg = ctx.new_page()
    q = f'data.session_id:"{sid}" and rule.id:(100110 or 100170)'
    pg.goto(discover_url(q, "rule.id,rule.level,rule.groups,rule.description"), wait_until="networkidle", timeout=90000)
    pg.wait_for_timeout(4000)
    if zoom != 1.0:
        pg.evaluate(f"document.documentElement.style.zoom='{zoom}'")
        pg.wait_for_timeout(2500)
    pg.evaluate("""() => {
        const t=[...document.querySelectorAll('svg,canvas')].find(e=>{const r=e.getBoundingClientRect(); return r.width>150&&r.height>60;});
        const table=document.querySelector('[data-test-subj="discoverTable"]');
        let n=t; while(n.parentElement && !n.parentElement.contains(table)) n=n.parentElement;
        n.style.display='none'; }""")
    pg.wait_for_timeout(2000)
    assert_no_leak(pg, "wazuh alerts")
    q_box = pg.locator('[data-test-subj="queryInput"]').first.bounding_box()
    tab = pg.locator('[data-test-subj="discoverTable"]').first.bounding_box()
    rows = [r for r in pg.locator('[data-test-subj="discoverTable"] tr').all() if r.bounding_box()]
    last = rows[-1].bounding_box()
    y0 = q_box["y"] - 16
    x0 = tab["x"] - 6
    clip = {"x": x0, "y": y0, "width": 662, "height": last["y"] + last["height"] - y0 + 14}
    png = pg.screenshot(clip=clip)
    b.close()
    return fit_ratio(png, 1.5, 1.8, out)


def shot_wazuh_detail(p, sid: str, out: Path, zoom: float) -> tuple[int, int]:
    b, ctx = wazuh_ctx(p)
    pg = ctx.new_page()
    q = f'data.session_id:"{sid}" and rule.id:100170'
    pg.goto(discover_url(q, "rule.id,rule.level,data.session_id"), wait_until="networkidle", timeout=90000)
    pg.wait_for_timeout(4000)
    pg.locator('[data-test-subj="docTableExpandToggleColumn"]').first.click()
    pg.wait_for_timeout(2500)
    pg.wait_for_timeout(1500)
    assert_no_leak(pg, "wazuh detail")
    hdr = pg.locator('[data-test-subj="docTableHeader"]').first.bounding_box()
    box = pg.evaluate("""() => { const e=document.querySelector('[data-test-subj="discoverTable"]'); const r=e.getBoundingClientRect(); return {x:r.x,w:r.width}; }""")
    last = pg.locator('[data-test-subj="tableDocViewRow-_score"]').first.bounding_box()
    clip = {"x": box["x"], "y": hdr["y"] - 4, "width": box["w"], "height": last["y"] + last["height"] + 4 - (hdr["y"] - 4)}
    png = pg.screenshot(clip=clip)
    b.close()
    return fit_ratio(png, 2.2, 2.6, out)


def shuf_ctx(p):
    b = p.chromium.launch()
    ctx = b.new_context(viewport=VIEW, device_scale_factor=2)
    r = ctx.request.post(f"{SHUF}/api/v1/login",
                         data=json.dumps({"username": os.environ["CAP_SHUF_USER"], "password": os.environ["CAP_SHUF_PASS"]}),
                         headers={"content-type": "application/json"})
    assert r.status == 200, "shuffle login failed"
    return b, ctx


def shot_shuffle_exec(p, exec_id: str, out: Path) -> tuple[int, int]:
    b, ctx = shuf_ctx(p)
    pg = ctx.new_page()
    pg.goto(f"{SHUF}/workflows/{WORKFLOW}?execution_id={exec_id}", wait_until="networkidle", timeout=90000)
    pg.wait_for_timeout(12000)
    assert_no_leak(pg, "shuffle execution")
    card = pg.get_by_text("isolate session", exact=True).first
    card.scroll_into_view_if_needed()
    pg.evaluate("() => { const e=[...document.querySelectorAll('*')].find(x=>x.textContent.trim()==='isolate session'&&x.children.length===0); e.scrollIntoView({block:'start'}); }")
    pg.mouse.move(900, 450)
    pg.mouse.wheel(0, -150)
    pg.wait_for_timeout(1200)
    bb = card.bounding_box()
    width = 520
    clip = {"x": 1200 - width - 4, "y": max(0, bb["y"] - 12), "width": width, "height": width / 1.5}
    png = pg.screenshot(clip=clip)
    b.close()
    return fit_ratio(png, 1.4, 1.6, out)


def shot_shuffle_workflow(p, out: Path) -> tuple[int, int]:
    """The editor canvas does not print the names of HTTP nodes, so the design is drawn from the exported workflow
    (soar/workflows/mcp_guard_response.json): same nodes, same conditions, nothing taken from the live UI."""
    wf = json.loads(Path("soar/workflows/mcp_guard_response.json").read_text())
    acts = {a["id"]: a for a in wf["actions"]}
    start = wf.get("start") or next(a["id"] for a in wf["actions"] if a.get("is_start_node") or a.get("isStartNode"))
    trig = wf["triggers"][0]

    def url_of(a):
        for prm in a.get("parameters", []):
            if prm.get("name") == "url":
                return prm.get("value", "").split("?")[0]
        return ""

    def cond(br):
        c = (br.get("conditions") or [{}])[0]
        op = {"equals": "=", "does not equal": "≠"}.get(c.get("condition", {}).get("value", ""), "?")
        src = c.get("source", {}).get("value", "").replace("$exec.", "").replace("$isolate_session.body.", "isolate.")
        return f"{src} {op} {c.get('destination', {}).get('value', '')}"

    br = wf["branches"]
    nodes = {
        "trigger": ("Webhook · alerta de Wazuh", "disparador (integración de Wazuh)", 30, 120, "#1f9fbc"),
    }
    n_iso = next(b["destination_id"] for b in br if b["source_id"] == start and "does not" not in json.dumps(b["conditions"]))
    n_rev = next(b["destination_id"] for b in br if b["source_id"] == start and "does not" in json.dumps(b["conditions"]))
    n_not = next(b["destination_id"] for b in br if b["source_id"] == n_iso)
    html = ["<html><body style='margin:0;background:#fff;font-family:Inter,Helvetica,Arial,sans-serif'>",
            "<svg xmlns='http://www.w3.org/2000/svg' width='1330' height='540' viewBox='0 0 1330 540'>",
            "<defs><marker id='a' markerUnits='userSpaceOnUse' markerWidth='14' markerHeight='11' refX='13' refY='5.5' orient='auto'><path d='M0,0 L14,5.5 L0,11 z' fill='#555'/></marker></defs>"]

    def box(x, y, title, sub, color, w=300, h=80):
        html.append(f"<rect x='{x}' y='{y}' width='{w}' height='{h}' rx='10' fill='#fff' stroke='{color}' stroke-width='3'/>")
        html.append(f"<text x='{x + 14}' y='{y + 34}' font-size='21' font-weight='700' fill='#111'>{title}</text>")
        html.append(f"<text x='{x + 14}' y='{y + 62}' font-size='14.5' fill='#555'>{sub}</text>")

    def curve(x1, y1, x2, y2, label, lx=None, ly=None):
        mx = (x1 + x2) / 2
        html.append(f"<path d='M{x1},{y1} C{mx},{y1} {mx},{y2} {x2},{y2}' fill='none' stroke='#555' stroke-width='2.5' marker-end='url(#a)'/>")
        if label:
            lx = mx if lx is None else lx
            ly = (y1 + y2) / 2 if ly is None else ly
            w = 11 * len(label) + 12
            html.append(f"<rect x='{lx - w / 2}' y='{ly - 13}' width='{w}' height='26' rx='5' fill='#fff'/>"
                        f"<text x='{lx}' y='{ly + 5}' text-anchor='middle' font-size='15' fill='#111'>{label}</text>")

    ISO, REV = (880, 50), (880, 410)
    box(20, 230, "Webhook de Wazuh", "recibe la alerta (JSON)", "#1f9fbc", 270)
    box(350, 230, acts[start]["label"], "Shuffle Tools · repeat_back_to_me", "#e8710a", 300)
    box(*ISO, acts[n_iso]["label"], "POST mcp-guard:8000/admin/sessions/{sid}/isolate", "#2e7d32", 400)
    box(880, 230, acts[n_not]["label"], "POST soc-sink:9300/notify", "#2e7d32", 400)
    box(*REV, acts[n_rev]["label"], "POST soc-sink:9300/notify", "#6a1b9a", 400)
    curve(290, 270, 350, 270, "")
    curve(650, 270, 880, 90, cond(next(b for b in br if b["destination_id"] == n_iso)), lx=765, ly=165)
    curve(650, 270, 880, 450, cond(next(b for b in br if b["destination_id"] == n_rev)), lx=765, ly=375)
    html.append("<path d='M1080,130 L1080,230' stroke='#555' stroke-width='2.5' fill='none' marker-end='url(#a)'/>")
    html.append(f"<text x='1092' y='186' font-size='15' fill='#111'>{cond(next(b for b in br if b['destination_id'] == n_not))}</text>")
    html.append("<text x='880' y='34' font-size='16' font-weight='700' fill='#2e7d32'>Nivel 2 · correlación (100170): aísla y notifica</text>")
    html.append("<text x='880' y='398' font-size='16' font-weight='700' fill='#6a1b9a'>Nivel 1 · alerta individual: solo notifica</text>")
    html.append("</svg></body></html>")
    b = p.chromium.launch()
    ctx = b.new_context(viewport=VIEW, device_scale_factor=2)
    pg = ctx.new_page()
    pg.set_content("".join(html))
    png = pg.locator("svg").screenshot()
    b.close()
    return fit_ratio(png, 2.2, 2.6, out)


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--session-id", required=True)
    ap.add_argument("--exec-id", required=True)
    ap.add_argument("--out", default="docs/memoria/latex/figuras/capturas")
    ap.add_argument("--only", default="")
    ap.add_argument("--alerts-zoom", type=float, default=1.0)
    a = ap.parse_args()
    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    jobs = {
        "fig-wazuh-alertas.png": lambda p, f: shot_wazuh_alerts(p, a.session_id, f, a.alerts_zoom),
        "H5-wazuh-detalle-alerta.png": lambda p, f: shot_wazuh_detail(p, a.session_id, f, 1.0),
        "fig-shuffle-aislamiento.png": lambda p, f: shot_shuffle_exec(p, a.exec_id, f),
        "H6-shuffle-workflow.png": lambda p, f: shot_shuffle_workflow(p, f),
    }
    with sync_playwright() as p:
        for name, fn in jobs.items():
            if a.only and a.only not in name:
                continue
            size = fn(p, out / name)
            print(f"{name}: {size[0]}x{size[1]} (ratio {size[0] / size[1]:.2f})")


if __name__ == "__main__":
    main()
