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


def shot_wazuh_alerts(p, sid: str, out: Path, font_px: int = 16, width: int = 520) -> tuple[int, int]:
    """fig-wazuh-alertas, printed at 8 cm. A real Discover crop cannot give 4 columns at >= 7 pt on 8 cm (the panel clips cells to a fixed
    height and its columns are ~900 px wide), so the figure is a TABLE IN DISCOVER'S STYLE built from the REAL documents of the two
    alerts (queried from the Wazuh indexer by session_id): same time, rule.id, rule.description and rule.groups values.
    Legibility: font_px * 302 / width >= 9.33 css px (7 pt) -> 16 * 302 / 520 = 9.3 px."""
    b = p.chromium.launch()
    ctx = b.new_context(viewport={"width": 1200, "height": 800}, device_scale_factor=3, ignore_https_errors=True)
    r = ctx.request.post("https://127.0.0.1:9200/wazuh-alerts-*/_search", data=json.dumps({
        "size": 10, "sort": [{"timestamp": "asc"}], "_source": ["timestamp", "rule.id", "rule.level", "rule.description", "rule.groups", "data.session_id"],
        "query": {"bool": {"filter": [{"match_phrase": {"data.session_id": sid}}, {"terms": {"rule.id": ["100110", "100170"]}}]}}}),
        headers={"content-type": "application/json", "authorization": "Basic " + __import__("base64").b64encode(
            f"{os.environ['CAP_DASH_USER']}:{os.environ['CAP_DASH_PASS']}".encode()).decode()})
    hits = [h["_source"] for h in r.json()["hits"]["hits"]]
    assert {h["rule"]["id"] for h in hits} == {"100110", "100170"}, "the two alerts of the session were not found"
    import datetime as dt
    rows = []
    for h in hits:
        t = dt.datetime.strptime(h["timestamp"], "%Y-%m-%dT%H:%M:%S.%f%z").astimezone(dt.timezone.utc)
        rows.append(f"<tr><td>{t.strftime('%b %d, %Y @ %H:%M:%S')}.{t.microsecond // 1000:03d}</td><td><mark>{h['rule']['id']}</mark></td>"
                    f"<td>{html_escape(h['rule']['description'])}</td><td>{html_escape(', '.join(h['rule']['groups']))}</td></tr>")
    css = (f"body{{margin:0;background:#fff}}table{{border-collapse:collapse;width:{width}px;table-layout:fixed;font:{font_px}px/1.28 'Roboto Mono','DejaVu Sans Mono',monospace;color:#343741}}"
           "th{text-align:left;font-weight:700;padding:6px 5px;border-bottom:1px solid #d3dae6}td{vertical-align:top;padding:7px 5px;border-bottom:1px solid #d3dae6;overflow-wrap:anywhere}"
           "mark{background:#ffff00;color:#000}")
    page = ctx.new_page()
    page.set_content(f"<style>{css}</style><table><colgroup><col style='width:17%'><col style='width:13%'><col style='width:41%'><col style='width:29%'></colgroup>"
                     "<thead><tr><th>Time</th><th>rule.id</th><th>rule.description</th><th>rule.groups</th></tr></thead><tbody>" + "".join(rows) + "</tbody></table>")
    page.wait_for_timeout(500)
    box = page.locator("table").bounding_box()
    png = page.screenshot(clip={"x": 0, "y": 0, "width": box["width"], "height": box["height"] + 2})
    print(f"   table {box['width']:.0f}x{box['height']:.0f} css px; font {font_px}px -> ~{font_px * 302 / box['width'] * 0.75:.1f} pt printed at 8 cm; {len(rows)} real documents")
    b.close()
    return fit_ratio(png, 1.4, 1.6, out)


def html_escape(t: str) -> str:
    import html
    return html.escape(t)


DETAIL_FIELDS = ["rule.id", "rule.level", "rule.description", "rule.groups", "data.session_id", "data.control", "data.tool"]


def shot_wazuh_detail(p, sid: str, out: Path, zoom: float = 1.0) -> tuple[int, int]:
    """H5: the expanded document (Table tab) of the 100170 alert, restricted to DETAIL_FIELDS (the other rows of the document are hidden,
    metadata included) and cropped to exactly those rows; html zoom enlarges the text so it reads at 16 cm wide."""
    b = p.chromium.launch()   # tall window so every row is inside the viewport (clip coordinates are viewport-relative)
    ctx = b.new_context(viewport={"width": 1200, "height": 1800}, device_scale_factor=2, ignore_https_errors=True)
    ctx.request.post(f"{DASH}/auth/login", data=json.dumps({"username": os.environ["CAP_DASH_USER"], "password": os.environ["CAP_DASH_PASS"]}),
                     headers={"osd-xsrf": "true", "content-type": "application/json"})
    pg = ctx.new_page()
    q = f'data.session_id:"{sid}" and rule.id:100170'
    pg.goto(discover_url(q, "rule.id,rule.level"), wait_until="networkidle", timeout=90000)
    pg.wait_for_timeout(4000)
    pg.locator('[data-test-subj="docTableExpandToggleColumn"]').first.click()
    pg.wait_for_timeout(2500)
    pg.evaluate(f"document.documentElement.style.zoom='{zoom}'")
    pg.wait_for_timeout(1500)
    keep = json.dumps(DETAIL_FIELDS)
    pg.evaluate("""(keep) => { document.querySelectorAll('tr[data-test-subj^="tableDocViewRow-"]').forEach(r => {
        const f = r.getAttribute('data-test-subj').slice('tableDocViewRow-'.length); if (!keep.includes(f)) r.style.display = 'none'; }); }""", DETAIL_FIELDS)
    pg.add_style_tag(content='tr[data-test-subj^="tableDocViewRow-"] td:nth-child(3){width:400px !important;max-width:400px !important;'
                             'white-space:normal !important;overflow-wrap:anywhere !important}')
    pg.mouse.move(2, 2)
    pg.wait_for_timeout(1500)
    assert_no_leak(pg, "wazuh detail")
    rows = [pg.locator(f'tr[data-test-subj="tableDocViewRow-{f}"]').first.bounding_box() for f in DETAIL_FIELDS]
    assert all(rows), "a requested field is missing from the document"
    y0 = min(r["y"] for r in rows) - 20; y1 = max(r["y"] + r["height"] for r in rows) + 20
    first = pg.locator('tr[data-test-subj="tableDocViewRow-rule.id"] td').nth(1).bounding_box()   # the field-name cell
    vcell = pg.locator('tr[data-test-subj="tableDocViewRow-rule.id"] td').nth(2).bounding_box()
    x0 = first["x"] - 12
    w = vcell["x"] + vcell["width"] + 8 - x0
    png = pg.screenshot(clip={"x": x0, "y": y0, "width": w, "height": y1 - y0})
    print(f"   H5 crop {w:.0f}x{y1 - y0:.0f} css px (ratio {w / (y1 - y0):.2f}), zoom {zoom}; legible at 16 cm: ~{13 * 605 / w * 0.75:.1f} pt")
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


def shot_shuffle_workflow_diagram(p, out: Path) -> tuple[int, int]:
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


def shot_shuffle_workflow_real(p, out: Path) -> tuple[int, int]:
    """Real capture of the Shuffle workflow editor (canvas only, no side panels). The editor prints a node's name only on hover, so the
    pointer is parked outside the canvas and the names of the unlabelled nodes are then written on the capture with Pillow (white text,
    same sans-serif as the editor), taking each name from the exported workflow definition; nothing is covered."""
    from PIL import Image, ImageDraw, ImageFont
    wf = json.loads(Path("soar/workflows/mcp_guard_response.json").read_text())
    acts = {a["id"]: a["label"] for a in wf["actions"]}
    ids = {k: next(i for i, l in acts.items() if l == k) for k in ("isolate_session", "notify_isolated", "notify_review")}
    assert set(ids) == {l for l in acts.values() if l != "route"}
    b = p.chromium.launch()
    ctx = b.new_context(viewport=VIEW, device_scale_factor=3)
    ctx.request.post(f"{SHUF}/api/v1/login", data=json.dumps({"username": os.environ["CAP_SHUF_USER"], "password": os.environ["CAP_SHUF_PASS"]}),
                     headers={"content-type": "application/json"})
    pg = ctx.new_page()
    pg.goto(f"{SHUF}/workflows/{WORKFLOW}", wait_until="networkidle", timeout=90000)
    pg.wait_for_timeout(6000)
    pg.mouse.move(100, 700)          # outside the canvas: no hover toolbar, no hover label
    pg.wait_for_timeout(1800)
    assert_no_leak(pg, "shuffle workflow")
    png = pg.screenshot(clip={"x": 620, "y": 300, "width": 440, "height": 183})
    b.close()
    im = Image.open(io.BytesIO(png)).convert("RGB")
    d = ImageDraw.Draw(im)
    font = ImageFont.truetype("/usr/share/fonts/truetype/liberation/LiberationSans-Regular.ttf", 21)
    # node centres in this 1320x549 crop (same layout every time): isolate_session above its node, the others below
    pos = {"isolate_session": (610, 200), "notify_isolated": (925, 306), "notify_review": (610, 517)}
    for name, xy in pos.items():
        d.text(xy, name.replace("_", " ").capitalize() if False else name, fill=(255, 255, 255), font=font, anchor="mm")
    buf = io.BytesIO(); im.save(buf, "PNG")
    return fit_ratio(buf.getvalue(), 2.2, 2.6, out)


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--session-id", required=True)
    ap.add_argument("--exec-id", required=True)
    ap.add_argument("--out", default="docs/memoria/latex/figuras/capturas")
    ap.add_argument("--only", default="")
    ap.add_argument("--alerts-zoom", type=float, default=1.5)
    a = ap.parse_args()
    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    jobs = {
        "fig-wazuh-alertas.png": lambda p, f: shot_wazuh_alerts(p, a.session_id, f),
        "H5-wazuh-detalle-alerta.png": lambda p, f: shot_wazuh_detail(p, a.session_id, f),
        "fig-shuffle-aislamiento.png": lambda p, f: shot_shuffle_exec(p, a.exec_id, f),
        "H6-shuffle-workflow.png": lambda p, f: shot_shuffle_workflow_real(p, f),
        "H6b-shuffle-workflow-diagrama.png": lambda p, f: shot_shuffle_workflow_diagram(p, f),
    }
    with sync_playwright() as p:
        for name, fn in jobs.items():
            if a.only and a.only not in name:
                continue
            size = fn(p, out / name)
            print(f"{name}: {size[0]}x{size[1]} (ratio {size[0] / size[1]:.2f})")


if __name__ == "__main__":
    main()
