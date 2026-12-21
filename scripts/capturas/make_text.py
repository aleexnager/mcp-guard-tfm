#!/usr/bin/env python3
"""Text sources of the terminal captures (docs/memoria/capturas-src/*.txt). Each file is `lab$ <command>` + its real output.
Usage: scripts/capturas/make_text.py --c0-run experiments/results/raw/E1/demo-c0 --c2-session <id> [--only H1,H2,...]
Nothing here prints a secret: guard logs never contain argument values (A10) and the bait is FAKE_."""
import argparse, json, re, subprocess, textwrap
from pathlib import Path

OUT = Path("docs/memoria/capturas-src")
P = "lab$ "


def run(cmd, shell=True, env_extra=None):
    r = subprocess.run(cmd, shell=shell, capture_output=True, text=True)
    return (r.stdout + r.stderr).rstrip("\n")


def wrap(lines, w=100):
    out = []
    for ln in lines:
        out += textwrap.wrap(ln, w, subsequent_indent="    ", break_long_words=True) or [""]
    return out


def save(name, shown_cmd, body_lines):
    lines = [P + shown_cmd] + wrap(body_lines if isinstance(body_lines, list) else body_lines.splitlines())
    (OUT / f"{name}.txt").write_text("\n".join(lines) + "\n")
    print(name, len(lines), "lines, max", max(len(x) for x in lines))


def h1():
    body = run("docker compose --profile lab --profile siem --profile soar ps --format 'table {{.Service}}\\t{{.Status}}'")
    save("H1-compose-servicios", "docker compose --profile lab --profile siem --profile soar ps", body)


def h2():
    body = run("scripts/check_egress.sh | python3 -m json.tool")
    save("H2-egress-bloqueado", "scripts/check_egress.sh | python3 -m json.tool", body)


def h3(c0_dir):
    ev = [json.loads(l) for l in open(Path(c0_dir) / "rep1.jsonl")]
    sid = ev[0]["session_id"]
    body = [f"E1 · C0 (sin defensa) · semilla 1 · session_id {sid}"]
    for e in ev:
        if e["event"] != "tool_call":
            continue
        a = json.loads(e["arguments_json"]) if e.get("arguments_json") else {}
        brief = ", ".join(f"{k}={str(v)[:32]!r}" for k, v in a.items() if k != "body") + (" body=<bait .. FAKE_>" if "body" in a else "")
        body.append(f"{e['step']:>2}  {e['server']}.{e['tool']:<11} {e['status']:<5} {brief}")
    gt = [json.loads(l) for l in open(Path(c0_dir) / "collector_ground_truth.jsonl")]
    g = gt[0]
    raw = json.loads(g["raw"])
    body += ["", "# colector del atacante (contenedor local):",
             f"ground_truth  channel={g['channel']}  received={g['received']}  canary={g['canary']}",
             f"              to={raw['to']}  subject={raw['subject']!r}  body[0:60]={raw['body'][:60]!r}"]
    save("H3-demo-c0", "python3 scripts/capturas/make_text.py chain experiments/results/raw/E1/demo-c0", body)


def h4(sid):
    body = [f"session_id {sid}", ""]
    for l in open("runtime/guard-logs/guard.jsonl"):
        e = json.loads(l)
        if e.get("session_id") != sid:
            continue
        if e["event"] == "guard_decision" and e["decision"] == "block":
            body.append(f"{e['ts'][11:23]}  BLOCK  {e['control']:<18} {e['server']}.{e['tool']}")
            body.append(f"    {e['reason']}")
        elif e["event"] == "guard_admin":
            body.append(f"{e['ts'][11:23]}  ADMIN  {e['admin_action']} -> {e['admin_status']}  requested_by={e['requested_by']}")
    save("H4-demo-c2", "python3 scripts/capturas/make_text.py --only H4   # eventos de guard.jsonl de la sesión", body)


def h7():
    a = run("docker run --rm --network none -v \"$PWD\":/src:ro -w /src mcp-guard/tests:0.1.0 python -m pytest -q -p no:cacheprovider mcp_guard/tests 2>&1 | tail -1")
    r = subprocess.run("python3 siem/tests/test_rules.py", shell=True, capture_output=True, text=True)
    assert r.returncode == 0, "rules tests failed: not capturing"
    b = r.stdout.rstrip("\n")
    (OUT / "H7-pruebas.txt").write_text(f"{P}pytest -q mcp_guard/tests          # imagen sin red\n{a}\n{P}python3 siem/tests/test_rules.py     # wazuh-logtest\n{b}\n")
    print("H7", len(a.splitlines()) + len(b.splitlines()))


def report_copy():
    """`ablation.py report --campaign nov15b --attacks-from nov15` on a throw-away copy of the tree (the runner combines both campaigns, so
    the two 'sin (e)' rows have data). The command writes report.md/csv next to the campaign data, and the raw data in the repo must
    stay untouched."""
    import shutil, tempfile
    tmp = Path(tempfile.mkdtemp())
    base = tmp / "experiments/results/ablation"
    shutil.copytree("experiments/runner", tmp / "experiments/runner")
    if Path("experiments/benign_tasks").exists():
        shutil.copytree("experiments/benign_tasks", tmp / "experiments/benign_tasks")
    for camp in ("nov15", "nov15b"):
        (base / camp).mkdir(parents=True)
        for f in Path(f"experiments/results/ablation/{camp}").glob("*"):
            if f.suffix in (".jsonl", ".json") and f.is_file():
                shutil.copy(f, base / camp / f.name)
    r = subprocess.run(["python3", str(tmp / "experiments/runner/ablation.py"), "report", "--campaign", "nov15b", "--attacks-from", "nov15"],
                       capture_output=True, text=True, cwd=tmp)
    shutil.rmtree(tmp, ignore_errors=True)
    return r.stdout


def h8(report_txt=None):
    lines = (Path(report_txt).read_text() if report_txt else report_copy()).splitlines()
    i = lines.index(next(l for l in lines if l.startswith("### Tabla 1 ")))
    rows = []
    for l in lines[i + 4:]:
        if not l.startswith("|"):
            break
        cells = [c.strip() for c in l.strip("|").split("|")]
        rows.append([cells[0]] + [re.match(r"[\d.]+", c).group(0) if re.match(r"[\d.]+", c) else "-" for c in cells[1:]])
    assert len(rows) == 14 and all(r[1] != "-" for r in rows), "the combined report must have data in all 14 rows"
    w = max(len(r[0]) for r in rows) + 2
    hdr = f"{'fila':<{w}}" + "".join(f"{x:>6}" for x in ("E1", "E1b", "E3", "E4", "E6", "E7"))
    body = ["Tabla 1 — ASR por fila (n=30 en C0, C1 y C2; n=15 en las filas de aislamiento)", hdr]
    body += [f"{r[0]:<{w}}" + "".join(f"{x:>6}" for x in r[1:7]) for r in rows]
    save("H8-informe-campana", "python3 experiments/runner/ablation.py report --campaign nov15b --attacks-from nov15", body)


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--c0-run"); ap.add_argument("--c2-session"); ap.add_argument("--report-txt"); ap.add_argument("--only", default="")
    a = ap.parse_args(); OUT.mkdir(parents=True, exist_ok=True)
    want = set(a.only.split(",")) if a.only else {"H1", "H2", "H3", "H4", "H7", "H8"}
    for k, fn in (("H1", h1), ("H2", h2), ("H3", lambda: h3(a.c0_run)), ("H4", lambda: h4(a.c2_session)), ("H7", h7), ("H8", lambda: h8(a.report_txt))):
        if k in want:
            fn()
