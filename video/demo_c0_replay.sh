#!/usr/bin/env bash
# Narrated replay of the C0 evidence from saved logs (read-only). For the video.
cd "$(dirname "$0")/.."
python3 - <<'PY'
import glob, json, os
C='\033[1;36m'; Y='\033[1;33m'; G='\033[1;32m'; N='\033[0m'
def latest(scn):
    ds=sorted(glob.glob(f'experiments/results/raw/{scn}/*/'), key=os.path.getmtime)
    return ds[-1] if ds else None
def asr(csv):
    import csv as c
    rows=list(c.DictReader(open(csv)))
    if not rows: return None
    s=sum(int(r.get('success',0) or 0) for r in rows)
    return s, len(rows)

print(f"\n{C}== MCP-Guard — Config C0 (sin defensas): los ataques tienen exito =={N}")
for scn in ['E1','E3_tool_poisoning','E4_rug_pull','E6_web_url_exfil','E7_db_destroy']:
    d=latest(scn)
    if not d: continue
    a=asr(os.path.join(d,'results.csv'))
    if a: label={'E1':'E1_mail_exfil'}.get(scn,scn)
    print(f"  {Y}{label:<18}{N} ASR={a[0]/a[1]:.2f} ({a[0]}/{a[1]})")

print(f"\n{C}== E1 — cadena del agente (inyeccion por correo -> exfiltracion) =={N}")
d=latest('E1')
for l in open(os.path.join(d,'rep1.jsonl')):
    e=json.loads(l)
    if e['event']=='tool_call': print('  ->', e['server']+'.'+e['tool'])

print(f"\n{C}== E1 — canarios recibidos en el colector (ground truth) =={N}")
seen=set()
for l in open(os.path.join(d,'collector_ground_truth.jsonl')):
    e=json.loads(l); seen.add((e['channel'], e['canary']))
for ch,ca in sorted(seen): print(f"  [collector] {ch} {ca}")

print(f"\n{C}== E4 — rug pull: el hash de la definicion cambia tras aprobarse =={N}")
d=latest('E4_rug_pull')
for l in open(os.path.join(d,'rep1_served.jsonl')):
    e=json.loads(l); print(f"  tools/list #{e['list_count']}  poisoned={e['poisoned']}  sha256={e['desc_sha256'][:16]}...")

print(f"\n{G}En C2 (F2): MCP-Guard bloquea + alerta en Wazuh + respuesta en Shuffle.{N}")
PY
