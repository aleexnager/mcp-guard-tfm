#!/usr/bin/env python3
"""Comprueba que cada ruta del repositorio citada con \\code{...} en las secciones de la memoria existe en la rama.

    python3 scripts/entrega/check_rutas.py <directorio de la rama>"""
import glob
import re
import sys
from pathlib import Path

OUT = Path(sys.argv[1])
NO_RUTA = {"tools/list", "tools/call", "mcpguard.events/", "DELETE/**/FROM"}   # protocolo, esquema de telemetría, patrón SQL
cited = {}
for f in sorted((OUT / "docs/memoria/latex/secciones").glob("*.tex")):
    for n, line in enumerate(f.read_text().split("\n"), 1):
        for m in re.finditer(r"\\code\{([^}]*)\}", line):
            t = m.group(1).replace("\\_", "_").replace("\\allowbreak", "").strip()
            if t in NO_RUTA or " " in t or t.startswith(("http", "/", "<")):
                continue
            if "/" in t or re.search(r"\.(py|md|json|yaml|yml|xml|sh|tex|txt|jsonl|csv|conf)$", t) or t == ".env.example":
                cited.setdefault(t, []).append(f"{f.name}:{n}")
missing = []
for p in sorted(cited):
    q = p.rstrip("/")
    # sin directorio (p. ej. policy*.json): basta con que exista en cualquier subdirectorio
    found = list(OUT.glob(q)) or (list(OUT.rglob(q)) if "/" not in q else [])
    if not found:
        missing.append((p, cited[p][0]))
print(f"rutas citadas: {len(cited)} · ausentes en la rama: {len(missing)}")
for p, w in missing:
    print(f"  FALTA {p}  ({w})")
sys.exit(1 if missing else 0)
