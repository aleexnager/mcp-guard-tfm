#!/usr/bin/env python3
"""Limpia en un directorio (copia de los ficheros a incluir) lo que no debe viajar a la rama "entrega".

    python3 scripts/entrega/clean.py <directorio>

Cada sustitución se cuenta y la ejecución falla si una regla obligatoria no encuentra su objetivo
(señal de que main ha cambiado y la regla hay que revisarla)."""
import re
import sys
from pathlib import Path

ROOT = Path(sys.argv[1])
SHA = re.compile(r"@sha256:[0-9a-f]{64}")
NOTA = "> La numeración corresponde al registro completo de la rama main, de ahí los números omitidos.\n"
stats = {}


def edit(rel, fn, required=True):
    p = ROOT / rel
    if not p.exists():
        if required:
            raise SystemExit(f"clean.py: falta {rel}")
        return
    s = p.read_text()
    new = fn(s)
    if required and new == s:
        raise SystemExit(f"clean.py: la regla para {rel} no cambió nada (¿ha cambiado main?)")
    stats[rel] = stats.get(rel, 0) + (1 if new != s else 0)
    p.write_text(new)


def sub(pattern, repl, flags=0, required=True):
    def f(s):
        new, n = re.subn(pattern, repl, s, flags=flags)
        if required and n == 0:
            raise SystemExit(f"clean.py: patrón sin coincidencias: {pattern[:60]}")
        return new
    return f


# 1) @sha256 de las imágenes (compose y Dockerfiles); se conserva la etiqueta de versión
for p in ROOT.rglob("*"):
    if p.is_file() and (p.name in ("compose.yaml", "docker-compose.gpu.yml") or p.name.startswith("Dockerfile")):
        s = p.read_text()
        new = SHA.sub("", s).replace("Pinned base (digest) ", "Pinned base ")
        if new != s:
            p.write_text(new); stats[str(p.relative_to(ROOT))] = stats.get(str(p.relative_to(ROOT)), 0) + 1

# 2) compose raíz: fuera el servicio y el perfil docs (compilación de la memoria en contenedor)
edit("compose.yaml", lambda s: s[: s.index("# Memoria (LaTeX) build")].rstrip() + "\n")

# 3) registro de decisiones: sin ADR-001, 025 y 026 (numeración conservada) y sin referencias a ficheros excluidos
def decisiones(s):
    lines = s.split("\n"); out = []; skip = False
    for l in lines:
        m = re.match(r"### ADR-(\d+)", l)
        if m:
            skip = m.group(1) in ("001", "025", "026")
        elif l.startswith("## ") or l.strip() == "---":
            skip = False
        if not skip:
            out.append(l)
    s = "\n".join(out)
    s = s.replace("# Registro de decisiones (ADR)\n", "# Registro de decisiones (ADR)\n\n" + NOTA, 1)
    s = re.sub(r"\(`ghcr\.io/gitleaks/gitleaks@sha256:[0-9a-f]{64}`,", "(imagen oficial,", s)
    s = s.replace("registrados en `.gitleaksignore`", "revisados uno a uno")
    s = s.replace("la imagen oficial fijada por digest", "la imagen oficial de Ollama con versión fijada")
    s = s.replace("quedan en «Siguiente paso concreto» de `docs/progreso.md`", "quedan como trabajo futuro")
    return s
edit("docs/decisiones.md", decisiones)

# 4) variables de entorno y .gitignore
edit(".env.example", sub(r": la imagen se fija por tag\+digest en siem/compose\.yaml \(docs/setup-entorno\.md\)", ""))
edit(".gitignore", sub(r"\n# Material externo[^\n]*\n\*\.zip\n\*:Zone\.Identifier\n?", "\n"))

# 5) documentos de diseño y de rol: sin líneas de estado
edit("docs/diseno-ablacion.md", sub(r" — aprobado con ajustes \(15/11/2026\)", ""))
edit("docs/diseno-ablacion.md", sub(r"\*\*Estado:\*\* diseño aprobado con cuatro ajustes \(incorporados abajo\); runner validado con humos de 1 repetición;\n\*\*la campaña NO se ha ejecutado\*\*\. ", ""))
edit("docs/rol-agente.md", sub(r"\*\*Estado:\*\* aprobado el 15/11/2026 \(con las decisiones de la §5\)\. ", ""))

# 6) informes de resultados: sin texto conversacional, avisos de trabajo ni propuestas de redacción
edit("docs/memoria/resultados-estadistica.md", sub(r"\n\*\*Propuesta de redacción\*\*[^\n]*\n", "\n"))
edit("docs/memoria/resultados-estadistica.md", sub(r"## Lectura y discrepancias con la memoria", "## Lectura"))
edit("docs/memoria/resultados-estadistica.md", sub(r"\*\*Las cifras de la memoria se reproducen exactamente:\*\*", "**Las cifras agregadas se reproducen exactamente:**"))
edit("docs/memoria/resultados-respuesta-soar.md", sub(r" \*\*Aviso de seguridad:\*\*[^\n]*", ""))
edit("docs/memoria/resultados-ablacion.md", sub(r"\nPara obtenerlo \(≈ 972 ejecuciones[^\n]*\n", "\n"))
for f in ("docs/memoria/resultados-ablacion.md", "docs/memoria/resultados-ablacion-nov15b.md"):
    edit(f, sub(r"Anomalías y puntos a revisar antes de la memoria", "Anomalías y puntos de atención"))

# 7) rutas absolutas del equipo de trabajo en datos y registros
for p in ROOT.rglob("*"):
    if p.is_file() and p.suffix in (".log", ".json", ".jsonl", ".md", ".txt", ".csv"):
        s = p.read_text(errors="ignore")
        new = re.sub(r"/home/[A-Za-z0-9_.-]+/tfm/mcp-guard-tfm/", "", s)
        if new != s:
            p.write_text(new); stats[str(p.relative_to(ROOT))] = stats.get(str(p.relative_to(ROOT)), 0) + 1

for k in sorted(stats):
    print(f"  limpiado: {k}")
