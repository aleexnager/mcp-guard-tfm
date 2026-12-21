#!/usr/bin/env python3
"""Reglas de la rama "entrega": imprime (una por línea) los ficheros versionados de HEAD que viajan a la rama.

    python3 scripts/entrega/manifest.py            # lista de ficheros a incluir
    python3 scripts/entrega/manifest.py --all      # todos, con acción y motivo (CSV)

Primera regla que coincide gana. Las acciones INCLUIR LIMPIADO se aplican en clean.py."""
import fnmatch
import subprocess
import sys

X, L, T = "EXCLUIR", "INCLUIR LIMPIADO", "INCLUIR"
RULES = [
    ("CLAUDE.md", X, "contexto e instrucciones para asistentes"),
    (".claude/*", X, "configuración de asistentes"),
    ("docs/INICIO_CLAUDE_CODE.md", X, "instrucciones para asistentes"),
    ("docs/progreso.md", X, "seguimiento de estado"),
    ("docs/setup-entorno.md", X, "estado del equipo; lo imprescindible pasa al README"),
    ("docs/propuesta.md", X, "propuesta enviada al tutor"),
    ("docs/memoria/capturas.md", X, "registro de trabajo de las capturas"),
    ("docs/memoria/capturas-src/*", X, "textos de origen de las capturas"),
    ("video/*", X, "material del vídeo"),
    ("scripts/capturas/*", X, "scripts de capturas"),
    ("scripts/entrega.sh", X, "generación de esta rama (solo en main)"),
    ("scripts/entrega/*", X, "generación de esta rama (solo en main)"),
    ("scripts/backup_raw.sh", X, "copia de seguridad a una ruta del equipo de trabajo"),
    ("docs/memoria/latex/Dockerfile", X, "compilación de la memoria en contenedor"),
    ("docs/memoria/latex/.gitignore", X, "auxiliares de LaTeX"),
    ("docs/memoria/latex/figuras/capturas/H6b-*", X, "figura de apoyo que la memoria no usa"),
    (".gitleaksignore", X, "configuración del escaneo de secretos"),
    ("*/.gitkeep", X, "marcador de directorio"),
    (".gitkeep", X, "marcador de directorio"),
    ("experiments/results/*.log", T, "registro bruto citado por un informe"),
    ("experiments/results/*/*.log", T, "registro bruto citado por un informe"),
    ("experiments/results/*/*/*.log", T, "registro bruto citado por un informe"),
    ("README.md", L, "se sustituye por scripts/entrega/README.entrega.md"),
    ("docs/decisiones.md", L, "sin ADR-001, 025 y 026; nota de numeración"),
    ("docs/memoria/resultados-*.md", L, "sin texto conversacional ni propuestas de redacción"),
    ("docs/diseno-ablacion.md", L, "sin línea de estado"),
    ("docs/rol-agente.md", L, "sin línea de estado"),
    ("compose.yaml", L, "sin @sha256 ni servicio docs"),
    ("*/compose.yaml", L, "sin @sha256"),
    ("*Dockerfile*", L, "sin @sha256"),
    (".env.example", L, "sin referencia a documentos excluidos"),
    (".gitignore", L, "sin líneas de material externo"),
]


def classify(path):
    for pat, act, why in RULES:
        if fnmatch.fnmatchcase(path, pat) or (pat.endswith("/*") and path.startswith(pat[:-1])):
            return act, why
    return T, "incluir tal cual"


def tracked():
    return subprocess.run(["git", "ls-files"], capture_output=True, text=True, check=True).stdout.splitlines()


if __name__ == "__main__":
    files = tracked()
    if "--all" in sys.argv:
        print("fichero,accion,motivo")
        for f in files:
            a, w = classify(f)
            print(f'"{f}",{a},"{w}"')
    else:
        for f in files:
            if classify(f)[0] != X:
                print(f)
