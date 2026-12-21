#!/usr/bin/env bash
# Regenera la rama huérfana "entrega" (un único commit) a partir de HEAD de main. Se puede volver a ejecutar:
# cada ejecución reemplaza la rama local. Solo vive en main.
#
#   scripts/entrega.sh           crea o actualiza la rama local "entrega"
#   scripts/entrega.sh --push    además la sube a origin (force-with-lease)
#
# Reglas de inclusión: scripts/entrega/manifest.py · limpieza: scripts/entrega/clean.py
# Comprobaciones: grep de menciones prohibidas, rutas citadas por la memoria y gitleaks. Si una falla, no se crea nada.
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"
BR=entrega
[ "$(git rev-parse --abbrev-ref HEAD)" = main ] || { echo "Ejecutar desde main" >&2; exit 1; }
[ -z "$(git status --porcelain --untracked-files=no)" ] || { echo "El árbol de trabajo debe estar limpio (commit previo)" >&2; exit 1; }
SRC=$(git rev-parse --short HEAD)
TMP=$(mktemp -d); OUT="$TMP/out"; mkdir "$OUT"
cleanup() { rm -rf "$TMP"; (cd docs/memoria/latex && rm -f main.aux main.fdb_latexmk main.fls main.log main.out main.pdf main.toc); }
trap cleanup EXIT

echo "[1/6] ficheros a incluir"
python3 scripts/entrega/manifest.py > "$TMP/incluir.txt"
git archive HEAD $(cat "$TMP/incluir.txt" | tr '\n' ' ') | tar -x -C "$OUT"
echo "      $(wc -l < "$TMP/incluir.txt") ficheros de HEAD (main@$SRC)"

echo "[2/6] limpieza"
python3 scripts/entrega/clean.py "$OUT"
cp scripts/entrega/README.entrega.md "$OUT/README.md"

echo "[3/6] PDF de la memoria (compilado desde las fuentes de HEAD)"
unset COMPOSE_FILE
docker compose --profile docs run --rm memoria >/dev/null 2>&1
grep -q "Output written on main.pdf" docs/memoria/latex/main.log
grep -q '\\newlabel{fincuerpo}{{[0-9]*}{20}' docs/memoria/latex/main.aux || { echo "fincuerpo ya no está en la página 20" >&2; exit 1; }
! grep -E "LaTeX Warning: (Reference|Citation).*undefined" docs/memoria/latex/main.log
cp docs/memoria/latex/main.pdf "$OUT/docs/memoria/memoria-tfm.pdf"

echo "[4/6] comprobaciones"
if grep -rIPn "Claude|CLAUDE|@sha256|digest de la imagen|progreso\.md|setup-entorno|capturas\.md|prompt de trabajo|asistente de (IA|c[oó]digo) de trabajo|/home/(?!user/)[a-z]|/mnt/[cg]/" "$OUT" \
     --exclude-dir=.git --exclude='*.pdf' --exclude='*.jsonl' > "$TMP/grep.txt"; then
  echo "      grep: HAY menciones prohibidas:"; cat "$TMP/grep.txt"; exit 1
fi
echo "      grep: 0 menciones (Claude, CLAUDE, prompt de trabajo, @sha256, digest de la imagen, progreso, setup-entorno, capturas.md, rutas personales)"
python3 -I scripts/entrega/check_rutas.py "$OUT"
docker run --rm --network none -v "$OUT":/repo:ro ghcr.io/gitleaks/gitleaks:v8.30.1 dir /repo --no-banner --redact 2>&1 | tail -3

echo "[5/6] commit huérfano"
export GIT_INDEX_FILE="$TMP/index"
GIT_WORK_TREE="$OUT" git add -A
TREE=$(git write-tree)
COMMIT=$(printf 'Versión de entrega: laboratorio, experimentos, análisis y memoria\n\nContenido generado a partir de main@%s con scripts/entrega.sh.\n' "$SRC" | git commit-tree "$TREE")
unset GIT_INDEX_FILE
git update-ref "refs/heads/$BR" "$COMMIT"

echo "[6/6] resultado"
[ "${1:-}" = "--push" ] && git push --force-with-lease origin "$BR"
echo "      $BR -> $(git rev-parse --short $BR) · $(git ls-tree -r --name-only $BR | wc -l) ficheros · origen main@$SRC"
