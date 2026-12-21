#!/usr/bin/env bash
# Leak check for the documentation captures. (1) every value of .env (len>=6) searched with grep -F in the text sources and in the OCR text
# of every PNG (tesseract image pinned by digest, --network none); (2) personal data: OS user, git user, e-mail, host name.
# Prints only counts and file names, never a value.
set -uo pipefail
cd "$(dirname "$0")/../.."
IMG='jitesoft/tesseract-ocr@sha256:2fd450ea206fc46ca20e914fd88b8a9e95fb4e0f7dc27007f7f56c17cbf6528f'
CAP=docs/memoria/latex/figuras/capturas; SRC=docs/memoria/capturas-src; T=$(mktemp -d)
for png in "$CAP"/*.png; do
  docker run --rm --network none -v "$PWD/$CAP":/img:ro "$IMG" "/img/$(basename "$png")" stdout 2>/dev/null > "$T/$(basename "$png").ocr"
done
cp "$SRC"/*.txt "$T"/ 2>/dev/null
pairs=$(grep -E '^[A-Za-z_][A-Za-z0-9_]*=' .env | awk -F= '{k=$1; v=substr($0,length(k)+2); gsub(/^"|"$/,"",v); if (length(v)>=6) print k"\t"v}')
n=$(echo "$pairs" | grep -c .); hits=0
while IFS=$'\t' read -r k v; do [ -z "$v" ] && continue; if grep -rqF -- "$v" "$T"; then hits=$((hits+1)); echo "HIT: value of $k (.env) appears in: $(grep -rlF -- "$v" "$T" | xargs -n1 basename | tr '\n' ' ')"; fi; done <<< "$pairs"
echo "secrets: $n .env values (len>=6) searched in $(ls "$T" | wc -l) texts (sources + OCR): $hits hit(s)"
pers=0
for term in "$(id -un)" "$(git config user.name)" "$(hostname)" "norbacpull" "gmail" "/home/" "aleexnager"; do
  [ -z "$term" ] && continue
  if grep -rqiwF -- "$term" "$T"; then pers=$((pers+1)); echo "PERSONAL: '$(echo "$term" | sed 's/./&/')' appears in: $(grep -rliwF -- "$term" "$T" | xargs -n1 basename | tr '\n' ' ')"; fi
done
echo "personal data: $pers term(s) found"
echo "OCR chars per image: $(for f in "$T"/*.ocr; do printf '%s=%s ' "$(basename "$f" .png.ocr)" "$(wc -c < "$f")"; done)"
rm -rf "$T"; [ "$hits" -eq 0 ] && [ "$pers" -eq 0 ]
