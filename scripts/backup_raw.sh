#!/usr/bin/env bash
# Back up experiments/results/raw/ (not versioned in git) to the HDD.
#   scripts/backup_raw.sh                    # -> /mnt/g/TFM/backups/raw_<UTC timestamp>.tar.gz
#   BACKUP_DIR=/other/path scripts/backup_raw.sh
# Writes a single compressed archive (much faster than many small files on a
# /mnt/<drive> DrvFs mount), a .sha256 checksum and a small manifest, then
# verifies the archive can be read back. Existing backups are never touched.
set -euo pipefail
cd "$(dirname "$0")/.."

SRC=experiments/results/raw
DEST="${BACKUP_DIR:-/mnt/g/TFM/backups}"
TS="$(date -u +%Y%m%dT%H%M%SZ)"
NAME="raw_${TS}"

[[ -d "$SRC" ]] || { echo "nothing to back up: $SRC does not exist" >&2; exit 1; }
[[ -d "$DEST" ]] || { echo "backup destination not found: $DEST (is the drive mounted?)" >&2; exit 1; }

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

tar -czf "$tmp/${NAME}.tar.gz" -C experiments/results raw
(cd "$tmp" && sha256sum "${NAME}.tar.gz" >"${NAME}.tar.gz.sha256")
{
  echo "created_utc=${TS}"
  echo "git_commit=$(git rev-parse --short HEAD 2>/dev/null || echo unknown)"
  echo "files=$(find "$SRC" -type f | wc -l)"
  echo "source_bytes=$(du -sb "$SRC" | cut -f1)"
} >"$tmp/${NAME}.manifest"

cp "$tmp/${NAME}.tar.gz" "$tmp/${NAME}.tar.gz.sha256" "$tmp/${NAME}.manifest" "$DEST/"

# Verify the copy on the destination, not the temporary file.
(cd "$DEST" && sha256sum -c "${NAME}.tar.gz.sha256" >/dev/null)
tar -tzf "$DEST/${NAME}.tar.gz" >/dev/null

echo "backup OK: $DEST/${NAME}.tar.gz ($(du -h "$DEST/${NAME}.tar.gz" | cut -f1))"
