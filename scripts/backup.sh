#!/bin/bash
set -euo pipefail

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$ROOT"
if [ ! -f .env ]; then
  echo "Missing .env. Copy .env.example and configure the database first." >&2
  exit 1
fi

mkdir -p backups
STAMP=$(date -u +%Y%m%dT%H%M%SZ)
OUTPUT=${1:-"backups/attendance-${STAMP}.sql.gz"}
docker compose exec -T db sh -c 'pg_dump -U "$POSTGRES_USER" -d "$POSTGRES_DB" --no-owner --no-acl' | gzip > "$OUTPUT"
echo "Database backup written to $OUTPUT"
