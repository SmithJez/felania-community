#!/bin/sh
set -eu

cd "$(dirname "$0")/.."
mkdir -p backups
umask 077
stamp="$(date -u +%Y%m%dT%H%M%SZ)"
target="backups/felania-$stamp.dump"

docker compose exec -T db sh -lc 'pg_dump -Fc -U "$POSTGRES_USER" -d "$POSTGRES_DB"' > "$target"
if command -v sha256sum >/dev/null 2>&1; then
  sha256sum "$target" > "$target.sha256"
elif command -v openssl >/dev/null 2>&1; then
  openssl dgst -sha256 "$target" > "$target.sha256"
fi
echo "Backup written to $target"
