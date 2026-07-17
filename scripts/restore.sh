#!/bin/sh
set -eu

if [ "$#" -ne 1 ] || [ ! -f "$1" ]; then
  echo "Usage: $0 backups/felania-TIMESTAMP.dump" >&2
  exit 1
fi

backup="$(cd "$(dirname "$1")" && pwd)/$(basename "$1")"
cd "$(dirname "$0")/.."
printf 'This replaces the Community database. Type RESTORE to continue: '
IFS= read -r confirmation
[ "$confirmation" = "RESTORE" ] || { echo "Restore cancelled."; exit 1; }

docker compose stop app
docker compose exec -T db sh -lc 'dropdb -U "$POSTGRES_USER" --if-exists "$POSTGRES_DB" && createdb -U "$POSTGRES_USER" "$POSTGRES_DB"'
docker compose exec -T db sh -lc 'pg_restore -U "$POSTGRES_USER" -d "$POSTGRES_DB" --no-owner --no-privileges' < "$backup"
docker compose start app
echo "Restore complete."
