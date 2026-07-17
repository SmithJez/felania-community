#!/bin/sh
set -eu

cd "$(dirname "$0")/.."
sh -n public/install.sh
sh -n public/downloads/felania-agent.sh
sh -n scripts/bootstrap.sh
sh -n scripts/backup.sh
sh -n scripts/restore.sh

for forbidden in \
  'sk_live_' \
  'whsec_' \
  'AKIA[0-9A-Z]{16}' \
  'fle_[A-Za-z0-9_-]{24,}' \
  'fla_[A-Za-z0-9_-]{24,}'
do
  matches="$(
    find . -type f \
      ! -path './.git/*' \
      ! -path './node_modules/*' \
      ! -path './tests/check.sh' \
      ! -name '.env' \
      ! -name '.env.*' \
      -exec grep -E -n -H "$forbidden" {} + 2>/dev/null || true
  )"
  if [ -n "$matches" ]; then
    printf '%s\n' "$matches"
    echo "Potential secret found for pattern: $forbidden" >&2
    exit 1
  fi
done

grep -Fq 'edition = "community"' src/server.js
grep -Fq 'Community Edition provisions one local Owner' src/server.js
grep -Fq 'This SaaS endpoint is not included' src/server.js
grep -Fq 'FELANIA_URL' public/install.sh

if installer_output="$(sh public/install.sh 2>&1)"; then
  echo "Installer unexpectedly accepted an empty server URL" >&2
  exit 1
fi
printf '%s' "$installer_output" | grep -Fq 'server URL is required'

if installer_output="$(FELANIA_URL=http://edge.example.test FELANIA_TOKEN=fle_example_only sh public/install.sh 2>&1)"; then
  echo "Installer unexpectedly accepted an insecure remote URL" >&2
  exit 1
fi
printf '%s' "$installer_output" | grep -Fq 'must use HTTPS'

echo "Felania Community checks passed"
