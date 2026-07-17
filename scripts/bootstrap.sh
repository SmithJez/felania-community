#!/bin/sh
set -eu

cd "$(dirname "$0")/.."
if [ -e .env ]; then
  echo ".env already exists; refusing to overwrite it." >&2
  exit 1
fi
command -v openssl >/dev/null 2>&1 || {
  echo "OpenSSL is required to generate secrets." >&2
  exit 1
}

umask 077
postgres_password="$(openssl rand -hex 24)"
jwt_secret="$(openssl rand -hex 32)"
credential_key="$(openssl rand -hex 32)"

printf '%s\n' \
  "POSTGRES_PASSWORD=$postgres_password" \
  "JWT_SECRET=$jwt_secret" \
  "CREDENTIAL_ENCRYPTION_KEY=$credential_key" \
  "" \
  "ADMIN_EMAIL=owner@example.com" \
  "ADMIN_PASSWORD=change-this-password-before-starting" \
  "ADMIN_NAME=Felania Owner" \
  "ORG_NAME=My Device Fleet" \
  "" \
  "PUBLIC_URL=http://localhost:8080" \
  "FELANIA_PORT=8080" \
  "FELANIA_BIND_ADDRESS=127.0.0.1" \
  "COOKIE_SECURE=false" \
  "TELEMETRY_RETENTION_DAYS=30" > .env

echo "Created .env with random service secrets."
echo "Edit ADMIN_EMAIL, ADMIN_PASSWORD, ORG_NAME and PUBLIC_URL before starting Felania."
