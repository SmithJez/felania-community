# Contributing

Thank you for helping improve Felania Community.

## Before changing code

1. Search existing issues and discussions.
2. Open a proposal before making a large user-interface, schema, protocol, or Agent-security change.
3. Keep the Community boundary: one local Owner, one workspace, no SaaS billing or public registration.

## Local checks

```sh
npm ci
npm run check:all
docker compose -f compose.test.yaml up -d --build
BASE_URL=http://127.0.0.1:18080 npm run test:smoke
docker compose -f compose.test.yaml down -v
```

## Pull requests

- Keep each pull request focused.
- Explain the user impact and security implications.
- Add or update documentation for behavior changes.
- Never commit credentials, production data, generated database dumps, or private logs.
- Preserve outbound-only Agent communication and fixed command validation.

By contributing, you agree that your contribution is licensed under AGPL-3.0-only for the Community server and console. Changes copied from the separate Agent repository retain that repository's MIT license.
