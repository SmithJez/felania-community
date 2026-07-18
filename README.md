# Felania Community

Self-hosted remote operations for Linux gateways, OpenWrt routers, kiosks, Jetson systems, Raspberry Pi fleets, and on-premise Docker appliances.

Felania Community installs one outbound-only Agent on each device. It collects health telemetry, raises alerts, runs audited allowlisted recovery actions, and deploys Docker Compose applications canary-first with health validation and rollback.

[Try the no-signup demo](https://felania.com/demo?utm_source=github&utm_medium=community-readme&utm_campaign=open-beta) · [Compare Managed Cloud](https://felania.com/self-hosted-vs-cloud?utm_source=github&utm_medium=community-readme&utm_campaign=managed-cloud) · [Inspect the MIT-licensed Agent](https://github.com/SmithJez/felania-agent)

[![Felania canary release and automatic rollback demo](https://felania.com/media/felania-edge-demo.gif)](https://felania.com/demo?utm_source=github&utm_medium=community-readme&utm_campaign=open-beta)

The demo runs entirely in your browser: inspect an image, deploy to a canary, pass health gates, deliberately fail the fleet phase, and watch Felania roll the release back. Nothing is installed or saved.

> **Beta:** use a non-critical fleet first, keep tested backups, and review the Agent before installing it as root.

## See the workflow before installing

1. Open the [interactive demo](https://felania.com/demo?utm_source=github&utm_medium=community-readme&utm_campaign=open-beta).
2. Run a bad release to see per-device phases and automatic rollback.
3. Run a healthy release to see the canary, health gate, and fleet rollout succeed.
4. Choose self-hosted Community or the managed service using the comparison below.

## Community or Managed Cloud?

| | Community | Managed Cloud |
| --- | --- | --- |
| Control plane | Run it on your infrastructure | Operated at `felania.com` |
| Data and backups | You own and operate them | Managed service and recovery path |
| Upgrades | Pull, back up, build, verify | Handled by Felania |
| Workspace | One local Owner | Trials, teams, billing, and support |
| Best fit | Operators who want full control | Small teams that want the outcome without another server |

Start with Community below, or read the detailed [Self-hosted vs Managed Cloud comparison](https://felania.com/self-hosted-vs-cloud?utm_source=github&utm_medium=community-readme&utm_campaign=managed-cloud). The hosted service is commercial; this repository remains usable on its own.

## Why self-host

- Keep fleet inventory and telemetry in your own PostgreSQL database.
- Run behind your own domain, TLS termination, firewall, and backup policy.
- Inspect the server and the privileged device Agent.
- Use the same versioned Platform API from your own automation.
- Avoid an inbound Agent port or a general-purpose remote shell.

## Included

- Single workspace with one environment-provisioned Owner
- Linux and OpenWrt device enrollment
- CPU, memory, disk, latency, OS, Docker platform, and workload telemetry
- Searchable device inventory and per-device history
- Alert inbox with Telegram and signed HTTPS webhook notifications
- Audited allowlisted diagnostics and recovery commands
- Built-in and custom Runbooks
- Docker Compose releases with canary phases, health gates, immutable image digests, and rollback
- Application start, stop, restart, uninstall, purge, and redeploy controls
- Encrypted application variables and private Registry V2 credentials
- Edge App Blueprints and generated GitHub Actions workflows
- Platform API and OpenAPI 3.1 document
- Guarded Agent updates with checksum validation and recovery runner

## Community boundary

Community Edition intentionally provisions one local Owner and one workspace. Public registration, trials, Stripe billing, the Felania support inbox, team invitations, and SaaS administration endpoints are disabled.

The managed service adds hosted operations, upgrades, a managed recovery path, team onboarding, and commercial support. It may include additional cloud or enterprise capabilities that are not part of this repository.

## Requirements

- A Linux host with Docker Engine and Docker Compose v2
- 2 vCPU and 4 GB RAM recommended for an initial fleet
- 40 GB or more of SSD storage
- A DNS name and trusted HTTPS reverse proxy before enrolling production devices
- Outbound HTTPS access from each managed device to the Community instance

## Quick start

```sh
git clone https://github.com/SmithJez/felania-community.git
cd felania-community
./scripts/bootstrap.sh
```

Edit `.env` and replace at least:

```dotenv
ADMIN_EMAIL=owner@example.com
ADMIN_PASSWORD=use-a-unique-long-password
ORG_NAME=My Device Fleet
PUBLIC_URL=https://edge.example.com
COOKIE_SECURE=true
```

Start the instance:

```sh
docker compose up -d --build
docker compose ps
curl -fsS http://127.0.0.1:8080/api/health
```

Terminate TLS in a reverse proxy and forward it to `127.0.0.1:8080`. Then sign in at `https://edge.example.com/login`.

Do not expose port 8080 directly to the Internet. Do not enroll devices over plain HTTP.

## Connect a device

Create a device in Console → Devices. The one-time token is shown once. The Console generates an install command for the current Community origin.

To inspect the installer first:

```sh
curl -fsSL https://edge.example.com/install.sh -o /tmp/felania-install.sh
less /tmp/felania-install.sh
sudo FELANIA_URL=https://edge.example.com sh /tmp/felania-install.sh
```

The installer prompts for the device token without placing it in shell history.

## Backup and restore

Create a PostgreSQL custom-format backup:

```sh
./scripts/backup.sh
```

Copy the resulting `backups/*.dump` and checksum to a different machine or storage provider.

Restore only during a maintenance window:

```sh
./scripts/restore.sh backups/felania-TIMESTAMP.dump
```

Never use `docker compose down -v` unless you intentionally want to destroy the database.

## Upgrade

```sh
./scripts/backup.sh
git pull --ff-only
docker compose build app
docker compose up -d
docker compose ps
```

Read the release notes before upgrading. Keep the previous checkout and database backup until the new version has passed health checks.

## Development checks

```sh
npm ci
npm run check:all
docker compose -f compose.test.yaml up -d --build
BASE_URL=http://127.0.0.1:18080 npm run test:smoke
docker compose -f compose.test.yaml down -v
```

## Security

The Agent runs as root because service recovery, Docker deployment, and guarded Agent replacement require operating-system access. The Agent has a fixed command allowlist and does not expose an arbitrary shell.

Read [SECURITY.md](SECURITY.md), the [trust-boundary document](docs/architecture.md), and the separate [MIT-licensed Agent repository](https://github.com/SmithJez/felania-agent) before operating production devices.

## License

Felania Community server and web console are licensed under the [GNU Affero General Public License v3.0](LICENSE).

The bundled Felania Agent and installer remain available under the MIT License in the [Felania Agent repository](https://github.com/SmithJez/felania-agent). Felania names and logos are governed by [TRADEMARKS.md](TRADEMARKS.md).
