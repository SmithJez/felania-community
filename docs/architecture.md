# Architecture and trust boundaries

## Components

```text
Browser
   │ HTTPS session
   ▼
Reverse proxy ──> Felania Community app ──> PostgreSQL
                         ▲
                         │ outbound HTTPS polling
                         │
                  Felania Agent (root)
                         │
                         └── Docker / service manager
```

The application is a Node.js service backed by PostgreSQL. Devices never require an inbound Agent port. Each Agent authenticates with a per-device token and initiates heartbeat, command-polling, and result requests.

## Credential boundaries

- The Owner password is stored as a bcrypt hash.
- Browser authentication uses an HTTP-only signed session cookie.
- Device tokens and Platform API keys are shown once and stored as SHA-256 hashes.
- Notification, application, and registry credentials are encrypted with AES-256-GCM using `CREDENTIAL_ENCRYPTION_KEY`.
- Root or Docker access to the Community host is equivalent to full control of the instance.
- Root access to a managed device can inspect that device's runtime configuration.

## Remote actions

The Agent accepts only fixed operation names with bounded parameters. Community does not expose an endpoint for arbitrary shell input. High-risk actions require Owner access and are written to the audit log.

## Release safety

Compose releases are validated before dispatch. The control plane resolves registry manifests and device platforms, pins image digests, and stores an immutable release snapshot. Canary strategies complete one target before the remaining fleet. Failed targets request rollback to the previous local release.

## Community boundary

Community Edition is single-workspace and provisions one Owner from environment variables. Public registration, billing, customer-support inbox, and team invitation routes return a disabled endpoint response.

Felania Cloud is a separate managed deployment. A Community instance sends no telemetry to Felania Cloud.
