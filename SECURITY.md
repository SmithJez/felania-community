# Security policy

## Supported versions

Only the latest tagged Community release receives security fixes during the beta period.

## Reporting a vulnerability

Do not open a public issue for a suspected vulnerability.

Use GitHub's private vulnerability reporting for this repository. If that is unavailable, contact the security address published at [felania.com/support](https://felania.com/support).

Include:

- the affected version or commit;
- the deployment topology;
- reproduction steps;
- the expected and observed security boundary;
- whether device tokens, Platform API keys, encrypted configuration, or root Agent actions are involved.

Do not include live credentials, customer data, destructive payloads, or unnecessary personal information.

## Deployment responsibilities

Community operators are responsible for:

- terminating trusted HTTPS before enrolling devices;
- restricting the application port to the reverse proxy;
- protecting `.env`, database backups, and Docker access;
- rotating Owner, JWT, database, and encryption secrets when exposed;
- applying Community and operating-system security updates;
- retaining tested off-host backups;
- reviewing Agent and release changes before rollout.

Felania Community does not provide an arbitrary remote shell. A host administrator or anyone with Docker or root access can still read runtime data and control the instance.
