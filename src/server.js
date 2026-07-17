const crypto = require("node:crypto");
const dns = require("node:dns").promises;
const fs = require("node:fs");
const https = require("node:https");
const net = require("node:net");
const path = require("node:path");
const express = require("express");
const helmet = require("helmet");
const cookieParser = require("cookie-parser");
const jwt = require("jsonwebtoken");
const bcrypt = require("bcryptjs");
const { Pool } = require("pg");

const port = Number(process.env.PORT || 8080);
const jwtSecret = process.env.JWT_SECRET;
const databaseUrl = process.env.DATABASE_URL;
const cookieSecure = process.env.COOKIE_SECURE === "true";
const publicUrl = String(process.env.PUBLIC_URL || `http://localhost:${port}`).replace(/\/$/, "");
const edition = "community";
const telemetryRetentionDays = Math.max(1, Math.min(365, Number(process.env.TELEMETRY_RETENTION_DAYS || 30)));
const latestAgentVersion = "1.8.0";
const agentScriptPath = path.join(__dirname, "..", "public", "downloads", "felania-agent.sh");
const agentScriptSha256 = crypto.createHash("sha256").update(fs.readFileSync(agentScriptPath)).digest("hex");

if (!jwtSecret || jwtSecret.length < 32) throw new Error("JWT_SECRET must contain at least 32 characters");
if (!databaseUrl) throw new Error("DATABASE_URL is required");

const pool = new Pool({ connectionString: databaseUrl, max: 10 });
const app = express();
app.set("trust proxy", 1);
app.disable("x-powered-by");
app.use(helmet({
  contentSecurityPolicy: {
    directives: {
      defaultSrc: ["'self'"],
      scriptSrc: ["'self'"],
      styleSrc: ["'self'"],
      fontSrc: ["'self'"],
      imgSrc: ["'self'", "data:"],
      connectSrc: ["'self'"]
    }
  }
}));

function unavailableInCommunity(res) {
  return res.status(404).json({ error: "This SaaS endpoint is not included in Felania Community Edition" });
}

app.post("/api/billing/webhook", (_req, res) => unavailableInCommunity(res));

app.use(express.json({ limit: "128kb" }));
app.use(cookieParser());

const publicDir = path.join(__dirname, "..", "public");
app.use(express.static(publicDir, {
  extensions: ["html"],
  maxAge: "1h",
  setHeaders(res, filePath) {
    if (filePath.endsWith(".html")) res.setHeader("Cache-Control", "no-cache");
    if (filePath.endsWith(".sh")) {
      res.setHeader("Cache-Control", "no-cache");
      res.setHeader("Content-Type", "text/x-shellscript; charset=utf-8");
    }
  }
}));

const schema = `
CREATE TABLE IF NOT EXISTS organizations (
  id text PRIMARY KEY,
  name text NOT NULL,
  slug text NOT NULL UNIQUE,
  plan text NOT NULL DEFAULT 'trial',
  trial_ends_at timestamptz DEFAULT now() + interval '14 days',
  device_limit integer NOT NULL DEFAULT 10,
  billing_customer_id text,
  billing_subscription_id text,
  billing_status text NOT NULL DEFAULT 'trialing',
  billing_checkout_session_id text,
  billing_checkout_url text,
  billing_checkout_plan text,
  billing_checkout_started_at timestamptz,
  billing_event_created bigint NOT NULL DEFAULT 0,
  created_at timestamptz NOT NULL DEFAULT now()
);
ALTER TABLE organizations ADD COLUMN IF NOT EXISTS plan text NOT NULL DEFAULT 'trial';
ALTER TABLE organizations ADD COLUMN IF NOT EXISTS trial_ends_at timestamptz DEFAULT now() + interval '14 days';
ALTER TABLE organizations ADD COLUMN IF NOT EXISTS device_limit integer NOT NULL DEFAULT 10;
ALTER TABLE organizations ADD COLUMN IF NOT EXISTS billing_customer_id text;
ALTER TABLE organizations ADD COLUMN IF NOT EXISTS billing_subscription_id text;
ALTER TABLE organizations ADD COLUMN IF NOT EXISTS billing_status text NOT NULL DEFAULT 'trialing';
ALTER TABLE organizations ADD COLUMN IF NOT EXISTS billing_checkout_session_id text;
ALTER TABLE organizations ADD COLUMN IF NOT EXISTS billing_checkout_url text;
ALTER TABLE organizations ADD COLUMN IF NOT EXISTS billing_checkout_plan text;
ALTER TABLE organizations ADD COLUMN IF NOT EXISTS billing_checkout_started_at timestamptz;
ALTER TABLE organizations ADD COLUMN IF NOT EXISTS billing_event_created bigint NOT NULL DEFAULT 0;
CREATE TABLE IF NOT EXISTS users (
  id text PRIMARY KEY,
  email text NOT NULL UNIQUE,
  name text NOT NULL,
  password_hash text NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS memberships (
  user_id text NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  organization_id text NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  role text NOT NULL DEFAULT 'owner',
  PRIMARY KEY (user_id, organization_id)
);
CREATE TABLE IF NOT EXISTS api_keys (
  id text PRIMARY KEY,
  organization_id text NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  name text NOT NULL,
  key_prefix text NOT NULL,
  key_hash text NOT NULL UNIQUE,
  last_used_at timestamptz,
  created_at timestamptz NOT NULL DEFAULT now(),
  revoked_at timestamptz
);
CREATE TABLE IF NOT EXISTS devices (
  id text PRIMARY KEY,
  organization_id text NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  name text NOT NULL,
  site text NOT NULL DEFAULT 'Default site',
  kind text NOT NULL DEFAULT 'linux',
  token_hash text NOT NULL UNIQUE,
  status text NOT NULL DEFAULT 'pending',
  update_mode text NOT NULL DEFAULT 'manual' CHECK (update_mode IN ('automatic', 'manual')),
  version text,
  last_seen timestamptz,
  metadata jsonb NOT NULL DEFAULT '{}'::jsonb,
  created_at timestamptz NOT NULL DEFAULT now(),
  archived_at timestamptz,
  UNIQUE (organization_id, name)
);
ALTER TABLE devices ADD COLUMN IF NOT EXISTS update_mode text NOT NULL DEFAULT 'manual';
CREATE TABLE IF NOT EXISTS telemetry (
  id bigserial PRIMARY KEY,
  device_id text NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  recorded_at timestamptz NOT NULL DEFAULT now(),
  cpu numeric,
  memory numeric,
  disk numeric,
  rssi integer,
  latency numeric,
  payload jsonb NOT NULL DEFAULT '{}'::jsonb
);
CREATE INDEX IF NOT EXISTS telemetry_device_time_idx ON telemetry(device_id, recorded_at DESC);
CREATE INDEX IF NOT EXISTS telemetry_recorded_at_idx ON telemetry(recorded_at);
CREATE TABLE IF NOT EXISTS device_commands (
  id text PRIMARY KEY,
  organization_id text NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  device_id text NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  command_type text NOT NULL,
  payload jsonb NOT NULL DEFAULT '{}'::jsonb,
  status text NOT NULL DEFAULT 'queued',
  requested_by text REFERENCES users(id) ON DELETE SET NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  claimed_at timestamptz,
  protected_config_delivered_at timestamptz,
  completed_at timestamptz,
  result text,
  error text
);
CREATE INDEX IF NOT EXISTS device_commands_device_status_idx ON device_commands(device_id, status, created_at);
ALTER TABLE device_commands ADD COLUMN IF NOT EXISTS protected_config_delivered_at timestamptz;
CREATE TABLE IF NOT EXISTS audit_logs (
  id bigserial PRIMARY KEY,
  organization_id text NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  actor_type text NOT NULL,
  actor_id text,
  action text NOT NULL,
  target_type text,
  target_id text,
  metadata jsonb NOT NULL DEFAULT '{}'::jsonb,
  created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS audit_logs_org_time_idx ON audit_logs(organization_id, created_at DESC);
CREATE TABLE IF NOT EXISTS alert_rules (
  organization_id text PRIMARY KEY REFERENCES organizations(id) ON DELETE CASCADE,
  enabled boolean NOT NULL DEFAULT true,
  offline_minutes integer NOT NULL DEFAULT 3,
  cpu_threshold numeric NOT NULL DEFAULT 90,
  memory_threshold numeric NOT NULL DEFAULT 90,
  disk_threshold numeric NOT NULL DEFAULT 90,
  updated_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS alerts (
  id text PRIMARY KEY,
  organization_id text NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  device_id text NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  alert_type text NOT NULL,
  severity text NOT NULL DEFAULT 'warning',
  message text NOT NULL,
  opened_at timestamptz NOT NULL DEFAULT now(),
  resolved_at timestamptz,
  last_notified_at timestamptz
);
CREATE UNIQUE INDEX IF NOT EXISTS alerts_one_open_type_idx ON alerts(device_id, alert_type) WHERE resolved_at IS NULL;
CREATE INDEX IF NOT EXISTS alerts_org_time_idx ON alerts(organization_id, opened_at DESC);
CREATE TABLE IF NOT EXISTS notification_channels (
  id text PRIMARY KEY,
  organization_id text NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  name text NOT NULL,
  channel_type text NOT NULL,
  config_ciphertext text NOT NULL,
  enabled boolean NOT NULL DEFAULT true,
  created_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS registry_credentials (
  id text PRIMARY KEY,
  organization_id text NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  name text NOT NULL,
  registry_host text NOT NULL,
  username text NOT NULL,
  password_ciphertext text NOT NULL,
  created_by text REFERENCES users(id) ON DELETE SET NULL,
  verified_at timestamptz,
  created_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (organization_id, registry_host, username)
);
ALTER TABLE registry_credentials ADD COLUMN IF NOT EXISTS verified_at timestamptz;
CREATE TABLE IF NOT EXISTS application_secrets (
  id text PRIMARY KEY,
  organization_id text NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  application_slug text NOT NULL,
  secret_name text NOT NULL,
  value_ciphertext text NOT NULL,
  scope_type text NOT NULL DEFAULT 'workspace' CHECK (scope_type IN ('workspace','site','device')),
  scope_value text NOT NULL DEFAULT '',
  created_by text REFERENCES users(id) ON DELETE SET NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (organization_id, application_slug, secret_name, scope_type, scope_value)
);
CREATE INDEX IF NOT EXISTS application_secrets_lookup_idx ON application_secrets(organization_id, application_slug, scope_type, scope_value);
CREATE TABLE IF NOT EXISTS blueprints (
  id text PRIMARY KEY,
  organization_id text REFERENCES organizations(id) ON DELETE CASCADE,
  slug text NOT NULL,
  name text NOT NULL,
  application_name text NOT NULL,
  summary text NOT NULL,
  category text NOT NULL DEFAULT 'application',
  compose_template text NOT NULL,
  health_target_template text,
  variables jsonb NOT NULL DEFAULT '[]'::jsonb,
  source_url text,
  status text NOT NULL DEFAULT 'active' CHECK (status IN ('active','draft')),
  readiness jsonb NOT NULL DEFAULT '[]'::jsonb,
  blueprint_version integer NOT NULL DEFAULT 1,
  created_by text REFERENCES users(id) ON DELETE SET NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX IF NOT EXISTS blueprints_system_slug_idx ON blueprints(slug) WHERE organization_id IS NULL;
CREATE UNIQUE INDEX IF NOT EXISTS blueprints_org_slug_idx ON blueprints(organization_id, slug) WHERE organization_id IS NOT NULL;
CREATE TABLE IF NOT EXISTS runbooks (
  id text PRIMARY KEY,
  organization_id text REFERENCES organizations(id) ON DELETE CASCADE,
  slug text NOT NULL,
  name text NOT NULL,
  summary text NOT NULL,
  category text NOT NULL DEFAULT 'operations',
  risk text NOT NULL DEFAULT 'read_only' CHECK (risk IN ('read_only','service_change','disruptive')),
  parameters jsonb NOT NULL DEFAULT '[]'::jsonb,
  steps jsonb NOT NULL DEFAULT '[]'::jsonb,
  runbook_version integer NOT NULL DEFAULT 1,
  status text NOT NULL DEFAULT 'active' CHECK (status IN ('active','archived')),
  created_by text REFERENCES users(id) ON DELETE SET NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX IF NOT EXISTS runbooks_system_slug_idx ON runbooks(slug) WHERE organization_id IS NULL;
CREATE UNIQUE INDEX IF NOT EXISTS runbooks_org_slug_idx ON runbooks(organization_id, slug) WHERE organization_id IS NOT NULL;
CREATE TABLE IF NOT EXISTS runbook_runs (
  id text PRIMARY KEY,
  organization_id text NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  runbook_id text REFERENCES runbooks(id) ON DELETE SET NULL,
  runbook_name text NOT NULL,
  runbook_version integer NOT NULL,
  risk text NOT NULL,
  parameters jsonb NOT NULL DEFAULT '{}'::jsonb,
  steps jsonb NOT NULL DEFAULT '[]'::jsonb,
  strategy text NOT NULL DEFAULT 'canary' CHECK (strategy IN ('canary','all_at_once')),
  status text NOT NULL DEFAULT 'pending',
  current_phase integer NOT NULL DEFAULT 0,
  requested_by_type text NOT NULL,
  requested_by_id text,
  created_at timestamptz NOT NULL DEFAULT now(),
  started_at timestamptz,
  finished_at timestamptz,
  error text
);
CREATE INDEX IF NOT EXISTS runbook_runs_org_time_idx ON runbook_runs(organization_id, created_at DESC);
CREATE TABLE IF NOT EXISTS runbook_run_targets (
  run_id text NOT NULL REFERENCES runbook_runs(id) ON DELETE CASCADE,
  device_id text NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  phase integer NOT NULL DEFAULT 0,
  status text NOT NULL DEFAULT 'pending',
  current_step integer NOT NULL DEFAULT 0,
  started_at timestamptz,
  completed_at timestamptz,
  error text,
  PRIMARY KEY (run_id, device_id)
);
CREATE INDEX IF NOT EXISTS runbook_targets_status_idx ON runbook_run_targets(run_id, phase, status);
CREATE TABLE IF NOT EXISTS runbook_run_steps (
  run_id text NOT NULL REFERENCES runbook_runs(id) ON DELETE CASCADE,
  device_id text NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  step_index integer NOT NULL,
  step_label text NOT NULL,
  command_id text NOT NULL UNIQUE REFERENCES device_commands(id) ON DELETE CASCADE,
  status text NOT NULL DEFAULT 'queued',
  result text,
  error text,
  started_at timestamptz,
  completed_at timestamptz,
  PRIMARY KEY (run_id, device_id, step_index)
);
CREATE TABLE IF NOT EXISTS workload_releases (
  id text PRIMARY KEY,
  organization_id text NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  application_name text NOT NULL,
  application_slug text NOT NULL,
  version text NOT NULL,
  compose_yaml text NOT NULL,
  compose_sha256 text NOT NULL,
  health_type text NOT NULL DEFAULT 'compose' CHECK (health_type IN ('compose', 'http')),
  health_target text,
  registry_credential_id text REFERENCES registry_credentials(id) ON DELETE SET NULL,
  created_by text REFERENCES users(id) ON DELETE SET NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  archived_at timestamptz,
  UNIQUE (organization_id, application_slug, version)
);
ALTER TABLE workload_releases ADD COLUMN IF NOT EXISTS registry_credential_id text REFERENCES registry_credentials(id) ON DELETE SET NULL;
ALTER TABLE workload_releases ADD COLUMN IF NOT EXISTS archived_at timestamptz;
CREATE TABLE IF NOT EXISTS deployments (
  id text PRIMARY KEY,
  organization_id text NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  release_id text NOT NULL REFERENCES workload_releases(id) ON DELETE CASCADE,
  strategy text NOT NULL DEFAULT 'canary' CHECK (strategy IN ('canary', 'all_at_once')),
  status text NOT NULL DEFAULT 'pending',
  current_phase integer NOT NULL DEFAULT 0,
  created_by text REFERENCES users(id) ON DELETE SET NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  started_at timestamptz,
  finished_at timestamptz,
  error text
);
CREATE INDEX IF NOT EXISTS deployments_org_time_idx ON deployments(organization_id, created_at DESC);
CREATE TABLE IF NOT EXISTS deployment_targets (
  deployment_id text NOT NULL REFERENCES deployments(id) ON DELETE CASCADE,
  device_id text NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  phase integer NOT NULL DEFAULT 0,
  status text NOT NULL DEFAULT 'pending',
  command_id text REFERENCES device_commands(id) ON DELETE SET NULL,
  rollback_command_id text REFERENCES device_commands(id) ON DELETE SET NULL,
  result text,
  error text,
  updated_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (deployment_id, device_id)
);
CREATE INDEX IF NOT EXISTS deployment_targets_status_idx ON deployment_targets(deployment_id, phase, status);
CREATE TABLE IF NOT EXISTS deployment_protected_configs (
  deployment_id text NOT NULL REFERENCES deployments(id) ON DELETE CASCADE,
  device_id text NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  config_ciphertext text NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (deployment_id, device_id)
);
`;

function id(prefix) {
  return `${prefix}_${crypto.randomBytes(10).toString("hex")}`;
}

function tokenHash(value) {
  return crypto.createHash("sha256").update(value).digest("hex");
}

function slugify(value) {
  return value.toLowerCase().trim().replace(/[^a-z0-9]+/g, "-").replace(/^-|-$/g, "") || "workspace";
}

function finiteNumber(value, min, max) {
  const number = Number(value);
  return Number.isFinite(number) && number >= min && number <= max ? number : null;
}

function inputError(message, status = 400) {
  const error = new Error(message);
  error.status = status;
  return error;
}

const credentialEncryptionKey = crypto.createHash("sha256")
  .update(String(process.env.CREDENTIAL_ENCRYPTION_KEY || jwtSecret))
  .digest();

function encryptConfig(value) {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv("aes-256-gcm", credentialEncryptionKey, iv);
  const encrypted = Buffer.concat([cipher.update(JSON.stringify(value), "utf8"), cipher.final()]);
  return [iv.toString("base64url"), cipher.getAuthTag().toString("base64url"), encrypted.toString("base64url")].join(".");
}

function decryptConfig(value) {
  const [ivRaw, tagRaw, encryptedRaw] = String(value).split(".");
  const decipher = crypto.createDecipheriv("aes-256-gcm", credentialEncryptionKey, Buffer.from(ivRaw, "base64url"));
  decipher.setAuthTag(Buffer.from(tagRaw, "base64url"));
  return JSON.parse(Buffer.concat([decipher.update(Buffer.from(encryptedRaw, "base64url")), decipher.final()]).toString("utf8"));
}

const systemBlueprints = [
  {
    id: "bp_system_docker_service",
    slug: "docker-service",
    name: "Docker Service",
    applicationName: "Docker Service",
    summary: "Deploy any published container image with a persistent restart policy and HTTP health gate.",
    category: "starter",
    composeTemplate: `services:\n  app:\n    image: {{IMAGE}}\n    restart: unless-stopped\n    ports:\n      - "{{HOST_PORT}}:{{CONTAINER_PORT}}"`,
    healthTargetTemplate: "http://127.0.0.1:{{HOST_PORT}}{{HEALTH_PATH}}",
    variables: [
      { key: "IMAGE", label: "Container image", type: "image", required: true, placeholder: "ghcr.io/your-org/app:1.0.0", help: "Use a published image with an explicit version tag or SHA-256 digest." },
      { key: "HOST_PORT", label: "Device port", type: "port", required: true, default: "8080" },
      { key: "CONTAINER_PORT", label: "Container port", type: "port", required: true, default: "8080" },
      { key: "HEALTH_PATH", label: "Health path", type: "path", required: true, default: "/", help: "Felania calls this localhost path before expanding the rollout." }
    ],
    sourceUrl: null,
    status: "active",
    readiness: [],
    blueprintVersion: 1
  },
  {
    id: "bp_system_uptime_kuma",
    slug: "uptime-kuma",
    name: "Uptime Kuma",
    applicationName: "Uptime Kuma",
    summary: "Self-hosted uptime monitoring with persistent data and a canary-safe localhost health gate.",
    category: "monitoring",
    composeTemplate: `services:\n  uptime-kuma:\n    image: louislam/uptime-kuma:{{IMAGE_TAG}}\n    restart: unless-stopped\n    ports:\n      - "{{HOST_PORT}}:3001"\n    volumes:\n      - uptime-kuma-data:/app/data\nvolumes:\n  uptime-kuma-data:`,
    healthTargetTemplate: "http://127.0.0.1:{{HOST_PORT}}/",
    variables: [
      { key: "IMAGE_TAG", label: "Image tag", type: "tag", required: true, default: "2.3.2", help: "Pin an exact upstream release for reproducible recovery." },
      { key: "HOST_PORT", label: "Device port", type: "port", required: true, default: "3001" }
    ],
    sourceUrl: "https://github.com/louislam/uptime-kuma",
    status: "active",
    readiness: [],
    blueprintVersion: 1
  },
  {
    id: "bp_system_media_control",
    slug: "media-control-system",
    name: "Media Control System",
    applicationName: "Media Control System",
    summary: "Felania Studio media scheduling and control stack backed by PostgreSQL.",
    category: "media",
    composeTemplate: `services:\n  db:\n    image: postgres:16-alpine\n    restart: unless-stopped\n    environment:\n      POSTGRES_DB: mediacontrol\n      POSTGRES_USER: mediacontrol\n      POSTGRES_PASSWORD: \${MCS_DB_PASSWORD}\n    volumes:\n      - media-control-db:/var/lib/postgresql/data\n  app:\n    image: ghcr.io/smithjez/media-control-system:{{IMAGE_TAG}}\n    restart: unless-stopped\n    depends_on:\n      - db\n    environment:\n      ASPNETCORE_URLS: http://+:8080\n      ConnectionStrings__DefaultConnection: Host=db;Port=5432;Database=mediacontrol;Username=mediacontrol;Password=\${MCS_DB_PASSWORD}\n    ports:\n      - "{{HOST_PORT}}:8080"\n    volumes:\n      - media-control-files:/app/wwwroot/Media\n      - media-control-uploads:/app/wwwroot/UploadedMedia\n      - media-control-keys:/app/keys\nvolumes:\n  media-control-db:\n  media-control-files:\n  media-control-uploads:\n  media-control-keys:`,
    healthTargetTemplate: "http://127.0.0.1:{{HOST_PORT}}/health",
    variables: [
      { key: "IMAGE_TAG", label: "Image tag", type: "tag", required: true, default: "latest" },
      { key: "HOST_PORT", label: "Device port", type: "port", required: true, default: "8080" },
      { key: "MCS_DB_PASSWORD", label: "Database password", type: "secret", required: true, help: "Stored in Felania Secrets Vault and never added to Compose history." }
    ],
    sourceUrl: "https://github.com/SmithJez/MediaControlSystem",
    status: "draft",
    readiness: ["Publish a multi-architecture GHCR image", "Remove the bootstrap credential embedded in application source", "Expose a production health endpoint", "Validate persistent media storage paths"],
    blueprintVersion: 1
  }
];

async function seedSystemBlueprints() {
  for (const blueprint of systemBlueprints) {
    await pool.query(
      `INSERT INTO blueprints
       (id, organization_id, slug, name, application_name, summary, category, compose_template, health_target_template,
        variables, source_url, status, readiness, blueprint_version)
       VALUES ($1,NULL,$2,$3,$4,$5,$6,$7,$8,$9::jsonb,$10,$11,$12::jsonb,$13)
       ON CONFLICT (id) DO UPDATE SET slug = EXCLUDED.slug, name = EXCLUDED.name,
         application_name = EXCLUDED.application_name, summary = EXCLUDED.summary, category = EXCLUDED.category,
         compose_template = EXCLUDED.compose_template, health_target_template = EXCLUDED.health_target_template,
         variables = EXCLUDED.variables, source_url = EXCLUDED.source_url, status = EXCLUDED.status,
         readiness = EXCLUDED.readiness, blueprint_version = EXCLUDED.blueprint_version, updated_at = now()`,
      [blueprint.id, blueprint.slug, blueprint.name, blueprint.applicationName, blueprint.summary, blueprint.category,
        blueprint.composeTemplate, blueprint.healthTargetTemplate, JSON.stringify(blueprint.variables), blueprint.sourceUrl,
        blueprint.status, JSON.stringify(blueprint.readiness), blueprint.blueprintVersion]
    );
  }
}

function blueprintVariableValue(definition, rawValue, { allowMissingSecrets = false } = {}) {
  const source = String(rawValue ?? definition.default ?? "");
  const value = definition.type === "secret" ? source : source.trim();
  if (!value && definition.required && !(definition.type === "secret" && allowMissingSecrets)) throw inputError(`${definition.label || definition.key} is required`);
  if (!value) return "";
  if (definition.type === "secret") {
    if (value.length > 4096 || /[\r\n\0]/.test(value)) throw inputError(`${definition.label || definition.key} must be one line and no longer than 4096 characters`);
    return value;
  }
  if (definition.type === "port") {
    const portValue = Number(value);
    if (!Number.isInteger(portValue) || portValue < 1 || portValue > 65535) throw inputError(`${definition.label || definition.key} must be a valid port`);
    return String(portValue);
  }
  if (definition.type === "path") {
    if (!/^\/[A-Za-z0-9._~/%-]{0,180}$/.test(value)) throw inputError(`${definition.label || definition.key} must be a safe URL path`);
    return value;
  }
  if (definition.type === "tag") {
    if (!/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/.test(value)) throw inputError(`${definition.label || definition.key} must be a valid image tag`);
    return value;
  }
  if (definition.type === "image") {
    if (!/^[a-zA-Z0-9][a-zA-Z0-9._-]*(?::[0-9]{1,5})?(?:\/[a-zA-Z0-9][a-zA-Z0-9._-]*)*(?::[A-Za-z0-9][A-Za-z0-9._-]{0,127}|@sha256:[a-f0-9]{64})$/.test(value)) {
      throw inputError(`${definition.label || definition.key} must include a safe container image tag or digest`);
    }
    return value;
  }
  if (!/^[A-Za-z0-9][A-Za-z0-9._:/@-]{0,180}$/.test(value)) throw inputError(`${definition.label || definition.key} contains unsupported characters`);
  return value;
}

function renderBlueprintTemplate(template, definitions, rawValues, { allowMissingSecrets = false } = {}) {
  const values = {};
  const secrets = {};
  for (const definition of definitions) {
    if (!/^[A-Z][A-Z0-9_]{1,63}$/.test(String(definition.key || ""))) throw new Error("Blueprint variable definition is invalid");
    const value = blueprintVariableValue(definition, rawValues?.[definition.key], { allowMissingSecrets });
    if (definition.type === "secret") {
      if (value) secrets[definition.key] = value;
    } else values[definition.key] = value;
  }
  let rendered = String(template || "");
  for (const [key, value] of Object.entries(values)) rendered = rendered.replaceAll(`{{${key}}}`, value);
  const unresolved = rendered.match(/\{\{([A-Z][A-Z0-9_]*)\}\}/);
  if (unresolved) throw inputError(`Blueprint variable ${unresolved[1]} is not configured`);
  return { rendered, values, secrets };
}

function serializeBlueprint(row) {
  return {
    id: row.id,
    slug: row.slug,
    name: row.name,
    applicationName: row.application_name,
    summary: row.summary,
    category: row.category,
    variables: row.variables || [],
    sourceUrl: row.source_url,
    status: row.status,
    readiness: row.readiness || [],
    blueprintVersion: row.blueprint_version,
    updatedAt: row.updated_at
  };
}

async function blueprintFor(organizationId, blueprintId) {
  const result = await pool.query(
    `SELECT * FROM blueprints WHERE id = $1 AND (organization_id IS NULL OR organization_id = $2)`,
    [blueprintId, organizationId]
  );
  if (!result.rowCount) throw inputError("Blueprint not found", 404);
  return result.rows[0];
}

async function blueprintsFor(organizationId) {
  const result = await pool.query(
    `SELECT * FROM blueprints WHERE organization_id IS NULL OR organization_id = $1
     ORDER BY CASE status WHEN 'active' THEN 0 ELSE 1 END, category, name`,
    [organizationId]
  );
  return result.rows.map(serializeBlueprint);
}

async function previewBlueprintFor(organizationId, blueprintId, body) {
  const blueprint = await blueprintFor(organizationId, blueprintId);
  const definitions = Array.isArray(blueprint.variables) ? blueprint.variables : [];
  const compose = renderBlueprintTemplate(blueprint.compose_template, definitions, body?.values || {}, { allowMissingSecrets: true });
  const health = blueprint.health_target_template
    ? renderBlueprintTemplate(blueprint.health_target_template, definitions, body?.values || {}, { allowMissingSecrets: true }).rendered
    : "";
  const applicationName = String(body?.applicationName || blueprint.application_name).trim();
  const applicationSlug = slugify(applicationName).slice(0, 48);
  const secretKeys = definitions.filter((definition) => definition.type === "secret").map((definition) => definition.key);
  const configuredResult = secretKeys.length ? await pool.query(
    `SELECT DISTINCT secret_name FROM application_secrets
     WHERE organization_id = $1 AND application_slug = $2 AND secret_name = ANY($3::text[])`,
    [organizationId, applicationSlug, secretKeys]
  ) : { rows: [] };
  return {
    blueprint: serializeBlueprint(blueprint),
    applicationName,
    applicationSlug,
    version: String(body?.version || "").trim(),
    composeYaml: compose.rendered,
    healthTarget: health,
    configuredSecrets: configuredResult.rows.map((row) => row.secret_name),
    secretKeys
  };
}

async function saveBlueprintSecrets(organizationId, applicationSlug, definitions, rawValues, actor) {
  const secretDefinitions = definitions.filter((definition) => definition.type === "secret");
  for (const definition of secretDefinitions) {
    const provided = Object.prototype.hasOwnProperty.call(rawValues || {}, definition.key) && String(rawValues[definition.key] ?? "").length > 0;
    if (provided) {
      const value = blueprintVariableValue(definition, rawValues[definition.key]);
      await pool.query(
        `INSERT INTO application_secrets
         (id, organization_id, application_slug, secret_name, value_ciphertext, scope_type, scope_value, created_by)
         VALUES ($1,$2,$3,$4,$5,'workspace','',$6)
         ON CONFLICT (organization_id, application_slug, secret_name, scope_type, scope_value)
         DO UPDATE SET value_ciphertext = EXCLUDED.value_ciphertext, updated_at = now()`,
        [id("sec"), organizationId, applicationSlug, definition.key, encryptConfig({ value }), actor.type === "user" ? actor.id : null]
      );
      continue;
    }
    if (definition.required) {
      const existing = await pool.query(
        `SELECT 1 FROM application_secrets WHERE organization_id = $1 AND application_slug = $2
         AND secret_name = $3 AND scope_type = 'workspace' AND scope_value = ''`,
        [organizationId, applicationSlug, definition.key]
      );
      if (!existing.rowCount) throw inputError(`${definition.label || definition.key} is required`);
    }
  }
}

async function deployBlueprintFor(organizationId, blueprintId, body, actor) {
  const blueprint = await blueprintFor(organizationId, blueprintId);
  if (blueprint.status !== "active") throw inputError(`Blueprint is not ready: ${(blueprint.readiness || []).join("; ")}`, 409);
  const definitions = Array.isArray(blueprint.variables) ? blueprint.variables : [];
  const rawValues = body?.values && typeof body.values === "object" && !Array.isArray(body.values) ? body.values : {};
  const compose = renderBlueprintTemplate(blueprint.compose_template, definitions, rawValues, { allowMissingSecrets: true });
  const healthTarget = blueprint.health_target_template
    ? renderBlueprintTemplate(blueprint.health_target_template, definitions, rawValues, { allowMissingSecrets: true }).rendered
    : "";
  const applicationName = String(body?.applicationName || blueprint.application_name).trim();
  const applicationSlug = slugify(applicationName).slice(0, 48);
  await saveBlueprintSecrets(organizationId, applicationSlug, definitions, rawValues, actor);
  const created = await createReleaseDeploymentFor(organizationId, {
    applicationName,
    version: body?.version,
    composeYaml: compose.rendered,
    healthTarget,
    registryCredentialId: body?.registryCredentialId,
    strategy: body?.strategy,
    deviceIds: body?.deviceIds
  }, actor);
  await audit(organizationId, actor.type, actor.id, "blueprint.deployed", "blueprint", blueprint.id, {
    deploymentId: created.deploymentId,
    application: applicationSlug,
    version: String(body?.version || ""),
    blueprintVersion: blueprint.blueprint_version,
    secretKeys: definitions.filter((definition) => definition.type === "secret").map((definition) => definition.key)
  });
  return created;
}

function githubWorkflowFor(blueprint) {
  const definitions = Array.isArray(blueprint.variables) ? blueprint.variables : [];
  const inputs = [
    "      version:", "        description: Application version", "        required: true", "        type: string",
    "      device_ids:", "        description: 'JSON array of Felania device IDs'", "        required: true", "        type: string"
  ];
  for (const definition of definitions.filter((item) => item.type !== "secret")) {
    inputs.push(`      ${definition.key}:`, `        description: '${String(definition.label || definition.key).replaceAll("'", "''")}'`, `        required: ${definition.required ? "true" : "false"}`, "        type: string");
    if (definition.default !== undefined) inputs.push(`        default: '${String(definition.default).replaceAll("'", "''")}'`);
  }
  const jqArgs = ["          --arg version \"${{ inputs.version }}\"", "          --argjson deviceIds '${{ inputs.device_ids }}'"];
  const valuePairs = [];
  for (const definition of definitions) {
    jqArgs.push(`          --arg ${definition.key} \"\${{ ${definition.type === "secret" ? "secrets" : "inputs"}.${definition.key} }}\"`);
    valuePairs.push(`${definition.key}:$${definition.key}`);
  }
  return [
    "name: Deploy with Felania", "", "on:", "  workflow_dispatch:", "    inputs:", ...inputs, "", "permissions:", "  contents: read", "", "jobs:",
    "  deploy:", "    runs-on: ubuntu-latest", "    steps:", "      - name: Start guarded Felania rollout", "        env:", "          FELANIA_API_KEY: ${{ secrets.FELANIA_API_KEY }}", "        run: |",
    "          jq -n \\", ...jqArgs.map((line) => `${line} \\`),
    `          '{version:$version,strategy:"canary",deviceIds:$deviceIds,values:{${valuePairs.join(",")}}}' > felania-deployment.json`,
    `          curl --fail-with-body --silent --show-error -X POST \"${publicUrl}/api/v1/blueprints/${blueprint.id}/deploy\" \\`,
    "            -H \"Authorization: Bearer $FELANIA_API_KEY\" \\", "            -H \"Content-Type: application/json\" \\", "            --data @felania-deployment.json", ""
  ].join("\n");
}

async function audit(organizationId, actorType, actorId, action, targetType, targetId, metadata = {}) {
  await pool.query(
    `INSERT INTO audit_logs (organization_id, actor_type, actor_id, action, target_type, target_id, metadata)
     VALUES ($1, $2, $3, $4, $5, $6, $7::jsonb)`,
    [organizationId, actorType, actorId || null, action, targetType || null, targetId || null, JSON.stringify(metadata)]
  );
}

async function workspaceFor(organizationId) {
  const result = await pool.query(
    `SELECT id, name, slug, plan, trial_ends_at, device_limit, billing_status, billing_customer_id, billing_subscription_id,
       CASE WHEN plan IN ('founder','community') OR billing_status = 'active' OR trial_ends_at > now() THEN true ELSE false END AS active
     FROM organizations WHERE id = $1`,
    [organizationId]
  );
  return result.rows[0] || null;
}

async function assertWorkspaceCanWrite(organizationId) {
  const workspace = await workspaceFor(organizationId);
  if (!workspace) throw inputError("Workspace not found", 404);
  if (!workspace.active) throw inputError("Your trial has ended. Choose a plan to continue managing devices.", 402);
  return workspace;
}

async function assertDeviceCapacity(organizationId, client) {
  const workspaceResult = await client.query(
    `SELECT id, device_limit,
       CASE WHEN plan IN ('founder','community') OR billing_status = 'active' OR trial_ends_at > now() THEN true ELSE false END AS active
     FROM organizations WHERE id = $1 FOR UPDATE`,
    [organizationId]
  );
  const workspace = workspaceResult.rows[0];
  if (!workspace) throw inputError("Workspace not found", 404);
  if (!workspace.active) throw inputError("Your trial has ended. Choose a plan to continue managing devices.", 402);
  const result = await client.query(
    "SELECT count(*)::int AS count FROM devices WHERE organization_id = $1 AND archived_at IS NULL",
    [organizationId]
  );
  if (result.rows[0].count >= workspace.device_limit) {
    throw inputError(`This workspace has reached its ${workspace.device_limit}-device plan limit`, 402);
  }
}

function normalizeDeviceInput(body) {
  const name = String(body?.name || "").trim();
  const site = String(body?.site || "Default site").trim();
  const kind = String(body?.kind || "linux").trim().toLowerCase();
  if (!/^[a-zA-Z0-9][a-zA-Z0-9._-]{1,62}$/.test(name)) {
    throw inputError("Name must be 2-63 characters using letters, numbers, dots, dashes or underscores");
  }
  if (!site || site.length > 80) throw inputError("Site is required and must be under 80 characters");
  if (!new Set(["linux", "openwrt", "esp32", "gateway", "other"]).has(kind)) {
    throw inputError("Unsupported device kind");
  }
  return { name, site, kind };
}

async function createDeviceFor(organizationId, body, actor = null) {
  const { name, site, kind } = normalizeDeviceInput(body);
  const token = `fle_${crypto.randomBytes(24).toString("base64url")}`;
  const client = await pool.connect();
  let device;
  try {
    await client.query("BEGIN");
    await assertDeviceCapacity(organizationId, client);
    const result = await client.query(
      `INSERT INTO devices (id, organization_id, name, site, kind, token_hash)
       VALUES ($1, $2, $3, $4, $5, $6)
       RETURNING id, name, site, kind, status, created_at`,
      [id("dev"), organizationId, name, site, kind, tokenHash(token)]
    );
    device = result.rows[0];
    await client.query("COMMIT");
  } catch (error) {
    await client.query("ROLLBACK");
    if (error.code === "23505") throw inputError("A device with this name already exists", 409);
    throw error;
  } finally {
    client.release();
  }
  if (actor) await audit(organizationId, actor.type, actor.id, "device.created", "device", device.id, { name, site, kind });
  return { device, token };
}

async function onboardingFor(organizationId) {
  const result = await pool.query(
    `SELECT
       EXISTS(SELECT 1 FROM devices WHERE organization_id = $1) AS device_created,
       EXISTS(SELECT 1 FROM devices WHERE organization_id = $1 AND last_seen IS NOT NULL) AS heartbeat_received,
       EXISTS(SELECT 1 FROM runbook_runs WHERE organization_id = $1 AND status = 'succeeded') AS runbook_succeeded,
       EXISTS(SELECT 1 FROM deployments WHERE organization_id = $1 AND status = 'succeeded') AS deployment_succeeded`,
    [organizationId]
  );
  const progress = result.rows[0];
  const milestones = [
    {
      id: "create_device",
      title: "Create a device identity",
      description: "Name the first Linux gateway or OpenWrt router that Felania will manage.",
      complete: progress.device_created,
      action: { label: "Add device", view: "connect" }
    },
    {
      id: "receive_heartbeat",
      title: "Receive the first heartbeat",
      description: "Install Felania Agent and confirm that live health and system details arrive.",
      complete: progress.heartbeat_received,
      action: { label: "Check devices", view: progress.device_created ? "devices" : "connect" }
    },
    {
      id: "run_runbook",
      title: "Complete a safe Runbook",
      description: "Run Host health snapshot to capture repeatable diagnostic evidence.",
      complete: progress.runbook_succeeded,
      action: { label: "Open Runbooks", view: "runbooks" }
    },
    {
      id: "deploy_application",
      title: "Deploy the first application",
      description: "Use a guided Blueprint and pass its canary health gate on one device.",
      complete: progress.deployment_succeeded,
      action: { label: "Open Releases", view: "releases" }
    }
  ];
  const completed = milestones.filter((milestone) => milestone.complete).length;
  return {
    completed,
    total: milestones.length,
    percent: Math.round((completed / milestones.length) * 100),
    complete: completed === milestones.length,
    nextMilestoneId: milestones.find((milestone) => !milestone.complete)?.id || null,
    milestones
  };
}

async function summaryFor(organizationId) {
  const result = await pool.query(
    `SELECT
       count(*) FILTER (WHERE archived_at IS NULL)::int AS total,
       count(*) FILTER (WHERE archived_at IS NULL AND last_seen > now() - interval '2 minutes' AND status <> 'warning')::int AS online,
       count(*) FILTER (WHERE archived_at IS NULL AND last_seen > now() - interval '2 minutes' AND status = 'warning')::int AS warning,
       count(*) FILTER (WHERE archived_at IS NULL AND last_seen IS NOT NULL AND last_seen <= now() - interval '2 minutes')::int AS offline,
       count(*) FILTER (WHERE archived_at IS NULL AND last_seen IS NULL)::int AS pending,
       count(DISTINCT site) FILTER (WHERE archived_at IS NULL)::int AS sites
     FROM devices WHERE organization_id = $1`,
    [organizationId]
  );
  return result.rows[0];
}

async function devicesFor(organizationId) {
  const result = await pool.query(
    `SELECT d.id, d.name, d.site, d.kind, d.status, d.update_mode, d.version, d.last_seen, d.metadata, d.created_at,
       CASE
         WHEN d.last_seen IS NULL THEN 'pending'
         WHEN d.last_seen <= now() - interval '2 minutes' THEN 'offline'
         WHEN d.status = 'warning' THEN 'warning'
         ELSE 'online'
       END AS computed_status,
       t.cpu, t.memory, t.disk, t.rssi, t.latency, t.recorded_at
     FROM devices d
     LEFT JOIN LATERAL (
       SELECT cpu, memory, disk, rssi, latency, recorded_at
       FROM telemetry WHERE device_id = d.id ORDER BY recorded_at DESC LIMIT 1
     ) t ON true
     WHERE d.organization_id = $1 AND d.archived_at IS NULL
     ORDER BY d.created_at DESC`,
    [organizationId]
  );
  return result.rows;
}

async function deviceFor(organizationId, deviceId) {
  const result = await pool.query(
    `SELECT d.id, d.name, d.site, d.kind, d.status, d.update_mode, d.version, d.last_seen, d.metadata, d.created_at,
       CASE
         WHEN d.last_seen IS NULL THEN 'pending'
         WHEN d.last_seen <= now() - interval '2 minutes' THEN 'offline'
         WHEN d.status = 'warning' THEN 'warning'
         ELSE 'online'
       END AS computed_status,
       t.cpu, t.memory, t.disk, t.rssi, t.latency, t.recorded_at
     FROM devices d
     LEFT JOIN LATERAL (
       SELECT cpu, memory, disk, rssi, latency, recorded_at
       FROM telemetry WHERE device_id = d.id ORDER BY recorded_at DESC LIMIT 1
     ) t ON true
     WHERE d.organization_id = $1 AND d.id = $2 AND d.archived_at IS NULL`,
    [organizationId, deviceId]
  );
  return result.rows[0] || null;
}

async function archivedDevicesFor(organizationId) {
  const result = await pool.query(
    `SELECT d.id,d.name,d.site,d.kind,d.update_mode,d.created_at,d.archived_at,
       EXISTS (SELECT 1 FROM deployment_targets dt WHERE dt.device_id=d.id) AS has_deployments,
       EXISTS (SELECT 1 FROM runbook_run_targets rt WHERE rt.device_id=d.id) AS has_runbooks,
       EXISTS (SELECT 1 FROM device_commands dc WHERE dc.device_id=d.id) AS has_commands
     FROM devices d WHERE d.organization_id=$1 AND d.archived_at IS NOT NULL
     ORDER BY d.archived_at DESC`,
    [organizationId]
  );
  return result.rows.map((device) => ({ ...device, canPurge: !device.has_deployments && !device.has_runbooks && !device.has_commands }));
}

async function deviceLifecycleRecord(organizationId, deviceId, executor = pool) {
  const result = await executor.query(
    `SELECT d.id,d.name,d.site,d.kind,d.archived_at,
       EXISTS (
         SELECT 1 FROM deployment_targets dt JOIN deployments dep ON dep.id=dt.deployment_id
         WHERE dt.device_id=d.id AND dep.status IN ('pending','in_progress','cancelling','rolling_back')
       ) AS active_deployment,
       EXISTS (
         SELECT 1 FROM runbook_run_targets rt JOIN runbook_runs rr ON rr.id=rt.run_id
         WHERE rt.device_id=d.id AND rr.status IN ('pending','in_progress','cancelling')
       ) AS active_runbook,
       EXISTS (SELECT 1 FROM device_commands dc WHERE dc.device_id=d.id AND dc.status IN ('queued','running')) AS active_command,
       EXISTS (SELECT 1 FROM deployment_targets dt WHERE dt.device_id=d.id) AS has_deployments,
       EXISTS (SELECT 1 FROM runbook_run_targets rt WHERE rt.device_id=d.id) AS has_runbooks,
       EXISTS (SELECT 1 FROM device_commands dc WHERE dc.device_id=d.id) AS has_commands
     FROM devices d WHERE d.organization_id=$1 AND d.id=$2`,
    [organizationId, deviceId]
  );
  return result.rows[0] || null;
}

function assertDeviceLifecycleIdle(device) {
  const active = [];
  if (device.active_deployment) active.push("deployment");
  if (device.active_runbook) active.push("Runbook");
  if (device.active_command) active.push("device command");
  if (active.length) throw inputError(`Wait for the active ${active.join(", ")} to finish before archiving this device`, 409);
}

async function archiveDeviceFor(organizationId, deviceId, actor) {
  const device = await deviceLifecycleRecord(organizationId, deviceId);
  if (!device || device.archived_at) throw inputError("Device not found or already archived", 404);
  assertDeviceLifecycleIdle(device);
  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    await client.query("UPDATE devices SET archived_at=now(),status='offline' WHERE id=$1 AND organization_id=$2", [device.id, organizationId]);
    await client.query("UPDATE alerts SET resolved_at=COALESCE(resolved_at,now()) WHERE device_id=$1 AND organization_id=$2", [device.id, organizationId]);
    await client.query("COMMIT");
  } catch (error) {
    await client.query("ROLLBACK");
    throw error;
  } finally {
    client.release();
  }
  await audit(organizationId, actor.type, actor.id, "device.archived", "device", device.id, { name: device.name, site: device.site });
  return { id: device.id, name: device.name, archived: true };
}

async function restoreDeviceFor(organizationId, deviceId, actor) {
  const token = `fle_${crypto.randomBytes(24).toString("base64url")}`;
  const client = await pool.connect();
  let device;
  let restored;
  try {
    await client.query("BEGIN");
    await assertDeviceCapacity(organizationId, client);
    device = await deviceLifecycleRecord(organizationId, deviceId, client);
    if (!device || !device.archived_at) throw inputError("Archived device not found", 404);
    assertDeviceLifecycleIdle(device);
    const result = await client.query(
      `UPDATE devices SET archived_at=NULL,status='pending',version=NULL,last_seen=NULL,metadata='{}'::jsonb,
         update_mode='manual',token_hash=$1 WHERE id=$2 AND organization_id=$3 AND archived_at IS NOT NULL
       RETURNING id,name,site,kind,status,update_mode,created_at`,
      [tokenHash(token), device.id, organizationId]
    );
    if (!result.rowCount) throw inputError("Archived device not found", 404);
    restored = result.rows[0];
    await client.query("COMMIT");
  } catch (error) {
    await client.query("ROLLBACK");
    throw error;
  } finally {
    client.release();
  }
  await audit(organizationId, actor.type, actor.id, "device.restored", "device", device.id, { name: device.name, site: device.site, tokenRotated: true });
  return { device: restored, token };
}

async function purgeDeviceFor(organizationId, deviceId, confirmation, actor) {
  const device = await deviceLifecycleRecord(organizationId, deviceId);
  if (!device || !device.archived_at) throw inputError("Archive the device before permanent purge", 409);
  assertDeviceLifecycleIdle(device);
  if (String(confirmation || "") !== device.name) throw inputError(`Type ${device.name} exactly to permanently purge this device`);
  if (device.has_deployments || device.has_runbooks || device.has_commands) {
    throw inputError("This device has deployment, Runbook or command history and must remain archived to preserve its audit trail", 409);
  }
  await pool.query("DELETE FROM devices WHERE id=$1 AND organization_id=$2 AND archived_at IS NOT NULL", [device.id, organizationId]);
  await audit(organizationId, actor.type, actor.id, "device.purged", "device", device.id, { name: device.name, site: device.site });
  return { id: device.id, purged: true };
}

async function telemetryFor(organizationId, deviceId) {
  const result = await pool.query(
    `SELECT t.recorded_at, t.cpu, t.memory, t.disk, t.rssi, t.latency
     FROM telemetry t JOIN devices d ON d.id = t.device_id
     WHERE d.id = $1 AND d.organization_id = $2
     ORDER BY t.recorded_at DESC LIMIT 100`,
    [deviceId, organizationId]
  );
  return result.rows.reverse();
}

const deviceDetailRanges = {
  "1h": { window: "1 hour", bucket: "1 minute" },
  "24h": { window: "24 hours", bucket: "15 minutes" },
  "7d": { window: "7 days", bucket: "2 hours" }
};

async function deviceDetailFor(organizationId, deviceId, requestedRange = "24h") {
  const range = deviceDetailRanges[requestedRange] ? requestedRange : "24h";
  const device = await deviceFor(organizationId, deviceId);
  if (!device) return null;
  const config = deviceDetailRanges[range];
  const [telemetry, timeline, incidentSummary] = await Promise.all([
    pool.query(
      `SELECT date_bin($3::interval, t.recorded_at, '2000-01-01 00:00:00+00'::timestamptz) AS recorded_at,
         round(avg(t.cpu), 1) AS cpu, round(avg(t.memory), 1) AS memory,
         round(avg(t.disk), 1) AS disk, round(avg(t.rssi), 1) AS rssi,
         round(avg(t.latency), 1) AS latency
       FROM telemetry t JOIN devices d ON d.id=t.device_id
       WHERE d.id=$1 AND d.organization_id=$2 AND t.recorded_at >= now() - $4::interval
       GROUP BY 1 ORDER BY 1`,
      [deviceId, organizationId, config.bucket, config.window]
    ),
    pool.query(
      `SELECT kind,id,happened_at,status,severity,title,detail FROM (
         SELECT 'alert'::text AS kind,a.id,a.opened_at AS happened_at,
           CASE WHEN a.resolved_at IS NULL THEN 'open' ELSE 'resolved' END::text AS status,
           a.severity::text AS severity,
           concat(initcap(replace(a.alert_type,'_',' ')), ' alert opened')::text AS title,
           a.message::text AS detail
         FROM alerts a WHERE a.organization_id=$2 AND a.device_id=$1
         UNION ALL
         SELECT 'recovery'::text,a.id || ':resolved',a.resolved_at,'resolved'::text,'healthy'::text,
           concat(initcap(replace(a.alert_type,'_',' ')), ' recovered')::text,
           a.message::text
         FROM alerts a WHERE a.organization_id=$2 AND a.device_id=$1 AND a.resolved_at IS NOT NULL
         UNION ALL
         SELECT 'command'::text,c.id,c.created_at,c.status::text,NULL::text,
           initcap(replace(c.command_type,'_',' '))::text,
           COALESCE(NULLIF(c.error,''),NULLIF(c.result,''),'Remote operation queued')::text
         FROM device_commands c
         WHERE c.organization_id=$2 AND c.device_id=$1
           AND NOT EXISTS (SELECT 1 FROM runbook_run_steps s WHERE s.command_id=c.id)
           AND NOT EXISTS (SELECT 1 FROM deployment_targets dt WHERE dt.command_id=c.id OR dt.rollback_command_id=c.id)
         UNION ALL
         SELECT 'runbook'::text,rr.id,COALESCE(rt.completed_at,rt.started_at,rr.created_at),rt.status::text,NULL::text,
           rr.runbook_name::text,COALESCE(NULLIF(rt.error,''),concat('Runbook target · ',replace(rr.strategy,'_',' ')))::text
         FROM runbook_run_targets rt JOIN runbook_runs rr ON rr.id=rt.run_id
         WHERE rr.organization_id=$2 AND rt.device_id=$1
         UNION ALL
         SELECT 'deployment'::text,dep.id,COALESCE(dt.updated_at,dep.created_at),dt.status::text,NULL::text,
           concat(r.application_name,' ',r.version)::text,
           COALESCE(NULLIF(dt.error,''),NULLIF(dt.result,''),concat('Application rollout · ',replace(dep.strategy,'_',' ')))::text
         FROM deployment_targets dt JOIN deployments dep ON dep.id=dt.deployment_id
         JOIN workload_releases r ON r.id=dep.release_id
         WHERE dep.organization_id=$2 AND dt.device_id=$1
       ) events ORDER BY happened_at DESC LIMIT 60`,
      [deviceId, organizationId]
    ),
    pool.query(
      `SELECT count(*) FILTER (WHERE resolved_at IS NULL)::int AS open_alerts,
         count(*) FILTER (WHERE resolved_at IS NOT NULL)::int AS resolved_alerts,
         max(opened_at) AS latest_alert_at
       FROM alerts WHERE organization_id=$2 AND device_id=$1`,
      [deviceId, organizationId]
    )
  ]);
  return {
    device,
    range,
    bucket: config.bucket,
    telemetry: telemetry.rows,
    timeline: timeline.rows,
    incidentSummary: incidentSummary.rows[0]
  };
}

const commandTypes = new Set([
  "collect_diagnostics",
  "list_services",
  "service_status",
  "service_logs",
  "restart_service",
  "network_check",
  "reboot",
  "set_agent_interval",
  "update_agent"
]);
const internalCommandTypes = new Set(["deploy_release", "rollback_release", "application_lifecycle"]);
const allowedAgentCommands = [...commandTypes, ...internalCommandTypes];
function normalizeCommand(body) {
  const commandType = String(body?.commandType || "").trim();
  if (!commandTypes.has(commandType)) throw inputError("Unsupported command type");
  const payload = {};
  if (["restart_service", "service_status", "service_logs"].includes(commandType)) {
    const service = String(body?.service || "").trim();
    if (!/^[a-zA-Z0-9@_.-]{1,80}$/.test(service)) throw inputError("Enter a valid service name");
    payload.service = service;
  }
  if (commandType === "service_logs") {
    const lines = Number(body?.lines ?? 100);
    if (!Number.isInteger(lines) || lines < 20 || lines > 200) throw inputError("Log lines must be 20-200");
    payload.lines = lines;
  }
  if (commandType === "network_check") {
    const target = String(body?.target || "").trim();
    if (!/^(?!-)[a-zA-Z0-9][a-zA-Z0-9._:-]{0,252}$/.test(target)) throw inputError("Enter a valid hostname or IP address");
    payload.target = target;
  }
  if (commandType === "set_agent_interval") {
    const interval = Number(body?.interval);
    if (!Number.isInteger(interval) || interval < 15 || interval > 3600) throw inputError("Agent interval must be 15-3600 seconds");
    payload.interval = interval;
  }
  return { commandType, payload };
}

const systemRunbooks = [
  {
    id: "rb_system_health_snapshot", slug: "host-health-snapshot", name: "Host health snapshot",
    summary: "Capture uptime, disk, memory, network interfaces and the service inventory without changing the device.",
    category: "diagnostics", parameters: [],
    steps: [
      { label: "Collect system diagnostics", commandType: "collect_diagnostics", payload: {} },
      { label: "List installed services", commandType: "list_services", payload: {} }
    ]
  },
  {
    id: "rb_system_network_path", slug: "network-path-check", name: "Network path check",
    summary: "Resolve a hostname and run a bounded connectivity check from every selected device.",
    category: "network", parameters: [{ key: "TARGET", label: "Hostname or IP address", type: "target", required: true, default: "felania.com" }],
    steps: [{ label: "Resolve and test connectivity", commandType: "network_check", payload: { target: "{{TARGET}}" } }]
  },
  {
    id: "rb_system_service_triage", slug: "service-incident-triage", name: "Service incident triage",
    summary: "Read service status and a bounded log tail for incident diagnosis.",
    category: "services", parameters: [
      { key: "SERVICE", label: "Service name", type: "service", required: true, default: "docker" },
      { key: "LOG_LINES", label: "Log lines", type: "integer", required: true, default: "100", min: 20, max: 200 }
    ],
    steps: [
      { label: "Inspect service status", commandType: "service_status", payload: { service: "{{SERVICE}}" } },
      { label: "Read recent service logs", commandType: "service_logs", payload: { service: "{{SERVICE}}", lines: "{{LOG_LINES}}" } }
    ]
  },
  {
    id: "rb_system_service_recovery", slug: "service-recovery", name: "Service recovery",
    summary: "Capture status, restart one validated service, then verify status and collect its bounded log tail.",
    category: "recovery", parameters: [
      { key: "SERVICE", label: "Service name", type: "service", required: true, default: "docker" },
      { key: "LOG_LINES", label: "Verification log lines", type: "integer", required: true, default: "80", min: 20, max: 200 }
    ],
    steps: [
      { label: "Capture pre-restart status", commandType: "service_status", payload: { service: "{{SERVICE}}" } },
      { label: "Restart the service", commandType: "restart_service", payload: { service: "{{SERVICE}}" } },
      { label: "Verify service status", commandType: "service_status", payload: { service: "{{SERVICE}}" } },
      { label: "Collect verification logs", commandType: "service_logs", payload: { service: "{{SERVICE}}", lines: "{{LOG_LINES}}" } }
    ]
  },
  {
    id: "rb_system_guarded_agent_update", slug: "guarded-agent-update", name: "Guarded Agent update",
    summary: "Capture a diagnostic snapshot, then start the checksum-verified Agent update with automatic rollback.",
    category: "maintenance", parameters: [],
    steps: [
      { label: "Capture pre-update diagnostics", commandType: "collect_diagnostics", payload: {} },
      { label: "Start guarded Agent update", commandType: "update_agent", payload: {} }
    ]
  }
];

const commandRisk = {
  restart_service: "service_change",
  set_agent_interval: "service_change",
  update_agent: "service_change",
  reboot: "disruptive"
};
const riskRank = { read_only: 0, service_change: 1, disruptive: 2 };

function riskForSteps(steps) {
  return steps.reduce((risk, step) => riskRank[commandRisk[step.commandType] || "read_only"] > riskRank[risk] ? commandRisk[step.commandType] : risk, "read_only");
}

async function seedSystemRunbooks() {
  for (const runbook of systemRunbooks) {
    const risk = riskForSteps(runbook.steps);
    await pool.query(
      `INSERT INTO runbooks (id, organization_id, slug, name, summary, category, risk, parameters, steps, runbook_version)
       VALUES ($1,NULL,$2,$3,$4,$5,$6,$7::jsonb,$8::jsonb,1)
       ON CONFLICT (id) DO UPDATE SET slug=EXCLUDED.slug, name=EXCLUDED.name, summary=EXCLUDED.summary,
         category=EXCLUDED.category, risk=EXCLUDED.risk, parameters=EXCLUDED.parameters, steps=EXCLUDED.steps,
         runbook_version=EXCLUDED.runbook_version, status='active', updated_at=now()`,
      [runbook.id, runbook.slug, runbook.name, runbook.summary, runbook.category, risk, JSON.stringify(runbook.parameters), JSON.stringify(runbook.steps)]
    );
  }
}

function serializeRunbook(row) {
  return {
    id: row.id, slug: row.slug, name: row.name, summary: row.summary, category: row.category,
    risk: row.risk, parameters: row.parameters || [], steps: row.steps || [], version: row.runbook_version,
    system: row.organization_id === null, status: row.status, updatedAt: row.updated_at
  };
}

async function runbooksFor(organizationId) {
  const result = await pool.query(
    `SELECT * FROM runbooks WHERE status='active' AND (organization_id IS NULL OR organization_id=$1)
     ORDER BY CASE risk WHEN 'read_only' THEN 0 WHEN 'service_change' THEN 1 ELSE 2 END, category, name`,
    [organizationId]
  );
  return result.rows.map(serializeRunbook);
}

async function runbookFor(organizationId, runbookId) {
  const result = await pool.query(
    `SELECT * FROM runbooks WHERE id=$1 AND status='active' AND (organization_id IS NULL OR organization_id=$2)`,
    [runbookId, organizationId]
  );
  if (!result.rowCount) throw inputError("Runbook not found", 404);
  return result.rows[0];
}

function runbookParameterValues(definitions, rawValues) {
  const values = {};
  for (const definition of definitions) {
    if (!/^[A-Z][A-Z0-9_]{1,63}$/.test(String(definition.key || ""))) throw new Error("Runbook parameter definition is invalid");
    const raw = rawValues?.[definition.key] ?? definition.default ?? "";
    const value = String(raw).trim();
    if (definition.required && !value) throw inputError(`${definition.label || definition.key} is required`);
    if (definition.type === "service" && !/^[a-zA-Z0-9@_.-]{1,80}$/.test(value)) throw inputError(`${definition.label || definition.key} is invalid`);
    if (definition.type === "target" && !/^(?!-)[a-zA-Z0-9][a-zA-Z0-9._:-]{0,252}$/.test(value)) throw inputError(`${definition.label || definition.key} is invalid`);
    if (definition.type === "integer") {
      const number = Number(value);
      if (!Number.isInteger(number) || number < Number(definition.min ?? 0) || number > Number(definition.max ?? 1_000_000)) throw inputError(`${definition.label || definition.key} is out of range`);
      values[definition.key] = String(number);
      continue;
    }
    values[definition.key] = value;
  }
  return values;
}

function renderedRunbookStep(step, values) {
  const body = { commandType: step.commandType };
  for (const [key, raw] of Object.entries(step.payload || {})) {
    let value = String(raw);
    for (const [parameter, replacement] of Object.entries(values)) value = value.replaceAll(`{{${parameter}}}`, replacement);
    if (/\{\{[A-Z][A-Z0-9_]*\}\}/.test(value)) throw inputError(`Runbook step ${step.label || step.commandType} has an unresolved parameter`);
    body[key] = value;
  }
  const normalized = normalizeCommand(body);
  return { label: String(step.label || normalized.commandType.replaceAll("_", " ")).slice(0, 120), ...normalized };
}

function normalizeCustomRunbook(body) {
  const name = String(body?.name || "").trim();
  const summary = String(body?.summary || "").trim();
  const rawSteps = Array.isArray(body?.steps) ? body.steps : [];
  if (name.length < 3 || name.length > 80) throw inputError("Runbook name must be 3-80 characters");
  if (summary.length < 10 || summary.length > 280) throw inputError("Runbook summary must be 10-280 characters");
  if (!rawSteps.length || rawSteps.length > 8) throw inputError("A custom Runbook must contain 1-8 steps");
  const steps = rawSteps.map((step, index) => {
    const normalized = normalizeCommand(step);
    return { label: String(step.label || `Step ${index + 1}: ${normalized.commandType.replaceAll("_", " ")}`).trim().slice(0, 120), commandType: normalized.commandType, payload: normalized.payload };
  });
  return { name, slug: slugify(name).slice(0, 48), summary, category: "custom", risk: riskForSteps(steps), steps };
}

async function createRunbookFor(organizationId, body, actor) {
  const input = normalizeCustomRunbook(body);
  const runbookId = id("rb");
  try {
    const result = await pool.query(
      `INSERT INTO runbooks (id,organization_id,slug,name,summary,category,risk,parameters,steps,created_by)
       VALUES ($1,$2,$3,$4,$5,$6,$7,'[]'::jsonb,$8::jsonb,$9) RETURNING *`,
      [runbookId, organizationId, input.slug, input.name, input.summary, input.category, input.risk, JSON.stringify(input.steps), actor.type === "user" ? actor.id : null]
    );
    await audit(organizationId, actor.type, actor.id, "runbook.created", "runbook", runbookId, { name: input.name, risk: input.risk, steps: input.steps.length });
    return serializeRunbook(result.rows[0]);
  } catch (error) {
    if (error.code === "23505") throw inputError("A Runbook with this name already exists", 409);
    throw error;
  }
}

async function createRunbookRunFor(organizationId, runbookId, body, actor) {
  const runbook = await runbookFor(organizationId, runbookId);
  const parameters = runbookParameterValues(runbook.parameters || [], body?.parameters || {});
  const renderedSteps = (runbook.steps || []).map((step) => renderedRunbookStep(step, parameters));
  if (!renderedSteps.length) throw inputError("Runbook has no executable steps");
  const strategy = String(body?.strategy || "canary").trim();
  if (!new Set(["canary", "all_at_once"]).has(strategy)) throw inputError("Runbook strategy must be canary or all_at_once");
  const deviceIds = normalizedDeviceIds(body);
  const devices = await pool.query(
    `SELECT id,name,version,metadata FROM devices WHERE organization_id=$1 AND archived_at IS NULL AND id=ANY($2::text[])`,
    [organizationId, deviceIds]
  );
  if (devices.rowCount !== deviceIds.length) throw inputError("One or more selected devices were not found", 404);
  const incompatible = devices.rows.filter((device) => device.version !== latestAgentVersion || device.metadata?.updateGuard !== "runner-1");
  if (incompatible.length) throw inputError(`Install Felania Agent ${latestAgentVersion} on: ${incompatible.map((device) => device.name).join(", ")}`);
  const overlap = await pool.query(
    `SELECT DISTINCT d.name FROM runbook_run_targets t JOIN runbook_runs r ON r.id=t.run_id JOIN devices d ON d.id=t.device_id
     WHERE r.organization_id=$1 AND r.status IN ('pending','in_progress','cancelling') AND t.device_id=ANY($2::text[])`,
    [organizationId, deviceIds]
  );
  if (overlap.rowCount) throw inputError(`Wait for the active Runbook on: ${overlap.rows.map((row) => row.name).join(", ")}`, 409);
  const runId = id("run");
  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    await client.query("SELECT pg_advisory_xact_lock(hashtext($1))", [`release:${organizationId}:${input.applicationSlug}`]);
    const currentDeployment = await client.query(
      `SELECT 1 FROM deployments dep JOIN workload_releases r ON r.id=dep.release_id
       WHERE dep.organization_id=$1 AND r.application_slug=$2
         AND dep.status IN ('pending','in_progress','cancelling','rolling_back') LIMIT 1`,
      [organizationId, input.applicationSlug]
    );
    if (currentDeployment.rowCount) throw inputError("Wait for the active application rollout to finish", 409);
    await client.query(
      `INSERT INTO runbook_runs (id,organization_id,runbook_id,runbook_name,runbook_version,risk,parameters,steps,strategy,requested_by_type,requested_by_id)
       VALUES ($1,$2,$3,$4,$5,$6,$7::jsonb,$8::jsonb,$9,$10,$11)`,
      [runId, organizationId, runbook.id, runbook.name, runbook.runbook_version, runbook.risk, JSON.stringify(parameters), JSON.stringify(renderedSteps), strategy, actor.type, actor.id || null]
    );
    for (let index = 0; index < deviceIds.length; index += 1) {
      const phase = strategy === "canary" && deviceIds.length > 1 && index > 0 ? 1 : 0;
      await client.query("INSERT INTO runbook_run_targets (run_id,device_id,phase) VALUES ($1,$2,$3)", [runId, deviceIds[index], phase]);
    }
    await client.query("COMMIT");
  } catch (error) {
    await client.query("ROLLBACK");
    throw error;
  } finally {
    client.release();
  }
  await audit(organizationId, actor.type, actor.id, "runbook.run_created", "runbook_run", runId, { runbookId: runbook.id, risk: runbook.risk, strategy, devices: deviceIds });
  return runId;
}

async function runbookRunsFor(organizationId, runId = null) {
  const params = runId ? [organizationId, runId] : [organizationId];
  const filter = runId ? "AND r.id=$2" : "";
  const [runs, targets, steps] = await Promise.all([
    pool.query(`SELECT r.* FROM runbook_runs r WHERE r.organization_id=$1 ${filter} ORDER BY r.created_at DESC LIMIT 40`, params),
    pool.query(`SELECT t.*,d.name AS device_name,d.site AS device_site FROM runbook_run_targets t JOIN runbook_runs r ON r.id=t.run_id JOIN devices d ON d.id=t.device_id WHERE r.organization_id=$1 ${filter} ORDER BY t.phase,d.name`, params),
    pool.query(`SELECT s.*,d.name AS device_name FROM runbook_run_steps s JOIN runbook_runs r ON r.id=s.run_id JOIN devices d ON d.id=s.device_id WHERE r.organization_id=$1 ${filter} ORDER BY s.device_id,s.step_index`, params)
  ]);
  const targetsByRun = new Map(), stepsByTarget = new Map();
  for (const step of steps.rows) {
    const key = `${step.run_id}:${step.device_id}`;
    if (!stepsByTarget.has(key)) stepsByTarget.set(key, []);
    stepsByTarget.get(key).push({ stepIndex: step.step_index, label: step.step_label, status: step.status, result: step.result, error: step.error, startedAt: step.started_at, completedAt: step.completed_at });
  }
  for (const target of targets.rows) {
    if (!targetsByRun.has(target.run_id)) targetsByRun.set(target.run_id, []);
    targetsByRun.get(target.run_id).push({
      deviceId: target.device_id, deviceName: target.device_name, deviceSite: target.device_site, phase: target.phase,
      status: target.status, currentStep: target.current_step, error: target.error, startedAt: target.started_at,
      completedAt: target.completed_at, steps: stepsByTarget.get(`${target.run_id}:${target.device_id}`) || []
    });
  }
  return runs.rows.map((run) => ({
    id: run.id, runbookId: run.runbook_id, name: run.runbook_name, version: run.runbook_version, risk: run.risk,
    parameters: run.parameters || {}, strategy: run.strategy, status: run.status, currentPhase: run.current_phase,
    createdAt: run.created_at, startedAt: run.started_at, finishedAt: run.finished_at, error: run.error,
    targets: targetsByRun.get(run.id) || []
  }));
}

let runbookCycleActive = false;
async function processRunbookCycle() {
  if (runbookCycleActive) return;
  runbookCycleActive = true;
  try {
    await pool.query(
      `UPDATE runbook_run_steps s SET status=c.status,result=c.result,error=c.error,started_at=c.claimed_at,completed_at=c.completed_at
       FROM device_commands c WHERE s.command_id=c.id AND (s.status IS DISTINCT FROM c.status OR s.result IS DISTINCT FROM c.result OR s.error IS DISTINCT FROM c.error)`
    );
    const active = await pool.query("SELECT * FROM runbook_runs WHERE status IN ('pending','in_progress','cancelling') ORDER BY created_at");
    for (const run of active.rows) {
      const targetsResult = await pool.query("SELECT * FROM runbook_run_targets WHERE run_id=$1 ORDER BY phase,device_id", [run.id]);
      const stepResult = await pool.query("SELECT * FROM runbook_run_steps WHERE run_id=$1 ORDER BY device_id,step_index", [run.id]);
      const steps = Array.isArray(run.steps) ? run.steps : [];
      if (run.status === "cancelling") {
        await pool.query(
          `UPDATE device_commands c SET status='failed',completed_at=now(),error='Runbook cancelled before device claim'
           FROM runbook_run_steps s WHERE s.run_id=$1 AND s.command_id=c.id AND c.status='queued'`, [run.id]
        );
        await pool.query(
          `UPDATE runbook_run_steps s SET status='failed',completed_at=now(),error='Runbook cancelled before device claim'
           FROM device_commands c WHERE s.run_id=$1 AND s.command_id=c.id AND c.status='failed' AND c.error='Runbook cancelled before device claim'`, [run.id]
        );
        const running = await pool.query(
          `SELECT 1 FROM runbook_run_steps s JOIN device_commands c ON c.id=s.command_id WHERE s.run_id=$1 AND c.status='running' LIMIT 1`, [run.id]
        );
        if (!running.rowCount) {
          await pool.query("UPDATE runbook_run_targets SET status='cancelled',completed_at=now(),error='Runbook cancelled' WHERE run_id=$1 AND status NOT IN ('succeeded','failed')", [run.id]);
          await pool.query("UPDATE runbook_runs SET status='cancelled',finished_at=now() WHERE id=$1", [run.id]);
          await audit(run.organization_id, "system", null, "runbook.run_cancelled", "runbook_run", run.id);
        }
        continue;
      }
      const stepsByDevice = new Map();
      for (const step of stepResult.rows) {
        if (!stepsByDevice.has(step.device_id)) stepsByDevice.set(step.device_id, []);
        stepsByDevice.get(step.device_id).push(step);
      }
      for (const target of targetsResult.rows) {
        const targetSteps = stepsByDevice.get(target.device_id) || [];
        const failed = targetSteps.find((step) => step.status === "failed");
        const completed = targetSteps.filter((step) => step.status === "succeeded").length;
        const activeStep = targetSteps.find((step) => new Set(["queued", "running"]).has(step.status));
        let status = target.status;
        if (failed) status = "failed";
        else if (completed === steps.length) status = "succeeded";
        else if (activeStep) status = activeStep.status;
        else status = "pending";
        await pool.query(
          `UPDATE runbook_run_targets SET status=$1,current_step=$2,started_at=CASE WHEN $1 IN ('queued','running','succeeded','failed') THEN COALESCE(started_at,now()) ELSE started_at END,
             completed_at=CASE WHEN $1 IN ('succeeded','failed') THEN COALESCE(completed_at,now()) ELSE NULL END,error=$3 WHERE run_id=$4 AND device_id=$5`,
          [status, Math.min(completed, Math.max(0, steps.length - 1)), failed?.error || null, run.id, target.device_id]
        );
      }
      const refreshed = await pool.query("SELECT * FROM runbook_run_targets WHERE run_id=$1 ORDER BY phase,device_id", [run.id]);
      const phaseTargets = refreshed.rows.filter((target) => target.phase === run.current_phase);
      if (phaseTargets.some((target) => target.status === "failed")) {
        const error = phaseTargets.find((target) => target.status === "failed")?.error || "A Runbook step failed";
        await pool.query("UPDATE runbook_run_targets SET status='skipped',completed_at=now(),error='Skipped after an earlier target failed' WHERE run_id=$1 AND status='pending'", [run.id]);
        await pool.query("UPDATE runbook_runs SET status='failed',finished_at=now(),error=$2 WHERE id=$1", [run.id, error]);
        await audit(run.organization_id, "system", null, "runbook.run_failed", "runbook_run", run.id, { error });
        continue;
      }
      if (phaseTargets.length && phaseTargets.every((target) => target.status === "succeeded")) {
        const nextPhase = refreshed.rows.filter((target) => target.phase > run.current_phase).reduce((minimum, target) => Math.min(minimum, target.phase), Infinity);
        if (Number.isFinite(nextPhase)) {
          await pool.query("UPDATE runbook_runs SET current_phase=$2,status='in_progress',started_at=COALESCE(started_at,now()) WHERE id=$1", [run.id, nextPhase]);
        } else {
          await pool.query("UPDATE runbook_runs SET status='succeeded',finished_at=now() WHERE id=$1", [run.id]);
          await audit(run.organization_id, "system", null, "runbook.run_succeeded", "runbook_run", run.id, { targets: refreshed.rowCount, steps: steps.length });
        }
        continue;
      }
      for (const target of phaseTargets.filter((item) => item.status === "pending")) {
        const targetSteps = stepsByDevice.get(target.device_id) || [];
        const stepIndex = targetSteps.filter((step) => step.status === "succeeded").length;
        const step = steps[stepIndex];
        if (!step) continue;
        const commandId = id("cmd");
        const client = await pool.connect();
        try {
          await client.query("BEGIN");
          await client.query(
            `INSERT INTO device_commands (id,organization_id,device_id,command_type,payload) VALUES ($1,$2,$3,$4,$5::jsonb)`,
            [commandId, run.organization_id, target.device_id, step.commandType, JSON.stringify(step.payload || {})]
          );
          await client.query(
            `INSERT INTO runbook_run_steps (run_id,device_id,step_index,step_label,command_id) VALUES ($1,$2,$3,$4,$5)`,
            [run.id, target.device_id, stepIndex, step.label, commandId]
          );
          await client.query("UPDATE runbook_run_targets SET status='queued',current_step=$3,started_at=COALESCE(started_at,now()) WHERE run_id=$1 AND device_id=$2", [run.id, target.device_id, stepIndex]);
          await client.query("UPDATE runbook_runs SET status='in_progress',started_at=COALESCE(started_at,now()) WHERE id=$1", [run.id]);
          await client.query("COMMIT");
        } catch (error) {
          await client.query("ROLLBACK");
          if (error.code !== "23505") throw error;
        } finally {
          client.release();
        }
      }
    }
  } finally {
    runbookCycleActive = false;
  }
}

async function cancelRunbookRunFor(organizationId, runId, actor) {
  const result = await pool.query(
    `UPDATE runbook_runs SET status='cancelling',error='Cancelled by operator' WHERE id=$1 AND organization_id=$2 AND status IN ('pending','in_progress') RETURNING id`,
    [runId, organizationId]
  );
  if (!result.rowCount) throw inputError("Only an active Runbook can be cancelled", 409);
  await audit(organizationId, actor.type, actor.id, "runbook.cancel_requested", "runbook_run", runId);
}

function assertRunbookPermission(role, risk) {
  if (!new Set(["owner", "operator"]).has(role)) throw inputError("Operator access is required", 403);
  if (risk !== "read_only" && role !== "owner") throw inputError("Owner approval is required for a Runbook that changes device state", 403);
}

function normalizeSecretInput(body) {
  const applicationValue = String(body?.applicationSlug || body?.applicationName || "").trim();
  const applicationSlug = slugify(applicationValue).slice(0, 48);
  const secretName = String(body?.secretName || "").trim().toUpperCase();
  const value = String(body?.value || "");
  const scopeType = String(body?.scopeType || "workspace").trim();
  let scopeValue = String(body?.scopeValue || "").trim();
  if (applicationValue.length < 2 || applicationValue.length > 60 || !/^[a-z0-9][a-z0-9-]{0,47}$/.test(applicationSlug)) throw inputError("Enter a valid application name");
  if (!/^[A-Z][A-Z0-9_]{1,63}$/.test(secretName)) throw inputError("Variable name must contain 2-64 uppercase letters, numbers or underscores");
  if (!value.length || value.length > 4096 || /[\r\n\0]/.test(value)) throw inputError("Secret value must be one line and no longer than 4096 characters");
  if (!new Set(["workspace", "site", "device"]).has(scopeType)) throw inputError("Secret scope must be workspace, site or device");
  if (scopeType === "workspace") scopeValue = "";
  if (scopeType !== "workspace" && (!scopeValue || scopeValue.length > 120)) throw inputError("Choose a scope target");
  return { applicationSlug, secretName, value, scopeType, scopeValue };
}

function normalizeRegistryInput(body) {
  const name = String(body?.name || "").trim();
  const registryHost = String(body?.registryHost || "").trim().toLowerCase();
  const username = String(body?.username || "").trim();
  const password = String(body?.password || "");
  if (name.length < 2 || name.length > 60) throw inputError("Registry credential name must be 2-60 characters");
  if (!/^(?!-)[a-z0-9.-]+(?::[0-9]{1,5})?$/.test(registryHost) || registryHost.includes("..")) throw inputError("Enter a registry host such as ghcr.io");
  if (!username || username.length > 180) throw inputError("Registry username is required");
  if (!password || password.length > 4096 || /[\r\n\0]/.test(password)) throw inputError("Registry token must be one line and no longer than 4096 characters");
  return { name, registryHost, username, password };
}

function registryAddressBlocked(address, allowPrivate = false) {
  const normalized = String(address || "").toLowerCase();
  if (net.isIP(normalized) === 4) {
    const parts = normalized.split(".").map(Number);
    const privateNetwork = parts[0] === 10 || (parts[0] === 172 && parts[1] >= 16 && parts[1] <= 31)
      || (parts[0] === 192 && parts[1] === 168) || (parts[0] === 100 && parts[1] >= 64 && parts[1] <= 127);
    return parts[0] === 0 || parts[0] === 127 || (parts[0] === 169 && parts[1] === 254)
      || parts[0] >= 224 || normalized === "100.100.100.100" || (!allowPrivate && privateNetwork);
  }
  if (net.isIP(normalized) === 6) {
    if (normalized === "::" || normalized === "::1" || normalized.startsWith("fe8") || normalized.startsWith("fe9")
      || normalized.startsWith("fea") || normalized.startsWith("feb") || normalized.startsWith("ff")) return true;
    const mapped = normalized.match(/^::ffff:(\d+\.\d+\.\d+\.\d+)$/);
    if (mapped) return registryAddressBlocked(mapped[1], allowPrivate);
    return !allowPrivate && (normalized.startsWith("fc") || normalized.startsWith("fd"));
  }
  return true;
}

async function registryTarget(url, allowPrivate = false) {
  if (!(url instanceof URL) || url.protocol !== "https:" || url.username || url.password) throw inputError("Registry connections require HTTPS", 400);
  const hostname = url.hostname.toLowerCase();
  if (hostname === "localhost" || hostname.endsWith(".localhost") || new Set(["metadata.google.internal", "metadata.azure.internal", "instance-data"]).has(hostname)) {
    throw inputError("Registry host is blocked", 400);
  }
  let addresses;
  try { addresses = await dns.lookup(hostname, { all: true, verbatim: true }); }
  catch { throw inputError("Registry host could not be resolved", 502); }
  if (!addresses.length || addresses.some((item) => registryAddressBlocked(item.address, allowPrivate))) throw inputError("Registry host resolves to a blocked address", 400);
  return addresses.find((item) => item.family === 4) || addresses[0];
}

async function registryHttpsGet(url, headers = {}, maxBytes = 512 * 1024, allowPrivate = false) {
  const target = await registryTarget(url, allowPrivate);
  return new Promise((resolve, reject) => {
    let settled = false;
    const finish = (error, value) => {
      if (settled) return;
      settled = true;
      if (error) reject(error); else resolve(value);
    };
    const request = https.request({
      protocol: "https:", hostname: url.hostname, port: url.port || 443, method: "GET",
      path: `${url.pathname}${url.search}`, headers: { accept: "application/json", "user-agent": "Felania-Registry-Browser/1.0", ...headers },
      servername: net.isIP(url.hostname) ? undefined : url.hostname,
      lookup: (_hostname, options, callback) => options?.all
        ? callback(null, [{ address: target.address, family: target.family }])
        : callback(null, target.address, target.family)
    }, (response) => {
      const chunks = [];
      let size = 0;
      response.on("data", (chunk) => {
        size += chunk.length;
        if (size > maxBytes) {
          response.destroy();
          finish(inputError("Registry response exceeded the safe size limit", 502));
          return;
        }
        chunks.push(chunk);
      });
      response.on("end", () => finish(null, { status: response.statusCode || 0, headers: response.headers, body: Buffer.concat(chunks).toString("utf8") }));
      response.on("error", () => finish(inputError("Registry response was interrupted", 502)));
    });
    request.setTimeout(8000, () => request.destroy(new Error("timeout")));
    request.on("error", (error) => {
      const message = error.message === "timeout" ? "Registry request timed out"
        : /certificate|self[- ]signed|unable to verify/i.test(error.message) ? "Registry TLS certificate could not be verified"
          : "Registry could not be reached over HTTPS";
      finish(inputError(message, 502));
    });
    request.end();
  });
}

function bearerChallenge(header) {
  const source = String(header || "");
  if (!/^Bearer\s/i.test(source)) return null;
  const values = {};
  for (const match of source.slice(7).matchAll(/([a-zA-Z]+)="([^"]*)"/g)) values[match[1].toLowerCase()] = match[2];
  if (!values.realm) return null;
  return values;
}

function registryRemoteError(response, fallback) {
  try {
    const parsed = JSON.parse(response.body || "{}");
    const message = String(parsed?.errors?.[0]?.message || parsed?.message || "").trim();
    if (message) return `${fallback}: ${message.slice(0, 180)}`;
  } catch {}
  return fallback;
}

async function registryGet(registry, pathAndQuery, headers = {}) {
  const url = new URL(pathAndQuery, `https://${registry.registryHost}`);
  const basic = `Basic ${Buffer.from(`${registry.username}:${registry.password}`).toString("base64")}`;
  let response = await registryHttpsGet(url, { ...headers, authorization: basic }, 512 * 1024, registry.allowPrivate === true);
  if (response.status === 401) {
    const challenge = bearerChallenge(response.headers["www-authenticate"]);
    if (challenge) {
      const tokenUrl = new URL(challenge.realm);
      if (challenge.service) tokenUrl.searchParams.set("service", challenge.service);
      if (challenge.scope) tokenUrl.searchParams.set("scope", challenge.scope);
      const tokenResponse = await registryHttpsGet(tokenUrl, { authorization: basic }, 128 * 1024, registry.allowPrivate === true);
      if (tokenResponse.status < 200 || tokenResponse.status >= 300) throw inputError(registryRemoteError(tokenResponse, "Registry token service rejected the credential"), 400);
      let token;
      try { const parsed = JSON.parse(tokenResponse.body); token = String(parsed.token || parsed.access_token || ""); } catch {}
      if (!token || token.length > 16384) throw inputError("Registry token service returned an invalid token", 502);
      response = await registryHttpsGet(url, { ...headers, authorization: `Bearer ${token}` }, 512 * 1024, registry.allowPrivate === true);
    }
  }
  if (response.status === 401 || response.status === 403) {
    const basicAuth = /^Basic\s/i.test(String(response.headers["www-authenticate"] || ""));
    const fallback = basicAuth
      ? "Registry rejected the username or plaintext password. Use the password entered when creating htpasswd, not its bcrypt hash"
      : "Registry credential was rejected";
    throw inputError(registryRemoteError(response, fallback), 400);
  }
  if (response.status < 200 || response.status >= 300) throw inputError(registryRemoteError(response, `Registry returned HTTP ${response.status}`), 502);
  return response;
}

async function registryCredentialFor(organizationId, registryCredentialId) {
  const result = await pool.query(
    `SELECT r.id,r.name,r.registry_host,r.username,r.password_ciphertext,(o.plan IN ('founder','community')) AS allow_private
     FROM registry_credentials r JOIN organizations o ON o.id=r.organization_id
     WHERE r.id=$1 AND r.organization_id=$2`, [registryCredentialId, organizationId]
  );
  if (!result.rowCount) throw inputError("Registry credential not found", 404);
  const row = result.rows[0];
  return { id: row.id, name: row.name, registryHost: row.registry_host, username: row.username, password: String(decryptConfig(row.password_ciphertext).password), allowPrivate: row.allow_private };
}

function registryRepository(value, { optional = false } = {}) {
  const repository = String(value || "").trim().toLowerCase();
  if (!repository && optional) return "";
  if (!repository || repository.length > 255 || !/^[a-z0-9](?:[a-z0-9._/-]{0,253}[a-z0-9])?$/.test(repository)
    || repository.includes("..") || repository.includes("//")) throw inputError("Registry repository name is invalid");
  return repository;
}

function registryTagCursor(value) {
  const tag = String(value || "").trim();
  if (!tag) return "";
  if (!/^[A-Za-z0-9_][A-Za-z0-9._-]{0,127}$/.test(tag)) throw inputError("Registry tag cursor is invalid");
  return tag;
}

function registryPage(query, cursorType = "repository") {
  const limit = Math.max(1, Math.min(200, Number(query?.limit || 100) || 100));
  const last = cursorType === "tag" ? registryTagCursor(query?.last) : registryRepository(query?.last, { optional: true });
  return { limit, last };
}

function registryJson(response) {
  try { return JSON.parse(response.body || "{}"); }
  catch { throw inputError("Registry returned invalid JSON", 502); }
}

async function registryCatalogFor(organizationId, registryCredentialId, query) {
  const registry = await registryCredentialFor(organizationId, registryCredentialId);
  const page = registryPage(query);
  const params = new URLSearchParams({ n: String(page.limit) });
  if (page.last) params.set("last", page.last);
  const response = await registryGet(registry, `/v2/_catalog?${params}`);
  const parsed = registryJson(response);
  const repositories = [...new Set((Array.isArray(parsed.repositories) ? parsed.repositories : []).map((item) => {
    try { return registryRepository(item); } catch { return null; }
  }).filter(Boolean))].slice(0, page.limit);
  await pool.query("UPDATE registry_credentials SET verified_at=now() WHERE id=$1 AND organization_id=$2", [registry.id, organizationId]);
  return { registry: { id: registry.id, name: registry.name, host: registry.registryHost }, repositories, hasMore: /rel="?next"?/i.test(String(response.headers.link || "")), next: repositories.at(-1) || null };
}

async function registryTagsFor(organizationId, registryCredentialId, query) {
  const registry = await registryCredentialFor(organizationId, registryCredentialId);
  const repository = registryRepository(query?.repository);
  const page = registryPage(query, "tag");
  const params = new URLSearchParams({ n: String(page.limit) });
  if (page.last) params.set("last", page.last);
  const path = repository.split("/").map(encodeURIComponent).join("/");
  const response = await registryGet(registry, `/v2/${path}/tags/list?${params}`);
  const parsed = registryJson(response);
  const tags = [...new Set((Array.isArray(parsed.tags) ? parsed.tags : []).map(String).filter((tag) => /^[A-Za-z0-9_][A-Za-z0-9._-]{0,127}$/.test(tag)))].slice(0, page.limit);
  await pool.query("UPDATE registry_credentials SET verified_at=now() WHERE id=$1 AND organization_id=$2", [registry.id, organizationId]);
  return { registry: { id: registry.id, name: registry.name, host: registry.registryHost }, repository, tags, images: tags.map((tag) => `${registry.registryHost}/${repository}:${tag}`), hasMore: /rel="?next"?/i.test(String(response.headers.link || "")), next: tags.at(-1) || null };
}

const registryManifestAccept = [
  "application/vnd.oci.image.index.v1+json",
  "application/vnd.oci.image.manifest.v1+json",
  "application/vnd.docker.distribution.manifest.list.v2+json",
  "application/vnd.docker.distribution.manifest.v2+json"
].join(", ");

function registryReference(value) {
  const reference = String(value || "").trim();
  if (/^[A-Za-z0-9_][A-Za-z0-9._-]{0,127}$/.test(reference)) return reference;
  if (/^sha256:[a-f0-9]{64}$/.test(reference)) return reference;
  throw inputError("Registry image reference must be a tag or sha256 digest");
}

function normalizedPlatform(os, architecture, variant = "") {
  const normalizedOs = String(os || "linux").trim().toLowerCase();
  let normalizedArchitecture = String(architecture || "").trim().toLowerCase();
  let normalizedVariant = String(variant || "").trim().toLowerCase();
  const aliases = { x86_64: "amd64", aarch64: "arm64", arm64v8: "arm64", i386: "386", i686: "386" };
  normalizedArchitecture = aliases[normalizedArchitecture] || normalizedArchitecture;
  if (/^armv7/.test(normalizedArchitecture)) { normalizedArchitecture = "arm"; normalizedVariant = normalizedVariant || "v7"; }
  if (/^armv6/.test(normalizedArchitecture)) { normalizedArchitecture = "arm"; normalizedVariant = normalizedVariant || "v6"; }
  if (!/^[a-z0-9][a-z0-9._-]{0,31}$/.test(normalizedOs) || !/^[a-z0-9][a-z0-9._-]{0,31}$/.test(normalizedArchitecture)) return null;
  if (normalizedVariant && !/^[a-z0-9][a-z0-9._-]{0,15}$/.test(normalizedVariant)) normalizedVariant = "";
  return { os: normalizedOs, architecture: normalizedArchitecture, variant: normalizedVariant || null, name: `${normalizedOs}/${normalizedArchitecture}${normalizedVariant ? `/${normalizedVariant}` : ""}` };
}

function imageConfigDigest(manifest) {
  const digest = String(manifest?.config?.digest || "");
  return /^sha256:[a-f0-9]{64}$/.test(digest) ? digest : null;
}

async function registryImageFor(organizationId, registryCredentialId, query) {
  const registry = await registryCredentialFor(organizationId, registryCredentialId);
  const repository = registryRepository(query?.repository);
  const reference = registryReference(query?.reference || query?.tag);
  const path = repository.split("/").map(encodeURIComponent).join("/");
  const response = await registryGet(registry, `/v2/${path}/manifests/${reference}`, { accept: registryManifestAccept });
  const manifest = registryJson(response);
  const mediaType = String(manifest.mediaType || response.headers["content-type"] || "application/json").split(";", 1)[0].trim();
  const digestHeader = String(response.headers["docker-content-digest"] || "").trim();
  const digest = /^sha256:[a-f0-9]{64}$/.test(digestHeader)
    ? digestHeader
    : `sha256:${crypto.createHash("sha256").update(response.body).digest("hex")}`;
  const isIndex = Array.isArray(manifest.manifests);
  let platforms = [];
  let createdAt = null;
  let imageSize = null;
  if (isIndex) {
    platforms = manifest.manifests.slice(0, 100).map((descriptor) => normalizedPlatform(descriptor?.platform?.os, descriptor?.platform?.architecture, descriptor?.platform?.variant)).filter(Boolean);
  } else {
    const configDigest = imageConfigDigest(manifest);
    let config = {};
    if (configDigest) {
      const configResponse = await registryGet(registry, `/v2/${path}/blobs/${configDigest}`, { accept: "application/octet-stream, application/json" });
      config = registryJson(configResponse);
    }
    const platform = normalizedPlatform(config.os, config.architecture, config.variant);
    if (platform) platforms = [platform];
    createdAt = Number.isFinite(Date.parse(config.created)) ? new Date(config.created).toISOString() : null;
    const layerBytes = Array.isArray(manifest.layers) ? manifest.layers.reduce((total, layer) => total + (Number.isFinite(Number(layer?.size)) ? Number(layer.size) : 0), 0) : 0;
    const configBytes = Number.isFinite(Number(manifest?.config?.size)) ? Number(manifest.config.size) : 0;
    imageSize = layerBytes || configBytes ? layerBytes + configBytes : null;
  }
  platforms = [...new Map(platforms.map((platform) => [platform.name, platform])).values()];
  await pool.query("UPDATE registry_credentials SET verified_at=now() WHERE id=$1 AND organization_id=$2", [registry.id, organizationId]);
  return {
    registry: { id: registry.id, name: registry.name, host: registry.registryHost }, repository, reference,
    image: /^sha256:/.test(reference) ? `${registry.registryHost}/${repository}@${reference}` : `${registry.registryHost}/${repository}:${reference}`, digest,
    pinnedImage: `${registry.registryHost}/${repository}@${digest}`, mediaType, kind: isIndex ? "index" : "manifest",
    manifestBytes: Buffer.byteLength(response.body), imageSize, createdAt, platforms
  };
}

function composeImageReferences(composeYaml) {
  const references = [];
  const pattern = /^(\s*image\s*:\s*)(?:"([^"]+)"|'([^']+)'|([^\s#]+))(\s*(?:#.*)?)$/gm;
  for (const match of composeYaml.matchAll(pattern)) {
    const image = String(match[2] || match[3] || match[4] || "").trim();
    if (image) references.push(image);
  }
  return [...new Set(references)];
}

function registryImageParts(image, registryHost) {
  const prefix = `${registryHost}/`;
  if (!image.toLowerCase().startsWith(prefix.toLowerCase())) return null;
  const value = image.slice(prefix.length);
  const at = value.lastIndexOf("@");
  if (at > 0) return { repository: value.slice(0, at), reference: value.slice(at + 1) };
  const slash = value.lastIndexOf("/");
  const colon = value.lastIndexOf(":");
  return colon > slash ? { repository: value.slice(0, colon), reference: value.slice(colon + 1) } : { repository: value, reference: "latest" };
}

function pinComposeImages(composeYaml, pinnedByImage) {
  return composeYaml.replace(/^(\s*image\s*:\s*)(?:"([^"]+)"|'([^']+)'|([^\s#]+))(\s*(?:#.*)?)$/gm, (line, prefix, doubleQuoted, singleQuoted, plain, suffix) => {
    const image = String(doubleQuoted || singleQuoted || plain || "").trim();
    const pinned = pinnedByImage.get(image);
    if (!pinned) return line;
    const rendered = doubleQuoted ? `"${pinned}"` : singleQuoted ? `'${pinned}'` : pinned;
    return `${prefix}${rendered}${suffix || ""}`;
  });
}

function deviceContainerPlatform(device) {
  const explicit = String(device.metadata?.containerPlatform || "").split("/");
  if (explicit.length >= 2) return normalizedPlatform(explicit[0], explicit[1], explicit[2] || "");
  return normalizedPlatform("linux", device.metadata?.architecture || "", device.metadata?.architectureVariant || "");
}

function platformSupportsDevice(platforms, devicePlatform) {
  return platforms.some((platform) => platform.os === devicePlatform.os && platform.architecture === devicePlatform.architecture
    && (!platform.variant || !devicePlatform.variant || platform.variant === devicePlatform.variant));
}

async function releasePreflightForInput(organizationId, input, devices) {
  const warnings = [];
  const images = [];
  const pinnedByImage = new Map();
  const composeImages = composeImageReferences(input.composeYaml);
  if (input.registryCredentialId) {
    const registry = await registryCredentialFor(organizationId, input.registryCredentialId);
    const selectedImages = composeImages.map((image) => ({ image, parts: registryImageParts(image, registry.registryHost) })).filter((item) => item.parts);
    if (!selectedImages.length) warnings.push(`No Compose image uses the selected registry host ${registry.registryHost}`);
    for (const item of selectedImages) {
      const inspected = await registryImageFor(organizationId, registry.id, item.parts);
      images.push(inspected);
      pinnedByImage.set(item.image, inspected.pinnedImage);
    }
    const unchecked = composeImages.filter((image) => !registryImageParts(image, registry.registryHost));
    if (unchecked.length) warnings.push(`${unchecked.length} image${unchecked.length === 1 ? " is" : "s are"} outside the selected registry and could not be inspected`);
  } else if (composeImages.length) {
    warnings.push("Public images are not inspected until a registry credential is selected");
  }
  const deviceResults = devices.map((device) => {
    const reasons = [];
    const platform = deviceContainerPlatform(device);
    if (device.version !== latestAgentVersion || device.metadata?.updateGuard !== "runner-1") reasons.push(`Felania Agent ${latestAgentVersion} is required`);
    if (images.length && !platform) reasons.push("Device architecture has not been reported yet");
    if (platform) {
      for (const image of images) {
        if (!image.platforms.length) reasons.push(`${image.repository}:${image.reference} has no supported platform metadata`);
        else if (!platformSupportsDevice(image.platforms, platform)) reasons.push(`${image.repository}:${image.reference} does not support ${platform.name}`);
      }
    }
    return { id: device.id, name: device.name, site: device.site, platform: platform?.name || null, ready: reasons.length === 0, reasons };
  });
  const pinnedComposeYaml = pinComposeImages(input.composeYaml, pinnedByImage);
  return {
    ready: deviceResults.filter((device) => device.ready).length,
    blocked: deviceResults.filter((device) => !device.ready).length,
    devices: deviceResults, images, warnings, pinnedComposeYaml,
    changed: pinnedComposeYaml !== input.composeYaml
  };
}

async function releasePreflightFor(organizationId, body) {
  const input = normalizeReleaseInput(body);
  const devices = await pool.query(
    `SELECT id, name, site, version, metadata FROM devices
     WHERE organization_id = $1 AND archived_at IS NULL AND id = ANY($2::text[])`,
    [organizationId, input.deviceIds]
  );
  if (devices.rowCount !== input.deviceIds.length) throw inputError("One or more selected devices were not found", 404);
  return releasePreflightForInput(organizationId, input, devices.rows);
}

async function createRegistryCredentialFor(organizationId, body, actor) {
  const registry = normalizeRegistryInput(body);
  const organization = await pool.query("SELECT plan FROM organizations WHERE id=$1", [organizationId]);
  registry.allowPrivate = new Set(["founder", "community"]).has(organization.rows[0]?.plan);
  await registryGet(registry, "/v2/");
  const registryId = id("reg");
  try {
    const result = await pool.query(
      `INSERT INTO registry_credentials
       (id, organization_id, name, registry_host, username, password_ciphertext, created_by, verified_at)
       VALUES ($1,$2,$3,$4,$5,$6,$7,now())
       RETURNING id, name, registry_host, username, verified_at, created_at`,
      [registryId, organizationId, registry.name, registry.registryHost, registry.username, encryptConfig({ password: registry.password }), actor.type === "user" ? actor.id : null]
    );
    await audit(organizationId, actor.type, actor.id, "registry_credential.created", "registry_credential", registryId, { name: registry.name, registryHost: registry.registryHost, verified: true });
    return result.rows[0];
  } catch (error) {
    if (error.code === "23505") throw inputError("Credentials for this registry username already exist", 409);
    throw error;
  }
}

async function updateRegistryCredentialFor(organizationId, registryCredentialId, body, actor) {
  const registry = normalizeRegistryInput(body);
  const organization = await pool.query("SELECT plan FROM organizations WHERE id=$1", [organizationId]);
  registry.allowPrivate = new Set(["founder", "community"]).has(organization.rows[0]?.plan);
  await registryGet(registry, "/v2/");
  try {
    const result = await pool.query(
      `UPDATE registry_credentials SET name=$1,registry_host=$2,username=$3,password_ciphertext=$4,verified_at=now()
       WHERE id=$5 AND organization_id=$6
       RETURNING id,name,registry_host,username,verified_at,created_at`,
      [registry.name, registry.registryHost, registry.username, encryptConfig({ password: registry.password }), registryCredentialId, organizationId]
    );
    if (!result.rowCount) throw inputError("Registry credential not found", 404);
    await audit(organizationId, actor.type, actor.id, "registry_credential.updated", "registry_credential", registryCredentialId, { name: registry.name, registryHost: registry.registryHost, verified: true });
    return result.rows[0];
  } catch (error) {
    if (error.code === "23505") throw inputError("Credentials for this registry username already exist", 409);
    throw error;
  }
}

async function deploymentCredentialsFor(organizationId) {
  const [secretResult, registryResult] = await Promise.all([
    pool.query(
      `SELECT id, application_slug, secret_name, scope_type, scope_value, created_at, updated_at
       FROM application_secrets WHERE organization_id = $1
       ORDER BY application_slug, secret_name, scope_type, scope_value`,
      [organizationId]
    ),
    pool.query(
      `SELECT id, name, registry_host, username, verified_at, created_at
       FROM registry_credentials WHERE organization_id = $1 ORDER BY name`,
      [organizationId]
    )
  ]);
  return { secrets: secretResult.rows, registryCredentials: registryResult.rows };
}

async function protectedConfigsForRelease(organizationId, applicationSlug, devices, registryCredentialId) {
  const [secretResult, registryResult] = await Promise.all([
    pool.query(
      `SELECT secret_name, value_ciphertext, scope_type, scope_value
       FROM application_secrets WHERE organization_id = $1 AND application_slug = $2
       ORDER BY CASE scope_type WHEN 'workspace' THEN 1 WHEN 'site' THEN 2 ELSE 3 END`,
      [organizationId, applicationSlug]
    ),
    registryCredentialId
      ? pool.query(
        `SELECT registry_host, username, password_ciphertext FROM registry_credentials
         WHERE id = $1 AND organization_id = $2`,
        [registryCredentialId, organizationId]
      )
      : Promise.resolve({ rows: [], rowCount: 0 })
  ]);
  if (registryCredentialId && !registryResult.rowCount) throw inputError("Registry credential not found", 404);
  const registryRow = registryResult.rows[0];
  const registry = registryRow ? {
    host: registryRow.registry_host,
    username: registryRow.username,
    password: String(decryptConfig(registryRow.password_ciphertext).password)
  } : null;
  return devices.map((device) => {
    const environment = {};
    for (const secret of secretResult.rows) {
      const applies = secret.scope_type === "workspace"
        || (secret.scope_type === "site" && secret.scope_value === device.site)
        || (secret.scope_type === "device" && secret.scope_value === device.id);
      if (applies) environment[secret.secret_name] = String(decryptConfig(secret.value_ciphertext).value);
    }
    return { deviceId: device.id, ciphertext: encryptConfig({ environment, registry }) };
  });
}

function normalizeReleaseInput(body) {
  const applicationName = String(body?.applicationName || "").trim();
  const version = String(body?.version || "").trim();
  const composeYaml = String(body?.composeYaml || "").replace(/\r\n/g, "\n").trim();
  const strategy = String(body?.strategy || "canary").trim();
  const deviceIds = [...new Set(Array.isArray(body?.deviceIds) ? body.deviceIds.map((value) => String(value).trim()).filter(Boolean) : [])];
  const healthTarget = String(body?.healthTarget || "").trim();
  const registryCredentialId = String(body?.registryCredentialId || "").trim() || null;
  if (applicationName.length < 2 || applicationName.length > 60) throw inputError("Application name must be 2-60 characters");
  const applicationSlug = slugify(applicationName).slice(0, 48);
  if (!/^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$/.test(version)) throw inputError("Version must use letters, numbers, dots, dashes or underscores");
  if (composeYaml.length < 20 || composeYaml.length > 96_000 || !/^services\s*:/m.test(composeYaml)) throw inputError("Enter a Docker Compose file with a top-level services section (maximum 96 KB)");
  if (/^\s+build\s*:/m.test(composeYaml)) throw inputError("Remote releases require immutable image references; Compose build sections are not supported");
  if (!new Set(["canary", "all_at_once"]).has(strategy)) throw inputError("Rollout strategy must be canary or all_at_once");
  if (!deviceIds.length || deviceIds.length > 300) throw inputError("Select between 1 and 300 devices");
  let healthType = "compose";
  let normalizedHealthTarget = null;
  if (healthTarget) {
    let parsed;
    try { parsed = new URL(healthTarget); } catch { throw inputError("Health URL must be a valid HTTP URL reachable from the device"); }
    if (!new Set(["http:", "https:"]).has(parsed.protocol) || !new Set(["localhost", "127.0.0.1", "::1"]).has(parsed.hostname)) {
      throw inputError("Health URL must use http(s)://localhost, 127.0.0.1 or ::1");
    }
    healthType = "http";
    normalizedHealthTarget = parsed.toString();
  }
  return {
    applicationName, applicationSlug, version, composeYaml, strategy, deviceIds,
    healthType, healthTarget: normalizedHealthTarget, registryCredentialId,
    composeSha256: crypto.createHash("sha256").update(composeYaml).digest("hex")
  };
}

async function createReleaseDeploymentFor(organizationId, body, actor) {
  const input = normalizeReleaseInput(body);
  const activeApplication = await pool.query(
    `SELECT 1 FROM deployments dep JOIN workload_releases r ON r.id = dep.release_id
     WHERE dep.organization_id = $1 AND r.application_slug = $2
       AND dep.status IN ('pending','in_progress','cancelling','rolling_back') LIMIT 1`,
    [organizationId, input.applicationSlug]
  );
  if (activeApplication.rowCount) throw inputError("Wait for the active application rollout to finish", 409);
  const devices = await pool.query(
    `SELECT id, name, site, version, metadata FROM devices
     WHERE organization_id = $1 AND archived_at IS NULL AND id = ANY($2::text[])`,
    [organizationId, input.deviceIds]
  );
  if (devices.rowCount !== input.deviceIds.length) throw inputError("One or more selected devices were not found", 404);
  const preflight = await releasePreflightForInput(organizationId, input, devices.rows);
  const incompatible = preflight.devices.filter((device) => !device.ready);
  if (incompatible.length) throw inputError(`Deployment preflight blocked ${incompatible.map((device) => `${device.name}: ${device.reasons.join("; ")}`).join(", ")}`);
  input.composeYaml = preflight.pinnedComposeYaml;
  input.composeSha256 = crypto.createHash("sha256").update(input.composeYaml).digest("hex");
  const protectedConfigs = await protectedConfigsForRelease(organizationId, input.applicationSlug, devices.rows, input.registryCredentialId);

  const releaseId = id("rel");
  const deploymentId = id("dep");
  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    await client.query(
      `INSERT INTO workload_releases
       (id, organization_id, application_name, application_slug, version, compose_yaml, compose_sha256, health_type, health_target, registry_credential_id, created_by)
       VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)`,
      [releaseId, organizationId, input.applicationName, input.applicationSlug, input.version, input.composeYaml, input.composeSha256, input.healthType, input.healthTarget, input.registryCredentialId, actor.type === "user" ? actor.id : null]
    );
    await client.query(
      `INSERT INTO deployments (id, organization_id, release_id, strategy, created_by)
       VALUES ($1,$2,$3,$4,$5)`,
      [deploymentId, organizationId, releaseId, input.strategy, actor.type === "user" ? actor.id : null]
    );
    for (let index = 0; index < input.deviceIds.length; index += 1) {
      const phase = input.strategy === "canary" && input.deviceIds.length > 1 && index > 0 ? 1 : 0;
      await client.query(
        "INSERT INTO deployment_targets (deployment_id, device_id, phase) VALUES ($1,$2,$3)",
        [deploymentId, input.deviceIds[index], phase]
      );
      const protectedConfig = protectedConfigs.find((item) => item.deviceId === input.deviceIds[index]);
      await client.query(
        "INSERT INTO deployment_protected_configs (deployment_id, device_id, config_ciphertext) VALUES ($1,$2,$3)",
        [deploymentId, input.deviceIds[index], protectedConfig.ciphertext]
      );
    }
    await client.query("COMMIT");
  } catch (error) {
    await client.query("ROLLBACK");
    if (error.code === "23505") throw inputError("This application version already exists", 409);
    throw error;
  } finally {
    client.release();
  }
  await audit(organizationId, actor.type, actor.id, "deployment.created", "deployment", deploymentId, { releaseId, application: input.applicationSlug, version: input.version, strategy: input.strategy, devices: input.deviceIds.length, pinnedImages: preflight.images.map((image) => ({ repository: image.repository, digest: image.digest })) });
  return { deploymentId, releaseId };
}

function normalizedDeviceIds(body) {
  const deviceIds = [...new Set(Array.isArray(body?.deviceIds) ? body.deviceIds.map((value) => String(value).trim()).filter(Boolean) : [])];
  if (!deviceIds.length || deviceIds.length > 300) throw inputError("Select between 1 and 300 devices");
  return deviceIds;
}

async function redeployReleaseFor(organizationId, releaseId, body, actor) {
  const releaseResult = await pool.query(
    `SELECT * FROM workload_releases WHERE id = $1 AND organization_id = $2 AND archived_at IS NULL`,
    [releaseId, organizationId]
  );
  if (!releaseResult.rowCount) throw inputError("Release not found or archived", 404);
  const release = releaseResult.rows[0];
  const strategy = String(body?.strategy || "canary").trim();
  if (!new Set(["canary", "all_at_once"]).has(strategy)) throw inputError("Rollout strategy must be canary or all_at_once");
  const deviceIds = normalizedDeviceIds(body);
  const activeApplication = await pool.query(
    `SELECT 1 FROM deployments dep JOIN workload_releases r ON r.id = dep.release_id
     WHERE dep.organization_id = $1 AND r.application_slug = $2
       AND dep.status IN ('pending','in_progress','cancelling','rolling_back') LIMIT 1`,
    [organizationId, release.application_slug]
  );
  if (activeApplication.rowCount) throw inputError("Wait for the active application rollout to finish", 409);
  const devices = await pool.query(
    `SELECT id, name, site, version, metadata FROM devices
     WHERE organization_id = $1 AND archived_at IS NULL AND id = ANY($2::text[])`,
    [organizationId, deviceIds]
  );
  if (devices.rowCount !== deviceIds.length) throw inputError("One or more selected devices were not found", 404);
  const incompatible = devices.rows.filter((device) => device.version !== latestAgentVersion || device.metadata?.updateGuard !== "runner-1");
  if (incompatible.length) throw inputError(`Install Felania Agent ${latestAgentVersion} on: ${incompatible.map((device) => device.name).join(", ")}`);
  const protectedConfigs = await protectedConfigsForRelease(organizationId, release.application_slug, devices.rows, release.registry_credential_id);
  const deploymentId = id("dep");
  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    await client.query(
      `INSERT INTO deployments (id, organization_id, release_id, strategy, created_by) VALUES ($1,$2,$3,$4,$5)`,
      [deploymentId, organizationId, release.id, strategy, actor.type === "user" ? actor.id : null]
    );
    for (let index = 0; index < deviceIds.length; index += 1) {
      const deviceId = deviceIds[index];
      const phase = strategy === "canary" && deviceIds.length > 1 && index > 0 ? 1 : 0;
      await client.query("INSERT INTO deployment_targets (deployment_id, device_id, phase) VALUES ($1,$2,$3)", [deploymentId, deviceId, phase]);
      const protectedConfig = protectedConfigs.find((item) => item.deviceId === deviceId);
      await client.query(
        "INSERT INTO deployment_protected_configs (deployment_id, device_id, config_ciphertext) VALUES ($1,$2,$3)",
        [deploymentId, deviceId, protectedConfig.ciphertext]
      );
    }
    await client.query("COMMIT");
  } catch (error) {
    await client.query("ROLLBACK");
    throw error;
  } finally {
    client.release();
  }
  await audit(organizationId, actor.type, actor.id, "release.redeployed", "release", release.id, {
    deploymentId, application: release.application_slug, version: release.version, strategy, devices: deviceIds.length
  });
  return { deploymentId, releaseId: release.id };
}

async function archiveReleaseFor(organizationId, releaseId, actor) {
  const active = await pool.query(
    `SELECT 1 FROM deployments WHERE release_id = $1 AND organization_id = $2
     AND status IN ('pending','in_progress','cancelling','rolling_back') LIMIT 1`,
    [releaseId, organizationId]
  );
  if (active.rowCount) throw inputError("An active deployment cannot be archived", 409);
  const result = await pool.query(
    `UPDATE workload_releases SET archived_at = now()
     WHERE id = $1 AND organization_id = $2 AND archived_at IS NULL
     RETURNING id, application_slug, version`,
    [releaseId, organizationId]
  );
  if (!result.rowCount) throw inputError("Release not found or already archived", 404);
  await audit(organizationId, actor.type, actor.id, "release.archived", "release", releaseId, {
    application: result.rows[0].application_slug, version: result.rows[0].version
  });
  return result.rows[0];
}

async function queueApplicationLifecycleFor(organizationId, applicationSlugValue, body, actor) {
  const applicationSlug = String(applicationSlugValue || "").trim().toLowerCase();
  if (!/^[a-z0-9][a-z0-9-]{0,47}$/.test(applicationSlug)) throw inputError("Application not found", 404);
  const action = String(body?.action || "").trim().toLowerCase();
  if (!new Set(["stop", "start", "restart", "uninstall", "purge"]).has(action)) throw inputError("Unsupported application action");
  if (action === "purge" && String(body?.confirmation || "") !== applicationSlug) throw inputError(`Type ${applicationSlug} to confirm permanent data deletion`);
  const deviceIds = normalizedDeviceIds(body);
  const activeApplication = await pool.query(
    `SELECT 1 FROM deployments dep JOIN workload_releases r ON r.id = dep.release_id
     WHERE dep.organization_id = $1 AND r.application_slug = $2
       AND dep.status IN ('pending','in_progress','cancelling','rolling_back') LIMIT 1`,
    [organizationId, applicationSlug]
  );
  if (activeApplication.rowCount) throw inputError("Wait for the active application rollout to finish", 409);
  const devices = await pool.query(
    `SELECT DISTINCT d.id, d.name, d.site, d.version, d.metadata
     FROM devices d JOIN deployment_targets dt ON dt.device_id = d.id
     JOIN deployments dep ON dep.id = dt.deployment_id JOIN workload_releases r ON r.id = dep.release_id
     WHERE d.organization_id = $1 AND d.archived_at IS NULL AND r.application_slug = $2 AND d.id = ANY($3::text[])`,
    [organizationId, applicationSlug, deviceIds]
  );
  if (devices.rowCount !== deviceIds.length) throw inputError("One or more devices have never received this application", 404);
  const incompatible = devices.rows.filter((device) => device.version !== latestAgentVersion || device.metadata?.updateGuard !== "runner-1");
  if (incompatible.length) throw inputError(`Install Felania Agent ${latestAgentVersion} on: ${incompatible.map((device) => device.name).join(", ")}`);
  const releases = await pool.query(
    `SELECT version, health_type, health_target FROM workload_releases
     WHERE organization_id = $1 AND application_slug = $2 ORDER BY created_at DESC`,
    [organizationId, applicationSlug]
  );
  if (!releases.rowCount) throw inputError("Application not found", 404);
  const releaseByVersion = new Map(releases.rows.map((release) => [release.version, release]));
  const commands = [];
  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    await client.query("SELECT pg_advisory_xact_lock(hashtext($1))", [`lifecycle:${organizationId}:${applicationSlug}`]);
    const conflictingDeployment = await client.query(
      `SELECT 1 FROM deployments dep JOIN workload_releases r ON r.id=dep.release_id
       WHERE dep.organization_id=$1 AND r.application_slug=$2
         AND dep.status IN ('pending','in_progress','cancelling','rolling_back') LIMIT 1`,
      [organizationId, applicationSlug]
    );
    if (conflictingDeployment.rowCount) throw inputError("Wait for the active application rollout to finish", 409);
    const activeLifecycle = await client.query(
      `SELECT 1 FROM device_commands WHERE organization_id=$1 AND device_id=ANY($2::text[])
         AND command_type='application_lifecycle' AND status IN ('queued','running')
         AND payload->>'applicationSlug'=$3 LIMIT 1`,
      [organizationId, deviceIds, applicationSlug]
    );
    if (activeLifecycle.rowCount) throw inputError("Wait for the active application action to finish", 409);
    for (const device of devices.rows) {
      const currentVersion = workloadVersionsFromMetadata(device.metadata?.workloads).get(applicationSlug);
      const release = releaseByVersion.get(currentVersion) || releases.rows[0];
      const commandId = id("cmd");
      const payload = {
        action,
        applicationSlug,
        healthType: release.health_type || "compose",
        healthTarget: release.health_target || "",
        healthTimeout: 90
      };
      const result = await client.query(
        `INSERT INTO device_commands (id, organization_id, device_id, command_type, payload, requested_by)
         VALUES ($1,$2,$3,'application_lifecycle',$4::jsonb,$5)
         RETURNING id, device_id, command_type, payload, status, created_at`,
        [commandId, organizationId, device.id, JSON.stringify(payload), actor.type === "user" ? actor.id : null]
      );
      commands.push(result.rows[0]);
    }
    await client.query("COMMIT");
  } catch (error) {
    await client.query("ROLLBACK");
    throw error;
  } finally {
    client.release();
  }
  await audit(organizationId, actor.type, actor.id, `application.${action}_queued`, "application", applicationSlug, {
    action, devices: deviceIds
  });
  return commands;
}

async function releasesFor(organizationId) {
  const [deploymentResult, targetResult] = await Promise.all([
    pool.query(
      `SELECT dep.id, dep.strategy, dep.status, dep.current_phase, dep.created_at, dep.started_at, dep.finished_at, dep.error,
         r.id AS release_id, r.application_name, r.application_slug, r.version, r.compose_sha256, r.health_type, r.health_target,
         r.registry_credential_id, rc.name AS registry_credential_name,
         u.name AS created_by_name
       FROM deployments dep JOIN workload_releases r ON r.id = dep.release_id
       LEFT JOIN registry_credentials rc ON rc.id = r.registry_credential_id
       LEFT JOIN users u ON u.id = dep.created_by
       WHERE dep.organization_id = $1 AND r.archived_at IS NULL ORDER BY dep.created_at DESC LIMIT 50`,
      [organizationId]
    ),
    pool.query(
      `SELECT dt.deployment_id, dt.device_id, dt.phase, dt.status, dt.result, dt.error, dt.updated_at,
         d.name AS device_name, d.site AS device_site
       FROM deployment_targets dt JOIN deployments dep ON dep.id = dt.deployment_id JOIN devices d ON d.id = dt.device_id
       JOIN workload_releases r ON r.id = dep.release_id
       WHERE dep.organization_id = $1 AND r.archived_at IS NULL ORDER BY dt.phase, d.name`,
      [organizationId]
    )
  ]);
  const targetsByDeployment = new Map();
  for (const target of targetResult.rows) {
    if (!targetsByDeployment.has(target.deployment_id)) targetsByDeployment.set(target.deployment_id, []);
    targetsByDeployment.get(target.deployment_id).push(target);
  }
  return deploymentResult.rows.map((deployment) => ({ ...deployment, targets: targetsByDeployment.get(deployment.id) || [] }));
}

function workloadVersionsFromMetadata(value) {
  const versions = new Map();
  if (value && typeof value === "object" && !Array.isArray(value)) {
    for (const [applicationSlug, version] of Object.entries(value)) {
      if (/^[a-z0-9][a-z0-9-]{0,47}$/.test(applicationSlug) && typeof version === "string") versions.set(applicationSlug, version.slice(0, 64));
    }
    return versions;
  }
  if (typeof value !== "string") return versions;
  for (const item of value.split(",")) {
    const separator = item.indexOf(":");
    if (separator < 1) continue;
    const applicationSlug = item.slice(0, separator).trim();
    const version = item.slice(separator + 1).trim();
    if (/^[a-z0-9][a-z0-9-]{0,47}$/.test(applicationSlug) && version) versions.set(applicationSlug, version.slice(0, 64));
  }
  return versions;
}

function workloadStatesFromMetadata(value) {
  const states = new Map();
  const allowed = new Set(["running", "stopped", "uninstalled"]);
  if (value && typeof value === "object" && !Array.isArray(value)) {
    for (const [applicationSlug, state] of Object.entries(value)) {
      if (/^[a-z0-9][a-z0-9-]{0,47}$/.test(applicationSlug) && allowed.has(state)) states.set(applicationSlug, state);
    }
    return states;
  }
  if (typeof value !== "string") return states;
  for (const item of value.split(",")) {
    const separator = item.indexOf(":");
    if (separator < 1) continue;
    const applicationSlug = item.slice(0, separator).trim();
    const state = item.slice(separator + 1).trim();
    if (/^[a-z0-9][a-z0-9-]{0,47}$/.test(applicationSlug) && allowed.has(state)) states.set(applicationSlug, state);
  }
  return states;
}

async function applicationsFor(organizationId) {
  const [releaseResult, targetResult, deviceResult] = await Promise.all([
    pool.query(
      `SELECT r.id AS release_id, r.application_slug, r.application_name, r.version, r.created_at, r.archived_at,
         dep.status AS deployment_status, dep.created_at AS deployment_created_at
       FROM workload_releases r JOIN deployments dep ON dep.release_id = r.id
       WHERE r.organization_id = $1 ORDER BY dep.created_at DESC`,
      [organizationId]
    ),
    pool.query(
      `SELECT DISTINCT r.application_slug, dt.device_id
       FROM deployment_targets dt JOIN deployments dep ON dep.id = dt.deployment_id
       JOIN workload_releases r ON r.id = dep.release_id WHERE dep.organization_id = $1`,
      [organizationId]
    ),
    pool.query(
      `SELECT id, name, site, last_seen, status, metadata,
         CASE WHEN last_seen IS NULL THEN 'pending' WHEN last_seen <= now() - interval '2 minutes' THEN 'offline'
              WHEN status = 'warning' THEN 'warning' ELSE 'online' END AS computed_status
       FROM devices WHERE organization_id = $1 AND archived_at IS NULL`,
      [organizationId]
    )
  ]);
  const devicesById = new Map(deviceResult.rows.map((device) => [device.id, device]));
  const applications = new Map();
  for (const release of releaseResult.rows) {
    if (!applications.has(release.application_slug)) {
      applications.set(release.application_slug, {
        applicationSlug: release.application_slug,
        applicationName: release.application_name,
        latestReleaseVersion: release.version,
        latestReleaseAt: release.deployment_created_at,
        desiredVersion: null,
        releases: [],
        targetIds: new Set()
      });
    }
    const application = applications.get(release.application_slug);
    if (!application.desiredVersion && release.deployment_status === "succeeded") application.desiredVersion = release.version;
    if (!release.archived_at && !application.releases.some((item) => item.id === release.release_id)) {
      application.releases.push({
        id: release.release_id,
        version: release.version,
        deploymentStatus: release.deployment_status,
        createdAt: release.created_at,
        lastDeployedAt: release.deployment_created_at
      });
    }
  }
  for (const target of targetResult.rows) applications.get(target.application_slug)?.targetIds.add(target.device_id);
  return [...applications.values()].map((application) => {
    const counts = { current: 0, drift: 0, missing: 0, unknown: 0, stopped: 0, uninstalled: 0, offline: 0 };
    const versions = {};
    const devices = [...application.targetIds].map((deviceId) => {
      const device = devicesById.get(deviceId);
      if (!device) return null;
      const reported = typeof device.metadata?.workloads === "string" || (device.metadata?.workloads && typeof device.metadata.workloads === "object");
      const currentVersion = workloadVersionsFromMetadata(device.metadata?.workloads).get(application.applicationSlug) || null;
      const lifecycleState = workloadStatesFromMetadata(device.metadata?.workloadStates).get(application.applicationSlug) || (currentVersion ? "running" : null);
      let workloadState = lifecycleState === "stopped" || lifecycleState === "uninstalled"
        ? lifecycleState
        : !reported ? "unknown" : !currentVersion ? "missing" : !application.desiredVersion ? "unknown" : currentVersion !== application.desiredVersion ? "drift" : "current";
      if (device.computed_status === "offline") counts.offline += 1;
      counts[workloadState] += 1;
      if (currentVersion) versions[currentVersion] = (versions[currentVersion] || 0) + 1;
      return { id: device.id, name: device.name, site: device.site, status: device.computed_status, currentVersion, lifecycleState, workloadState, lastSeen: device.last_seen };
    }).filter(Boolean).sort((left, right) => left.name.localeCompare(right.name));
    return {
      applicationSlug: application.applicationSlug,
      applicationName: application.applicationName,
      latestReleaseVersion: application.latestReleaseVersion,
      latestReleaseAt: application.latestReleaseAt,
      desiredVersion: application.desiredVersion,
      releases: application.releases,
      targetCount: devices.length,
      counts,
      versions,
      devices
    };
  });
}

async function queueDeploymentPhase(deploymentId, phase) {
  const deploymentResult = await pool.query(
    `SELECT dep.id, dep.organization_id, dep.created_by, r.application_name, r.application_slug, r.version,
       r.compose_yaml, r.compose_sha256, r.health_type, r.health_target, r.registry_credential_id
     FROM deployments dep JOIN workload_releases r ON r.id = dep.release_id WHERE dep.id = $1`,
    [deploymentId]
  );
  if (!deploymentResult.rowCount) return;
  const deployment = deploymentResult.rows[0];
  const payload = {
    applicationName: deployment.application_name,
    applicationSlug: deployment.application_slug,
    version: deployment.version,
    composeYaml: deployment.compose_yaml,
    composeSha256: deployment.compose_sha256,
    healthType: deployment.health_type,
    healthTarget: deployment.health_target,
    registryCredentialId: deployment.registry_credential_id,
    healthTimeout: 90
  };
  const client = await pool.connect();
  let queuedCount = 0;
  try {
    await client.query("BEGIN");
    await client.query("SELECT pg_advisory_xact_lock(hashtext($1))", [`deployment:${deploymentId}`]);
    const targets = await client.query(
      "SELECT device_id FROM deployment_targets WHERE deployment_id=$1 AND phase=$2 AND status='pending' ORDER BY device_id FOR UPDATE",
      [deploymentId, phase]
    );
    if (!targets.rowCount) {
      await client.query("COMMIT");
      return;
    }
    for (const target of targets.rows) {
      const commandId = id("cmd");
      await client.query(
        `INSERT INTO device_commands (id, organization_id, device_id, command_type, payload, requested_by)
         VALUES ($1,$2,$3,'deploy_release',$4::jsonb,$5)`,
        [commandId, deployment.organization_id, target.device_id, JSON.stringify(payload), deployment.created_by]
      );
      await client.query(
        "UPDATE deployment_targets SET status = 'queued', command_id = $1, updated_at = now() WHERE deployment_id = $2 AND device_id = $3",
        [commandId, deploymentId, target.device_id]
      );
    }
    await client.query(
      "UPDATE deployments SET status = 'in_progress', current_phase = $1, started_at = COALESCE(started_at, now()) WHERE id = $2",
      [phase, deploymentId]
    );
    queuedCount = targets.rowCount;
    await client.query("COMMIT");
  } catch (error) {
    await client.query("ROLLBACK");
    throw error;
  } finally {
    client.release();
  }
  await audit(deployment.organization_id, "system", null, "deployment.phase_queued", "deployment", deploymentId, { phase, devices: queuedCount });
}

async function beginDeploymentRollback(deployment, actor = { type: "system", id: null }) {
  const successful = await pool.query(
    "SELECT device_id FROM deployment_targets WHERE deployment_id = $1 AND status = 'succeeded'",
    [deployment.id]
  );
  await pool.query("UPDATE deployment_targets SET status = 'skipped', updated_at = now() WHERE deployment_id = $1 AND status = 'pending'", [deployment.id]);
  if (!successful.rowCount) {
    await pool.query("UPDATE deployments SET status = 'failed', finished_at = now(), error = $2 WHERE id = $1", [deployment.id, deployment.error || "Canary failed before rollout"]);
    return;
  }
  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    await client.query("SELECT pg_advisory_xact_lock(hashtext($1))", [`deployment:${deployment.id}`]);
    const current = await client.query("SELECT status FROM deployments WHERE id=$1 FOR UPDATE", [deployment.id]);
    if (!current.rowCount || current.rows[0].status === "rolling_back" || new Set(["rolled_back", "rollback_failed", "failed", "cancelled"]).has(current.rows[0].status)) {
      await client.query("COMMIT");
      return;
    }
    for (const target of successful.rows) {
      const commandId = id("cmd");
      await client.query(
        `INSERT INTO device_commands (id, organization_id, device_id, command_type, payload, requested_by)
         VALUES ($1,$2,$3,'rollback_release',$4::jsonb,$5)`,
        [commandId, deployment.organization_id, target.device_id, JSON.stringify({ applicationSlug: deployment.application_slug }), actor.type === "user" ? actor.id : deployment.created_by]
      );
      await client.query(
        "UPDATE deployment_targets SET status = 'rollback_queued', rollback_command_id = $1, updated_at = now() WHERE deployment_id = $2 AND device_id = $3",
        [commandId, deployment.id, target.device_id]
      );
    }
    await client.query("UPDATE deployments SET status = 'rolling_back', error = $2 WHERE id = $1", [deployment.id, deployment.error || "A rollout target failed"]);
    await client.query("COMMIT");
  } catch (error) {
    await client.query("ROLLBACK");
    throw error;
  } finally {
    client.release();
  }
  await audit(deployment.organization_id, actor.type, actor.id, "deployment.rollback_queued", "deployment", deployment.id, { devices: successful.rowCount });
}

async function deploymentForControl(organizationId, deploymentId) {
  const result = await pool.query(
    `SELECT dep.*, r.application_slug, r.application_name, r.version
     FROM deployments dep JOIN workload_releases r ON r.id = dep.release_id
     WHERE dep.id = $1 AND dep.organization_id = $2`,
    [deploymentId, organizationId]
  );
  if (!result.rowCount) throw inputError("Deployment not found", 404);
  return result.rows[0];
}

async function cancelDeploymentFor(organizationId, deploymentId, actor) {
  const deployment = await deploymentForControl(organizationId, deploymentId);
  if (!new Set(["pending", "in_progress"]).has(deployment.status)) throw inputError("Only an active rollout can be cancelled", 409);
  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    await client.query(
      `UPDATE device_commands c SET status = 'failed', completed_at = now(), error = 'Deployment cancelled before device claim'
       FROM deployment_targets dt WHERE dt.deployment_id = $1 AND dt.command_id = c.id AND c.status = 'queued'`,
      [deploymentId]
    );
    await client.query("UPDATE deployment_targets SET status = 'skipped', updated_at = now() WHERE deployment_id = $1 AND status = 'pending'", [deploymentId]);
    await client.query(
      `UPDATE deployment_targets dt SET status = 'cancelled', error = 'Deployment cancelled before device claim', updated_at = now()
       FROM device_commands c WHERE dt.deployment_id = $1 AND dt.command_id = c.id
         AND dt.status = 'queued' AND c.status = 'failed' AND c.error = 'Deployment cancelled before device claim'`,
      [deploymentId]
    );
    await client.query("UPDATE deployments SET status = 'cancelling', error = 'Cancelled by operator' WHERE id = $1", [deploymentId]);
    await client.query("COMMIT");
  } catch (error) {
    await client.query("ROLLBACK");
    throw error;
  } finally {
    client.release();
  }
  await audit(organizationId, actor.type, actor.id, "deployment.cancel_requested", "deployment", deploymentId, { application: deployment.application_slug, version: deployment.version });
  await processDeploymentCycle();
}

async function retryDeploymentFor(organizationId, deploymentId, actor) {
  const deployment = await deploymentForControl(organizationId, deploymentId);
  if (!new Set(["failed", "rolled_back", "cancelled"]).has(deployment.status)) throw inputError("This rollout cannot be retried in its current state", 409);
  const activeApplication = await pool.query(
    `SELECT 1 FROM deployments dep JOIN workload_releases r ON r.id = dep.release_id
     WHERE dep.organization_id = $1 AND r.application_slug = $2 AND dep.id <> $3
       AND dep.status IN ('pending','in_progress','cancelling','rolling_back') LIMIT 1`,
    [organizationId, deployment.application_slug, deploymentId]
  );
  if (activeApplication.rowCount) throw inputError("Wait for the active application rollout to finish", 409);
  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    await client.query(
      `UPDATE deployment_targets SET status = 'pending', command_id = NULL, rollback_command_id = NULL,
         result = NULL, error = NULL, updated_at = now() WHERE deployment_id = $1`,
      [deploymentId]
    );
    await client.query(
      `UPDATE deployments SET status = 'pending', current_phase = 0, started_at = NULL, finished_at = NULL, error = NULL
       WHERE id = $1`,
      [deploymentId]
    );
    await client.query("COMMIT");
  } catch (error) {
    await client.query("ROLLBACK");
    throw error;
  } finally {
    client.release();
  }
  await audit(organizationId, actor.type, actor.id, "deployment.retry_requested", "deployment", deploymentId, { application: deployment.application_slug, version: deployment.version });
  await processDeploymentCycle();
}

async function rollbackDeploymentFor(organizationId, deploymentId, actor) {
  const deployment = await deploymentForControl(organizationId, deploymentId);
  if (deployment.status !== "succeeded") throw inputError("Only a successful rollout can be rolled back", 409);
  const activeApplication = await pool.query(
    `SELECT 1 FROM deployments dep JOIN workload_releases r ON r.id = dep.release_id
     WHERE dep.organization_id = $1 AND r.application_slug = $2 AND dep.id <> $3
       AND dep.status IN ('pending','in_progress','cancelling','rolling_back') LIMIT 1`,
    [organizationId, deployment.application_slug, deploymentId]
  );
  if (activeApplication.rowCount) throw inputError("Wait for the active application rollout to finish", 409);
  deployment.error = "Manual rollback requested";
  await beginDeploymentRollback(deployment, actor);
}

async function processDeploymentCycle() {
  await pool.query(
    `UPDATE deployment_targets dt SET status = CASE c.status
       WHEN 'running' THEN 'running' WHEN 'succeeded' THEN 'succeeded' WHEN 'failed' THEN 'failed' ELSE dt.status END,
       result = COALESCE(c.result, dt.result), error = COALESCE(c.error, dt.error), updated_at = now()
     FROM device_commands c
     WHERE dt.command_id = c.id AND dt.status IN ('queued','running') AND c.status IN ('running','succeeded','failed')`
  );
  await pool.query(
    `UPDATE deployment_targets dt SET status = CASE c.status
       WHEN 'running' THEN 'rollback_running' WHEN 'succeeded' THEN 'rolled_back' WHEN 'failed' THEN 'rollback_failed' ELSE dt.status END,
       result = COALESCE(c.result, dt.result), error = COALESCE(c.error, dt.error), updated_at = now()
     FROM device_commands c
     WHERE dt.rollback_command_id = c.id AND dt.status IN ('rollback_queued','rollback_running') AND c.status IN ('running','succeeded','failed')`
  );
  await pool.query(
    `UPDATE device_commands c SET status = 'failed', completed_at = now(), error = 'Device did not claim release before timeout'
     FROM deployment_targets dt WHERE dt.command_id = c.id AND dt.status = 'queued'
       AND c.status = 'queued' AND c.created_at < now() - interval '15 minutes'`
  );
  const active = await pool.query(
    `SELECT dep.*, r.application_slug FROM deployments dep JOIN workload_releases r ON r.id = dep.release_id
     WHERE dep.status IN ('pending','in_progress','cancelling','rolling_back') ORDER BY dep.created_at`
  );
  for (const deployment of active.rows) {
    if (deployment.status === "pending") {
      await queueDeploymentPhase(deployment.id, 0);
      continue;
    }
    const targets = await pool.query("SELECT phase, status, error FROM deployment_targets WHERE deployment_id = $1", [deployment.id]);
    if (deployment.status === "cancelling") {
      const stillDeploying = targets.rows.some((target) => new Set(["queued", "running"]).has(target.status));
      if (stillDeploying) continue;
      const hasSuccessful = targets.rows.some((target) => target.status === "succeeded");
      if (hasSuccessful) await beginDeploymentRollback(deployment);
      else {
        await pool.query("UPDATE deployments SET status = 'cancelled', finished_at = now() WHERE id = $1", [deployment.id]);
        await audit(deployment.organization_id, "system", null, "deployment.cancelled", "deployment", deployment.id);
      }
      continue;
    }
    if (deployment.status === "rolling_back") {
      const activeRollback = targets.rows.some((target) => new Set(["rollback_queued", "rollback_running"]).has(target.status));
      if (!activeRollback) {
        const rollbackFailed = targets.rows.some((target) => target.status === "rollback_failed");
        await pool.query(
          "UPDATE deployments SET status = $2, finished_at = now(), error = COALESCE(error, $3) WHERE id = $1",
          [deployment.id, rollbackFailed ? "rollback_failed" : "rolled_back", rollbackFailed ? "One or more devices could not roll back" : null]
        );
      }
      continue;
    }
    const current = targets.rows.filter((target) => target.phase === deployment.current_phase);
    if (current.some((target) => target.status === "failed")) {
      deployment.error = current.find((target) => target.status === "failed")?.error || "A rollout target failed";
      await beginDeploymentRollback(deployment);
      continue;
    }
    if (current.length && current.every((target) => target.status === "succeeded")) {
      const nextPhase = Math.min(...targets.rows.filter((target) => target.status === "pending").map((target) => target.phase));
      if (Number.isFinite(nextPhase)) await queueDeploymentPhase(deployment.id, nextPhase);
      else {
        await pool.query("UPDATE deployments SET status = 'succeeded', finished_at = now() WHERE id = $1", [deployment.id]);
        await audit(deployment.organization_id, "system", null, "deployment.succeeded", "deployment", deployment.id, { targets: targets.rowCount });
      }
    }
  }
}

function validateWebhookUrl(value) {
  let parsed;
  try { parsed = new URL(String(value)); } catch { throw inputError("Enter a valid HTTPS webhook URL"); }
  if (parsed.protocol !== "https:") throw inputError("Webhook URL must use HTTPS");
  const host = parsed.hostname.toLowerCase();
  if (host === "localhost" || host === "::1" || host.endsWith(".local") || /^127\./.test(host) || /^10\./.test(host) || /^192\.168\./.test(host) || /^169\.254\./.test(host)) {
    throw inputError("Private network webhook URLs are not allowed");
  }
  const match172 = host.match(/^172\.(\d+)\./);
  if (match172 && Number(match172[1]) >= 16 && Number(match172[1]) <= 31) throw inputError("Private network webhook URLs are not allowed");
  return parsed.toString();
}

function normalizeNotificationChannel(body) {
  const name = String(body?.name || "").trim();
  const channelType = String(body?.channelType || "").trim();
  if (name.length < 2 || name.length > 60) throw inputError("Channel name must be 2-60 characters");
  if (channelType === "webhook") return { name, channelType, config: { url: validateWebhookUrl(body?.url) } };
  if (channelType === "telegram") {
    const botToken = String(body?.botToken || "").trim();
    const chatId = String(body?.chatId || "").trim();
    if (!/^\d{6,12}:[A-Za-z0-9_-]{25,}$/.test(botToken)) throw inputError("Enter a valid Telegram bot token");
    if (!/^-?\d{5,20}$/.test(chatId)) throw inputError("Enter a valid Telegram chat ID");
    return { name, channelType, config: { botToken, chatId } };
  }
  throw inputError("Unsupported notification channel");
}

async function deliverWebhook(urlValue, event) {
  const url = new URL(validateWebhookUrl(urlValue));
  const target = await registryTarget(url, false);
  const body = Buffer.from(JSON.stringify(event));
  await new Promise((resolve, reject) => {
    const request = https.request({
      protocol: "https:", hostname: url.hostname, port: url.port || 443, method: "POST",
      path: `${url.pathname}${url.search}`,
      headers: { "content-type": "application/json", "content-length": String(body.length), "user-agent": "Felania-Edge/1.0" },
      servername: net.isIP(url.hostname) ? undefined : url.hostname,
      lookup: (_hostname, options, callback) => options?.all
        ? callback(null, [{ address: target.address, family: target.family }])
        : callback(null, target.address, target.family)
    }, (response) => {
      response.resume();
      response.on("end", () => {
        const status = response.statusCode || 0;
        if (status >= 200 && status < 300) resolve();
        else reject(new Error(status >= 300 && status < 400 ? "Webhook redirects are not allowed" : `Webhook returned ${status}`));
      });
    });
    request.setTimeout(8000, () => request.destroy(new Error("Webhook timed out")));
    request.on("error", reject);
    request.end(body);
  });
}

async function deliverChannel(channel, event) {
  const config = decryptConfig(channel.config_ciphertext);
  if (channel.channel_type === "webhook") {
    await deliverWebhook(config.url, event);
  } else if (channel.channel_type === "telegram") {
    const response = await fetch(`https://api.telegram.org/bot${config.botToken}/sendMessage`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ chat_id: config.chatId, text: `${event.title}\n${event.message}`, disable_web_page_preview: true }),
      signal: AbortSignal.timeout(8000)
    });
    if (!response.ok) throw new Error(`Telegram returned ${response.status}`);
  }
}

async function notifyOrganization(organizationId, event) {
  const channels = await pool.query(
    "SELECT id, channel_type, config_ciphertext FROM notification_channels WHERE organization_id = $1 AND enabled = true",
    [organizationId]
  );
  await Promise.allSettled(channels.rows.map(async (channel) => {
    try {
      await deliverChannel(channel, event);
    } catch (error) {
      console.error(`Notification channel ${channel.id} failed: ${error.message}`);
    }
  }));
}

async function processAlertCycle() {
  const result = await pool.query(
    `SELECT d.id, d.organization_id, d.name, d.last_seen, d.status,
       r.offline_minutes, r.cpu_threshold, r.memory_threshold, r.disk_threshold,
       t.cpu, t.memory, t.disk
     FROM devices d
     JOIN organizations o ON o.id=d.organization_id
     JOIN alert_rules r ON r.organization_id = d.organization_id AND r.enabled = true
     LEFT JOIN LATERAL (
       SELECT cpu, memory, disk FROM telemetry WHERE device_id = d.id ORDER BY recorded_at DESC LIMIT 1
     ) t ON true
     WHERE d.archived_at IS NULL AND d.last_seen IS NOT NULL
       AND (o.plan IN ('founder','community') OR o.billing_status='active' OR o.trial_ends_at > now())`
  );
  for (const device of result.rows) {
    const offline = Date.now() - new Date(device.last_seen).getTime() > Number(device.offline_minutes) * 60_000;
    const conditions = {
      offline: offline ? `${device.name} has not reported for more than ${device.offline_minutes} minutes` : null,
      cpu: !offline && Number(device.cpu) >= Number(device.cpu_threshold) ? `${device.name} CPU is ${Number(device.cpu).toFixed(1)}%` : null,
      memory: !offline && Number(device.memory) >= Number(device.memory_threshold) ? `${device.name} memory is ${Number(device.memory).toFixed(1)}%` : null,
      disk: !offline && Number(device.disk) >= Number(device.disk_threshold) ? `${device.name} disk usage is ${Number(device.disk).toFixed(1)}%` : null
    };
    for (const [alertType, message] of Object.entries(conditions)) {
      if (message) {
        const opened = await pool.query(
          `INSERT INTO alerts (id, organization_id, device_id, alert_type, severity, message)
           VALUES ($1, $2, $3, $4, $5, $6)
           ON CONFLICT (device_id, alert_type) WHERE resolved_at IS NULL DO NOTHING
           RETURNING id, opened_at`,
          [id("alt"), device.organization_id, device.id, alertType, alertType === "offline" ? "critical" : "warning", message]
        );
        if (opened.rowCount) {
          await audit(device.organization_id, "system", null, "alert.opened", "device", device.id, { alertType, message });
          await notifyOrganization(device.organization_id, { type: "alert.opened", title: `Felania alert: ${device.name}`, message, deviceId: device.id, alertType, time: new Date().toISOString() });
          await pool.query("UPDATE alerts SET last_notified_at = now() WHERE id = $1", [opened.rows[0].id]);
        }
      } else {
        const resolved = await pool.query(
          `UPDATE alerts SET resolved_at = now()
           WHERE device_id = $1 AND alert_type = $2 AND resolved_at IS NULL RETURNING id`,
          [device.id, alertType]
        );
        if (resolved.rowCount) {
          await audit(device.organization_id, "system", null, "alert.resolved", "device", device.id, { alertType });
          await notifyOrganization(device.organization_id, { type: "alert.resolved", title: `Felania recovered: ${device.name}`, message: `${alertType} condition has returned to normal`, deviceId: device.id, alertType, time: new Date().toISOString() });
        }
      }
    }
  }
}

async function initializeDatabase() {
  await pool.query(schema);
  await seedSystemBlueprints();
  await seedSystemRunbooks();

  const email = String(process.env.ADMIN_EMAIL || "owner@example.com").trim().toLowerCase();
  const password = process.env.ADMIN_PASSWORD;
  const name = String(process.env.ADMIN_NAME || "Felania Owner").trim();
  const orgName = String(process.env.ORG_NAME || "Felania Studio").trim();
  if (!password || password.length < 12) throw new Error("ADMIN_PASSWORD must contain at least 12 characters");

  const existing = await pool.query("SELECT id FROM users WHERE email = $1", [email]);
  let userId;
  if (existing.rowCount === 0) {
    userId = id("usr");
    const orgId = id("org");
    const passwordHash = await bcrypt.hash(password, 12);
    const client = await pool.connect();
    try {
      await client.query("BEGIN");
      await client.query("INSERT INTO organizations (id, name, slug) VALUES ($1, $2, $3)", [orgId, orgName, slugify(orgName)]);
      await client.query("INSERT INTO users (id, email, name, password_hash) VALUES ($1, $2, $3, $4)", [userId, email, name, passwordHash]);
      await client.query("INSERT INTO memberships (user_id, organization_id, role) VALUES ($1, $2, 'owner')", [userId, orgId]);
      await client.query("COMMIT");
    } catch (error) {
      await client.query("ROLLBACK");
      throw error;
    } finally {
      client.release();
    }
  } else {
    userId = existing.rows[0].id;
  }

  const ownerMembership = await pool.query("SELECT organization_id FROM memberships WHERE user_id = $1 LIMIT 1", [userId]);
  const ownerOrgId = ownerMembership.rows[0]?.organization_id;
  if (ownerOrgId) {
    await pool.query(
      `UPDATE organizations SET plan = 'community', trial_ends_at = NULL, device_limit = 1000000, billing_status = 'active'
       WHERE id = $1`,
      [ownerOrgId]
    );
    await pool.query(
      `INSERT INTO alert_rules (organization_id) VALUES ($1) ON CONFLICT (organization_id) DO NOTHING`,
      [ownerOrgId]
    );
  }

  const demoToken = process.env.DEMO_DEVICE_TOKEN;
  const demoDeviceSeedEnabled = String(process.env.DEMO_DEVICE_SEED_ENABLED || "").toLowerCase() === "true";
  if (demoDeviceSeedEnabled && demoToken && demoToken.length >= 24) {
    const orgId = ownerOrgId;
    await pool.query(
      `INSERT INTO devices (id, organization_id, name, site, kind, token_hash, status, version, metadata)
       VALUES ($1, $2, 'studio-gateway-01', 'Home lab', 'linux', $3, 'pending', '0.1.0', $4)
       ON CONFLICT (organization_id, name) DO UPDATE SET token_hash = EXCLUDED.token_hash`,
      [id("dev"), orgId, tokenHash(demoToken), JSON.stringify({ description: "Felania demo edge gateway" })]
    );
  }
}

function signSession(user) {
  return jwt.sign({ sub: user.id, email: user.email }, jwtSecret, { expiresIn: "12h", issuer: "felania-edge" });
}

async function requireUser(req, res, next) {
  try {
    const raw = req.cookies.felania_session;
    if (!raw) return res.status(401).json({ error: "Authentication required" });
    const claims = jwt.verify(raw, jwtSecret, { issuer: "felania-edge" });
    const result = await pool.query(
      `SELECT u.id, u.email, u.name, o.id AS organization_id, o.name AS organization_name,
         o.slug AS organization_slug, o.plan, o.trial_ends_at, o.device_limit, o.billing_status, m.role
       FROM users u
       JOIN memberships m ON m.user_id = u.id
       JOIN organizations o ON o.id = m.organization_id
       WHERE u.id = $1 LIMIT 1`,
      [claims.sub]
    );
    if (!result.rowCount) return res.status(401).json({ error: "Session is no longer valid" });
    req.user = result.rows[0];
    next();
  } catch {
    return res.status(401).json({ error: "Session expired" });
  }
}

async function deviceFromRequest(req) {
  const authorization = String(req.headers.authorization || "");
  const token = authorization.startsWith("Bearer ") ? authorization.slice(7).trim() : "";
  if (!token.startsWith("fle_") || token.length < 24) throw inputError("A valid device token is required", 401);
  const result = await pool.query(
    `SELECT d.id, d.organization_id, d.name, d.site, d.kind, d.update_mode,
        (o.plan IN ('founder','community') OR o.billing_status='active' OR o.trial_ends_at > now()) AS workspace_active
     FROM devices d JOIN organizations o ON o.id=d.organization_id
     WHERE d.token_hash = $1 AND d.archived_at IS NULL LIMIT 1`,
    [tokenHash(token)]
  );
  if (!result.rowCount) throw inputError("Device token is invalid", 401);
  if (!result.rows[0].workspace_active) throw inputError("Workspace trial or subscription is inactive", 402);
  return result.rows[0];
}

async function requireDevice(req, res, next) {
  try {
    req.device = await deviceFromRequest(req);
    next();
  } catch (error) {
    res.status(error.status || 401).json({ error: error.message });
  }
}

const apiRateWindow = new Map();
async function requireApiKey(req, res, next) {
  try {
    const authorization = String(req.headers.authorization || "");
    const token = authorization.startsWith("Bearer ") ? authorization.slice(7).trim() : "";
    if (!token.startsWith("fla_") || token.length < 32) {
      return res.status(401).json({ error: "A valid Platform API key is required" });
    }
    const result = await pool.query(
      `SELECT id, organization_id, name FROM api_keys
       WHERE key_hash = $1 AND revoked_at IS NULL LIMIT 1`,
      [tokenHash(token)]
    );
    if (!result.rowCount) return res.status(401).json({ error: "Platform API key is invalid or revoked" });

    const apiKey = result.rows[0];
    const now = Date.now();
    const rate = apiRateWindow.get(apiKey.id) || { count: 0, resetAt: now + 60_000 };
    if (now > rate.resetAt) {
      rate.count = 0;
      rate.resetAt = now + 60_000;
    }
    if (rate.count >= 120) return res.status(429).json({ error: "API rate limit exceeded", retryAfter: 60 });
    rate.count += 1;
    apiRateWindow.set(apiKey.id, rate);
    req.apiKey = apiKey;
    pool.query("UPDATE api_keys SET last_used_at = now() WHERE id = $1", [apiKey.id]).catch(console.error);
    next();
  } catch (error) {
    next(error);
  }
}

const loginAttempts = new Map();
function loginAllowed(ip) {
  const now = Date.now();
  const entry = loginAttempts.get(ip) || { count: 0, resetAt: now + 15 * 60_000 };
  if (now > entry.resetAt) {
    loginAttempts.delete(ip);
    return true;
  }
  return entry.count < 10;
}
function recordLoginFailure(ip) {
  const now = Date.now();
  const entry = loginAttempts.get(ip) || { count: 0, resetAt: now + 15 * 60_000 };
  entry.count += 1;
  loginAttempts.set(ip, entry);
}

app.get("/api/health", async (_req, res) => {
  try {
    await pool.query("SELECT 1");
    res.json({ ok: true, service: "felania-community", edition, time: new Date().toISOString() });
  } catch {
    res.status(503).json({ ok: false });
  }
});

app.post("/api/support/inbound", async (req, res) => {
  if (edition === "community") return unavailableInCommunity(res);
  if (!supportInboundConfigured) return res.status(404).json({ error: "Not found" });
  if (!verifySupportInboundSignature(req.body, req.headers["x-felania-timestamp"], req.headers["x-felania-signature"])) {
    return res.status(401).json({ error: "Invalid inbound email signature" });
  }
  const eventId = String(req.body?.eventId || "").trim();
  const to = String(req.body?.to || "").trim().toLowerCase();
  const from = String(req.body?.from || "").trim().toLowerCase();
  const fromName = String(req.body?.fromName || "").trim().slice(0, 120);
  const body = cleanInboundReply(req.body?.text);
  if (!/^[a-zA-Z0-9_.:@<>-]{8,200}$/.test(eventId)) throw inputError("Inbound email event is invalid");
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(from) || from.length > 180) throw inputError("Inbound sender is invalid");
  if (!body) throw inputError("Inbound email has no readable text");
  const domain = supportFromEmail.split("@")[1].replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const addressMatch = to.match(new RegExp(`reply\\+(tkt_[a-zA-Z0-9_-]+)\\.([a-f0-9]{32})@${domain}$`, "i"));
  if (!addressMatch) throw inputError("Inbound ticket address is invalid", 404);
  const ticketId = addressMatch[1];
  const expectedToken = supportReplyToken(ticketId);
  const actualToken = addressMatch[2].toLowerCase();
  if (!expectedToken || !crypto.timingSafeEqual(Buffer.from(expectedToken), Buffer.from(actualToken))) {
    throw inputError("Inbound ticket address is invalid", 404);
  }

  const client = await pool.connect();
  let ticket;
  let message;
  try {
    await client.query("BEGIN");
    const ticketResult = await client.query(
      "SELECT id, name, email, subject, status FROM support_tickets WHERE id=$1 FOR UPDATE",
      [ticketId]
    );
    if (!ticketResult.rowCount) throw inputError("Support ticket not found", 404);
    ticket = ticketResult.rows[0];
    const claimed = await client.query(
      "INSERT INTO support_inbound_events (event_id, ticket_id) VALUES ($1,$2) ON CONFLICT (event_id) DO NOTHING RETURNING event_id",
      [eventId, ticketId]
    );
    if (!claimed.rowCount) {
      await client.query("COMMIT");
      return res.json({ ok: true, duplicate: true });
    }
    const inserted = await client.query(
      `INSERT INTO support_ticket_messages
       (id, ticket_id, direction, sender_name, sender_email, body, delivery_status)
       VALUES ($1,$2,'inbound',$3,$4,$5,'received')
       RETURNING id, ticket_id, direction, sender_name, sender_email, body, delivery_status, provider_message_id, delivery_error, created_at, updated_at`,
      [id("msg"), ticketId, fromName || null, from, body]
    );
    message = inserted.rows[0];
    await client.query("UPDATE support_tickets SET status='in_progress', updated_at=now() WHERE id=$1", [ticketId]);
    await client.query("COMMIT");
  } catch (error) {
    await client.query("ROLLBACK").catch(() => {});
    throw error;
  } finally {
    client.release();
  }

  const founderOrganizations = await pool.query("SELECT id FROM organizations WHERE plan='founder'");
  await Promise.allSettled(founderOrganizations.rows.map(async (organization) => {
    await audit(organization.id, "email", eventId, "support_reply.received", "support_ticket", ticketId, { from });
    await notifyOrganization(organization.id, {
      type: "support.reply_received",
      title: "Customer replied to Felania Support",
      message: `${ticketId} · ${ticket.subject}`,
      time: new Date().toISOString()
    });
  }));
  res.status(202).json({ ok: true, messageId: message.id });
});

app.post("/api/support/tickets", async (req, res) => {
  if (edition === "community") return unavailableInCommunity(res);
  if (!consumeSupportAttempt(req.ip)) return res.status(429).json({ error: "Too many support requests. Try again later." });
  const website = String(req.body?.website || "").trim();
  if (website) return res.status(201).json({ ok: true, reference: `tkt_${crypto.randomBytes(6).toString("hex")}` });
  const name = String(req.body?.name || "").trim();
  const email = String(req.body?.email || "").trim().toLowerCase();
  const category = String(req.body?.category || "other").trim().toLowerCase();
  const subject = String(req.body?.subject || "").trim();
  const message = String(req.body?.message || "").trim();
  if (name.length > 80) throw inputError("Name must be 80 characters or fewer");
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) || email.length > 180) throw inputError("Enter a valid email address");
  if (!new Set(["sales", "technical", "billing", "account", "security", "other"]).has(category)) throw inputError("Choose a valid support category");
  if (subject.length < 4 || subject.length > 120) throw inputError("Subject must be 4-120 characters");
  if (message.length < 20 || message.length > 4000) throw inputError("Message must be 20-4000 characters");
  const sourceIpHash = crypto.createHmac("sha256", jwtSecret).update(String(req.ip)).digest("hex");
  const recent = await pool.query(
    "SELECT count(*)::int AS count FROM support_tickets WHERE source_ip_hash=$1 AND created_at > now()-interval '1 hour'",
    [sourceIpHash]
  );
  if (recent.rows[0].count >= 5) return res.status(429).json({ error: "Too many support requests. Try again later." });
  const ticketId = id("tkt");
  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    await client.query(
      `INSERT INTO support_tickets (id, name, email, category, subject, message, source_ip_hash)
       VALUES ($1, $2, $3, $4, $5, $6, $7)`,
      [ticketId, name || null, email, category, subject, message, sourceIpHash]
    );
    await client.query(
      `INSERT INTO support_ticket_messages
       (id, ticket_id, direction, sender_name, sender_email, body, delivery_status)
       VALUES ($1,$2,'inbound',$3,$4,$5,'received')`,
      [id("msg"), ticketId, name || null, email, message]
    );
    await client.query("COMMIT");
  } catch (error) {
    await client.query("ROLLBACK").catch(() => {});
    throw error;
  } finally {
    client.release();
  }
  const founderOrganizations = await pool.query("SELECT id FROM organizations WHERE plan = 'founder'");
  await Promise.allSettled(founderOrganizations.rows.map((organization) => notifyOrganization(organization.id, {
    type: "support.ticket_created",
    title: "New Felania support ticket",
    message: `${ticketId} · ${category}`,
    time: new Date().toISOString()
  })));
  res.status(201).json({ ok: true, reference: ticketId });
});

app.post("/api/auth/register", async (req, res) => {
  if (edition === "community") {
    return res.status(403).json({ error: "Community Edition provisions one local Owner from ADMIN_EMAIL and ADMIN_PASSWORD" });
  }
  if (!registrationAllowed(req.ip)) return res.status(429).json({ error: "Too many registrations from this network. Try again later." });
  const name = String(req.body?.name || "").trim();
  const email = String(req.body?.email || "").trim().toLowerCase();
  const password = String(req.body?.password || "");
  const organizationName = String(req.body?.organization || "").trim();
  if (name.length < 2 || name.length > 80) throw inputError("Your name must be 2-80 characters");
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) || email.length > 180) throw inputError("Enter a valid email address");
  if (password.length < 12 || !/[A-Za-z]/.test(password) || !/[0-9]/.test(password)) {
    throw inputError("Password must be at least 12 characters and include a letter and number");
  }
  if (organizationName.length < 2 || organizationName.length > 100) throw inputError("Workspace name must be 2-100 characters");

  const existing = await pool.query("SELECT 1 FROM users WHERE email = $1", [email]);
  if (existing.rowCount) throw inputError("An account with this email already exists", 409);
  const userId = id("usr");
  const organizationId = id("org");
  const slug = `${slugify(organizationName).slice(0, 45)}-${crypto.randomBytes(3).toString("hex")}`;
  const passwordHash = await bcrypt.hash(password, 12);
  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    await client.query(
      `INSERT INTO organizations (id, name, slug, plan, trial_ends_at, device_limit, billing_status)
       VALUES ($1, $2, $3, 'trial', now() + interval '14 days', 10, 'trialing')`,
      [organizationId, organizationName, slug]
    );
    await client.query("INSERT INTO users (id, email, name, password_hash) VALUES ($1, $2, $3, $4)", [userId, email, name, passwordHash]);
    await client.query("INSERT INTO memberships (user_id, organization_id, role) VALUES ($1, $2, 'owner')", [userId, organizationId]);
    await client.query("INSERT INTO alert_rules (organization_id) VALUES ($1)", [organizationId]);
    await client.query("COMMIT");
  } catch (error) {
    await client.query("ROLLBACK");
    if (error.code === "23505") throw inputError("This account or workspace already exists", 409);
    throw error;
  } finally {
    client.release();
  }
  const rate = registrationAttempts.get(req.ip) || { count: 0, resetAt: Date.now() + 60 * 60_000 };
  rate.count += 1;
  registrationAttempts.set(req.ip, rate);
  await audit(organizationId, "user", userId, "workspace.registered", "organization", organizationId, { email });
  res.cookie("felania_session", signSession({ id: userId, email }), {
    httpOnly: true, secure: cookieSecure, sameSite: "lax", maxAge: 12 * 60 * 60 * 1000, path: "/"
  });
  res.status(201).json({ ok: true, trialEndsAt: new Date(Date.now() + 14 * 86400_000).toISOString() });
});

app.get("/api/auth/invitations/:token", async (req, res) => {
  if (edition === "community") return unavailableInCommunity(res);
  const result = await pool.query(
    `SELECT i.email, i.role, i.expires_at, o.name AS organization_name
     FROM invitations i JOIN organizations o ON o.id = i.organization_id
     WHERE i.token_hash = $1 AND i.accepted_at IS NULL AND i.expires_at > now()`,
    [tokenHash(req.params.token)]
  );
  if (!result.rowCount) throw inputError("Invitation is invalid or expired", 404);
  res.json({ invitation: result.rows[0] });
});

app.post("/api/auth/invitations/:token/accept", async (req, res) => {
  if (edition === "community") return unavailableInCommunity(res);
  const invitationResult = await pool.query(
    `SELECT id, organization_id, email, role FROM invitations
     WHERE token_hash = $1 AND accepted_at IS NULL AND expires_at > now()`,
    [tokenHash(req.params.token)]
  );
  if (!invitationResult.rowCount) throw inputError("Invitation is invalid or expired", 404);
  const invitation = invitationResult.rows[0];
  const name = String(req.body?.name || "").trim();
  const password = String(req.body?.password || "");
  if (name.length < 2 || name.length > 80) throw inputError("Your name must be 2-80 characters");
  if (password.length < 12 || !/[A-Za-z]/.test(password) || !/[0-9]/.test(password)) {
    throw inputError("Password must be at least 12 characters and include a letter and number");
  }
  const existing = await pool.query("SELECT 1 FROM users WHERE email = $1", [invitation.email]);
  if (existing.rowCount) throw inputError("This email already has an account. Ask the workspace owner for a new-account email.", 409);
  const userId = id("usr");
  const passwordHash = await bcrypt.hash(password, 12);
  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    await client.query("INSERT INTO users (id, email, name, password_hash) VALUES ($1, $2, $3, $4)", [userId, invitation.email, name, passwordHash]);
    await client.query("INSERT INTO memberships (user_id, organization_id, role) VALUES ($1, $2, $3)", [userId, invitation.organization_id, invitation.role]);
    await client.query("UPDATE invitations SET accepted_at = now() WHERE id = $1", [invitation.id]);
    await client.query("COMMIT");
  } catch (error) {
    await client.query("ROLLBACK");
    throw error;
  } finally {
    client.release();
  }
  await audit(invitation.organization_id, "user", userId, "invitation.accepted", "invitation", invitation.id);
  res.cookie("felania_session", signSession({ id: userId, email: invitation.email }), {
    httpOnly: true, secure: cookieSecure, sameSite: "lax", maxAge: 12 * 60 * 60 * 1000, path: "/"
  });
  res.json({ ok: true });
});

app.post("/api/auth/login", async (req, res) => {
  if (!loginAllowed(req.ip)) return res.status(429).json({ error: "Too many attempts. Try again later." });
  const email = String(req.body?.email || "").trim().toLowerCase();
  const password = String(req.body?.password || "");
  const result = await pool.query("SELECT id, email, name, password_hash FROM users WHERE email = $1", [email]);
  const user = result.rows[0];
  if (!user || !(await bcrypt.compare(password, user.password_hash))) {
    recordLoginFailure(req.ip);
    return res.status(401).json({ error: "Email or password is incorrect" });
  }
  loginAttempts.delete(req.ip);
  res.cookie("felania_session", signSession(user), {
    httpOnly: true,
    secure: cookieSecure,
    sameSite: "lax",
    maxAge: 12 * 60 * 60 * 1000,
    path: "/"
  });
  res.json({ ok: true });
});

app.post("/api/auth/logout", (_req, res) => {
  res.clearCookie("felania_session", { path: "/" });
  res.json({ ok: true });
});

app.get("/api/me", requireUser, (req, res) => {
  res.json({
    edition,
    id: req.user.id,
    email: req.user.email,
    name: req.user.name,
    role: req.user.role,
    organization: {
      id: req.user.organization_id,
      name: req.user.organization_name,
      slug: req.user.organization_slug,
      plan: req.user.plan,
      trialEndsAt: req.user.trial_ends_at,
      deviceLimit: req.user.device_limit,
      billingStatus: req.user.billing_status
    }
  });
});

app.get("/api/onboarding", requireUser, async (req, res) => {
  res.json(await onboardingFor(req.user.organization_id));
});

app.get("/api/summary", requireUser, async (req, res) => {
  res.json({ ...(await summaryFor(req.user.organization_id)), latestAgentVersion });
});

app.get("/api/devices", requireUser, async (req, res) => {
  res.json({ devices: await devicesFor(req.user.organization_id) });
});

app.get("/api/devices/archived", requireUser, async (req, res) => {
  res.json({ devices: await archivedDevicesFor(req.user.organization_id) });
});

app.post("/api/devices", requireUser, async (req, res) => {
  if (!new Set(["owner", "operator"]).has(req.user.role)) throw inputError("Operator access is required", 403);
  res.status(201).json(await createDeviceFor(req.user.organization_id, req.body, { type: "user", id: req.user.id }));
});

app.post("/api/devices/:id/archive", requireUser, async (req, res) => {
  await assertWorkspaceCanWrite(req.user.organization_id);
  if (req.user.role !== "owner") throw inputError("Owner access is required", 403);
  res.json({ device: await archiveDeviceFor(req.user.organization_id, req.params.id, { type: "user", id: req.user.id }) });
});

app.post("/api/devices/:id/restore", requireUser, async (req, res) => {
  await assertWorkspaceCanWrite(req.user.organization_id);
  if (req.user.role !== "owner") throw inputError("Owner access is required", 403);
  res.json(await restoreDeviceFor(req.user.organization_id, req.params.id, { type: "user", id: req.user.id }));
});

app.delete("/api/devices/:id/purge", requireUser, async (req, res) => {
  await assertWorkspaceCanWrite(req.user.organization_id);
  if (req.user.role !== "owner") throw inputError("Owner access is required", 403);
  res.json({ device: await purgeDeviceFor(req.user.organization_id, req.params.id, req.body?.confirmation, { type: "user", id: req.user.id }) });
});

app.get("/api/devices/:id/telemetry", requireUser, async (req, res) => {
  res.json({ telemetry: await telemetryFor(req.user.organization_id, req.params.id) });
});

app.get("/api/devices/:id/detail", requireUser, async (req, res) => {
  const detail = await deviceDetailFor(req.user.organization_id, req.params.id, String(req.query.range || "24h"));
  if (!detail) return res.status(404).json({ error: "Device not found" });
  res.json(detail);
});

app.get("/api/operations", requireUser, async (req, res) => {
  const status = new Set(["open", "resolved", "all"]).has(String(req.query.alertStatus)) ? String(req.query.alertStatus) : "open";
  const severity = new Set(["all", "critical", "warning", "info"]).has(String(req.query.alertSeverity)) ? String(req.query.alertSeverity) : "all";
  const sort = new Set(["newest", "oldest", "severity"]).has(String(req.query.alertSort)) ? String(req.query.alertSort) : "newest";
  const query = String(req.query.alertQuery || "").trim().slice(0, 120);
  const requestedPage = Math.max(1, Number.parseInt(req.query.alertPage, 10) || 1);
  const pageSize = Math.min(50, Math.max(5, Number.parseInt(req.query.alertPageSize, 10) || 10));
  const filters = ["a.organization_id = $1"];
  const values = [req.user.organization_id];
  if (status === "open") filters.push("a.resolved_at IS NULL");
  if (status === "resolved") filters.push("a.resolved_at IS NOT NULL");
  if (severity !== "all") {
    values.push(severity);
    filters.push(`a.severity = $${values.length}`);
  }
  if (query) {
    values.push(query.toLocaleLowerCase());
    filters.push(`strpos(lower(concat_ws(' ', d.name, d.site, a.alert_type, a.message)), $${values.length}) > 0`);
  }
  const where = filters.join(" AND ");
  const order = sort === "oldest"
    ? "a.opened_at ASC"
    : sort === "severity"
      ? "CASE a.severity WHEN 'critical' THEN 0 WHEN 'warning' THEN 1 ELSE 2 END, a.opened_at DESC"
      : status === "all"
        ? "(a.resolved_at IS NULL) DESC, a.opened_at DESC"
        : "a.opened_at DESC";
  const [counts, commands] = await Promise.all([
    pool.query(
      `SELECT count(*)::int AS total,
         (SELECT count(*)::int FROM alerts WHERE organization_id = $1 AND resolved_at IS NULL) AS open_total
       FROM alerts a JOIN devices d ON d.id = a.device_id WHERE ${where}`,
      values
    ),
    pool.query(
      `SELECT c.id, c.command_type, c.payload, c.status, c.created_at, c.claimed_at, c.completed_at, c.result, c.error,
         d.id AS device_id, d.name AS device_name, u.name AS requested_by_name
       FROM device_commands c JOIN devices d ON d.id = c.device_id
       LEFT JOIN users u ON u.id = c.requested_by
       WHERE c.organization_id = $1 ORDER BY c.created_at DESC LIMIT 100`,
      [req.user.organization_id]
    )
  ]);
  const total = counts.rows[0]?.total || 0;
  const totalPages = Math.max(1, Math.ceil(total / pageSize));
  const page = Math.min(requestedPage, totalPages);
  const alertValues = [...values, pageSize, (page - 1) * pageSize];
  const alerts = await pool.query(
    `SELECT a.id, a.alert_type, a.severity, a.message, a.opened_at, a.resolved_at, d.id AS device_id, d.name AS device_name, d.site AS device_site
     FROM alerts a JOIN devices d ON d.id = a.device_id
     WHERE ${where} ORDER BY ${order} LIMIT $${alertValues.length - 1} OFFSET $${alertValues.length}`,
    alertValues
  );
  res.json({
    alerts: alerts.rows,
    commands: commands.rows,
    alertPagination: { page, pageSize, total, totalPages, open: counts.rows[0]?.open_total || 0 }
  });
});

app.get("/api/runbooks", requireUser, async (req, res) => {
  const [runbooks, runs] = await Promise.all([runbooksFor(req.user.organization_id), runbookRunsFor(req.user.organization_id)]);
  res.json({ runbooks, runs });
});

app.post("/api/runbooks", requireUser, async (req, res) => {
  await assertWorkspaceCanWrite(req.user.organization_id);
  if (req.user.role !== "owner") throw inputError("Owner access is required to create Runbooks", 403);
  res.status(201).json({ runbook: await createRunbookFor(req.user.organization_id, req.body, { type: "user", id: req.user.id }) });
});

app.post("/api/runbooks/:id/run", requireUser, async (req, res) => {
  await assertWorkspaceCanWrite(req.user.organization_id);
  const runbook = await runbookFor(req.user.organization_id, req.params.id);
  assertRunbookPermission(req.user.role, runbook.risk);
  const runId = await createRunbookRunFor(req.user.organization_id, runbook.id, req.body, { type: "user", id: req.user.id });
  await processRunbookCycle();
  res.status(201).json({ run: (await runbookRunsFor(req.user.organization_id, runId))[0] });
});

app.get("/api/runbook-runs/:id", requireUser, async (req, res) => {
  const run = (await runbookRunsFor(req.user.organization_id, req.params.id))[0];
  if (!run) throw inputError("Runbook run not found", 404);
  res.json({ run });
});

app.post("/api/runbook-runs/:id/cancel", requireUser, async (req, res) => {
  await assertWorkspaceCanWrite(req.user.organization_id);
  const run = (await runbookRunsFor(req.user.organization_id, req.params.id))[0];
  if (!run) throw inputError("Runbook run not found", 404);
  assertRunbookPermission(req.user.role, run.risk);
  await cancelRunbookRunFor(req.user.organization_id, req.params.id, { type: "user", id: req.user.id });
  await processRunbookCycle();
  res.json({ run: (await runbookRunsFor(req.user.organization_id, req.params.id))[0] });
});

app.get("/api/blueprints", requireUser, async (req, res) => {
  res.json({ blueprints: await blueprintsFor(req.user.organization_id) });
});

app.post("/api/blueprints/:id/preview", requireUser, async (req, res) => {
  res.json(await previewBlueprintFor(req.user.organization_id, req.params.id, req.body));
});

app.get("/api/blueprints/:id/github-action", requireUser, async (req, res) => {
  const blueprint = await blueprintFor(req.user.organization_id, req.params.id);
  res.json({ filename: `.github/workflows/felania-${blueprint.slug}.yml`, content: githubWorkflowFor(blueprint) });
});

app.post("/api/blueprints/:id/deploy", requireUser, async (req, res) => {
  await assertWorkspaceCanWrite(req.user.organization_id);
  if (!new Set(["owner", "operator"]).has(req.user.role)) throw inputError("Operator access is required", 403);
  if (req.user.role !== "owner") {
    const blueprint = await blueprintFor(req.user.organization_id, req.params.id);
    const secretKeys = new Set((blueprint.variables || []).filter((definition) => definition.type === "secret").map((definition) => definition.key));
    const changesSecret = Object.entries(req.body?.values || {}).some(([key, value]) => secretKeys.has(key) && String(value || "").length > 0);
    if (changesSecret) throw inputError("Owner access is required to set Blueprint secrets", 403);
  }
  const created = await deployBlueprintFor(req.user.organization_id, req.params.id, req.body, { type: "user", id: req.user.id });
  await processDeploymentCycle();
  res.status(201).json({ deployment: (await releasesFor(req.user.organization_id)).find((item) => item.id === created.deploymentId) });
});

app.get("/api/releases", requireUser, async (req, res) => {
  const [deployments, applications] = await Promise.all([releasesFor(req.user.organization_id), applicationsFor(req.user.organization_id)]);
  res.json({ deployments, applications, latestAgentVersion });
});

app.post("/api/releases/preflight", requireUser, async (req, res) => {
  if (!new Set(["owner", "operator"]).has(req.user.role)) throw inputError("Operator access is required", 403);
  res.json(await releasePreflightFor(req.user.organization_id, req.body));
});

app.post("/api/releases", requireUser, async (req, res) => {
  await assertWorkspaceCanWrite(req.user.organization_id);
  if (!new Set(["owner", "operator"]).has(req.user.role)) throw inputError("Operator access is required", 403);
  const created = await createReleaseDeploymentFor(req.user.organization_id, req.body, { type: "user", id: req.user.id });
  await processDeploymentCycle();
  const deployment = (await releasesFor(req.user.organization_id)).find((item) => item.id === created.deploymentId);
  res.status(201).json({ deployment });
});

app.post("/api/releases/:id/redeploy", requireUser, async (req, res) => {
  await assertWorkspaceCanWrite(req.user.organization_id);
  if (!new Set(["owner", "operator"]).has(req.user.role)) throw inputError("Operator access is required", 403);
  const created = await redeployReleaseFor(req.user.organization_id, req.params.id, req.body, { type: "user", id: req.user.id });
  await processDeploymentCycle();
  res.status(201).json({ deployment: (await releasesFor(req.user.organization_id)).find((item) => item.id === created.deploymentId) });
});

app.post("/api/releases/:id/archive", requireUser, async (req, res) => {
  await assertWorkspaceCanWrite(req.user.organization_id);
  if (req.user.role !== "owner") throw inputError("Owner access is required", 403);
  res.json({ release: await archiveReleaseFor(req.user.organization_id, req.params.id, { type: "user", id: req.user.id }) });
});

app.post("/api/applications/:slug/actions", requireUser, async (req, res) => {
  await assertWorkspaceCanWrite(req.user.organization_id);
  if (!new Set(["owner", "operator"]).has(req.user.role)) throw inputError("Operator access is required", 403);
  if (String(req.body?.action || "").toLowerCase() === "purge" && req.user.role !== "owner") throw inputError("Owner access is required to purge application data", 403);
  const commands = await queueApplicationLifecycleFor(req.user.organization_id, req.params.slug, req.body, { type: "user", id: req.user.id });
  res.status(201).json({ commands });
});

app.post("/api/deployments/:id/cancel", requireUser, async (req, res) => {
  await assertWorkspaceCanWrite(req.user.organization_id);
  if (!new Set(["owner", "operator"]).has(req.user.role)) throw inputError("Operator access is required", 403);
  await cancelDeploymentFor(req.user.organization_id, req.params.id, { type: "user", id: req.user.id });
  res.json({ deployment: (await releasesFor(req.user.organization_id)).find((item) => item.id === req.params.id) });
});

app.post("/api/deployments/:id/retry", requireUser, async (req, res) => {
  await assertWorkspaceCanWrite(req.user.organization_id);
  if (!new Set(["owner", "operator"]).has(req.user.role)) throw inputError("Operator access is required", 403);
  await retryDeploymentFor(req.user.organization_id, req.params.id, { type: "user", id: req.user.id });
  res.json({ deployment: (await releasesFor(req.user.organization_id)).find((item) => item.id === req.params.id) });
});

app.post("/api/deployments/:id/rollback", requireUser, async (req, res) => {
  await assertWorkspaceCanWrite(req.user.organization_id);
  if (!new Set(["owner", "operator"]).has(req.user.role)) throw inputError("Operator access is required", 403);
  await rollbackDeploymentFor(req.user.organization_id, req.params.id, { type: "user", id: req.user.id });
  res.json({ deployment: (await releasesFor(req.user.organization_id)).find((item) => item.id === req.params.id) });
});

app.get("/api/deployment-credentials", requireUser, async (req, res) => {
  res.json(await deploymentCredentialsFor(req.user.organization_id));
});

app.post("/api/release-secrets", requireUser, async (req, res) => {
  await assertWorkspaceCanWrite(req.user.organization_id);
  if (req.user.role !== "owner") throw inputError("Owner access is required", 403);
  const secret = normalizeSecretInput(req.body);
  if (secret.scopeType === "site") {
    const site = await pool.query("SELECT 1 FROM devices WHERE organization_id = $1 AND site = $2 AND archived_at IS NULL LIMIT 1", [req.user.organization_id, secret.scopeValue]);
    if (!site.rowCount) throw inputError("Site not found", 404);
  }
  if (secret.scopeType === "device") {
    const device = await pool.query("SELECT 1 FROM devices WHERE organization_id = $1 AND id = $2 AND archived_at IS NULL", [req.user.organization_id, secret.scopeValue]);
    if (!device.rowCount) throw inputError("Device not found", 404);
  }
  const secretId = id("sec");
  const result = await pool.query(
    `INSERT INTO application_secrets
     (id, organization_id, application_slug, secret_name, value_ciphertext, scope_type, scope_value, created_by)
     VALUES ($1,$2,$3,$4,$5,$6,$7,$8)
     ON CONFLICT (organization_id, application_slug, secret_name, scope_type, scope_value)
     DO UPDATE SET value_ciphertext = EXCLUDED.value_ciphertext, updated_at = now()
     RETURNING id, application_slug, secret_name, scope_type, scope_value, created_at, updated_at`,
    [secretId, req.user.organization_id, secret.applicationSlug, secret.secretName, encryptConfig({ value: secret.value }), secret.scopeType, secret.scopeValue, req.user.id]
  );
  await audit(req.user.organization_id, "user", req.user.id, "release_secret.saved", "release_secret", result.rows[0].id, { applicationSlug: secret.applicationSlug, secretName: secret.secretName, scopeType: secret.scopeType, scopeValue: secret.scopeValue });
  res.status(201).json({ secret: result.rows[0] });
});

app.delete("/api/release-secrets/:id", requireUser, async (req, res) => {
  if (req.user.role !== "owner") throw inputError("Owner access is required", 403);
  const result = await pool.query("DELETE FROM application_secrets WHERE id = $1 AND organization_id = $2 RETURNING id, application_slug, secret_name", [req.params.id, req.user.organization_id]);
  if (!result.rowCount) throw inputError("Secret not found", 404);
  await audit(req.user.organization_id, "user", req.user.id, "release_secret.deleted", "release_secret", result.rows[0].id, { applicationSlug: result.rows[0].application_slug, secretName: result.rows[0].secret_name });
  res.json({ ok: true });
});

app.post("/api/registry-credentials", requireUser, async (req, res) => {
  await assertWorkspaceCanWrite(req.user.organization_id);
  if (req.user.role !== "owner") throw inputError("Owner access is required", 403);
  res.status(201).json({ registryCredential: await createRegistryCredentialFor(req.user.organization_id, req.body, { type: "user", id: req.user.id }) });
});

app.put("/api/registry-credentials/:id", requireUser, async (req, res) => {
  await assertWorkspaceCanWrite(req.user.organization_id);
  if (req.user.role !== "owner") throw inputError("Owner access is required", 403);
  res.json({ registryCredential: await updateRegistryCredentialFor(req.user.organization_id, req.params.id, req.body, { type: "user", id: req.user.id }) });
});

app.get("/api/registry-credentials/:id/catalog", requireUser, async (req, res) => {
  if (!new Set(["owner", "operator"]).has(req.user.role)) throw inputError("Operator access is required", 403);
  res.json(await registryCatalogFor(req.user.organization_id, req.params.id, req.query));
});

app.get("/api/registry-credentials/:id/tags", requireUser, async (req, res) => {
  if (!new Set(["owner", "operator"]).has(req.user.role)) throw inputError("Operator access is required", 403);
  res.json(await registryTagsFor(req.user.organization_id, req.params.id, req.query));
});

app.get("/api/registry-credentials/:id/images/inspect", requireUser, async (req, res) => {
  if (!new Set(["owner", "operator"]).has(req.user.role)) throw inputError("Operator access is required", 403);
  res.json(await registryImageFor(req.user.organization_id, req.params.id, req.query));
});

app.delete("/api/registry-credentials/:id", requireUser, async (req, res) => {
  if (req.user.role !== "owner") throw inputError("Owner access is required", 403);
  const result = await pool.query("DELETE FROM registry_credentials WHERE id = $1 AND organization_id = $2 RETURNING id, name, registry_host", [req.params.id, req.user.organization_id]);
  if (!result.rowCount) throw inputError("Registry credential not found", 404);
  await audit(req.user.organization_id, "user", req.user.id, "registry_credential.deleted", "registry_credential", result.rows[0].id, { name: result.rows[0].name, registryHost: result.rows[0].registry_host });
  res.json({ ok: true });
});

app.post("/api/devices/:id/commands", requireUser, async (req, res) => {
  await assertWorkspaceCanWrite(req.user.organization_id);
  if (!new Set(["owner", "operator"]).has(req.user.role)) throw inputError("Operator access is required", 403);
  const device = await deviceFor(req.user.organization_id, req.params.id);
  if (!device) throw inputError("Device not found", 404);
  const { commandType, payload } = normalizeCommand(req.body);
  const commandId = id("cmd");
  const result = await pool.query(
    `INSERT INTO device_commands (id, organization_id, device_id, command_type, payload, requested_by)
     VALUES ($1, $2, $3, $4, $5::jsonb, $6)
     RETURNING id, command_type, payload, status, created_at`,
    [commandId, req.user.organization_id, device.id, commandType, JSON.stringify(payload), req.user.id]
  );
  await audit(req.user.organization_id, "user", req.user.id, "command.queued", "device", device.id, { commandId, commandType, payload });
  res.status(201).json({ command: result.rows[0] });
});

app.patch("/api/devices/:id/update-policy", requireUser, async (req, res) => {
  await assertWorkspaceCanWrite(req.user.organization_id);
  if (!new Set(["owner", "operator"]).has(req.user.role)) throw inputError("Operator access is required", 403);
  const mode = String(req.body?.mode || "").trim().toLowerCase();
  if (!new Set(["automatic", "manual"]).has(mode)) throw inputError("Update mode must be automatic or manual");
  const result = await pool.query(
    `UPDATE devices SET update_mode = $1
     WHERE id = $2 AND organization_id = $3 AND archived_at IS NULL
     RETURNING id, update_mode`,
    [mode, req.params.id, req.user.organization_id]
  );
  if (!result.rowCount) throw inputError("Device not found", 404);
  await audit(req.user.organization_id, "user", req.user.id, "device.update_policy_changed", "device", req.params.id, { mode });
  res.json({ device: result.rows[0] });
});

app.get("/api/audit", requireUser, async (req, res) => {
  const result = await pool.query(
    `SELECT id, actor_type, actor_id, action, target_type, target_id, metadata, created_at
     FROM audit_logs WHERE organization_id = $1 ORDER BY created_at DESC LIMIT 200`,
    [req.user.organization_id]
  );
  res.json({ audit: result.rows });
});

app.get("/api/settings", requireUser, async (req, res) => {
  const [workspace, rules, channels, members] = await Promise.all([
    workspaceFor(req.user.organization_id),
    pool.query("SELECT enabled, offline_minutes, cpu_threshold, memory_threshold, disk_threshold, updated_at FROM alert_rules WHERE organization_id = $1", [req.user.organization_id]),
    pool.query("SELECT id, name, channel_type, enabled, created_at FROM notification_channels WHERE organization_id = $1 ORDER BY created_at DESC", [req.user.organization_id]),
    req.user.role === "owner" ? pool.query(
      `SELECT u.id, u.name, u.email, m.role, u.created_at FROM memberships m JOIN users u ON u.id = m.user_id
       WHERE m.organization_id = $1 ORDER BY u.created_at`, [req.user.organization_id]
    ) : Promise.resolve({ rows: [] })
  ]);
  if (req.user.role !== "owner" && workspace) {
    delete workspace.billing_customer_id;
    delete workspace.billing_subscription_id;
  }
  res.json({
    edition,
    workspace,
    alertRules: rules.rows[0],
    channels: channels.rows,
    members: members.rows,
    invitations: [],
    supportTickets: [],
    supportEmail: null,
    billingConfigured: false
  });
});

app.get("/api/admin/support-tickets/:id", requireUser, async (req, res) => {
  if (req.user.role !== "owner" || req.user.plan !== "founder") throw inputError("Founder Owner access is required", 403);
  const ticket = await pool.query(
    `SELECT id, name, email, category, subject, message, status, created_at, updated_at
     FROM support_tickets WHERE id=$1`,
    [req.params.id]
  );
  if (!ticket.rowCount) throw inputError("Support ticket not found", 404);
  const messages = await pool.query(
    `SELECT id, ticket_id, direction, sender_name, sender_email, body, delivery_status,
        provider_message_id, delivery_error, created_at, updated_at
     FROM support_ticket_messages WHERE ticket_id=$1 ORDER BY created_at, id`,
    [req.params.id]
  );
  res.json({
    ticket: ticket.rows[0],
    messages: messages.rows,
    email: {
      configured: supportEmailConfigured,
      inboundConfigured: supportInboundConfigured,
      from: supportFromEmail,
      replyAddress: supportReplyAddress(req.params.id)
    }
  });
});

app.post("/api/admin/support-tickets/:id/replies", requireUser, async (req, res) => {
  if (req.user.role !== "owner" || req.user.plan !== "founder") throw inputError("Founder Owner access is required", 403);
  if (!supportEmailConfigured) throw inputError("Support email delivery is not configured", 503);
  const body = String(req.body?.body || "").replace(/\r\n/g, "\n").trim();
  if (!body || body.length > 4000) throw inputError("Reply must contain 1-4000 characters");
  const ticketResult = await pool.query(
    "SELECT id, name, email, subject, status FROM support_tickets WHERE id=$1",
    [req.params.id]
  );
  if (!ticketResult.rowCount) throw inputError("Support ticket not found", 404);
  const ticket = ticketResult.rows[0];
  const messageId = id("msg");
  const inserted = await pool.query(
    `INSERT INTO support_ticket_messages
     (id, ticket_id, direction, sender_name, sender_email, body, delivery_status, created_by)
     VALUES ($1,$2,'outbound',$3,$4,$5,'pending',$6)
     RETURNING id, ticket_id, direction, sender_name, sender_email, body, delivery_status, provider_message_id, delivery_error, created_at, updated_at`,
    [messageId, ticket.id, supportFromName, supportFromEmail, body, req.user.id]
  );
  await pool.query("UPDATE support_tickets SET status='in_progress', updated_at=now() WHERE id=$1", [ticket.id]);
  const message = inserted.rows[0];
  try {
    const providerMessageId = await sendSupportReplyEmail(ticket, message);
    const delivered = await pool.query(
      `UPDATE support_ticket_messages SET delivery_status='sent', provider_message_id=$1,
         delivery_error=NULL, updated_at=now() WHERE id=$2
       RETURNING id, ticket_id, direction, sender_name, sender_email, body, delivery_status, provider_message_id, delivery_error, created_at, updated_at`,
      [providerMessageId || null, message.id]
    );
    await audit(req.user.organization_id, "user", req.user.id, "support_reply.sent", "support_ticket", ticket.id, { messageId: message.id, to: ticket.email });
    return res.status(201).json({ message: delivered.rows[0] });
  } catch (error) {
    const reason = String(error.message || "SMTP delivery failed").slice(0, 500);
    await pool.query(
      "UPDATE support_ticket_messages SET delivery_status='failed', delivery_error=$1, updated_at=now() WHERE id=$2",
      [reason, message.id]
    );
    await audit(req.user.organization_id, "user", req.user.id, "support_reply.failed", "support_ticket", ticket.id, { messageId: message.id, reason });
    throw inputError("Email delivery failed. The reply was saved and can be retried.", 502);
  }
});

app.post("/api/admin/support-tickets/:ticketId/messages/:messageId/retry", requireUser, async (req, res) => {
  if (req.user.role !== "owner" || req.user.plan !== "founder") throw inputError("Founder Owner access is required", 403);
  if (!supportEmailConfigured) throw inputError("Support email delivery is not configured", 503);
  const client = await pool.connect();
  let ticket;
  let message;
  try {
    await client.query("BEGIN");
    const result = await client.query(
      `SELECT m.id, m.ticket_id, m.direction, m.sender_name, m.sender_email, m.body, m.delivery_status,
          t.name AS ticket_name, t.email AS ticket_email, t.subject AS ticket_subject
       FROM support_ticket_messages m JOIN support_tickets t ON t.id=m.ticket_id
       WHERE m.id=$1 AND m.ticket_id=$2 FOR UPDATE OF m`,
      [req.params.messageId, req.params.ticketId]
    );
    if (!result.rowCount) throw inputError("Support reply not found", 404);
    if (result.rows[0].direction !== "outbound" || result.rows[0].delivery_status !== "failed") {
      throw inputError("Only a failed outbound reply can be retried", 409);
    }
    message = {
      id: result.rows[0].id,
      ticket_id: result.rows[0].ticket_id,
      body: result.rows[0].body
    };
    ticket = {
      id: result.rows[0].ticket_id,
      name: result.rows[0].ticket_name,
      email: result.rows[0].ticket_email,
      subject: result.rows[0].ticket_subject
    };
    await client.query(
      "UPDATE support_ticket_messages SET delivery_status='pending', delivery_error=NULL, updated_at=now() WHERE id=$1",
      [message.id]
    );
    await client.query("COMMIT");
  } catch (error) {
    await client.query("ROLLBACK").catch(() => {});
    throw error;
  } finally {
    client.release();
  }

  try {
    const providerMessageId = await sendSupportReplyEmail(ticket, message);
    const delivered = await pool.query(
      `UPDATE support_ticket_messages SET delivery_status='sent', provider_message_id=$1,
         delivery_error=NULL, updated_at=now() WHERE id=$2
       RETURNING id, ticket_id, direction, sender_name, sender_email, body, delivery_status, provider_message_id, delivery_error, created_at, updated_at`,
      [providerMessageId || null, message.id]
    );
    await audit(req.user.organization_id, "user", req.user.id, "support_reply.retried", "support_ticket", ticket.id, { messageId: message.id });
    return res.json({ message: delivered.rows[0] });
  } catch (error) {
    const reason = String(error.message || "SMTP delivery failed").slice(0, 500);
    await pool.query(
      "UPDATE support_ticket_messages SET delivery_status='failed', delivery_error=$1, updated_at=now() WHERE id=$2",
      [reason, message.id]
    );
    throw inputError("Email delivery failed again. Check SMTP settings before retrying.", 502);
  }
});

app.patch("/api/admin/support-tickets/:id", requireUser, async (req, res) => {
  if (req.user.role !== "owner" || req.user.plan !== "founder") throw inputError("Founder Owner access is required", 403);
  const status = String(req.body?.status || "").trim().toLowerCase();
  if (!new Set(["open", "in_progress", "resolved"]).has(status)) throw inputError("Support status is invalid");
  const result = await pool.query(
    `UPDATE support_tickets SET status = $1, updated_at = now() WHERE id = $2
     RETURNING id, name, email, category, subject, message, status, created_at, updated_at`,
    [status, req.params.id]
  );
  if (!result.rowCount) throw inputError("Support ticket not found", 404);
  await audit(req.user.organization_id, "user", req.user.id, "support_ticket.updated", "support_ticket", req.params.id, { status });
  res.json({ ticket: result.rows[0] });
});

app.put("/api/settings/alerts", requireUser, async (req, res) => {
  if (req.user.role !== "owner") throw inputError("Owner access is required", 403);
  const enabled = req.body?.enabled !== false;
  const offlineMinutes = finiteNumber(req.body?.offlineMinutes, 2, 60);
  const cpuThreshold = finiteNumber(req.body?.cpuThreshold, 50, 100);
  const memoryThreshold = finiteNumber(req.body?.memoryThreshold, 50, 100);
  const diskThreshold = finiteNumber(req.body?.diskThreshold, 50, 100);
  if ([offlineMinutes, cpuThreshold, memoryThreshold, diskThreshold].some((value) => value === null)) throw inputError("Alert thresholds are invalid");
  const result = await pool.query(
    `INSERT INTO alert_rules (organization_id, enabled, offline_minutes, cpu_threshold, memory_threshold, disk_threshold, updated_at)
     VALUES ($1, $2, $3, $4, $5, $6, now())
     ON CONFLICT (organization_id) DO UPDATE SET enabled = EXCLUDED.enabled, offline_minutes = EXCLUDED.offline_minutes,
       cpu_threshold = EXCLUDED.cpu_threshold, memory_threshold = EXCLUDED.memory_threshold,
       disk_threshold = EXCLUDED.disk_threshold, updated_at = now()
     RETURNING enabled, offline_minutes, cpu_threshold, memory_threshold, disk_threshold, updated_at`,
    [req.user.organization_id, enabled, offlineMinutes, cpuThreshold, memoryThreshold, diskThreshold]
  );
  await audit(req.user.organization_id, "user", req.user.id, "alert_rules.updated", "organization", req.user.organization_id, result.rows[0]);
  res.json({ alertRules: result.rows[0] });
});

app.post("/api/settings/channels", requireUser, async (req, res) => {
  if (req.user.role !== "owner") throw inputError("Owner access is required", 403);
  const { name, channelType, config } = normalizeNotificationChannel(req.body);
  const channelId = id("chn");
  const result = await pool.query(
    `INSERT INTO notification_channels (id, organization_id, name, channel_type, config_ciphertext)
     VALUES ($1, $2, $3, $4, $5) RETURNING id, name, channel_type, enabled, created_at`,
    [channelId, req.user.organization_id, name, channelType, encryptConfig(config)]
  );
  await audit(req.user.organization_id, "user", req.user.id, "notification_channel.created", "notification_channel", channelId, { name, channelType });
  res.status(201).json({ channel: result.rows[0] });
});

app.post("/api/settings/channels/:id/test", requireUser, async (req, res) => {
  if (req.user.role !== "owner") throw inputError("Owner access is required", 403);
  const result = await pool.query(
    `SELECT id, channel_type, config_ciphertext FROM notification_channels
     WHERE id = $1 AND organization_id = $2 AND enabled = true`,
    [req.params.id, req.user.organization_id]
  );
  if (!result.rowCount) throw inputError("Notification channel not found", 404);
  await deliverChannel(result.rows[0], { type: "test", title: "Felania test notification", message: "Your notification channel is connected.", time: new Date().toISOString() });
  await audit(req.user.organization_id, "user", req.user.id, "notification_channel.tested", "notification_channel", req.params.id);
  res.json({ ok: true });
});

app.delete("/api/settings/channels/:id", requireUser, async (req, res) => {
  if (req.user.role !== "owner") throw inputError("Owner access is required", 403);
  const result = await pool.query("DELETE FROM notification_channels WHERE id = $1 AND organization_id = $2 RETURNING id", [req.params.id, req.user.organization_id]);
  if (!result.rowCount) throw inputError("Notification channel not found", 404);
  await audit(req.user.organization_id, "user", req.user.id, "notification_channel.deleted", "notification_channel", req.params.id);
  res.json({ ok: true });
});

app.post("/api/settings/invitations", requireUser, async (req, res) => {
  if (edition === "community") return unavailableInCommunity(res);
  if (req.user.role !== "owner") throw inputError("Owner access is required", 403);
  const email = String(req.body?.email || "").trim().toLowerCase();
  const role = String(req.body?.role || "operator").trim();
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) throw inputError("Enter a valid email address");
  if (!new Set(["operator", "viewer"]).has(role)) throw inputError("Unsupported role");
  const token = `fli_${crypto.randomBytes(24).toString("base64url")}`;
  const invitationId = id("inv");
  await pool.query(
    `INSERT INTO invitations (id, organization_id, email, role, token_hash, invited_by)
     VALUES ($1, $2, $3, $4, $5, $6)`,
    [invitationId, req.user.organization_id, email, role, tokenHash(token), req.user.id]
  );
  await audit(req.user.organization_id, "user", req.user.id, "invitation.created", "invitation", invitationId, { email, role });
  res.status(201).json({ invitation: { id: invitationId, email, role, expiresAt: new Date(Date.now() + 7 * 86400_000).toISOString() }, inviteUrl: `${publicUrl}/join?token=${encodeURIComponent(token)}` });
});

app.delete("/api/settings/invitations/:id", requireUser, async (req, res) => {
  if (edition === "community") return unavailableInCommunity(res);
  if (req.user.role !== "owner") throw inputError("Owner access is required", 403);
  const result = await pool.query(
    `DELETE FROM invitations WHERE id=$1 AND organization_id=$2 AND accepted_at IS NULL RETURNING id,email`,
    [req.params.id, req.user.organization_id]
  );
  if (!result.rowCount) throw inputError("Pending invitation not found", 404);
  await audit(req.user.organization_id, "user", req.user.id, "invitation.revoked", "invitation", req.params.id, { email: result.rows[0].email });
  res.json({ ok: true });
});

app.patch("/api/settings/members/:id", requireUser, async (req, res) => {
  if (edition === "community") return unavailableInCommunity(res);
  if (req.user.role !== "owner") throw inputError("Owner access is required", 403);
  if (req.params.id === req.user.id) throw inputError("The workspace Owner role cannot be changed here", 409);
  const role = String(req.body?.role || "").trim();
  if (!new Set(["operator", "viewer"]).has(role)) throw inputError("Role must be operator or viewer");
  const result = await pool.query(
    `UPDATE memberships SET role=$1 WHERE user_id=$2 AND organization_id=$3 AND role<>'owner' RETURNING user_id,role`,
    [role, req.params.id, req.user.organization_id]
  );
  if (!result.rowCount) throw inputError("Member not found or cannot be changed", 404);
  await audit(req.user.organization_id, "user", req.user.id, "member.role_changed", "user", req.params.id, { role });
  res.json({ member: result.rows[0] });
});

app.delete("/api/settings/members/:id", requireUser, async (req, res) => {
  if (edition === "community") return unavailableInCommunity(res);
  if (req.user.role !== "owner") throw inputError("Owner access is required", 403);
  if (req.params.id === req.user.id) throw inputError("You cannot remove yourself from your workspace", 409);
  const result = await pool.query(
    `DELETE FROM memberships WHERE user_id=$1 AND organization_id=$2 AND role<>'owner' RETURNING user_id,role`,
    [req.params.id, req.user.organization_id]
  );
  if (!result.rowCount) throw inputError("Member not found or cannot be removed", 404);
  await audit(req.user.organization_id, "user", req.user.id, "member.removed", "user", req.params.id, { previousRole: result.rows[0].role });
  res.json({ ok: true });
});

app.post("/api/billing/checkout", requireUser, async (req, res) => {
  if (edition === "community") return unavailableInCommunity(res);
  if (req.user.role !== "owner") throw inputError("Owner access is required", 403);
  const plan = String(req.body?.plan || "");
  if (!new Set(["starter", "pro", "business"]).has(plan) || !stripePrices[plan]) throw inputError("Selected plan is unavailable");
  const client = await pool.connect();
  let session;
  let reused = false;
  try {
    await client.query("BEGIN");
    const result = await client.query(
      `SELECT billing_customer_id,billing_subscription_id,billing_checkout_session_id,billing_checkout_url,
          billing_checkout_plan,billing_checkout_started_at
       FROM organizations WHERE id=$1 FOR UPDATE`,
      [req.user.organization_id]
    );
    const workspace = result.rows[0];
    if (!workspace) throw inputError("Workspace not found", 404);
    if (workspace.billing_customer_id || workspace.billing_subscription_id) {
      throw inputError("This workspace already has a billing account. Use Manage billing to change its plan.", 409);
    }
    const pendingFresh = workspace.billing_checkout_session_id && workspace.billing_checkout_url
      && workspace.billing_checkout_plan === plan
      && Date.now() - new Date(workspace.billing_checkout_started_at).getTime() < 23 * 60 * 60_000;
    if (pendingFresh) {
      session = { id: workspace.billing_checkout_session_id, url: workspace.billing_checkout_url };
      reused = true;
    } else {
      const params = {
        mode: "subscription",
        "line_items[0][price]": stripePrices[plan],
        "line_items[0][quantity]": "1",
        client_reference_id: req.user.organization_id,
        "metadata[organization_id]": req.user.organization_id,
        "metadata[plan]": plan,
        "subscription_data[metadata][organization_id]": req.user.organization_id,
        "subscription_data[metadata][plan]": plan,
        success_url: `${publicUrl}/app?billing=success`,
        cancel_url: `${publicUrl}/app?billing=cancelled`,
        allow_promotion_codes: "true"
      };
      if (workspace.billing_customer_id) params.customer = workspace.billing_customer_id;
      else params.customer_email = req.user.email;
      const bucket = Math.floor(Date.now() / (23 * 60 * 60_000));
      session = await stripeRequest("checkout/sessions", params, { idempotencyKey: `felania_checkout_${req.user.organization_id}_${plan}_${bucket}` });
      await client.query(
        `UPDATE organizations SET billing_checkout_session_id=$1,billing_checkout_url=$2,
           billing_checkout_plan=$3,billing_checkout_started_at=now() WHERE id=$4`,
        [session.id, session.url, plan, req.user.organization_id]
      );
    }
    await client.query("COMMIT");
  } catch (error) {
    await client.query("ROLLBACK").catch(() => {});
    throw error;
  } finally {
    client.release();
  }
  await audit(req.user.organization_id, "user", req.user.id, "billing.checkout_started", "organization", req.user.organization_id, { plan });
  res.json({ url: session.url, reused });
});

app.post("/api/billing/portal", requireUser, async (req, res) => {
  if (edition === "community") return unavailableInCommunity(res);
  if (req.user.role !== "owner") throw inputError("Owner access is required", 403);
  const workspace = await workspaceFor(req.user.organization_id);
  if (!workspace.billing_customer_id) throw inputError("No billing account exists yet", 404);
  const session = await stripeRequest("billing_portal/sessions", { customer: workspace.billing_customer_id, return_url: `${publicUrl}/app` });
  res.json({ url: session.url });
});

app.get("/api/api-keys", requireUser, async (req, res) => {
  const result = await pool.query(
    `SELECT id, name, key_prefix, last_used_at, created_at
     FROM api_keys WHERE organization_id = $1 AND revoked_at IS NULL ORDER BY created_at DESC`,
    [req.user.organization_id]
  );
  res.json({ apiKeys: result.rows });
});

app.post("/api/api-keys", requireUser, async (req, res) => {
  if (req.user.role !== "owner") throw inputError("Owner access is required", 403);
  const name = String(req.body?.name || "").trim();
  if (name.length < 2 || name.length > 60) throw inputError("Key name must be 2-60 characters");
  const token = `fla_${crypto.randomBytes(28).toString("base64url")}`;
  const keyId = id("key");
  const keyPrefix = `${token.slice(0, 12)}…`;
  const result = await pool.query(
    `INSERT INTO api_keys (id, organization_id, name, key_prefix, key_hash)
     VALUES ($1, $2, $3, $4, $5)
     RETURNING id, name, key_prefix, created_at`,
    [keyId, req.user.organization_id, name, keyPrefix, tokenHash(token)]
  );
  await audit(req.user.organization_id, "user", req.user.id, "api_key.created", "api_key", keyId, { name, keyPrefix });
  res.status(201).json({ apiKey: result.rows[0], token });
});

app.delete("/api/api-keys/:id", requireUser, async (req, res) => {
  if (req.user.role !== "owner") throw inputError("Owner access is required", 403);
  const result = await pool.query(
    `UPDATE api_keys SET revoked_at = now()
     WHERE id = $1 AND organization_id = $2 AND revoked_at IS NULL RETURNING id`,
    [req.params.id, req.user.organization_id]
  );
  if (!result.rowCount) return res.status(404).json({ error: "API key not found" });
  await audit(req.user.organization_id, "user", req.user.id, "api_key.revoked", "api_key", req.params.id);
  res.json({ ok: true });
});

app.use("/api/v1", (req, res, next) => {
  res.setHeader("Access-Control-Allow-Origin", "*");
  res.setHeader("Access-Control-Allow-Headers", "Authorization, Content-Type");
  res.setHeader("Access-Control-Allow-Methods", "GET, POST, PATCH, DELETE, OPTIONS");
  if (req.method === "OPTIONS") return res.sendStatus(204);
  next();
});

app.get("/api/v1", (_req, res) => {
  res.json({ name: "Felania Edge Platform API", version: "v1", documentation: `${publicUrl}/docs`, openapi: `${publicUrl}/api/openapi.json` });
});

app.get("/api/v1/summary", requireApiKey, async (req, res) => {
  res.json(await summaryFor(req.apiKey.organization_id));
});

app.get("/api/v1/devices", requireApiKey, async (req, res) => {
  res.json({ devices: await devicesFor(req.apiKey.organization_id) });
});

app.get("/api/v1/devices/archived", requireApiKey, async (req, res) => {
  res.json({ devices: await archivedDevicesFor(req.apiKey.organization_id) });
});

app.post("/api/v1/devices", requireApiKey, async (req, res) => {
  res.status(201).json(await createDeviceFor(req.apiKey.organization_id, req.body, { type: "api_key", id: req.apiKey.id }));
});

app.get("/api/v1/devices/:id", requireApiKey, async (req, res) => {
  const device = await deviceFor(req.apiKey.organization_id, req.params.id);
  if (!device) return res.status(404).json({ error: "Device not found" });
  res.json({ device });
});

app.get("/api/v1/devices/:id/telemetry", requireApiKey, async (req, res) => {
  const device = await deviceFor(req.apiKey.organization_id, req.params.id);
  if (!device) return res.status(404).json({ error: "Device not found" });
  res.json({ telemetry: await telemetryFor(req.apiKey.organization_id, req.params.id) });
});

app.get("/api/v1/devices/:id/detail", requireApiKey, async (req, res) => {
  const detail = await deviceDetailFor(req.apiKey.organization_id, req.params.id, String(req.query.range || "24h"));
  if (!detail) return res.status(404).json({ error: "Device not found" });
  res.json(detail);
});

app.get("/api/v1/releases", requireApiKey, async (req, res) => {
  const [deployments, applications] = await Promise.all([releasesFor(req.apiKey.organization_id), applicationsFor(req.apiKey.organization_id)]);
  res.json({ deployments, applications, latestAgentVersion });
});

app.post("/api/v1/releases/preflight", requireApiKey, async (req, res) => {
  res.json(await releasePreflightFor(req.apiKey.organization_id, req.body));
});

app.get("/api/v1/runbooks", requireApiKey, async (req, res) => {
  const [runbooks, runs] = await Promise.all([runbooksFor(req.apiKey.organization_id), runbookRunsFor(req.apiKey.organization_id)]);
  res.json({ runbooks, runs });
});

app.post("/api/v1/runbooks/:id/run", requireApiKey, async (req, res) => {
  await assertWorkspaceCanWrite(req.apiKey.organization_id);
  const runId = await createRunbookRunFor(req.apiKey.organization_id, req.params.id, req.body, { type: "api_key", id: req.apiKey.id });
  await processRunbookCycle();
  res.status(201).json({ run: (await runbookRunsFor(req.apiKey.organization_id, runId))[0] });
});

app.get("/api/v1/runbook-runs/:id", requireApiKey, async (req, res) => {
  const run = (await runbookRunsFor(req.apiKey.organization_id, req.params.id))[0];
  if (!run) throw inputError("Runbook run not found", 404);
  res.json({ run });
});

app.post("/api/v1/runbook-runs/:id/cancel", requireApiKey, async (req, res) => {
  await assertWorkspaceCanWrite(req.apiKey.organization_id);
  await cancelRunbookRunFor(req.apiKey.organization_id, req.params.id, { type: "api_key", id: req.apiKey.id });
  await processRunbookCycle();
  res.json({ run: (await runbookRunsFor(req.apiKey.organization_id, req.params.id))[0] });
});

app.get("/api/v1/blueprints", requireApiKey, async (req, res) => {
  res.json({ blueprints: await blueprintsFor(req.apiKey.organization_id) });
});

app.post("/api/v1/blueprints/:id/preview", requireApiKey, async (req, res) => {
  res.json(await previewBlueprintFor(req.apiKey.organization_id, req.params.id, req.body));
});

app.post("/api/v1/blueprints/:id/deploy", requireApiKey, async (req, res) => {
  await assertWorkspaceCanWrite(req.apiKey.organization_id);
  const created = await deployBlueprintFor(req.apiKey.organization_id, req.params.id, req.body, { type: "api_key", id: req.apiKey.id });
  await processDeploymentCycle();
  res.status(201).json({ deployment: (await releasesFor(req.apiKey.organization_id)).find((item) => item.id === created.deploymentId) });
});

app.post("/api/v1/releases", requireApiKey, async (req, res) => {
  await assertWorkspaceCanWrite(req.apiKey.organization_id);
  const created = await createReleaseDeploymentFor(req.apiKey.organization_id, req.body, { type: "api_key", id: req.apiKey.id });
  await processDeploymentCycle();
  const deployment = (await releasesFor(req.apiKey.organization_id)).find((item) => item.id === created.deploymentId);
  res.status(201).json({ deployment });
});

app.post("/api/v1/releases/:id/redeploy", requireApiKey, async (req, res) => {
  await assertWorkspaceCanWrite(req.apiKey.organization_id);
  const created = await redeployReleaseFor(req.apiKey.organization_id, req.params.id, req.body, { type: "api_key", id: req.apiKey.id });
  await processDeploymentCycle();
  res.status(201).json({ deployment: (await releasesFor(req.apiKey.organization_id)).find((item) => item.id === created.deploymentId) });
});

app.post("/api/v1/releases/:id/archive", requireApiKey, async (req, res) => {
  await assertWorkspaceCanWrite(req.apiKey.organization_id);
  res.json({ release: await archiveReleaseFor(req.apiKey.organization_id, req.params.id, { type: "api_key", id: req.apiKey.id }) });
});

app.post("/api/v1/applications/:slug/actions", requireApiKey, async (req, res) => {
  await assertWorkspaceCanWrite(req.apiKey.organization_id);
  const commands = await queueApplicationLifecycleFor(req.apiKey.organization_id, req.params.slug, req.body, { type: "api_key", id: req.apiKey.id });
  res.status(201).json({ commands });
});

app.get("/api/v1/registry-credentials/:id/catalog", requireApiKey, async (req, res) => {
  res.json(await registryCatalogFor(req.apiKey.organization_id, req.params.id, req.query));
});

app.get("/api/v1/registry-credentials", requireApiKey, async (req, res) => {
  const credentials = await deploymentCredentialsFor(req.apiKey.organization_id);
  res.json({ registryCredentials: credentials.registryCredentials });
});

app.get("/api/v1/registry-credentials/:id/tags", requireApiKey, async (req, res) => {
  res.json(await registryTagsFor(req.apiKey.organization_id, req.params.id, req.query));
});

app.get("/api/v1/registry-credentials/:id/images/inspect", requireApiKey, async (req, res) => {
  res.json(await registryImageFor(req.apiKey.organization_id, req.params.id, req.query));
});

app.post("/api/v1/deployments/:id/cancel", requireApiKey, async (req, res) => {
  await assertWorkspaceCanWrite(req.apiKey.organization_id);
  await cancelDeploymentFor(req.apiKey.organization_id, req.params.id, { type: "api_key", id: req.apiKey.id });
  res.json({ deployment: (await releasesFor(req.apiKey.organization_id)).find((item) => item.id === req.params.id) });
});

app.post("/api/v1/deployments/:id/retry", requireApiKey, async (req, res) => {
  await assertWorkspaceCanWrite(req.apiKey.organization_id);
  await retryDeploymentFor(req.apiKey.organization_id, req.params.id, { type: "api_key", id: req.apiKey.id });
  res.json({ deployment: (await releasesFor(req.apiKey.organization_id)).find((item) => item.id === req.params.id) });
});

app.post("/api/v1/deployments/:id/rollback", requireApiKey, async (req, res) => {
  await assertWorkspaceCanWrite(req.apiKey.organization_id);
  await rollbackDeploymentFor(req.apiKey.organization_id, req.params.id, { type: "api_key", id: req.apiKey.id });
  res.json({ deployment: (await releasesFor(req.apiKey.organization_id)).find((item) => item.id === req.params.id) });
});

app.patch("/api/v1/devices/:id/update-policy", requireApiKey, async (req, res) => {
  await assertWorkspaceCanWrite(req.apiKey.organization_id);
  const mode = String(req.body?.mode || "").trim().toLowerCase();
  if (!new Set(["automatic", "manual"]).has(mode)) throw inputError("Update mode must be automatic or manual");
  const result = await pool.query(
    `UPDATE devices SET update_mode = $1
     WHERE id = $2 AND organization_id = $3 AND archived_at IS NULL
     RETURNING id, update_mode`,
    [mode, req.params.id, req.apiKey.organization_id]
  );
  if (!result.rowCount) throw inputError("Device not found", 404);
  await audit(req.apiKey.organization_id, "api_key", req.apiKey.id, "device.update_policy_changed", "device", req.params.id, { mode });
  res.json({ device: result.rows[0] });
});

app.post("/api/v1/devices/:id/commands", requireApiKey, async (req, res) => {
  await assertWorkspaceCanWrite(req.apiKey.organization_id);
  const device = await deviceFor(req.apiKey.organization_id, req.params.id);
  if (!device) throw inputError("Device not found", 404);
  const { commandType, payload } = normalizeCommand(req.body);
  const commandId = id("cmd");
  const result = await pool.query(
    `INSERT INTO device_commands (id, organization_id, device_id, command_type, payload)
     VALUES ($1, $2, $3, $4, $5::jsonb) RETURNING id, command_type, payload, status, created_at`,
    [commandId, req.apiKey.organization_id, device.id, commandType, JSON.stringify(payload)]
  );
  await audit(req.apiKey.organization_id, "api_key", req.apiKey.id, "command.queued", "device", device.id, { commandId, commandType, payload });
  res.status(201).json({ command: result.rows[0] });
});

app.get("/api/v1/devices/:id/commands", requireApiKey, async (req, res) => {
  const device = await deviceFor(req.apiKey.organization_id, req.params.id);
  if (!device) throw inputError("Device not found", 404);
  const result = await pool.query(
    `SELECT id, command_type, payload, status, created_at, claimed_at, completed_at, result, error
     FROM device_commands WHERE device_id = $1 ORDER BY created_at DESC LIMIT 100`, [device.id]
  );
  res.json({ commands: result.rows });
});

app.delete("/api/v1/devices/:id", requireApiKey, async (req, res) => {
  await assertWorkspaceCanWrite(req.apiKey.organization_id);
  res.json({ device: await archiveDeviceFor(req.apiKey.organization_id, req.params.id, { type: "api_key", id: req.apiKey.id }) });
});

app.post("/api/v1/devices/:id/restore", requireApiKey, async (req, res) => {
  await assertWorkspaceCanWrite(req.apiKey.organization_id);
  res.json(await restoreDeviceFor(req.apiKey.organization_id, req.params.id, { type: "api_key", id: req.apiKey.id }));
});

app.delete("/api/v1/devices/:id/purge", requireApiKey, async (req, res) => {
  await assertWorkspaceCanWrite(req.apiKey.organization_id);
  res.json({ device: await purgeDeviceFor(req.apiKey.organization_id, req.params.id, req.body?.confirmation, { type: "api_key", id: req.apiKey.id }) });
});

app.get("/api/openapi.json", (_req, res) => {
  res.json({
    openapi: "3.1.0",
    info: {
      title: "Felania Edge Platform API",
      version: "1.0.0",
      description: "Manage an edge fleet with Platform API keys and receive device telemetry with device tokens."
    },
    servers: [{ url: `${publicUrl}/api/v1` }],
    tags: [
      { name: "Fleet", description: "Fleet inventory and status" },
      { name: "Devices", description: "Device lifecycle and telemetry" },
      { name: "Operations", description: "Allowlisted remote device operations" },
      { name: "Releases", description: "Guarded Docker Compose application rollouts" },
      { name: "Blueprints", description: "Validated, versioned application deployment templates" },
      { name: "Applications", description: "Audited workload lifecycle control" },
      { name: "Registries", description: "Verified private Registry V2 catalogs, tags, manifests and immutable digests" },
      { name: "Runbooks", description: "Validated multi-step operational automation" },
      { name: "Ingest", description: "Device-to-cloud telemetry ingestion" },
      { name: "Agent", description: "Felania Agent control plane" }
    ],
    components: {
      securitySchemes: {
        platformKey: { type: "http", scheme: "bearer", bearerFormat: "fla_...", description: "Platform API key created in the Felania console" },
        deviceToken: { type: "http", scheme: "bearer", bearerFormat: "fle_...", description: "Per-device enrollment token returned when creating a device" }
      },
      schemas: {
        DeviceInput: {
          type: "object", required: ["name"],
          properties: {
            name: { type: "string", example: "warehouse-gateway-01" },
            site: { type: "string", example: "Frankfurt warehouse" },
            kind: { type: "string", enum: ["linux", "openwrt", "esp32", "gateway", "other"] }
          }
        },
        Heartbeat: {
          type: "object",
          properties: {
            status: { type: "string", enum: ["online", "warning"] },
            version: { type: "string", example: "1.8.0" },
            metrics: {
              type: "object",
              properties: {
                cpu: { type: "number", minimum: 0, maximum: 100 },
                memory: { type: "number", minimum: 0, maximum: 100 },
                disk: { type: "number", minimum: 0, maximum: 100 },
                rssi: { type: "integer", minimum: -150, maximum: 10 },
                latency: { type: "number", minimum: 0, maximum: 120000 }
              }
            },
            metadata: { type: "object", additionalProperties: true, properties: { platform: { type: "string", example: "linux" }, architecture: { type: "string", example: "aarch64" }, containerPlatform: { type: "string", example: "linux/arm64" } } }
          }
        },
        CommandInput: {
          type: "object", required: ["commandType"],
          properties: {
            commandType: { type: "string", enum: ["collect_diagnostics", "list_services", "service_status", "service_logs", "restart_service", "network_check", "reboot", "set_agent_interval", "update_agent"] },
            service: { type: "string", description: "Required for service_status, service_logs and restart_service" },
            lines: { type: "integer", minimum: 20, maximum: 200, description: "Optional line count for service_logs" },
            target: { type: "string", description: "Required hostname or IP address for network_check" },
            interval: { type: "integer", minimum: 15, maximum: 3600, description: "Required for set_agent_interval" }
          }
        },
        ReleaseInput: {
          type: "object", required: ["applicationName", "version", "composeYaml", "deviceIds"],
          properties: {
            applicationName: { type: "string", example: "Media Control" },
            version: { type: "string", example: "2.4.0" },
            composeYaml: { type: "string", description: "Docker Compose YAML, maximum 96 KB" },
            healthTarget: { type: "string", example: "http://127.0.0.1:8080/health", description: "Optional localhost HTTP health URL" },
            registryCredentialId: { type: "string", description: "Optional private-registry credential ID created in the console" },
            strategy: { type: "string", enum: ["canary", "all_at_once"], default: "canary" },
            deviceIds: { type: "array", minItems: 1, maxItems: 300, items: { type: "string" } }
          }
        },
        BlueprintDeployInput: {
          type: "object", required: ["version", "values", "deviceIds"],
          properties: {
            applicationName: { type: "string", description: "Optional application name override" },
            version: { type: "string", example: "2.3.2" },
            values: { type: "object", additionalProperties: { type: "string" }, description: "Values declared by the selected Blueprint. Secret values are encrypted and excluded from rendered Compose." },
            registryCredentialId: { type: "string", description: "Optional private-registry credential ID" },
            strategy: { type: "string", enum: ["canary", "all_at_once"], default: "canary" },
            deviceIds: { type: "array", minItems: 1, maxItems: 300, items: { type: "string" } }
          }
        },
        BlueprintPreviewInput: {
          type: "object", required: ["values"],
          properties: {
            applicationName: { type: "string" },
            version: { type: "string" },
            values: { type: "object", additionalProperties: { type: "string" } }
          }
        },
        ReleaseRedeployInput: {
          type: "object", required: ["deviceIds"],
          properties: {
            strategy: { type: "string", enum: ["canary", "all_at_once"], default: "canary" },
            deviceIds: { type: "array", minItems: 1, maxItems: 300, items: { type: "string" } }
          }
        },
        ApplicationActionInput: {
          type: "object", required: ["action", "deviceIds"],
          properties: {
            action: { type: "string", enum: ["stop", "start", "restart", "uninstall", "purge"] },
            deviceIds: { type: "array", minItems: 1, maxItems: 300, items: { type: "string" } },
            confirmation: { type: "string", description: "Required for purge and must exactly match the application slug" }
          }
        },
        RunbookRunInput: {
          type: "object", required: ["deviceIds"],
          properties: {
            parameters: { type: "object", additionalProperties: { type: "string" }, description: "Values declared by the selected Runbook" },
            strategy: { type: "string", enum: ["canary", "all_at_once"], default: "canary" },
            deviceIds: { type: "array", minItems: 1, maxItems: 300, items: { type: "string" } }
          }
        },
        Error: { type: "object", properties: { error: { type: "string" } } }
      }
    },
    paths: {
      "/summary": {
        get: { tags: ["Fleet"], summary: "Get fleet summary", security: [{ platformKey: [] }], responses: { "200": { description: "Fleet totals by state" }, "401": { description: "Invalid API key" } } }
      },
      "/devices": {
        get: { tags: ["Devices"], summary: "List devices", security: [{ platformKey: [] }], responses: { "200": { description: "Device inventory" } } },
        post: {
          tags: ["Devices"], summary: "Create and enroll a device", security: [{ platformKey: [] }],
          requestBody: { required: true, content: { "application/json": { schema: { $ref: "#/components/schemas/DeviceInput" } } } },
          responses: { "201": { description: "Device and one-time device token" }, "409": { description: "Device name already exists" } }
        }
      },
      "/devices/archived": {
        get: { tags: ["Devices"], summary: "List archived device identities", description: "Returns retained identities and whether each can be permanently purged without deleting deployment, Runbook or command history.", security: [{ platformKey: [] }], responses: { "200": { description: "Archived device inventory" } } }
      },
      "/devices/{id}": {
        get: { tags: ["Devices"], summary: "Get one device", security: [{ platformKey: [] }], parameters: [{ name: "id", in: "path", required: true, schema: { type: "string" } }], responses: { "200": { description: "Device details" }, "404": { description: "Not found" } } },
        delete: { tags: ["Devices"], summary: "Archive a device", description: "Invalidates the device token and preserves history. Active deployments, Runbooks and commands block the request.", security: [{ platformKey: [] }], parameters: [{ name: "id", in: "path", required: true, schema: { type: "string" } }], responses: { "200": { description: "Archived" }, "404": { description: "Not found" }, "409": { description: "Device has active work" } } }
      },
      "/devices/{id}/restore": {
        post: { tags: ["Devices"], summary: "Restore an archived identity", description: "Returns the device and a new one-time fle_ token. The previous token stays invalid.", security: [{ platformKey: [] }], parameters: [{ name: "id", in: "path", required: true, schema: { type: "string" } }], responses: { "200": { description: "Restored device and rotated token" }, "404": { description: "Archived identity not found" } } }
      },
      "/devices/{id}/purge": {
        delete: { tags: ["Devices"], summary: "Permanently purge an unused archived identity", description: "Rejected when the device has deployment, Runbook or command history. The body confirmation must exactly match the device name.", security: [{ platformKey: [] }], parameters: [{ name: "id", in: "path", required: true, schema: { type: "string" } }], requestBody: { required: true, content: { "application/json": { schema: { type: "object", required: ["confirmation"], properties: { confirmation: { type: "string" } } } } } }, responses: { "200": { description: "Permanently purged" }, "409": { description: "Audit history requires archive retention" } } }
      },
      "/devices/{id}/telemetry": {
        get: { tags: ["Devices"], summary: "Get the latest 100 telemetry points", security: [{ platformKey: [] }], parameters: [{ name: "id", in: "path", required: true, schema: { type: "string" } }], responses: { "200": { description: "Telemetry in chronological order" } } }
      },
      "/devices/{id}/detail": {
        get: { tags: ["Devices"], summary: "Get health history and the incident timeline for one device", description: "Returns bucketed CPU, memory, disk and latency samples plus alerts, recoveries, direct commands, Runbooks and deployments for one active device.", security: [{ platformKey: [] }], parameters: [{ name: "id", in: "path", required: true, schema: { type: "string" } }, { name: "range", in: "query", schema: { type: "string", enum: ["1h", "24h", "7d"], default: "24h" } }], responses: { "200": { description: "Device detail, aggregated telemetry and operational evidence" }, "404": { description: "Not found" } } }
      },
      "/devices/{id}/update-policy": {
        patch: { tags: ["Operations"], summary: "Set automatic or manual agent updates", security: [{ platformKey: [] }], parameters: [{ name: "id", in: "path", required: true, schema: { type: "string" } }], requestBody: { required: true, content: { "application/json": { schema: { type: "object", required: ["mode"], properties: { mode: { type: "string", enum: ["automatic", "manual"] } } } } } }, responses: { "200": { description: "Update policy changed" }, "404": { description: "Not found" } } }
      },
      "/devices/{id}/commands": {
        get: { tags: ["Operations"], summary: "List recent device commands", security: [{ platformKey: [] }], parameters: [{ name: "id", in: "path", required: true, schema: { type: "string" } }], responses: { "200": { description: "Command history and results" } } },
        post: { tags: ["Operations"], summary: "Queue an allowlisted operation", security: [{ platformKey: [] }], parameters: [{ name: "id", in: "path", required: true, schema: { type: "string" } }], requestBody: { required: true, content: { "application/json": { schema: { $ref: "#/components/schemas/CommandInput" } } } }, responses: { "201": { description: "Command queued" } } }
      },
      "/releases": {
        get: { tags: ["Releases"], summary: "List deployments, application inventory and version drift", security: [{ platformKey: [] }], responses: { "200": { description: "Recent deployments and per-device application state" } } },
        post: { tags: ["Releases"], summary: "Create a Docker Compose release and start rollout", security: [{ platformKey: [] }], requestBody: { required: true, content: { "application/json": { schema: { $ref: "#/components/schemas/ReleaseInput" } } } }, responses: { "201": { description: "Deployment created" }, "400": { description: "Invalid or incompatible release" } } }
      },
      "/releases/preflight": {
        post: { tags: ["Releases"], summary: "Inspect and pin release images without deploying", description: "Resolves selected-registry tags to immutable digests, compares manifest platforms with target device platforms and returns per-device blockers plus pinned Compose.", security: [{ platformKey: [] }], requestBody: { required: true, content: { "application/json": { schema: { $ref: "#/components/schemas/ReleaseInput" } } } }, responses: { "200": { description: "Image metadata, pinned Compose and per-device compatibility" }, "400": { description: "Invalid release, image or registry response" } } }
      },
      "/blueprints": {
        get: { tags: ["Blueprints"], summary: "List available application Blueprints", security: [{ platformKey: [] }], responses: { "200": { description: "Ready and Draft Blueprints with variables and readiness blockers" } } }
      },
      "/blueprints/{id}/preview": {
        post: { tags: ["Blueprints"], summary: "Validate and render a Blueprint without deploying", security: [{ platformKey: [] }], parameters: [{ name: "id", in: "path", required: true, schema: { type: "string" } }], requestBody: { required: true, content: { "application/json": { schema: { $ref: "#/components/schemas/BlueprintPreviewInput" } } } }, responses: { "200": { description: "Rendered Compose, health target and configured secret names" }, "400": { description: "Invalid variable value" }, "404": { description: "Blueprint not found" } } }
      },
      "/blueprints/{id}/deploy": {
        post: { tags: ["Blueprints"], summary: "Create a guarded release from a Ready Blueprint", security: [{ platformKey: [] }], parameters: [{ name: "id", in: "path", required: true, schema: { type: "string" } }], requestBody: { required: true, content: { "application/json": { schema: { $ref: "#/components/schemas/BlueprintDeployInput" } } } }, responses: { "201": { description: "Deployment created" }, "400": { description: "Invalid variables or incompatible targets" }, "409": { description: "Blueprint is Draft or another release is active" } } }
      },
      "/releases/{id}/redeploy": {
        post: { tags: ["Releases"], summary: "Deploy a stored release as a new guarded rollout", security: [{ platformKey: [] }], parameters: [{ name: "id", in: "path", required: true, schema: { type: "string" } }], requestBody: { required: true, content: { "application/json": { schema: { $ref: "#/components/schemas/ReleaseRedeployInput" } } } }, responses: { "201": { description: "Deployment created with a new protected snapshot" }, "404": { description: "Release not found or archived" }, "409": { description: "Another application rollout is active" } } }
      },
      "/releases/{id}/archive": {
        post: { tags: ["Releases"], summary: "Archive a release while preserving its audit history", security: [{ platformKey: [] }], parameters: [{ name: "id", in: "path", required: true, schema: { type: "string" } }], responses: { "200": { description: "Release archived" }, "404": { description: "Release not found or already archived" }, "409": { description: "Release has an active deployment" } } }
      },
      "/applications/{slug}/actions": {
        post: { tags: ["Applications"], summary: "Queue an audited application lifecycle action", description: "Stop, start, restart, uninstall while preserving volumes, or purge after exact slug confirmation.", security: [{ platformKey: [] }], parameters: [{ name: "slug", in: "path", required: true, schema: { type: "string" } }], requestBody: { required: true, content: { "application/json": { schema: { $ref: "#/components/schemas/ApplicationActionInput" } } } }, responses: { "201": { description: "One command queued per selected device" }, "400": { description: "Invalid action or purge confirmation" }, "404": { description: "Application or target not found" }, "409": { description: "An application rollout is active" } } }
      },
      "/registry-credentials": {
        get: { tags: ["Registries"], summary: "List private registry identities", description: "Returns names, hosts and usernames. Encrypted passwords and tokens are never returned.", security: [{ platformKey: [] }], responses: { "200": { description: "Non-secret registry credential list" } } }
      },
      "/registry-credentials/{id}/catalog": {
        get: { tags: ["Registries"], summary: "Browse Registry V2 repositories", description: "Proxies a bounded, HTTPS-only page from /v2/_catalog without exposing the saved credential.", security: [{ platformKey: [] }], parameters: [{ name: "id", in: "path", required: true, schema: { type: "string" } }, { name: "limit", in: "query", schema: { type: "integer", minimum: 1, maximum: 200, default: 100 } }, { name: "last", in: "query", schema: { type: "string" } }], responses: { "200": { description: "Repository page and next cursor" }, "400": { description: "Credential rejected or unsafe target" }, "502": { description: "Registry unavailable or invalid response" } } }
      },
      "/registry-credentials/{id}/tags": {
        get: { tags: ["Registries"], summary: "List tags for one Registry V2 repository", security: [{ platformKey: [] }], parameters: [{ name: "id", in: "path", required: true, schema: { type: "string" } }, { name: "repository", in: "query", required: true, schema: { type: "string" } }, { name: "limit", in: "query", schema: { type: "integer", minimum: 1, maximum: 200, default: 100 } }, { name: "last", in: "query", schema: { type: "string" } }], responses: { "200": { description: "Tags, complete image references and next cursor" }, "400": { description: "Invalid repository or credential" }, "502": { description: "Registry unavailable or invalid response" } } }
      },
      "/registry-credentials/{id}/images/inspect": {
        get: { tags: ["Registries"], summary: "Inspect one image manifest", description: "Returns its immutable digest, pinned reference, media type, size, creation time when available and normalized OS/architecture platforms.", security: [{ platformKey: [] }], parameters: [{ name: "id", in: "path", required: true, schema: { type: "string" } }, { name: "repository", in: "query", required: true, schema: { type: "string" } }, { name: "reference", in: "query", required: true, schema: { type: "string", description: "Tag or sha256 digest" } }], responses: { "200": { description: "Registry image intelligence" }, "400": { description: "Invalid reference or rejected credential" }, "502": { description: "Registry manifest unavailable or invalid" } } }
      },
      "/runbooks": {
        get: { tags: ["Runbooks"], summary: "List Runbooks and recent execution history", security: [{ platformKey: [] }], responses: { "200": { description: "System and workspace Runbooks plus recent runs" } } }
      },
      "/runbooks/{id}/run": {
        post: { tags: ["Runbooks"], summary: "Start a validated Runbook", description: "Steps execute sequentially. Canary strategy completes the first target before queueing the remaining fleet.", security: [{ platformKey: [] }], parameters: [{ name: "id", in: "path", required: true, schema: { type: "string" } }], requestBody: { required: true, content: { "application/json": { schema: { $ref: "#/components/schemas/RunbookRunInput" } } } }, responses: { "201": { description: "Runbook started" }, "400": { description: "Invalid parameter or target selection" }, "409": { description: "A selected device already has an active Runbook" } } }
      },
      "/runbook-runs/{id}": {
        get: { tags: ["Runbooks"], summary: "Read a Runbook transcript", security: [{ platformKey: [] }], parameters: [{ name: "id", in: "path", required: true, schema: { type: "string" } }], responses: { "200": { description: "Run, targets, sequential steps and bounded output" }, "404": { description: "Run not found" } } }
      },
      "/runbook-runs/{id}/cancel": {
        post: { tags: ["Runbooks"], summary: "Cancel an active Runbook", description: "A claimed step finishes, but Felania queues no additional steps or fleet phases.", security: [{ platformKey: [] }], parameters: [{ name: "id", in: "path", required: true, schema: { type: "string" } }], responses: { "200": { description: "Cancellation requested" }, "409": { description: "Run is not active" } } }
      },
      "/deployments/{id}/cancel": {
        post: { tags: ["Releases"], summary: "Cancel an active rollout and recover completed targets", security: [{ platformKey: [] }], parameters: [{ name: "id", in: "path", required: true, schema: { type: "string" } }], responses: { "200": { description: "Cancellation requested" }, "409": { description: "Deployment is not active" } } }
      },
      "/deployments/{id}/retry": {
        post: { tags: ["Releases"], summary: "Retry a failed, cancelled or rolled-back release", security: [{ platformKey: [] }], parameters: [{ name: "id", in: "path", required: true, schema: { type: "string" } }], responses: { "200": { description: "Release retry queued with its original protected snapshot" }, "409": { description: "Deployment cannot be retried" } } }
      },
      "/deployments/{id}/rollback": {
        post: { tags: ["Releases"], summary: "Manually roll back a successful release", security: [{ platformKey: [] }], parameters: [{ name: "id", in: "path", required: true, schema: { type: "string" } }], responses: { "200": { description: "Fleet rollback queued" }, "409": { description: "Deployment is not successful" } } }
      },
      "/ingest/heartbeat": {
        post: {
          tags: ["Ingest"], summary: "Send a device heartbeat", security: [{ deviceToken: [] }],
          requestBody: { required: true, content: { "application/json": { schema: { $ref: "#/components/schemas/Heartbeat" } } } },
          responses: { "200": { description: "Heartbeat accepted" }, "401": { description: "Invalid device token" }, "429": { description: "More than one heartbeat per second" } }
        }
      }
    }
  });
});

app.get("/api/v1/agent/config", requireDevice, async (req, res) => {
  res.json({
    device: { id: req.device.id, name: req.device.name, site: req.device.site, kind: req.device.kind },
    heartbeatInterval: 30,
    commandPollInterval: 10,
    allowedCommands: allowedAgentCommands,
    agentUpdate: {
      version: latestAgentVersion,
      sha256: agentScriptSha256,
      path: "/downloads/felania-agent.sh",
      mode: req.device.update_mode
    }
  });
});

app.post("/api/v1/agent/commands/claim", requireDevice, async (req, res) => {
  const client = await pool.connect();
  let command = null;
  try {
    await client.query("BEGIN");
    const result = await client.query(
      `SELECT id, command_type, payload FROM device_commands
       WHERE device_id = $1 AND status = 'queued' ORDER BY created_at
       FOR UPDATE SKIP LOCKED LIMIT 1`,
      [req.device.id]
    );
    if (!result.rowCount) {
      await client.query("COMMIT");
      return res.status(204).end();
    }
    command = result.rows[0];
    await client.query("UPDATE device_commands SET status = 'running', claimed_at = now() WHERE id = $1", [command.id]);
    await client.query("COMMIT");
  } catch (error) {
    await client.query("ROLLBACK").catch(() => {});
    throw error;
  } finally {
    client.release();
  }
  await audit(req.device.organization_id, "device", req.device.id, "command.claimed", "command", command.id, { commandType: command.command_type });
  res.json({ command: { id: command.id, commandType: command.command_type, payload: command.payload } });
});

app.get("/api/v1/agent/commands/:id/deploy-config", requireDevice, async (req, res) => {
  const commandResult = await pool.query(
    `UPDATE device_commands c SET protected_config_delivered_at = now()
     FROM deployment_targets dt
     JOIN deployment_protected_configs pc
       ON pc.deployment_id = dt.deployment_id AND pc.device_id = dt.device_id
     WHERE c.id = $1 AND c.device_id = $2 AND c.organization_id = $3
       AND c.command_type = 'deploy_release' AND c.status = 'running'
       AND c.protected_config_delivered_at IS NULL AND dt.command_id = c.id
     RETURNING c.payload, pc.config_ciphertext`,
    [req.params.id, req.device.id, req.device.organization_id]
  );
  if (!commandResult.rowCount) throw inputError("Protected deployment configuration is unavailable or was already delivered", 409);
  const payload = commandResult.rows[0].payload || {};
  const applicationSlug = String(payload.applicationSlug || "");
  const protectedConfig = decryptConfig(commandResult.rows[0].config_ciphertext);
  const environment = protectedConfig.environment && typeof protectedConfig.environment === "object" ? protectedConfig.environment : {};
  const registry = protectedConfig.registry && typeof protectedConfig.registry === "object" ? protectedConfig.registry : null;
  res.setHeader("Cache-Control", "no-store, max-age=0");
  res.setHeader("Pragma", "no-cache");
  await audit(req.device.organization_id, "device", req.device.id, "deployment.config_delivered", "command", req.params.id, { applicationSlug, secretCount: Object.keys(environment).length, registryHost: registry?.host || null });
  res.json({ environment, registry });
});

app.post("/api/v1/agent/commands/:id/complete", requireDevice, async (req, res) => {
  const success = req.body?.success === true;
  const resultText = String(req.body?.result || "").slice(0, 16_000);
  const errorText = String(req.body?.error || "").slice(0, 2_000);
  const result = await pool.query(
    `UPDATE device_commands SET status = $1, completed_at = now(), result = $2, error = $3
     WHERE id = $4 AND device_id = $5 AND status = 'running'
     RETURNING id, command_type`,
    [success ? "succeeded" : "failed", success ? resultText : null, success ? null : (errorText || "Command failed"), req.params.id, req.device.id]
  );
  if (!result.rowCount) throw inputError("Running command not found", 404);
  await audit(req.device.organization_id, "device", req.device.id, success ? "command.succeeded" : "command.failed", "command", req.params.id, { commandType: result.rows[0].command_type });
  res.json({ ok: true });
});

const heartbeatWindow = new Map();
async function handleHeartbeat(req, res) {
  const device = await deviceFromRequest(req);
  const deviceId = device.id;
  const lastHeartbeat = heartbeatWindow.get(deviceId) || 0;
  if (Date.now() - lastHeartbeat < 1_000) return res.status(429).json({ error: "Heartbeat rate limit exceeded" });
  heartbeatWindow.set(deviceId, Date.now());
  const version = String(req.body?.version || "unknown").slice(0, 80);
  const status = String(req.body?.status || "online") === "warning" ? "warning" : "online";
  const metrics = req.body?.metrics || {};
  const cpu = finiteNumber(metrics.cpu, 0, 100);
  const memory = finiteNumber(metrics.memory, 0, 100);
  const disk = finiteNumber(metrics.disk, 0, 100);
  const rssi = finiteNumber(metrics.rssi, -150, 10);
  const latency = finiteNumber(metrics.latency, 0, 120000);
  const metadata = typeof req.body?.metadata === "object" && req.body.metadata ? req.body.metadata : {};

  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    await client.query(
      "UPDATE devices SET status = $1, version = $2, last_seen = now(), metadata = metadata || $3::jsonb WHERE id = $4",
      [status, version, JSON.stringify(metadata), deviceId]
    );
    await client.query(
      `INSERT INTO telemetry (device_id, cpu, memory, disk, rssi, latency, payload)
       VALUES ($1, $2, $3, $4, $5, $6, $7::jsonb)`,
      [deviceId, cpu, memory, disk, rssi, latency, JSON.stringify({ status, version })]
    );
    await client.query("COMMIT");
  } catch (error) {
    await client.query("ROLLBACK");
    throw error;
  } finally {
    client.release();
  }
  res.json({ ok: true, receivedAt: new Date().toISOString() });
}

app.post("/api/ingest/heartbeat", handleHeartbeat);
app.post("/api/v1/ingest/heartbeat", handleHeartbeat);

app.get("/app", (_req, res) => res.sendFile(path.join(publicDir, "console.html")));
app.get("/login", (_req, res) => res.sendFile(path.join(publicDir, "login.html")));

app.use("/api", (_req, res) => res.status(404).json({ error: "Not found" }));
app.use((error, req, res, _next) => {
  const status = Number(error.status) || 500;
  if (status >= 500) console.error(error);
  else console.warn(`Request rejected: ${status} ${req.method} ${req.originalUrl}: ${error.message}`);
  res.status(status).json({ error: error.status ? error.message : "Unexpected server error" });
});

async function start() {
  let lastError;
  for (let attempt = 1; attempt <= 20; attempt += 1) {
    try {
      await initializeDatabase();
      app.listen(port, "0.0.0.0", () => console.log(`Felania Community listening on ${port}`));
      setInterval(async () => {
        try {
          await pool.query("DELETE FROM telemetry WHERE recorded_at < now() - ($1 * interval '1 day')", [telemetryRetentionDays]);
        } catch (error) {
          console.error(`Telemetry retention cleanup failed: ${error.message}`);
        }
      }, 6 * 60 * 60 * 1000).unref();
      setTimeout(() => processAlertCycle().catch((error) => console.error(`Initial alert cycle failed: ${error.message}`)), 5000).unref();
      setTimeout(() => processDeploymentCycle().catch((error) => console.error(`Initial deployment cycle failed: ${error.message}`)), 3000).unref();
      setTimeout(() => processRunbookCycle().catch((error) => console.error(`Initial Runbook cycle failed: ${error.message}`)), 3500).unref();
      setInterval(() => processDeploymentCycle().catch((error) => console.error(`Deployment cycle failed: ${error.message}`)), 5000).unref();
      setInterval(() => processRunbookCycle().catch((error) => console.error(`Runbook cycle failed: ${error.message}`)), 3000).unref();
      setInterval(async () => {
        try {
          await processAlertCycle();
          await pool.query(
            `UPDATE device_commands SET status = 'failed', completed_at = now(), error = 'Agent did not complete command before timeout'
             WHERE status = 'running' AND claimed_at < now() - CASE
               WHEN command_type IN ('deploy_release','rollback_release','application_lifecycle') THEN interval '30 minutes'
               ELSE interval '10 minutes' END`
          );
        } catch (error) {
          console.error(`Operations cycle failed: ${error.message}`);
        }
      }, 30_000).unref();
      return;
    } catch (error) {
      lastError = error;
      console.error(`Database initialization attempt ${attempt} failed: ${error.message}`);
      await new Promise((resolve) => setTimeout(resolve, 3000));
    }
  }
  throw lastError;
}

start().catch((error) => {
  console.error(error);
  process.exit(1);
});

async function shutdown() {
  await pool.end();
  process.exit(0);
}
process.on("SIGTERM", shutdown);
process.on("SIGINT", shutdown);
