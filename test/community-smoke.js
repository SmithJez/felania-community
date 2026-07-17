const assert = require("node:assert/strict");

const baseUrl = String(process.env.BASE_URL || "http://127.0.0.1:18080").replace(/\/$/, "");
const email = process.env.ADMIN_EMAIL || "owner@example.test";
const password = process.env.ADMIN_PASSWORD || "TestPassword123456";

async function request(path, options = {}, expectedStatus = 200) {
  const response = await fetch(`${baseUrl}${path}`, options);
  const text = await response.text();
  let body = null;
  try { body = text ? JSON.parse(text) : null; } catch { body = text; }
  assert.equal(response.status, expectedStatus, `${options.method || "GET"} ${path}: ${response.status} ${text}`);
  return { response, body };
}

async function main() {
  const health = await request("/api/health");
  assert.equal(health.body.ok, true);
  assert.equal(health.body.edition, "community");

  await request("/");
  await request("/docs");
  await request("/login");
  await request("/demo");
  await request("/api/openapi.json");
  await request("/install.sh");

  const login = await request("/api/auth/login", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ email, password })
  });
  const cookie = login.response.headers.get("set-cookie")?.split(";", 1)[0];
  assert.ok(cookie?.startsWith("felania_session="), "Login did not return a session cookie");
  const authenticated = { cookie, "content-type": "application/json" };

  const me = await request("/api/me", { headers: { cookie } });
  assert.equal(me.body.edition, "community");
  assert.equal(me.body.organization.plan, "community");
  assert.equal(me.body.role, "owner");

  const blueprintCatalog = await request("/api/blueprints", { headers: { cookie } });
  assert.deepEqual(
    blueprintCatalog.body.blueprints.map((blueprint) => blueprint.id).sort(),
    ["bp_system_docker_service", "bp_system_uptime_kuma"],
    "only product-neutral system Blueprints should be seeded"
  );

  const settings = await request("/api/settings", { headers: { cookie } });
  assert.equal(settings.body.edition, "community");
  assert.deepEqual(settings.body.invitations, []);
  assert.deepEqual(settings.body.supportTickets, []);
  assert.equal(settings.body.supportEmail, null);
  assert.equal(settings.body.billingConfigured, false);

  await request("/api/auth/register", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: "{}"
  }, 403);
  await request("/api/billing/checkout", {
    method: "POST",
    headers: authenticated,
    body: JSON.stringify({ plan: "starter" })
  }, 404);
  await request("/api/settings/invitations", {
    method: "POST",
    headers: authenticated,
    body: JSON.stringify({ email: "operator@example.test", role: "operator" })
  }, 404);
  await request("/api/support/tickets", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ email: "user@example.test", subject: "Not enabled", message: "Community support is handled on GitHub.", category: "other" })
  }, 404);

  const deviceName = `smoke-${Date.now()}`;
  const created = await request("/api/devices", {
    method: "POST",
    headers: authenticated,
    body: JSON.stringify({ name: deviceName, site: "Smoke test", kind: "linux" })
  }, 201);
  assert.ok(created.body.device.id);
  assert.ok(created.body.token.startsWith("fle_"));

  const config = await request("/api/v1/agent/config", {
    headers: { authorization: `Bearer ${created.body.token}` }
  });
  assert.equal(config.body.device.name, deviceName);
  assert.equal(config.body.agentUpdate.version, "1.8.0");
  assert.match(config.body.agentUpdate.sha256, /^[a-f0-9]{64}$/);

  console.log("Felania Community smoke test passed");
}

main().catch((error) => {
  console.error(error);
  process.exit(1);
});
