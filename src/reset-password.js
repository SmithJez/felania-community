const bcrypt = require("bcryptjs");
const { Pool } = require("pg");

const databaseUrl = process.env.DATABASE_URL;
const email = String(process.env.RESET_EMAIL || "").trim().toLowerCase();
const password = String(process.env.RESET_PASSWORD || "");

if (!databaseUrl) throw new Error("DATABASE_URL is required");
if (!email) throw new Error("RESET_EMAIL is required");
if (password.length < 12) throw new Error("RESET_PASSWORD must contain at least 12 characters");

async function reset() {
  const pool = new Pool({ connectionString: databaseUrl });
  try {
    const passwordHash = await bcrypt.hash(password, 12);
    const result = await pool.query("UPDATE users SET password_hash = $1 WHERE email = $2 RETURNING email", [passwordHash, email]);
    if (!result.rowCount) throw new Error("User was not found");
    console.log(`Password reset for ${result.rows[0].email}`);
  } finally {
    await pool.end();
  }
}

reset().catch((error) => {
  console.error(error.message);
  process.exit(1);
});
