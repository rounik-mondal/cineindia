const { Pool } = require("pg");
require("dotenv").config();

/**
 * Neon Free Tier–safe PostgreSQL Pool
 * - CommonJS compatible
 * - Does NOT crash Node on connection drops
 * - Does NOT require changes anywhere else
 */
const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: {
    rejectUnauthorized: false, // Required for Neon
  },

  // 🔑 Neon Free Tier safe values
  max: 2,                    // Keep low
  idleTimeoutMillis: 10000,  // Neon kills idle anyway
  connectionTimeoutMillis: 5000,
});

/**
 * 🚨 CRITICAL: Prevent Node.js crash on Neon disconnects
 */
pool.on("error", (err) => {
  console.error("⚠️ Neon DB connection dropped:", err.message);
  // DO NOT throw
  // DO NOT exit
});

/**
 * Optional startup check (SAFE)
 * Does NOT keep the connection open
 */
(async () => {
  try {
    await pool.query("SELECT 1");
    console.log("✅ Connected to Neon PostgreSQL Database");
  } catch (err) {
    console.log(err)
    console.error("❌ Initial DB check failed:", err.message);
  }
})();

module.exports = pool;
