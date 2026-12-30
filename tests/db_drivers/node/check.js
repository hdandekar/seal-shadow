const { Client } = require("pg");
const Redis = require("ioredis");

const env = process.env;
const settings = { host: env.PG_HOST, port: Number(env.PG_PORT), user: env.PG_USER, database: env.PG_DB, ssl: false };

function fail(message) {
  console.error(`FAIL: ${message}`);
  process.exit(1);
}

async function main() {
  const client = new Client({ ...settings, password: env.PG_TOKEN });
  await client.connect();
  const { rows } = await client.query("select current_user || '@' || current_database() as who");
  if (rows[0].who !== `${env.PG_USER}@${env.PG_DB}`) fail(`connected as ${rows[0].who}`);
  await client.end();
  console.log("ok: login");

  const bad = new Client({ ...settings, password: "shd_v1_notatoken" });
  try {
    await bad.connect();
    fail("a wrong token was accepted");
  } catch (e) {
    if (e.code !== "28P01") fail(`wrong token gave ${e.code}: ${e.message}`);
  }
  console.log("ok: wrong token refused");

  const redis = new Redis(env.REDIS_URL);
  await redis.set("driver-check", "node");
  if ((await redis.get("driver-check")) !== "node") fail("redis GET gave the wrong value");
  redis.disconnect();
  console.log("ok: redis");
}

main().catch((e) => fail(e.stack || e));
