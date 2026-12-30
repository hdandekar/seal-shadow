"""asyncpg (does not use libpq) and redis-py through seal-shadow."""
import asyncio
import os
import sys

import asyncpg
import redis


def fail(message):
    sys.exit(f"FAIL: {message}")


async def main():
    env = os.environ
    settings = dict(host=env["PG_HOST"], port=int(env["PG_PORT"]), user=env["PG_USER"],
                    database=env["PG_DB"], ssl=False)
    want = f"{env['PG_USER']}@{env['PG_DB']}"
    conn = await asyncpg.connect(password=env["PG_TOKEN"], **settings)
    who = await conn.fetchval("select current_user || '@' || current_database()")
    if who != want:
        fail(f"connected as {who}")
    try:
        # asyncpg sends a cancel request when the timeout expires.
        await conn.execute("select pg_sleep(10)", timeout=1)
        fail("statement timeout did not cancel the query")
    except asyncio.TimeoutError:
        pass
    if await conn.fetchval("select current_user || '@' || current_database()") != want:
        fail("connection unusable after the timeout")
    await conn.close()
    print("ok: login, statement timeout")

    try:
        await asyncpg.connect(password="shd_v1_notatoken", **settings)
        fail("a wrong token was accepted")
    except asyncpg.InvalidPasswordError:
        print("ok: wrong token refused")

    r = redis.Redis.from_url(env["REDIS_URL"])
    r.set("driver-check", "python")
    if r.get("driver-check") != b"python":
        fail("redis GET gave the wrong value")
    print("ok: redis")


asyncio.run(main())
