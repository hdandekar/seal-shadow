# Database driver checks

Small programs that connect through seal-shadow with common drivers, run by
`tests/db_drivers.py` against real PostgreSQL and Redis servers. Each reads
the same environment variables and checks the same things:

1. log in with a token and see the right user and database;
2. a client-side statement timeout cancels a running query (the driver sends
   a cancel request) and the connection stays usable;
3. a wrong token gets the wrong-password error (`28P01`);
4. `SET` and `GET` through the Redis relay, connecting with `REDIS_URL`.

Inputs: `PG_HOST`, `PG_PORT`, `PG_USER`, `PG_DB`, `PG_TOKEN`, `REDIS_URL`.

| Language | PostgreSQL driver | Redis client |
| --- | --- | --- |
| Java | PostgreSQL JDBC driver | (none) |
| Go | pgx | go-redis |
| Node.js | node-postgres (`pg`); no step 2, it does not cancel on timeout | ioredis |
| .NET | Npgsql | StackExchange.Redis |
| Python | asyncpg (does not use libpq) | redis-py |
