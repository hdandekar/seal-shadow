using Npgsql;
using StackExchange.Redis;

string Env(string name) => Environment.GetEnvironmentVariable(name)!;
void Fail(string message) { Console.Error.WriteLine($"FAIL: {message}"); Environment.Exit(1); }

var builder = new NpgsqlConnectionStringBuilder
{
    Host = Env("PG_HOST"), Port = int.Parse(Env("PG_PORT")), Username = Env("PG_USER"),
    Database = Env("PG_DB"), Password = Env("PG_TOKEN"), SslMode = SslMode.Disable,
};
var want = $"{Env("PG_USER")}@{Env("PG_DB")}";
async Task CheckIdentity(NpgsqlConnection c)
{
    await using var cmd = new NpgsqlCommand("select current_user || '@' || current_database()", c);
    var who = (string?)await cmd.ExecuteScalarAsync();
    if (who != want) Fail($"connected as {who}");
}

await using (var conn = new NpgsqlConnection(builder.ConnectionString))
{
    await conn.OpenAsync();
    await CheckIdentity(conn);
    // Npgsql sends a cancel request when CommandTimeout expires.
    await using (var sleep = new NpgsqlCommand("select pg_sleep(10)", conn) { CommandTimeout = 1 })
    {
        try { await sleep.ExecuteNonQueryAsync(); Fail("statement timeout did not cancel the query"); }
        catch (NpgsqlException e) when (e.InnerException is TimeoutException) { }
    }
    await CheckIdentity(conn);
    Console.WriteLine("ok: login, statement timeout");
}

builder.Password = "shd_v1_notatoken";
try
{
    await using var bad = new NpgsqlConnection(builder.ConnectionString);
    await bad.OpenAsync();
    Fail("a wrong token was accepted");
}
catch (PostgresException e) when (e.SqlState == "28P01") { Console.WriteLine("ok: wrong token refused"); }

// StackExchange.Redis takes "host:port,user=...,password=..." rather than a URL.
var redisUrl = new Uri(Env("REDIS_URL"));
var userInfo = redisUrl.UserInfo.Split(':', 2);
var options = ConfigurationOptions.Parse($"{redisUrl.Host}:{redisUrl.Port}");
if (userInfo[0] != "") options.User = userInfo[0];
options.Password = userInfo[1];
await using var redis = await ConnectionMultiplexer.ConnectAsync(options);
var db = redis.GetDatabase();
await db.StringSetAsync("driver-check", "dotnet");
if (await db.StringGetAsync("driver-check") != "dotnet") Fail("redis GET gave the wrong value");
Console.WriteLine("ok: redis");
