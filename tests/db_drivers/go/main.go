package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgconn/ctxwatch"
	"github.com/redis/go-redis/v9"
)

func main() {
	ctx := context.Background()
	url := fmt.Sprintf("postgres://%s:%s@%s:%s/%s?sslmode=disable",
		os.Getenv("PG_USER"), os.Getenv("PG_TOKEN"), os.Getenv("PG_HOST"), os.Getenv("PG_PORT"), os.Getenv("PG_DB"))
	config, err := pgx.ParseConfig(url)
	check(err)
	// Cancel timed-out queries with a cancel request instead of closing the
	// connection (pgx's default).
	config.BuildContextWatcherHandler = func(c *pgconn.PgConn) ctxwatch.Handler {
		return &pgconn.CancelRequestContextWatcherHandler{Conn: c, DeadlineDelay: 5 * time.Second}
	}
	conn, err := pgx.ConnectConfig(ctx, config)
	check(err)
	checkIdentity(ctx, conn)
	timeout, cancel := context.WithTimeout(ctx, time.Second)
	_, err = conn.Exec(timeout, "select pg_sleep(10)")
	cancel()
	var pgErr *pgconn.PgError
	if !errors.As(err, &pgErr) || pgErr.Code != "57014" {
		fail("statement timeout gave %v", err)
	}
	checkIdentity(ctx, conn)
	conn.Close(ctx)
	fmt.Println("ok: login, statement timeout")

	bad := *config
	bad.Password = "shd_v1_notatoken"
	_, err = pgx.ConnectConfig(ctx, &bad)
	if !errors.As(err, &pgErr) || pgErr.Code != "28P01" {
		fail("wrong token gave %v", err)
	}
	fmt.Println("ok: wrong token refused")

	opts, err := redis.ParseURL(os.Getenv("REDIS_URL"))
	check(err)
	rdb := redis.NewClient(opts)
	check(rdb.Set(ctx, "driver-check", "go", 0).Err())
	if got, err := rdb.Get(ctx, "driver-check").Result(); err != nil || got != "go" {
		fail("redis GET gave %q, %v", got, err)
	}
	fmt.Println("ok: redis")
}

func checkIdentity(ctx context.Context, conn *pgx.Conn) {
	var who string
	check(conn.QueryRow(ctx, "select current_user || '@' || current_database()").Scan(&who))
	if want := os.Getenv("PG_USER") + "@" + os.Getenv("PG_DB"); who != want {
		fail("connected as %s", who)
	}
}

func check(err error) {
	if err != nil {
		fail("%v", err)
	}
}

func fail(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "FAIL: "+format+"\n", args...)
	os.Exit(1)
}
