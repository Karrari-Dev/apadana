package panelapi

import (
	"context"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

func TestPanelPoolTurnsJITOff(t *testing.T) {
	cfg, err := poolConfig(PGConfig{SocketDirectory: "/run/postgresql", Database: "apadana_go_test", User: "apadana_test", MaxConns: 8})
	if platformAllowed() == ErrUnsupported {
		return
	}
	if err != nil || cfg.ConnConfig.RuntimeParams["jit"] != "off" {
		t.Fatalf("panel pool jit=%q (%v)", cfg.ConnConfig.RuntimeParams["jit"], err)
	}
	file := os.Getenv("APADANA_TEST_DATABASE_URL_FILE")
	if file == "" {
		t.Skip("NOT_RUN: explicit private PostgreSQL fixture required")
	}
	raw, err := os.ReadFile(file)
	if err != nil {
		t.Fatal("private fixture unavailable")
	}
	defer clear(raw)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	show := func(params map[string]string) string {
		conn, err := pgx.ParseConfig(strings.TrimSpace(string(raw)))
		if err != nil || !regexp.MustCompile(`^apadana_go_test[A-Za-z0-9_]*$`).MatchString(conn.Database) {
			t.Fatal("refusing non-test database")
		}
		for k, v := range params {
			conn.RuntimeParams[k] = v
		}
		c, err := pgx.ConnectConfig(ctx, conn)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close(ctx)
		var value string
		if err = c.QueryRow(ctx, `SHOW jit`).Scan(&value); err != nil {
			t.Fatal(err)
		}
		return value
	}
	if got := show(nil); got != "on" {
		t.Fatalf("control: the test server default is jit=%s, want on", got)
	}
	if got := show(map[string]string{"jit": cfg.ConnConfig.RuntimeParams["jit"]}); got != "off" {
		t.Fatalf("a connection with the panel setting has jit=%s", got)
	}
}
