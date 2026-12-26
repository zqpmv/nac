package db

import (
	"context"
	"os"
	"strings"
	"sync"
	"testing"
	"testing/fstest"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// testPool создаёт отдельную пустую базу для теста.
func testPool(t *testing.T) *pgxpool.Pool {
	t.Helper()
	url := os.Getenv("NAC_TEST_DATABASE_URL")
	if url == "" {
		if os.Getenv("CI") != "" {
			t.Fatal("NAC_TEST_DATABASE_URL is not set")
		}
		t.Skip("NAC_TEST_DATABASE_URL is not set")
	}
	ctx := context.Background()
	admin, err := pgx.Connect(ctx, url)
	if err != nil {
		t.Fatal(err)
	}
	name := pgx.Identifier{"nac_" + strings.ToLower(strings.ReplaceAll(t.Name(), "/", "_"))}.Sanitize()
	for _, q := range []string{"DROP DATABASE IF EXISTS " + name + " WITH (FORCE)", "CREATE DATABASE " + name} {
		if _, err := admin.Exec(ctx, q); err != nil {
			t.Fatal(err)
		}
	}
	cfg, err := pgxpool.ParseConfig(url)
	if err != nil {
		t.Fatal(err)
	}
	cfg.ConnConfig.Database = strings.Trim(name, `"`)
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		pool.Close()
		if _, err := admin.Exec(ctx, "DROP DATABASE "+name+" WITH (FORCE)"); err != nil {
			t.Error(err)
		}
		admin.Close(ctx)
	})
	return pool
}

func TestMigrateConcurrentAndRepeated(t *testing.T) {
	pool, ctx := testPool(t), context.Background()
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			if err := Migrate(ctx, pool); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	all, err := loadMigrations(migrationFiles)
	if err != nil {
		t.Fatal(err)
	}
	var n int
	if err := pool.QueryRow(ctx, "SELECT count(*) FROM schema_migrations").Scan(&n); err != nil || n != len(all) {
		t.Fatalf("applied %d of %d: %v", n, len(all), err)
	}
}

func TestMigrateRefusesNewerSchema(t *testing.T) {
	pool, ctx := testPool(t), context.Background()
	if err := Migrate(ctx, pool); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, "INSERT INTO schema_migrations VALUES (9999, 'future')"); err != nil {
		t.Fatal(err)
	}
	if err := Migrate(ctx, pool); err == nil {
		t.Fatal("newer schema accepted")
	}
}

func TestSchemaRules(t *testing.T) {
	pool, ctx := testPool(t), context.Background()
	if err := Migrate(ctx, pool); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `
		INSERT INTO vlans VALUES (10, 'office');
		INSERT INTO device_groups (name) VALUES ('staff');
		INSERT INTO devices (auth_method, name, group_id) VALUES ('certificate', 'pc-01', 1);
		INSERT INTO certificates (device_id, serial, not_before, not_after) VALUES (1, 'a1', now(), now() + interval '1 day');
		INSERT INTO policies (priority, name, group_id, action, vlan_id) VALUES (10, 'staff', 1, 'allow', 10);
		INSERT INTO auth_events (accepted, auth_method, identity, device_id, reason) VALUES (true, 'certificate', 'pc-01', 1, 'allowed');
	`); err != nil {
		t.Fatal(err)
	}
	for name, q := range map[string]string{
		"vlan out of range":          "INSERT INTO vlans VALUES (4095, 'x')",
		"mac device without mac":     "INSERT INTO devices (auth_method, name) VALUES ('mac', 'printer')",
		"unsafe certificate name":    "INSERT INTO devices (auth_method, name) VALUES ('certificate', '../a')",
		"duplicate certificate name": "INSERT INTO devices (auth_method, name) VALUES ('certificate', 'pc-01')",
		"second active certificate":  "INSERT INTO certificates (device_id, serial, not_before, not_after) VALUES (1, 'a2', now(), now() + interval '1 day')",
		"subnet as switch address":   "INSERT INTO switches (name, address, secret_enc) VALUES ('sw', '192.0.2.0/24', '\\x00')",
		"allow without vlan":         "INSERT INTO policies (priority, name, action) VALUES (20, 'x', 'allow')",
		"deny with vlan":             "INSERT INTO policies (priority, name, action, vlan_id) VALUES (20, 'x', 'deny', 10)",
		"half of a time range":       "INSERT INTO policies (priority, name, action, time_from) VALUES (20, 'x', 'deny', '09:00')",
		"bad weekday":                "INSERT INTO policies (priority, name, action, weekdays) VALUES (20, 'x', 'deny', '{0}')",
		"delete used vlan":           "DELETE FROM vlans WHERE id = 10",
		"delete used group":          "DELETE FROM device_groups WHERE id = 1",
	} {
		if _, err := pool.Exec(ctx, q); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	var n int
	if err := pool.QueryRow(ctx, "WITH d AS (DELETE FROM devices RETURNING 1) SELECT count(*) FROM d").Scan(&n); err != nil || n != 1 {
		t.Fatalf("delete device: %d, %v", n, err)
	}
	if err := pool.QueryRow(ctx, "SELECT count(*) FROM auth_events WHERE identity = 'pc-01' AND device_id IS NULL").Scan(&n); err != nil || n != 1 {
		t.Fatalf("history must survive device deletion: %d, %v", n, err)
	}
}

func TestLoadMigrationsRejectsGap(t *testing.T) {
	_, err := loadMigrations(fstest.MapFS{
		"migrations/0001_a.sql": {Data: []byte("SELECT 1")},
		"migrations/0003_b.sql": {Data: []byte("SELECT 1")},
	})
	if err == nil {
		t.Fatal("gap accepted")
	}
}
