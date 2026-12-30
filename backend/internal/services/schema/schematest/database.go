// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

// Package schematest provides isolated databases for startup migration tests.
package schematest

import (
	"net/url"
	"os"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/dbtest"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

// StartupDatabase opens a private database so the process can migrate without
// touching other tests' tables. It provisions through TEST_DATABASE_URL itself.
func StartupDatabase(t *testing.T) (*gorm.DB, *url.URL) {
	t.Helper()
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		t.Fatal("set TEST_DATABASE_URL to run the startup tests")
	}
	u, err := url.Parse(dsn)
	if err != nil {
		t.Fatal("parsing TEST_DATABASE_URL")
	}
	cfg := &gorm.Config{Logger: logger.Default.LogMode(logger.Silent)}
	admin, err := dbtest.Open(t, dsn, cfg)
	if err != nil {
		t.Fatal("connecting to the test database")
	}
	name := "sw_startup_" + uuid.NewString()
	if err := dbtest.CreateDatabase(admin, name, ""); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := dbtest.DropDatabase(admin, name); err != nil {
			t.Error(err)
		}
	})
	u.Path = "/" + name
	db, err := dbtest.Open(t, u.String(), cfg)
	if err != nil {
		t.Fatal("opening the startup fixture database")
	}
	if err := db.Exec(`CREATE EXTENSION "uuid-ossp"`).Error; err != nil {
		t.Fatalf("enabling uuid-ossp in the startup fixture database: %v", err)
	}
	return db, u
}

// DatabaseEnvironment points a built test process at the private fixture database.
func DatabaseEnvironment(dsn *url.URL) []string {
	password, _ := dsn.User.Password()
	port := dsn.Port()
	if port == "" {
		port = "5432"
	}
	sslMode := dsn.Query().Get("sslmode")
	if sslMode == "" {
		sslMode = "disable"
	}
	return []string{
		"DATABASE_HOST=" + dsn.Hostname(), "DATABASE_PORT=" + port,
		"DATABASE_USER=" + dsn.User.Username(), "DATABASE_PASSWORD=" + password,
		"DATABASE_NAME=" + strings.TrimPrefix(dsn.Path, "/"), "DATABASE_SSLMODE=" + sslMode,
	}
}
