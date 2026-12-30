// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package routes_test

import (
	"bytes"
	"context"
	"os"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	applog "github.com/michielvha/logger"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/routes"
	"github.com/michielvha/stackweaver/core/dbtest"
)

func TestSetupV2Routes_LogsFallbackKeyNotices(t *testing.T) {
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		t.Fatal("set TEST_DATABASE_URL to run the route setup tests")
	}
	db, err := dbtest.Open(t, dsn, nil)
	if err != nil {
		t.Fatal("opening the test database")
	}
	t.Setenv("ENCRYPTION_KEY", "")
	t.Setenv("ENCRYPTION_KEY_PREVIOUS", "")
	t.Setenv("ANSIBLE_ENCRYPTION_KEY", strings.Repeat("12", 32))
	t.Setenv("DEV_INSECURE_KEY", "1")
	t.Setenv("STORAGE_BACKEND", "disabled")
	var logs bytes.Buffer
	applog.InitWithOptions(applog.Options{Level: "warn", Output: &logs})
	t.Cleanup(func() { applog.Init("") })
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	gin.SetMode(gin.TestMode)
	routes.SetupV2Routes(gin.New(), db, nil, nil, routes.WithStartupContext(ctx))
	for _, notice := range []string{"ANSIBLE_ENCRYPTION_KEY is retired", "DEV_INSECURE_KEY=1: ENCRYPTION_KEY"} {
		if !strings.Contains(logs.String(), notice) {
			t.Errorf("missing startup notice %q", notice)
		}
	}
}
