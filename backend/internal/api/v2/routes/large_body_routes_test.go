// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package routes_test

import (
	"os"
	"testing"

	"github.com/gin-gonic/gin"
	v2routes "github.com/michielvha/stackweaver/backend/internal/api/v2/routes"
	"github.com/michielvha/stackweaver/core/dbtest"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

// A route that is renamed keeps its larger limit only if the list is changed with it.
func TestLargeBodyRoutesAreRegistered(t *testing.T) {
	dbURL := os.Getenv("TEST_DATABASE_URL")
	if dbURL == "" {
		t.Skip("TEST_DATABASE_URL not set - skipping integration test")
	}
	t.Setenv("DEV_INSECURE_KEY", "1")
	db, err := dbtest.Open(t, dbURL, &gorm.Config{Logger: logger.Default.LogMode(logger.Silent)})
	if err != nil {
		t.Fatalf("connect test db: %v", err)
	}
	gin.SetMode(gin.TestMode)
	r := gin.New()
	v2routes.SetupV2Routes(r, db, nil, nil)

	registered := map[string]bool{}
	for _, route := range r.Routes() {
		registered[route.Method+" "+route.Path] = true
	}
	for route := range v2routes.LargeBodyLimits() {
		if !registered[route] && !conditionalRoutes[route] {
			t.Errorf("%s has a larger body limit but is not registered", route)
		}
	}
}
