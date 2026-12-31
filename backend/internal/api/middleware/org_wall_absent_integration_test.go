// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package middleware

import (
	"errors"
	"os"
	"reflect"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/jsonapi"
	"github.com/michielvha/stackweaver/core/dbtest"
	"github.com/michielvha/stackweaver/core/dbtest/testschema"
	"github.com/michielvha/stackweaver/core/models"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

// Every lookup of the production resolver reports a record that does not exist as absent, whatever error
// its repository uses. Otherwise a token would get a 503 for a deleted resource, and Terraform would fail
// instead of dropping it. The test only reads.
func TestDBOrgResolver_AbsentRecords(t *testing.T) {
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("TEST_DATABASE_URL is not set")
	}
	db, err := dbtest.Open(t, dsn, &gorm.Config{Logger: logger.Discard})
	if err != nil {
		t.Fatal(err)
	}
	if err := testschema.Ensure(db); err != nil {
		t.Fatal(err)
	}
	resolver := reflect.ValueOf(NewDBOrgResolver(db))
	for i := range resolver.NumMethod() {
		name := resolver.Type().Method(i).Name
		if !strings.HasPrefix(name, "By") {
			continue
		}
		for _, id := range []string{uuid.NewString(), "absent", "bad\x00text"} {
			out := resolver.Method(i).Call([]reflect.Value{reflect.ValueOf(id)})
			if err, _ := out[1].Interface().(error); err == nil || !jsonapi.LookupNamesNoRecord(err) {
				t.Errorf("%s(%q) = %v, want an absent record", name, id, err)
			}
		}
	}
}

// A run's organization is found through its workspace and project, and each query of that chain can fail
// on its own. Every one of them is a failed lookup, never an absent record.
func TestDBOrgResolver_FailureInTheChain(t *testing.T) {
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("TEST_DATABASE_URL is not set")
	}
	db, err := dbtest.Open(t, dsn, &gorm.Config{Logger: logger.Discard})
	if err != nil {
		t.Fatal(err)
	}
	if err := testschema.Ensure(db); err != nil {
		t.Fatal(err)
	}
	name := "wall-chain-" + uuid.NewString()[:8]
	org, project := uuid.New(), uuid.New()
	workspace, run := "ws-"+name[11:], "run-"+name[11:]
	rows := []any{
		&models.Organization{ID: org, Name: name},
		&models.Project{ID: project, OrganizationID: org, Name: name},
		&models.Workspace{ID: workspace, ProjectID: project, Name: name},
		&models.Run{ID: run, WorkspaceID: workspace, Status: "planned_and_finished"},
	}
	t.Cleanup(func() {
		for i := len(rows) - 1; i >= 0; i-- {
			if err := db.Delete(rows[i]).Error; err != nil {
				t.Error(err)
			}
		}
		if err := db.Where("name = ?", name).Delete(&models.ReservedOrganizationName{}).Error; err != nil {
			t.Error(err)
		}
	})
	for _, row := range rows {
		if err := db.Create(row).Error; err != nil {
			t.Fatal(err)
		}
	}

	failAt, queries := 0, 0
	if err := db.Callback().Query().Before("gorm:query").Register("test:fail_nth", func(tx *gorm.DB) {
		if queries++; queries == failAt {
			_ = tx.AddError(errDatabaseDown)
		}
	}); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Callback().Query().Remove("test:fail_nth") }()
	resolver := NewDBOrgResolver(db)
	for failAt = 1; failAt <= 50; failAt++ {
		queries = 0
		got, err := resolver.ByRunID(run)
		if err == nil {
			if got != org || queries >= failAt || failAt < 4 {
				t.Errorf("without a failure: organization %s after %d queries, want %s after at least 3", got, queries, org)
			}
			return
		}
		if jsonapi.LookupNamesNoRecord(err) || !errors.Is(err, errDatabaseDown) {
			t.Errorf("query %d failed: %v, want the database's error", failAt, err)
		}
	}
	t.Fatal("the lookup still fails after 50 queries")
}
