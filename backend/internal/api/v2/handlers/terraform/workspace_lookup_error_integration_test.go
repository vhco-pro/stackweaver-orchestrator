// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package terraform

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/jsonapi"
	"gorm.io/gorm"
)

func TestWorkspaceReadByID_LookupErrorIsNotAbsence(t *testing.T) {
	f := setupWorkspaceBooleans(t)
	id, _, _ := f.create(t, nil)
	f.router.GET("/api/v2/terraform/workspaces/:id", f.h.GetByID)
	path := "/api/v2/workspaces/" + id
	if status, _, _ := f.do(t, http.MethodGet, path, nil); status != http.StatusOK {
		t.Fatalf("reading the seeded workspace returned %d, want 200", status)
	}

	dbErr := errors.New("private database failure detail")
	const callback = "test:workspace_lookup_error"
	failedTable := ""
	injected := 0
	lookupErr := error(dbErr)
	queries := f.db.Callback().Query()
	if err := queries.Before("gorm:query").Register(callback, func(tx *gorm.DB) {
		if tx.Statement.Table == failedTable {
			injected++
			_ = tx.AddError(lookupErr)
		}
	}); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := queries.Remove(callback); err != nil {
			t.Error(err)
		}
	}()

	for _, tc := range []struct {
		name, path, table string
		want, injections  int
		lookupErr         error
	}{
		{name: "missing workspace", path: "/api/v2/workspaces/ws-" + uuid.NewString(), want: http.StatusNotFound},
		{name: "workspace query fails", path: path, table: "workspaces", want: http.StatusServiceUnavailable, injections: 1},
		{name: "project preload fails", path: path, table: "projects", want: http.StatusServiceUnavailable, injections: 1},
		{name: "alias lookup fails", path: "/api/v2/terraform/workspaces/" + id, table: "workspaces", want: http.StatusServiceUnavailable, injections: 1},
		{
			name: "lookup retries then returns 503", path: path, table: "workspaces", want: http.StatusServiceUnavailable, injections: 3,
			lookupErr: &pgconn.PgError{Code: "40001", Message: dbErr.Error()},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			failedTable, injected, lookupErr = tc.table, 0, dbErr
			if tc.lookupErr != nil {
				lookupErr = tc.lookupErr
			}
			rec := httptest.NewRecorder()
			f.router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, tc.path, nil))
			if injected != tc.injections {
				t.Fatalf("injected %d errors into %s queries, want %d", injected, tc.table, tc.injections)
			}
			if rec.Code != tc.want {
				t.Fatalf("HTTP %d, want %d: %s", rec.Code, tc.want, rec.Body.String())
			}
			var doc jsonapi.ErrorDocument
			if err := json.Unmarshal(rec.Body.Bytes(), &doc); err != nil {
				t.Fatal(err)
			}
			if len(doc.Errors) != 1 || doc.Errors[0].Status != strconv.Itoa(tc.want) {
				t.Fatalf("unexpected JSON:API error: %s", rec.Body.String())
			}
			if tc.want == http.StatusNotFound && (doc.Errors[0].Detail == nil || *doc.Errors[0].Detail != "Workspace not found") {
				t.Fatalf("unexpected missing workspace response: %s", rec.Body.String())
			}
			if strings.Contains(rec.Body.String(), dbErr.Error()) {
				t.Fatal("response exposes the database error")
			}
		})
	}
}
