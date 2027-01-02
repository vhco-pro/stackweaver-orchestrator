// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package tracing_test

import (
	"net/http"
	"net/http/httptest"
	"os"
	"testing"

	"github.com/michielvha/stackweaver/core/dbtest"
	"go.opentelemetry.io/otel/codes"
	"gorm.io/gorm"
)

// A statement whose rows the caller reads is over when they are read. The server can fail after it sent
// the first ones, which the span has to say.
func TestDatabaseFollowsTheRows(t *testing.T) {
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("TEST_DATABASE_URL not set - skipping integration test")
	}
	db, err := dbtest.Open(t, dsn, &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	tr, spans := recorder(t)
	if err := tr.Database(db); err != nil {
		t.Fatal(err)
	}
	const fails = "SELECT 1 / (3 - g) AS id FROM generate_series(1, 5) AS g" // at its third row
	request := func(name string, wantError string, run func(in *gorm.DB) error) {
		t.Helper()
		before := len(spans.Ended())
		tr.Requests(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
			if err := run(db.WithContext(r.Context())); (err != nil) != (wantError != "") {
				t.Errorf("%s: error = %v", name, err)
			}
		})).ServeHTTP(httptest.NewRecorder(), httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/", http.NoBody))
		ended := spans.Ended()[before:]
		if len(ended) != 2 {
			t.Errorf("%s: %d spans, want the statement and the request", name, len(ended))
			return
		}
		failed := ended[0].Status().Code == codes.Error
		if got := attributes(ended[0]); got["error.type"] != wantError || got["db.operation.name"] != "SELECT" || failed != (wantError != "") {
			t.Errorf("%s: the statement has %v and failed = %t, want the error %q", name, got, failed, wantError)
		}
	}

	request("rows", "22012", func(in *gorm.DB) error {
		rows, err := in.Raw(fails).Rows()
		if err != nil {
			return err
		}
		defer func() { _ = rows.Close() }()
		before := len(spans.Ended())
		for rows.Next() {
			if len(spans.Ended()) != before {
				t.Error("the span ended before its rows were read")
			}
		}
		return rows.Err()
	})
	request("scan", "22012", func(in *gorm.DB) error {
		var got []row
		return in.Raw(fails).Scan(&got).Error
	})
	request("row", "22012", func(in *gorm.DB) error {
		var n int
		return in.Raw("SELECT 1 / (g - 1) FROM generate_series(1, 1) AS g").Row().Scan(&n)
	})
	request("rows left unread", "", func(in *gorm.DB) error {
		rows, err := in.Raw("SELECT g FROM generate_series(1, 5) AS g").Rows()
		if err != nil {
			return err
		}
		rows.Next()
		return rows.Close()
	})
	request("row that is read", "", func(in *gorm.DB) error {
		var n int
		return in.Raw("SELECT 1").Row().Scan(&n)
	})
	// A statement that cannot be parsed has no rows to read.
	request("refused", "42703", func(in *gorm.DB) error {
		rows, err := in.Raw("SELECT no_such_column").Rows()
		if err == nil {
			defer func() { _ = rows.Close() }()
			return rows.Err()
		}
		return err
	})
}
