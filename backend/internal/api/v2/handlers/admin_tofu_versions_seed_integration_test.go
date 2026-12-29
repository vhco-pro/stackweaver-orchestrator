// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// After every API start the catalogue holds the installation default, enabled, whether the version
// index answered or not (#1069, D3, AC10).
//
// tofu_versions is a global table. The installation default this test configures is a version no
// release uses, and cleanup deletes exactly the rows the seeding created, by version: the default,
// and any index or fallback version the catalogue lacked before (none, on a catalogue the API has
// seeded once).
//
// Gated behind `integration`; skips unless $TEST_DATABASE_URL is set. Run with:
//
//	go test -tags integration ./internal/api/v2/handlers/ -run TestSeedOfficialVersions

//go:build integration

package handlers

import (
	"bytes"
	"fmt"
	"math/rand/v2"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/michielvha/logger"
	"github.com/michielvha/stackweaver/core/dbtest"
	"github.com/michielvha/stackweaver/core/dbtest/testschema"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/settings"
	"github.com/michielvha/stackweaver/core/tofu"
	"gorm.io/gorm"
)

func seedTestDB(t *testing.T) *gorm.DB {
	t.Helper()
	dbURL := os.Getenv("TEST_DATABASE_URL")
	if dbURL == "" {
		t.Skip("TEST_DATABASE_URL not set - skipping integration test")
	}
	db, err := dbtest.Open(t, dbURL, &gorm.Config{})
	if err != nil {
		t.Fatalf("connect test db: %v", err)
	}
	if err := testschema.Ensure(db); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	return db
}

// cleanupSeededRows deletes, after the test, the candidate versions the catalogue lacks now.
func cleanupSeededRows(t *testing.T, db *gorm.DB, candidates []string) {
	t.Helper()
	var existing []string
	db.Model(&models.TofuVersion{}).Where("version IN ?", candidates).Pluck("version", &existing)
	var created []string
	for _, v := range candidates {
		if !slices.Contains(existing, v) {
			created = append(created, v)
		}
	}
	t.Cleanup(func() {
		if len(created) > 0 {
			db.Where("version IN ?", created).Delete(&models.TofuVersion{})
		}
	})
}

// stubIndex serves a version index listing only the bundled version.
func stubIndex(t *testing.T) string {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = fmt.Fprintf(w, `{"versions":[{"id":%q,"files":[]}]}`, tofu.BundledVersion)
	}))
	t.Cleanup(srv.Close)
	return srv.URL
}

func catalogueRow(t *testing.T, db *gorm.DB, version string) (models.TofuVersion, bool) {
	t.Helper()
	var row models.TofuVersion
	err := db.Where("version = ?", version).First(&row).Error
	return row, err == nil
}

func TestSeedOfficialVersions_HoldsTheInstallationDefaultEnabled(t *testing.T) {
	db := seedTestDB(t)
	exact := fmt.Sprintf("1.%d.7", 100000+rand.IntN(800000))
	getenv := func(key string) string {
		if key == settings.EnvTofuDefaultVersion {
			return exact
		}
		return ""
	}

	for _, tc := range []struct {
		name  string
		index string
	}{
		{"the index answers without the default", stubIndex(t)},
		{"the index is unreachable", "http://127.0.0.1:1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv(tofu.EnvVersionIndexURL, tc.index)
			cleanupSeededRows(t, db, append([]string{exact, tofu.BundledVersion}, models.OfficialTofuVersions...))
			db.Where("version = ?", exact).Delete(&models.TofuVersion{})

			SeedOfficialVersions(db, getenv)
			row, ok := catalogueRow(t, db, exact)
			if !ok || !row.Enabled {
				t.Fatalf("after seeding, the installation default %s is in the catalogue %t, enabled %t; want enabled", exact, ok, row.Enabled)
			}

			// A row for the default that exists disabled is enabled by the next start.
			if err := db.Model(&models.TofuVersion{}).Where("version = ?", exact).Update("enabled", false).Error; err != nil {
				t.Fatal(err)
			}
			SeedOfficialVersions(db, getenv)
			if row, _ := catalogueRow(t, db, exact); !row.Enabled {
				t.Errorf("a disabled row for the installation default stayed disabled after seeding")
			}
		})
	}

	t.Run("latest inserts nothing", func(t *testing.T) {
		t.Setenv(tofu.EnvVersionIndexURL, stubIndex(t))
		latest := fmt.Sprintf("1.%d.8", 100000+rand.IntN(800000))
		cleanupSeededRows(t, db, []string{latest, tofu.BundledVersion})
		SeedOfficialVersions(db, func(key string) string {
			if key == settings.EnvTofuDefaultVersion {
				return settings.TofuDefaultLatest
			}
			return ""
		})
		if _, ok := catalogueRow(t, db, settings.TofuDefaultLatest); ok {
			t.Error("seeding under latest inserted a row named latest")
		}
		var n int64
		db.Model(&models.TofuVersion{}).Where("version = ?", latest).Count(&n)
		if n != 0 {
			t.Errorf("seeding under latest inserted %s", latest)
		}
	})
}

// The seed log names the version index without its credentials, whether it answered or not.
func TestSeedOfficialVersions_LogsTheIndexWithoutCredentials(t *testing.T) {
	db := seedTestDB(t)
	withCredentials := func(address string) string {
		return strings.Replace(address, "http://", "http://reader:index-pass@", 1) + "?token=index-query"
	}
	for _, index := range []string{withCredentials(stubIndex(t)), withCredentials("http://127.0.0.1:1")} {
		t.Setenv(tofu.EnvVersionIndexURL, index)
		cleanupSeededRows(t, db, append([]string{tofu.BundledVersion}, models.OfficialTofuVersions...))
		var logs bytes.Buffer
		logger.InitWithOptions(logger.Options{Output: &logs})
		t.Cleanup(func() { logger.Init("") })
		SeedOfficialVersions(db, func(string) string { return "" })
		for _, secret := range []string{"index-pass", "index-query"} {
			if strings.Contains(logs.String(), secret) {
				t.Errorf("the seed log carries %q:\n%s", secret, logs.String())
			}
		}
		if !strings.Contains(logs.String(), "127.0.0.1") {
			t.Errorf("the seed log does not name the index:\n%s", logs.String())
		}
	}
}

func TestListEnabledOmitsMirrorCredentials(t *testing.T) {
	db := seedTestDB(t)
	version := fmt.Sprintf("1.%d.9", 100000+rand.IntN(800000))
	const mirror = "https://catalogue-fixture-user:catalogue-fixture-password@mirror.example.test/tofu"
	const address = "https://mirror.example.test/tofu"
	const query = "?token=fixture-query#fixture-fragment"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("token") != "fixture-query" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		_, _ = fmt.Fprintf(w, `{"versions":[{"id":%q,"files":[]}]}`, version)
	}))
	t.Cleanup(srv.Close)
	t.Setenv(tofu.EnvReleasesURL, mirror)
	t.Setenv(tofu.EnvVersionIndexURL, srv.URL+query)
	cleanupSeededRows(t, db, append([]string{version}, models.OfficialTofuVersions...))
	SeedOfficialVersions(db, func(string) string { return settings.TofuDefaultLatest })
	row, ok := catalogueRow(t, db, version)
	if !ok || !strings.HasPrefix(row.URL, mirror+"/") {
		t.Fatal("the catalogue did not store the configured download URL")
	}
	archs := `[{"url":"` + mirror + "/arm64.zip" + query + `","os":"linux","arch":"arm64","sha":"fixture"}]`
	if err := db.Model(&row).Updates(map[string]any{"archs_json": archs, "url": row.URL + query}).Error; err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	ctx, _ := gin.CreateTestContext(rec)
	ctx.Request = httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/api/v2/terraform-versions", nil)
	(&AdminTofuVersionsHandler{db: db}).ListEnabled(ctx)
	body := rec.Body.String()
	if rec.Code != http.StatusOK || !strings.Contains(body, address+"/v"+version+"/") || !strings.Contains(body, address+"/arm64.zip") {
		t.Error("the enabled version response did not contain both credential-free download addresses")
	}
	if strings.Contains(body, "catalogue-fixture-user") || strings.Contains(body, "catalogue-fixture-password") ||
		strings.Contains(body, "fixture-query") || strings.Contains(body, "fixture-fragment") {
		t.Error("the enabled version response contains mirror credentials")
	}
}
