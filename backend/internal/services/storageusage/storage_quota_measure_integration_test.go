// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package storageusage

import (
	"crypto/sha256"
	"errors"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/runnercontract"
	"gorm.io/gorm"
)

func TestMeasure_SixKindsAtOneMoment(t *testing.T) {
	f := newSizingFixture(t)
	other := newSizingFixture(t)
	unrelated := other.config(models.ConfigurationVersionStatusUploaded, "2 days")
	scopeStoragePass(t, f.db, f)
	ctx := t.Context()
	f.create(&models.StateVersion{WorkspaceID: f.ws.ID, Version: 1, Size: 1000})
	f.create(&models.StateVersion{WorkspaceID: f.ws.ID, Version: 2, Size: 2000})
	other.create(&models.StateVersion{WorkspaceID: other.ws.ID, Version: 1, Size: 500})
	f.keepState(models.KeptStateKept, 40)
	f.keepState(models.KeptStateReceiving, 7)
	f.keepState(models.KeptStateDeleting, 9)
	other.keepState(models.KeptStateKept, 30)
	f.create(&models.AnsiblePlaybook{ProjectID: f.proj.ID, Name: "sizing", CachedSizeBytes: 110})
	cache := &models.CacheEntry{OrganizationID: f.org.ID, Kind: "provider", SHA256: "fixture", SizeBytes: 120}
	f.create(cache)
	other.create(&models.CacheEntry{OrganizationID: other.org.ID, Kind: "provider", SHA256: "other", SizeBytes: 60})

	module := &models.Module{OrganizationID: f.org.ID, Name: "network", Provider: "local"}
	f.create(module)
	f.create(&models.ModuleVersion{ModuleID: module.ID, Version: "1.0.0", TarballSize: 130})
	provider := &models.Provider{OrganizationID: f.org.ID, Name: "local"}
	f.create(provider)
	version := &models.ProviderVersion{ProviderID: provider.ID, Version: "1.0.0", ChecksumsSize: 15}
	f.create(version)
	f.create(&models.ProviderPlatform{ProviderVersionID: version.ID, OS: "linux", Arch: "amd64", BinarySize: 140})
	f.create(&models.ObjectDisposal{OrganizationID: &f.org.ID, Target: "registry/" + f.org.ID.String(), SizeBytes: 10})
	registry, err := repository.NewRegistryStorageRepository(f.db).Usage(ctx, f.org.ID)
	if err != nil {
		t.Fatal(err)
	}

	logs, artifacts := f.putRunObjects(f.run(models.RunStatusApplied, "2 days"))
	direct := f.config(models.ConfigurationVersionStatusUploaded, "2 days")
	f.put(models.ConfigurationTarballKey(direct.ID), "direct configuration")
	captured := f.config(models.ConfigurationVersionStatusUploaded, "2 days")
	captureKey := models.ConfigurationCaptureKey(captured.ID, "capture")
	if err := f.db.Model(captured).UpdateColumn("archive_key", captureKey).Error; err != nil {
		t.Fatal(err)
	}
	f.put(captureKey, "captured configuration")
	configuration := f.storedBytes(models.ConfigurationVersionStoragePrefix(direct.ID)) +
		f.storedBytes(models.ConfigurationVersionStoragePrefix(captured.ID))
	recentRun := f.run(models.RunStatusApplied, "1 hour")
	recentConfig := f.config(models.ConfigurationVersionStatusUploaded, "1 hour")
	f.run(models.RunStatusPlanning, "2 days")

	sizer := NewSizer(f.db, f.store)
	if err := sizer.Run(ctx); err != nil {
		t.Fatal(err)
	}
	if readSizedRow[models.ConfigurationVersion](t, f.db, unrelated.ID).SizeBytes != nil {
		t.Error("configuration in an unrelated workspace was sized")
	}
	// The measurement should include retained rows, including their run and configuration objects.
	for _, row := range []any{f.ws, f.proj, f.org} {
		if err := f.db.Model(row).UpdateColumn("deleted_at", gorm.Expr("now()")).Error; err != nil {
			t.Fatal(err)
		}
	}

	first, err := repository.MeasureOrganizationStorage(ctx, f.db, f.org.ID)
	if err != nil {
		t.Fatal(err)
	}
	want := models.OrganizationStorageSnapshot{
		OrganizationID: f.org.ID, StateBytes: 3040, CacheBytes: 120, RegistryBytes: registry.PublishedBytes + registry.RemovingBytes,
		ConfigurationBytes: configuration, LogBytes: logs, ArtifactBytes: artifacts + 110, UnsizedCount: 2,
	}
	want.TotalBytes = want.StateBytes + want.CacheBytes + want.RegistryBytes + want.ConfigurationBytes + want.LogBytes + want.ArtifactBytes
	assertMeasurement(t, first, want)
	secondOrg, err := repository.MeasureOrganizationStorage(ctx, f.db, other.org.ID)
	if err != nil {
		t.Fatal(err)
	}
	assertMeasurement(t, secondOrg, models.OrganizationStorageSnapshot{
		OrganizationID: other.org.ID, StateBytes: 530, CacheBytes: 60, TotalBytes: 590, UnsizedCount: 1,
	})

	f.age(recentRun, "completed_at", "2 days")
	f.age(recentConfig, "updated_at", "2 days")
	if err := sizer.Run(ctx); err != nil {
		t.Fatal(err)
	}

	// Commit a cache write after the state statement and before the cache statement. The
	// measurement must still see the cache bytes from the same observation as state.
	writeCache := true
	var cacheWriteErr error
	var failMeasureKind string
	if err := f.db.Callback().Row().Before("gorm:row").Register("storageusage:test_measurement", func(tx *gorm.DB) {
		query := tx.Statement.SQL.String()
		if writeCache && strings.Contains(query, "FROM cache_entries") {
			writeCache = false
			cacheWriteErr = f.db.WithContext(ctx).Model(cache).UpdateColumn("size_bytes", 999).Error
		}
		if failMeasureKind == "state" && strings.Contains(query, "FROM state_versions") {
			tx.Statement.SQL.Reset()
			tx.Statement.SQL.WriteString("SELECT 1 / 0")
			tx.Statement.Vars = nil
		}
	}); err != nil {
		t.Fatal(err)
	}
	complete, err := repository.MeasureOrganizationStorage(ctx, f.db, f.org.ID)
	if err != nil {
		t.Fatal(err)
	}
	if writeCache || cacheWriteErr != nil {
		t.Fatalf("committing the concurrent cache write: called=%v, error=%v", !writeCache, cacheWriteErr)
	}
	want.UnsizedCount = 0
	assertMeasurement(t, complete, want)

	// A real PostgreSQL error during the state statement must leave the entire previous snapshot.
	failMeasureKind = "state"
	_, err = repository.MeasureOrganizationStorage(ctx, f.db, f.org.ID)
	pgErr, ok := errors.AsType[*pgconn.PgError](err)
	if !ok || pgErr.Code != "22012" {
		t.Fatalf("measurement error = %v, want the injected state statement error", err)
	}

	var stored models.OrganizationStorageSnapshot
	if err := f.db.First(&stored, "organization_id = ?", f.org.ID).Error; err != nil {
		t.Fatal(err)
	}
	assertMeasurement(t, stored, want)
	if !stored.MeasuredAt.Equal(*complete.MeasuredAt) {
		t.Errorf("measurement time after failure = %v, want %v", stored.MeasuredAt, complete.MeasuredAt)
	}
}

// A state kept after its upload was refused takes room until somebody deletes it, so it alone can
// bring the organization to its quota.
func TestMeasure_KeptStateReachesTheQuota(t *testing.T) {
	f := newSizingFixture(t)
	ctx := t.Context()
	const quota = 1000
	f.create(&models.StateVersion{WorkspaceID: f.ws.ID, Version: 1, Size: quota - 1})
	overQuota := func() bool {
		t.Helper()
		if _, err := repository.MeasureOrganizationStorage(ctx, f.db, f.org.ID); err != nil {
			t.Fatal(err)
		}
		over, err := repository.StorageOverQuota(f.db, f.org.ID, quota)
		if err != nil {
			t.Fatal(err)
		}
		return over
	}
	if overQuota() {
		t.Fatal("the organization is over quota before a state is kept")
	}
	kept := f.keepState(models.KeptStateKept, 1)
	if !overQuota() {
		t.Error("a kept state did not count toward the quota")
	}
	if err := f.db.Model(kept).UpdateColumn("status", models.KeptStateDeleting).Error; err != nil {
		t.Fatal(err)
	}
	if overQuota() {
		t.Error("a kept state waiting for disposal still counts toward the quota")
	}
}

func (f *sizingFixture) keepState(status models.KeptStateStatus, size int64) *models.KeptState {
	f.t.Helper()
	digest := sha256.Sum256([]byte(uuid.NewString()))
	kept := &models.KeptState{
		WorkspaceID: f.ws.ID, OrganizationID: f.org.ID, RunID: "run-" + uuid.NewString()[:16], Attempt: 1,
		Digest: digest[:], SizeBytes: size, Parts: 1, Reason: runnercontract.ErrorCodeStateSuperseded, Status: status,
	}
	f.create(kept)
	return kept
}

func assertMeasurement(t *testing.T, got, want models.OrganizationStorageSnapshot) {
	t.Helper()
	if got.MeasuredAt == nil {
		t.Fatal("snapshot has no measurement time")
	}
	got.MeasuredAt = nil
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("snapshot mismatch (-want +got):\n%s", diff)
	}
}
