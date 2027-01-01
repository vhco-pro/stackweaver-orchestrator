// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package storageusage

import (
	"context"
	"os"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/crypto"
	"github.com/michielvha/stackweaver/core/dbtest"
	"github.com/michielvha/stackweaver/core/dbtest/testschema"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/storage"
	"github.com/michielvha/stackweaver/core/storage/storagetest"
	"gorm.io/gorm"
)

func TestSizer_SizesEndedRunsAndConfigurations(t *testing.T) {
	f := newSizingFixture(t)
	other := newSizingFixture(t)
	unrelated := other.run(models.RunStatusApplied, "2 days")
	scopeStoragePass(t, f.db, f)
	run := f.run(models.RunStatusApplied, "2 days")
	config := f.config(models.ConfigurationVersionStatusUploaded, "2 days")
	recentRun := f.run(models.RunStatusApplied, "1 hour")
	recentConfig := f.config(models.ConfigurationVersionStatusUploaded, "1 hour")
	planning := f.run(models.RunStatusPlanning, "2 days")
	empty := f.config(models.ConfigurationVersionStatusErrored, "2 days")

	logs, artifacts := f.putRunObjects(run)
	configKey := models.ConfigurationTarballKey(config.ID)
	f.put(configKey, "uploaded archive")
	wantConfig := f.storedBytes(models.ConfigurationVersionStoragePrefix(config.ID))
	if wantConfig <= int64(len("uploaded archive")) {
		t.Fatalf("configuration has %d stored bytes, want sealed overhead", wantConfig)
	}

	sizer := NewSizer(f.db, f.store)
	if err := sizer.Run(t.Context()); err != nil {
		t.Fatal(err)
	}
	sizedRun := readSizedRow[models.Run](t, f.db, run.ID)
	assertStorageBytes(t, "logs", sizedRun.LogBytes, logs)
	assertStorageBytes(t, "artifacts", sizedRun.ArtifactBytes, artifacts)
	assertStorageBytes(t, "configuration", readSizedRow[models.ConfigurationVersion](t, f.db, config.ID).SizeBytes, wantConfig)
	assertStorageBytes(t, "empty configuration", readSizedRow[models.ConfigurationVersion](t, f.db, empty.ID).SizeBytes, 0)
	for _, id := range []string{recentRun.ID, planning.ID} {
		got := readSizedRow[models.Run](t, f.db, id)
		if got.LogBytes != nil || got.ArtifactBytes != nil {
			t.Errorf("run %s was sized before it qualified", id)
		}
	}
	if readSizedRow[models.ConfigurationVersion](t, f.db, recentConfig.ID).SizeBytes != nil {
		t.Error("recent configuration was sized before it qualified")
	}
	if err := sizer.Run(t.Context()); err != nil {
		t.Fatal(err)
	}
	if got := readSizedRow[models.Run](t, f.db, unrelated.ID); got.LogBytes != nil || got.ArtifactBytes != nil {
		t.Error("run in an unrelated workspace was sized")
	}
	for _, prefix := range []string{
		models.RunStoragePrefix(run.ID), models.ConfigurationVersionStoragePrefix(config.ID),
		models.ConfigurationVersionStoragePrefix(empty.ID),
	} {
		if got := f.store.calls[prefix]; got != 1 {
			t.Errorf("listing count for %q = %d, want 1 across both passes", prefix, got)
		}
	}
}

func TestSizer_CountsBothSealedPreparationArchives(t *testing.T) {
	f := newSizingFixture(t)
	scopeStoragePass(t, f.db, f)
	version := f.config(models.ConfigurationVersionStatusFetching, "2 days")
	sourceKey := models.ConfigurationCaptureKey(version.ID, "source")
	resultKey := models.ConfigurationCaptureKey(version.ID, "prepared")
	const source, result = "source configuration", "prepared configuration"
	f.put(sourceKey, source)
	f.put(resultKey, result)

	sizer := NewSizer(f.db, f.store)
	if err := sizer.Run(t.Context()); err != nil {
		t.Fatal(err)
	}
	if readSizedRow[models.ConfigurationVersion](t, f.db, version.ID).SizeBytes != nil {
		t.Fatal("sizing ran while the version was still fetching")
	}
	if err := f.db.Model(version).Updates(map[string]any{
		"status":      models.ConfigurationVersionStatusUploaded,
		"archive_key": resultKey,
	}).Error; err != nil {
		t.Fatal(err)
	}
	f.age(version, "updated_at", "2 days")

	wantSource, wantResult := f.storedBytes(sourceKey), f.storedBytes(resultKey)
	if wantSource <= int64(len(source)) || wantResult <= int64(len(result)) {
		t.Fatal("the preparation archives were not sealed")
	}
	if err := sizer.Run(t.Context()); err != nil {
		t.Fatal(err)
	}
	sized := readSizedRow[models.ConfigurationVersion](t, f.db, version.ID)
	assertStorageBytes(t, "configuration", sized.SizeBytes, wantSource+wantResult)
	if sized.TarballKey() != resultKey {
		t.Fatalf("the version's archive key is %q, want %q", sized.TarballKey(), resultKey)
	}
}

func TestSizer_SizesRunWithoutCompletionTime(t *testing.T) {
	f := newSizingFixture(t)
	scopeStoragePass(t, f.db, f)
	run := &models.Run{
		WorkspaceID: f.ws.ID,
		Status:      models.RunStatusErrored,
		Operation:   models.RunOperationPlanAndApply,
	}
	f.create(run)
	sizer := NewSizer(f.db, f.store)
	if err := sizer.Run(t.Context()); err != nil {
		t.Fatal(err)
	}
	if got := f.store.calls[models.RunStoragePrefix(run.ID)]; got != 0 {
		t.Fatalf("listings for a recent run = %d, want 0", got)
	}

	f.age(run, "updated_at", "2 days")
	logs, artifacts := f.putRunObjects(run)
	if err := sizer.Run(t.Context()); err != nil {
		t.Fatal(err)
	}
	sized := readSizedRow[models.Run](t, f.db, run.ID)
	assertStorageBytes(t, "logs", sized.LogBytes, logs)
	assertStorageBytes(t, "artifacts", sized.ArtifactBytes, artifacts)
}

func TestSizer_ResizesRequeuedApply(t *testing.T) {
	f := newSizingFixture(t)
	scopeStoragePass(t, f.db, f)
	run := f.run(models.RunStatusErrored, "2 days")
	if err := f.db.Model(run).UpdateColumn("error_message", repository.LostDuringApply).Error; err != nil {
		t.Fatal(err)
	}
	logs, artifacts := f.putRunObjects(run)
	sizer := NewSizer(f.db, f.store)
	if err := sizer.Run(t.Context()); err != nil {
		t.Fatal(err)
	}
	sized := readSizedRow[models.Run](t, f.db, run.ID)
	assertStorageBytes(t, "original logs", sized.LogBytes, logs)
	assertStorageBytes(t, "original artifacts", sized.ArtifactBytes, artifacts)

	runs := repository.NewRunRepository(f.db)
	if ok, err := runs.RequeueLostApply(run.ID); err != nil || !ok {
		t.Fatalf("requeue = %v, %v, want true, nil", ok, err)
	}
	f.put(models.RunLogKey(run.ID, "apply"), "complete apply log from the new attempt")
	f.put(models.PlanModulesObjectKey(run.ID, 2, "digest"), "additional artifact")
	if ok, err := runs.TransitionStatus(run.ID, []models.RunStatus{models.RunStatusApplying}, models.RunStatusApplied, nil); err != nil || !ok {
		t.Fatalf("completing apply = %v, %v, want true, nil", ok, err)
	}
	f.age(run, "completed_at", "2 days")
	if err := sizer.Run(t.Context()); err != nil {
		t.Fatal(err)
	}
	prefix := models.RunStoragePrefix(run.ID)
	sized = readSizedRow[models.Run](t, f.db, run.ID)
	wantLogs := f.storedBytes(prefix + "logs/")
	assertStorageBytes(t, "retry logs", sized.LogBytes, wantLogs)
	assertStorageBytes(t, "retry artifacts", sized.ArtifactBytes, f.storedBytes(prefix)-wantLogs)
}

type listingCounts struct {
	storage.Client
	calls map[string]int
}

func (s *listingCounts) List(ctx context.Context, prefix string) ([]storage.ObjectInfo, error) {
	s.calls[prefix]++
	return s.Client.List(ctx, prefix)
}

type sizingFixture struct {
	t     *testing.T
	db    *gorm.DB
	org   *models.Organization
	proj  *models.Project
	ws    *models.Workspace
	raw   *storagetest.Memory
	store *listingCounts
}

func newSizingFixture(t *testing.T) *sizingFixture {
	t.Helper()
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("TEST_DATABASE_URL is unset")
	}
	db, err := dbtest.Open(t, dsn, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := testschema.Ensure(db); err != nil {
		t.Fatal(err)
	}
	f := &sizingFixture{t: t, db: db}
	f.org = &models.Organization{Name: "sizing-" + uuid.NewString()}
	f.create(f.org)
	f.proj = &models.Project{OrganizationID: f.org.ID, Name: "sizing"}
	f.create(f.proj)
	f.ws = &models.Workspace{ProjectID: f.proj.ID, Name: "sizing"}
	f.create(f.ws)
	key, err := crypto.NewCryptoService([]byte("0123456789abcdef0123456789abcdef"))
	if err != nil {
		t.Fatal(err)
	}
	f.raw = storagetest.NewMemory()
	// Saved plan writers seal their bytes separately in production.
	rules := append(storage.ArtifactSealRules(), storage.SealRule{Prefix: "runs/", Suffix: "/plan.out"})
	f.store = &listingCounts{Client: storage.NewSealed(f.raw, key, rules...), calls: make(map[string]int)}
	return f
}

func (f *sizingFixture) create(row any) {
	f.t.Helper()
	if err := f.db.Create(row).Error; err != nil {
		f.t.Fatal(err)
	}
	f.t.Cleanup(func() {
		if err := f.db.Unscoped().Delete(row).Error; err != nil {
			f.t.Errorf("removing %T: %v", row, err)
		}
	})
}

func (f *sizingFixture) run(status models.RunStatus, age string) *models.Run {
	f.t.Helper()
	row := &models.Run{WorkspaceID: f.ws.ID, Status: status, Operation: models.RunOperationPlanAndApply}
	f.create(row)
	f.age(row, "completed_at", age)
	return row
}

func (f *sizingFixture) config(status models.ConfigurationVersionStatus, age string) *models.ConfigurationVersion {
	f.t.Helper()
	row := &models.ConfigurationVersion{WorkspaceID: f.ws.ID, Status: status}
	f.create(row)
	f.age(row, "updated_at", age)
	return row
}

func (f *sizingFixture) age(row any, column, age string) {
	f.t.Helper()
	if err := f.db.Model(row).UpdateColumn(column, gorm.Expr("now() - CAST(? AS interval)", age)).Error; err != nil {
		f.t.Fatal(err)
	}
}

func (f *sizingFixture) put(key, value string) {
	f.t.Helper()
	if err := f.store.Put(f.t.Context(), key, []byte(value)); err != nil {
		f.t.Fatal(err)
	}
}

func (f *sizingFixture) putRunObjects(run *models.Run) (logs, artifacts int64) {
	f.t.Helper()
	f.put(models.RunLogKey(run.ID, "plan"), "plan log")
	f.put(models.RunLogKey(run.ID, "apply"), "complete apply log")
	f.put(models.RunPartialLogKey(run.ID, "apply"), "partial apply log")
	plan := models.RunPlanFileKey(run.ID)
	f.put(plan, "binary plan")
	f.put(models.RunPrivatePlanJSONKey(run.ID, "digest"), "plan data")
	f.put(models.PlanModulesObjectKey(run.ID, 1, "digest"), "plan modules")
	if f.storedBytes(plan) <= int64(len("binary plan")) {
		f.t.Fatal("stored plan has no sealed overhead")
	}
	prefix := models.RunStoragePrefix(run.ID)
	logs = f.storedBytes(prefix + "logs/")
	return logs, f.storedBytes(prefix) - logs
}

func (f *sizingFixture) storedBytes(prefix string) int64 {
	f.t.Helper()
	objects, err := f.raw.List(f.t.Context(), prefix)
	if err != nil {
		f.t.Fatal(err)
	}
	var total int64
	for _, obj := range objects {
		if !strings.HasPrefix(obj.Key, prefix) {
			f.t.Fatalf("unexpected key %q for prefix %q", obj.Key, prefix)
		}
		total += obj.Size
	}
	return total
}

func readSizedRow[T any](t *testing.T, db *gorm.DB, id string) T {
	t.Helper()
	var got T
	if err := db.First(&got, "id = ?", id).Error; err != nil {
		t.Fatal(err)
	}
	return got
}

func assertStorageBytes(t *testing.T, kind string, got *int64, want int64) {
	t.Helper()
	if got == nil {
		t.Fatalf("%s was not sized", kind)
	}
	if *got != want {
		t.Errorf("%s bytes = %d, want %d", kind, *got, want)
	}
}
