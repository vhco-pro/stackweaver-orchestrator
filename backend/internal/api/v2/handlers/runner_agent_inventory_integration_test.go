// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package handlers

import (
	"net/http"
	"reflect"
	"sync"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/michielvha/stackweaver/backend/internal/api/middleware"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/runnercontract"
	"gorm.io/gorm"
)

func TestHeartbeat_OrdersInventoryAcrossLaunchers(t *testing.T) {
	f := setupAgentPrepFixture(t)
	binding := models.IdentityBinding{
		OrganizationID: f.orgA, AgentPoolID: f.poolA, Name: "deploy",
		ServiceAccount: "sw-deploy", Mechanism: models.IdentityMechanismAWSIRSA,
	}
	pull := models.PullSecret{
		OrganizationID: f.orgA, AgentPoolID: f.poolA, Name: "registry",
		SecretName: "sw-pull-registry", Registry: "registry.example",
	}
	t.Cleanup(func() {
		for _, model := range []any{&models.PoolObjectReport{}, &models.PullSecret{}, &models.IdentityBinding{}} {
			if err := f.db.Where("agent_pool_id = ?", f.poolA).Delete(model).Error; err != nil {
				t.Errorf("cleaning up %T: %v", model, err)
			}
		}
	})
	for _, model := range []any{&binding, &pull} {
		if err := f.db.Create(model).Error; err != nil {
			t.Fatal(err)
		}
	}
	for _, runner := range []*models.Runner{f.runnerA1, f.runnerA2} {
		if err := f.db.Model(runner).Update("driver", "kubernetes").Error; err != nil {
			t.Fatal(err)
		}
	}
	h := &RunnerAgentHandler{db: f.db, runnerRepo: repository.NewRunnerRepository(f.db)}
	r := f.router(func(authed *gin.RouterGroup) {
		authed.POST("/heartbeat", middleware.RequireRunnerToken(), h.Heartbeat)
	})
	beat := func(key string, runner *models.Runner, age time.Duration, entries []runnercontract.InventoryEntry) {
		t.Helper()
		body := map[string]any{"runner_id": runner.ID.String(), "status": "online"}
		if entries != nil {
			body["inventory"] = entries
			body["inventory_age_ns"] = age.Nanoseconds()
		}
		rec := runnerDo(t, r, key, http.MethodPost, "/api/v2/runner/heartbeat", body)
		if rec.Code != http.StatusOK {
			t.Errorf("heartbeat = %d %s", rec.Code, rec.Body.String())
		}
	}
	type snapshot struct {
		binding models.IdentityBinding
		pull    models.PullSecret
		objects []models.PoolObjectReport
	}
	read := func() snapshot {
		t.Helper()
		var got snapshot
		if err := f.db.First(&got.binding, "id = ?", binding.ID).Error; err != nil {
			t.Fatal(err)
		}
		if err := f.db.First(&got.pull, "id = ?", pull.ID).Error; err != nil {
			t.Fatal(err)
		}
		if err := f.db.Where("agent_pool_id = ?", f.poolA).Order("kind, name").Find(&got.objects).Error; err != nil {
			t.Fatal(err)
		}
		return got
	}
	entries := func(manager string) []runnercontract.InventoryEntry {
		return []runnercontract.InventoryEntry{
			{Kind: "ServiceAccount", Namespace: "jobs", Name: binding.ServiceAccount, Present: true, ManagedBy: "external", ExternalManager: manager},
			{Kind: "Secret", Namespace: "jobs", Name: pull.SecretName, Present: true, ManagedBy: "external", ExternalManager: manager},
		}
	}
	assertPresent := func(got snapshot, manager string) {
		t.Helper()
		if len(got.objects) != 2 || got.binding.ObjectPresent == nil || !*got.binding.ObjectPresent ||
			got.pull.ObjectPresent == nil || !*got.pull.ObjectPresent ||
			got.binding.ExternalManager != manager || got.pull.ExternalManager != manager {
			t.Fatalf("snapshot = %+v, want both objects present and managed by %q", got, manager)
		}
	}

	databaseTime := func() time.Time {
		t.Helper()
		var now time.Time
		if err := f.db.Raw("SELECT clock_timestamp()").Scan(&now).Error; err != nil {
			t.Fatal(err)
		}
		return now
	}
	age := 2 * time.Minute
	before := databaseTime()
	firstSend := time.Now()
	beat("a1", f.runnerA1, age, entries("Argo CD"))
	after := databaseTime()
	initial := read()
	assertPresent(initial, "Argo CD")
	if reportedAt := initial.binding.ReportedAt; reportedAt == nil || initial.pull.ReportedAt == nil ||
		reportedAt.Before(before.Add(-age)) || reportedAt.After(after.Add(-age)) ||
		!reportedAt.Equal(*initial.pull.ReportedAt) {
		t.Errorf("reported-at = %v, want the database clock minus the collection age for both objects", reportedAt)
	}
	beat("a2", f.runnerA2, time.Minute, entries("Flux"))
	newer := read()
	assertPresent(newer, "Flux")
	beat("a1", f.runnerA1, age+time.Since(firstSend), entries("Argo CD"))
	if got := read(); !reflect.DeepEqual(got, newer) {
		t.Error("resending an older report replaced the newer snapshot")
	}

	var reports sync.WaitGroup
	start := make(chan struct{})
	reports.Go(func() {
		<-start
		beat("a1", f.runnerA1, 30*time.Second, entries("Argo CD"))
	})
	reports.Go(func() {
		<-start
		beat("a2", f.runnerA2, time.Second, entries("Flux"))
	})
	close(start)
	reports.Wait()
	assertPresent(read(), "Flux")

	for _, invalidAge := range []any{nil, -1} {
		body := map[string]any{"runner_id": f.runnerA1.ID.String(), "inventory": []runnercontract.InventoryEntry{}, "inventory_age_ns": invalidAge}
		rec := runnerDo(t, r, "a1", http.MethodPost, "/api/v2/runner/heartbeat", body)
		if rec.Code != http.StatusBadRequest {
			t.Errorf("empty inventory with age %v = %d, want 400", invalidAge, rec.Code)
		}
	}
	assertPresent(read(), "Flux")

	beat("a2", f.runnerA2, 0, []runnercontract.InventoryEntry{})
	empty := read()
	if len(empty.objects) != 0 || empty.binding.ObjectPresent == nil || *empty.binding.ObjectPresent ||
		empty.pull.ObjectPresent == nil || *empty.pull.ObjectPresent {
		t.Fatal("an explicit empty inventory did not clear the objects and mark both missing")
	}
	beat("a1", f.runnerA1, age+time.Since(firstSend), entries("Argo CD"))
	afterReplay := read()
	if !reflect.DeepEqual(afterReplay, empty) {
		t.Error("resending an older report repopulated an empty snapshot")
	}
	beat("a1", f.runnerA1, 0, nil)
	if got := read(); !reflect.DeepEqual(got, afterReplay) {
		t.Error("a heartbeat without inventory changed the snapshot")
	}

	// A fixed PostgreSQL transaction clock makes the original and the replay exactly equal.
	if err := f.db.Transaction(func(tx *gorm.DB) error {
		bindings := repository.NewIdentityBindingRepository(tx)
		report := []repository.ObjectReport{{Kind: "ServiceAccount", Name: binding.ServiceAccount, Present: true}}
		if err := bindings.ReportInventory(f.poolA, report, 0); err != nil {
			return err
		}
		if err := bindings.ReportInventory(f.poolA, nil, 0); err != nil {
			return err
		}
		var count int64
		if err := tx.Model(&models.PoolObjectReport{}).Where("agent_pool_id = ?", f.poolA).Count(&count).Error; err != nil {
			return err
		}
		if count != 1 {
			t.Errorf("equal collection time left %d objects, want the first report's one object", count)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	var watermark models.PoolInventoryWatermark
	if err := f.db.First(&watermark, "agent_pool_id = ?", f.poolA).Error; err != nil {
		t.Fatal(err)
	}
	prior := read()
	duplicate := repository.ObjectReport{Kind: "Secret", Name: pull.SecretName, Present: true}
	bindings := repository.NewIdentityBindingRepository(f.db)
	if err := bindings.ReportInventory(f.poolA, []repository.ObjectReport{duplicate, duplicate}, 0); err == nil {
		t.Fatal("duplicate objects did not reject the replacement")
	}
	var current models.PoolInventoryWatermark
	if err := f.db.First(&current, "agent_pool_id = ?", f.poolA).Error; err != nil {
		t.Fatal(err)
	}
	if !current.CollectedAt.Equal(watermark.CollectedAt) || !reflect.DeepEqual(read(), prior) {
		t.Error("a rejected replacement changed the snapshot or its watermark")
	}
}
