// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// A job that ends while its organization is deleted: the completion and the deletion both change the job's
// token and the job, and take the organization first, so one waits for the other (#1497).
//
// Gated behind `integration`; skips unless $TEST_DATABASE_URL is set. Each test deletes only the
// organization its own fixture created.

//go:build integration

package handlers

import (
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/services/apikey"
	"github.com/michielvha/stackweaver/core/dbtest"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/runnercontract"
	"gorm.io/gorm"
)

// endingJob is a claimed job with a token, and the report that ends it.
type endingJob struct {
	id, key string
	report  JobCompleteRequest
	// lastCleanup is the table a deletion of the organization deletes from when it holds the job's token
	// and not yet the job.
	lastCleanup string
}

var endingJobs = map[string]func(t *testing.T, f *workItemRunnerFixture) endingJob{
	"a capture": func(t *testing.T, f *workItemRunnerFixture) endingJob {
		run, _ := f.fetchingRun(t, "", "")
		return endingJob{id: f.captureClaimed(t, run).ID, key: "wi", lastCleanup: "work_items", report: JobCompleteRequest{
			RunnerID: f.runnerA2.ID.String(), Status: "failed", ErrorMessage: "the clone failed", WorkResult: &runnercontract.WorkResult{},
		}}
	},
	"a capture that its launcher could not start": func(t *testing.T, f *workItemRunnerFixture) endingJob {
		run, _ := f.fetchingRun(t, "", "")
		item, err := f.items.RequestConfigurationSnapshot(t.Context(), run)
		if err != nil {
			t.Fatal(err)
		}
		f.onPool(t, item)
		f.offered(t, "a2")
		if code := runnerDoStart(t, f, "a2", item.ID); code != http.StatusOK {
			t.Fatalf("claiming the capture: %d", code)
		}
		// A token of an attempt before this one, which the report ends with the others.
		key, _, err := f.svc.CreateJobToken(f.orgA, f.runnerA2.AgentPoolID, apikey.JobPrincipal{Kind: models.JobTypeWorkItem, JobID: item.ID, RunnerID: f.runnerA2.ID, Attempt: 9}, time.Now().Add(time.Hour))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { f.db.Delete(&models.APIKey{}, "id = ?", key.ID) })
		return endingJob{id: item.ID, key: "a2", lastCleanup: "work_items", report: JobCompleteRequest{
			RunnerID: f.runnerA2.ID.String(), Attempt: max(f.reload(t, item.ID).Attempt, 1), Status: "failed", ErrorMessage: "the pod did not start",
		}}
	},
	"an Ansible job": func(t *testing.T, f *workItemRunnerFixture) endingJob {
		job := f.seedJob(t, nil, f.runnerA1)
		if err := f.db.Create(&models.RunnerJobExecution{RunnerID: f.runnerA1.ID, JobType: models.JobTypeAnsibleJob, JobID: job.ID, Status: models.JobExecutionStatusRunning}).Error; err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { f.db.Where("job_id = ?", job.ID).Delete(&models.RunnerJobExecution{}) })
		if code, _ := f.mintJobToken(t, f.r, f.svc, "a1", job.ID.String(), "job"); code != http.StatusOK {
			t.Fatalf("minting the job's token: %d", code)
		}
		return endingJob{id: job.ID.String(), key: "job", lastCleanup: "organizations", report: JobCompleteRequest{
			RunnerID: f.runnerA1.ID.String(), Status: "failed", ErrorMessage: "the play failed",
		}}
	},
}

// overlapFixture is a fixture whose organization can be deleted, name reservation included.
func overlapFixture(t *testing.T) *workItemRunnerFixture {
	t.Helper()
	f := setupWorkItemRunner(t)
	inner := f.r
	// As the API routes it: a launcher ends a job it could not start with its own key.
	f.r = gin.New()
	f.r.NoRoute(gin.WrapH(inner))
	complete := f.router(func(authed *gin.RouterGroup) { authed.POST("/jobs/:id/complete", f.h.JobComplete) })
	f.r.POST("/api/v2/runner/jobs/:id/complete", gin.WrapH(complete))
	var org models.Organization
	if err := f.db.Take(&org, "id = ?", f.orgA).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.db.Delete(&models.ReservedOrganizationName{}, "name = ?", org.Name) })
	return f
}

// startOverlapping calls start once from inside the transaction that is about to run the statement that
// matches, and lets it go on when what start began waits for that transaction.
func (f *workItemRunnerFixture) startOverlapping(t *testing.T, callbacks interface {
	Register(name string, fn func(*gorm.DB)) error
}, matches func(tx *gorm.DB) bool, start func() <-chan struct{},
) *atomic.Bool {
	t.Helper()
	var started atomic.Bool
	if err := callbacks.Register("test:overlap-"+uuid.NewString()[:8], func(tx *gorm.DB) {
		if !matches(tx) || !started.CompareAndSwap(false, true) {
			return
		}
		holder := dbtest.BackendPID(t, tx.Session(&gorm.Session{NewDB: true}))
		// No t.Fatal here: it would end the goroutine in the middle of its transaction.
		done, db := start(), f.db.Session(&gorm.Session{NewDB: true})
		for deadline := time.Now().Add(15 * time.Second); ; time.Sleep(10 * time.Millisecond) {
			var waiting int
			if err := db.Raw("SELECT count(*) FROM pg_stat_activity WHERE ? = ANY(pg_blocking_pids(pid))", holder).Scan(&waiting).Error; err != nil {
				t.Errorf("reading the lock waits: %v", err)
				return
			}
			if waiting > 0 {
				return
			}
			select {
			case <-done:
				t.Error("the second transaction ended without waiting for the first")
				return
			default:
			}
			if time.Now().After(deadline) {
				t.Error("the second transaction never waited for the first")
				return
			}
		}
	}); err != nil {
		t.Fatal(err)
	}
	return &started
}

func (f *workItemRunnerFixture) report(t *testing.T, job endingJob) int {
	t.Helper()
	rec := runnerDo(t, f.r, job.key, http.MethodPost, "/api/v2/runner/jobs/"+job.id+"/complete", job.report)
	t.Logf("the completion answered %d %s", rec.Code, rec.Body.String())
	return rec.Code
}

func TestCompletion_WaitsForTheDeletionOfItsOrganization(t *testing.T) {
	for name, seed := range endingJobs {
		t.Run(name, func(t *testing.T) {
			f := overlapFixture(t)
			job := seed(t, f)
			answered := make(chan int, 1)
			started := f.startOverlapping(t, f.db.Callback().Delete().Before("gorm:delete"),
				func(tx *gorm.DB) bool { return tx.Statement.Table == job.lastCleanup },
				func() <-chan struct{} {
					done := make(chan struct{})
					go func() {
						defer close(done)
						answered <- f.report(t, job)
					}()
					return done
				})
			if err := repository.NewOrganizationRepository(f.db).Delete(f.orgA); err != nil {
				t.Errorf("the deletion failed: %v", err)
			}
			if !started.Load() {
				t.Fatal("the completion never started")
			}
			// The launcher takes this for the end of the job and does not repeat the report.
			if code := <-answered; code != http.StatusNotFound {
				t.Errorf("the completion answered %d, want 404", code)
			}
		})
	}
}

func TestCompletion_TheDeletionOfItsOrganizationWaitsForIt(t *testing.T) {
	for name, seed := range endingJobs {
		t.Run(name, func(t *testing.T) {
			f := overlapFixture(t)
			job := seed(t, f)
			deleted := make(chan error, 1)
			started := f.startOverlapping(t, f.db.Callback().Update().Before("gorm:update"),
				func(tx *gorm.DB) bool { return tx.Statement.Table == "api_keys" },
				func() <-chan struct{} {
					done := make(chan struct{})
					go func() {
						defer close(done)
						deleted <- repository.NewOrganizationRepository(f.db).Delete(f.orgA)
					}()
					return done
				})
			if code := f.report(t, job); code != http.StatusOK {
				t.Errorf("the completion answered %d, want 200", code)
			}
			if !started.Load() {
				t.Fatal("the deletion never started")
			}
			if err := <-deleted; err != nil {
				t.Errorf("the deletion failed: %v", err)
			}
			var left int64
			if err := f.db.Model(&models.WorkItem{}).Where("organization_id = ?", f.orgA).Count(&left).Error; err != nil {
				t.Fatal(err)
			}
			if left != 0 {
				t.Errorf("%d work items outlived their organization", left)
			}
		})
	}
}
