// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package schema

import (
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/services/apikey"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
)

func TestSchemaStep_BackfillsProvableExecutionAttempts(t *testing.T) {
	db := throwaway(t)
	migrateBaseline(t, db)
	w := seedWorld(t, db)
	runner := uuid.New()
	mustExec(t, db, `INSERT INTO runners (id, name, organization_id) VALUES (?, 'launcher', ?)`, runner, w.org)
	started := time.Now().Add(-time.Hour)
	live := w.job(t, db, "running", started, time.Time{})
	mustExec(t, db, `UPDATE ansible_jobs SET runner_id = ?, attempt = 3 WHERE id = ?`, runner, live)
	mismatch := w.job(t, db, "running", started.Add(time.Minute), time.Time{})
	mustExec(t, db, `UPDATE ansible_jobs SET runner_id = ?, attempt = 4 WHERE id = ?`, runner, mismatch)
	deleted, ambiguous := uuid.New(), uuid.New()
	for _, job := range []uuid.UUID{live, deleted, ambiguous, mismatch} {
		mustExec(t, db, `INSERT INTO runner_job_executions (runner_id, job_id, job_type, status, started_at)
			VALUES (?, ?, 'ansible_job', 'running', ?)`, runner, job, started)
	}
	keys := apikey.NewService(repository.NewAPIKeyRepository(db), nil, nil, nil)
	for _, token := range []struct {
		job     uuid.UUID
		at      time.Time
		attempt int
	}{
		{deleted, started.Add(-time.Minute), 1},
		{deleted, started.Add(time.Minute), 2},
		{ambiguous, started.Add(-time.Minute), 1},
	} {
		key, _, err := keys.CreateJobToken(w.org, nil, apikey.JobPrincipal{
			Kind: models.JobTypeAnsibleJob, JobID: token.job.String(), RunnerID: runner, Attempt: token.attempt,
		}, started.Add(time.Hour))
		if err != nil {
			t.Fatal(err)
		}
		mustExec(t, db, `UPDATE api_keys SET created_at = ?, expires_at = ? WHERE id = ?`, token.at, started.Add(time.Minute), key.ID)
	}
	if err := Migrate(t.Context(), db, Options{}); err != nil {
		t.Fatal(err)
	}
	for job, want := range map[uuid.UUID]int{live: 3, deleted: 2, ambiguous: 0, mismatch: 0} {
		got := scalar[int](t, db, `SELECT attempt FROM runner_job_executions WHERE job_id = ?`, job)
		if got != want {
			t.Errorf("execution of %s has attempt %d, want %d", job, got, want)
		}
	}
	if status := scalar[string](t, db, `SELECT status FROM runner_job_executions WHERE job_id = ?`, ambiguous); status != "running" {
		t.Errorf("ambiguous execution status = %q, want running until the stopping deadline", status)
	}
}
